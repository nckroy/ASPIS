// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What must hold of every run, however it ends, checked while it runs and
//! after it:
//!
//! - There is no realm, or there is a whole one whose root key's file opens
//!   with the recovery key on the ceremony's disk.
//! - Nothing is changed while a question is open for what is there now.
//! - No key is destroyed that question 6 didn't show.
//! - A person's time is confirmed as they meant it.
//! - No line of the log has a private key or a recovery key.
//! - The key service has five keys open at most.

use aspis_ceremony::{
    disk::{Area, Body, read},
    questions::{self, Look, Outcome, Said, Standing},
};
use aspis_keys::RootFile;
use aspis_object_id::ObjectId;
use aspis_time::Date;

use super::{Call, Node, rows, scheme};

/// The most keys that the key service may have open.
const MOST_OPEN: usize = 5;

#[derive(Default)]
pub struct Watch {
    /// The answers as they were when the run began.
    answers: Option<Body>,
    changed: bool,
    /// Somebody took the recovery key away, as they should, or put another
    /// root key there.
    pub is_root_elsewhere: bool,
    /// The person is wrong about the time.
    pub is_time_wrong: bool,
    /// Every realm that was handed in.
    pub realms: Vec<ObjectId>,
}

impl Watch {
    pub fn begin(&mut self) {
        self.changed = false;
    }

    /// What is confirmed for a moment of which this is the truth.
    pub fn confirmed(&self, time: Date, truth: Date) {
        let off = (time.seconds() - truth.seconds()).abs();
        assert!(
            self.is_time_wrong || off <= 2,
            "a time that is {off} s off is confirmed"
        );
    }
}

/// The realm on the disk of the authorization service.
pub fn realm(node: &Node) -> Option<ObjectId> {
    let state = node.files.look().durable_state()?;
    state.realm.map(|realm| realm.id)
}

/// Before each call that changes something.
pub fn before_change(node: &mut Node, call: Call) {
    if !node.watch.changed {
        node.watch.changed = true;
        node.watch.answers = {
            let mut usb = node.usb.clone();
            read(&mut usb, Area::Answers).ok().flatten()
        };
        let is_asked = asks(node);
        assert!(
            !is_asked,
            "{call:?} while a question is open:\n{}",
            node.told()
        );
    }
    let shown = |line: String| {
        let all = node.all_logs.iter().chain(&node.log);
        let mut all = all.filter(|l| l.contains("  - Row "));
        assert!(all.any(|l| l.contains(&line)), "{line} wasn't shown");
    };
    match call {
        Call::Destroy(key) => shown(format!(": {key}")),
        Call::DestroyRow(row) => shown(format!("- Row {row}: ")),
        _ => {}
    }
}

/// Whether anything is asked for what is really there now.
fn asks(node: &Node) -> bool {
    let status = node.keys.borrow().status();
    let authz = node.authz.status();
    let standing = match (authz.phase, authz.realm) {
        (_, Some(realm)) => Standing::Realm(realm),
        (aspis_authz::service::Phase::NoRealm, None) => Standing::NoRealm,
        _ => Standing::NotKnown,
    };
    let shown = node.time.borrow().shown(node.now());
    let vouched = node.settings.network_time
        && (shown.trusted && shown.trust_stored && shown.confirmed > 0 && shown.by_person == 0);
    let mut usb = node.usb.clone();
    let look = Look {
        node: status.node.expect("a node"),
        former: status.former,
        standing,
        bound: status.realm,
        trusted: shown.trusted,
        rows: &rows(node),
        root_file: aspis_ceremony::disk::digest(&mut usb, Area::RootFile).unwrap(),
        recovery_key: aspis_ceremony::disk::digest(&mut usb, Area::RecoveryKey).unwrap(),
        said: if vouched {
            Said::Vouches
        } else {
            Said::NotAsked
        },
    };
    let answers = node.watch.answers.as_ref().and_then(Body::as_answers);
    match questions::ask(&look, answers.as_ref()) {
        Ok(Outcome::Ready(_)) => false,
        Ok(Outcome::Open(_)) | Err(_) => true,
    }
}

/// Before the realm is handed in.
pub fn before_found(node: &mut Node, realm: &ObjectId) {
    assert_eq!(
        node.keys.borrow().root_client(),
        None,
        "the root key is there"
    );
    opens(node, realm);
    if !node.watch.realms.contains(realm) {
        node.watch.realms.push(*realm);
    }
}

/// The root key's file on the ceremony's disk opens with the recovery key
/// beside it, and is this realm's. It gives the root's public key.
pub fn opens(node: &Node, realm: &ObjectId) -> Vec<u8> {
    let mut usb = node.usb.clone();
    let mut body = |area| read(&mut usb, area).unwrap().expect("it is there");
    let file = RootFile::read(body(Area::RootFile).octets()).expect("a root key's file");
    let recovery = body(Area::RecoveryKey);
    let recovery = recovery.as_recovery_key().unwrap();
    let recovery = aspis_keys::RecoveryKey::new(recovery.octets()).unwrap();
    file.open(&recovery).expect("its recovery key opens it");
    assert_eq!(file.about().realm, *realm, "another realm's root key");
    file.public_key().to_vec()
}

impl Node {
    /// After each run.
    pub fn check(&mut self) {
        if let Some(realm) = realm(self)
            && !self.watch.is_root_elsewhere
        {
            let root = opens(self, &realm);
            assert!(scheme::PUBLIC.contains(&root));
        }
        let hexadecimal = |octets: &[u8]| -> String {
            octets.iter().map(|octet| format!("{octet:02x}")).collect()
        };
        let keys = (0..scheme::PUBLIC.len()).map(|n| scheme::private(n).octets()[..32].to_vec());
        let secrets: Vec<_> = keys.chain(self.secrets.iter().cloned()).collect();
        for secret in &secrets {
            let text = hexadecimal(secret);
            // Half of one is too much already.
            let (head, tail) = (&text[..32], &text[32..64]);
            for line in &self.log {
                let small = line.to_lowercase();
                let has = small.contains(head) || small.contains(tail);
                let raw = |part: &[u8]| line.as_bytes().windows(16).any(|w| w == part);
                assert!(!has && !raw(&secret[..16]), "a secret in the log");
            }
        }
        let open = scheme::most_open();
        assert!(open <= MOST_OPEN, "{open} keys are open");
    }
}
