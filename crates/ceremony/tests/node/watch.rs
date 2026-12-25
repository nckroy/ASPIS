// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What must hold of every run, however it ends, checked while it runs and
//! after it:
//!
//! - There is no realm, or there is a whole one whose root key's file opens
//!   with the recovery key on the ceremony's disk, and whose node has the
//!   emergency key that this file can open copies for.
//! - Nothing is changed while a question is open for what is there now.
//! - The node will trust its clock after its next start before a key is made.
//! - No key is destroyed that question 6 didn't show.
//! - A person's time is confirmed as they meant it.
//! - No line of the log has a private key, an emergency secret or a recovery
//!   key.
//! - The key service has five keys open at most, and more only if a test puts
//!   more into its table.

use aspis_ceremony::{
    disk::{Area, Body, read},
    genesis::Genesis,
    questions::{self, KeyState, Look, Outcome, Said, Standing},
    run::{End, Known},
};
use aspis_keys::{RootFile, RootSecrets};
use aspis_object_id::ObjectId;
use aspis_time::Date;
use aspis_tree::{
    Key,
    record::{self, Entry},
};

use super::{Call, Node, Usb, rows, scheme};

/// The most keys that the key service may have open: the node's own, the three
/// that a ceremony makes, and the root key or the genesis key.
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
    /// The last tree that was handed in: each path with its record.
    pub tree: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether something was changed after the clock's step.
    is_past_the_clock: bool,
    /// Whether the clock's trust was on the disk at some call of the run.
    was_stored: bool,
    /// The octets of its call.
    pub message: usize,
    /// How many keys a test had the key service make, beside the ceremony's.
    pub more_keys: usize,
}

impl Watch {
    pub fn begin(&mut self) {
        self.changed = false;
        self.is_past_the_clock = false;
        self.was_stored = false;
    }

    /// At each call.
    pub fn sees(&mut self, clock: &aspis_ceremony::world::Shown) {
        self.was_stored |= clock.trust_stored;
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
    // A service that is starting again refuses everything, and nobody can say
    // what there is.
    let serves = node.keys.borrow().phase() == aspis_keys::service::Phase::Serving
        && node.authz.phase() != aspis_authz::service::Phase::Starting;
    let is_first = !std::mem::replace(&mut node.watch.changed, true);
    if is_first && serves {
        node.watch.answers = {
            let mut usb = node.ceremonys_disk().clone();
            read(&mut usb, Area::Answers).ok().flatten()
        };
        let is_asked = asks(node);
        assert!(
            !is_asked,
            "{call:?} while a question is open:\n{}",
            node.told()
        );
    }
    let is_before = matches!(call, Call::Confirm | Call::Write(_));
    if !is_before && !std::mem::replace(&mut node.watch.is_past_the_clock, true) {
        // Otherwise a node with a realm could start without a time. What
        // becomes of the clock later is another matter, as when public time
        // servers confirm the time again.
        let clock = node.time.borrow().shown(node.now());
        assert!(
            clock.trust_stored || clock.confirmed > clock.by_person,
            "{call:?} before the clock's trust is stored"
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
    // They may have agreed once more just now.
    let vouched = node.settings.network_time
        && (shown.trusted && node.watch.was_stored && shown.confirmed > 0 && shown.by_person == 0);
    let mut usb = node.ceremonys_disk().clone();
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
pub fn before_found(node: &mut Node, realm: &ObjectId, genesis: &Genesis) {
    assert_eq!(
        node.keys.borrow().root_client(),
        None,
        "the root key is there"
    );
    opens(node, realm);
    let mut rest = &genesis.records[..];
    let tree = genesis.changes.iter().map(|put| {
        let (record, later) = rest.split_at(put.length as usize);
        rest = later;
        (put.path.octets().to_vec(), record.to_vec())
    });
    node.watch.tree = tree.collect();
    node.watch.message = 33 * genesis.changes.len() + genesis.records.len() + genesis.octets.len();
}

/// What a run said of the realm is what the disk has.
#[track_caller]
pub fn says_the_truth(node: &Node, outcome: &super::Outcome) {
    let there = realm(node);
    use super::Outcome;
    match outcome {
        Outcome::Crashed => {}
        Outcome::Over(End::Open(_)) => assert_eq!(there, None),
        Outcome::Over(
            End::Founded { realm, .. }
            | End::Stands { realm, .. }
            | End::Renewed { realm, .. }
            | End::Unsigned { realm },
        ) => assert_eq!(there, Some(*realm)),
        Outcome::Over(End::Stopped { realm, why, .. }) => match realm {
            Known::NotMade => assert_eq!(there, None, "{why}"),
            Known::There(realm) => assert_eq!(there, Some(*realm), "{why}"),
            Known::InDoubt(realm) => assert!(there.is_none_or(|there| there == *realm)),
        },
    }
}

/// Whether this disk has a root key of the realm's, with the recovery key that
/// opens it.
pub fn has_root_key(usb: &Usb, realm: &ObjectId) -> bool {
    let mut usb = usb.clone();
    let mut body = |area| read(&mut usb, area).ok().flatten();
    let (Some(file), Some(recovery)) = (body(Area::RootFile), body(Area::RecoveryKey)) else {
        return false;
    };
    let recovery = recovery.as_recovery_key().unwrap();
    let recovery = aspis_keys::RecoveryKey::new(recovery.octets()).unwrap();
    RootFile::read(file.octets())
        .is_ok_and(|file| file.about().realm == *realm && file.open(&recovery).is_ok())
}

/// The root key's file on the ceremony's disk opens with the recovery key
/// beside it, and is this realm's. It gives the root's public key.
pub fn opens(node: &Node, realm: &ObjectId) -> Vec<u8> {
    saved(node, realm).0.public_key().to_vec()
}

/// The node of a realm has the emergency key whose secret is in the realm's
/// file, whatever went wrong. So an administrator can open its copies.
fn opens_copies(node: &mut Node, realm: &ObjectId) {
    let emergency = saved(node, realm).1.emergency;
    let slot = node.machine.see().disk.slot().expect("a node's identity");
    let has = slot.emergency.expect("the node has no emergency key");
    let of_the_file = emergency.public_key().unwrap();
    assert_eq!(has.key.digest(), of_the_file.digest(), "it opens no copy");
    // Every other node takes it from the realm's record.
    let path = Key::Realm.path();
    let epoch = node.authz.status().epoch;
    if node.authz.phase() == aspis_authz::service::Phase::Serving {
        let record = node.turn(|authz| authz.record(&super::CEREMONY, epoch, path.octets(), 0));
        let record = record.unwrap();
        assert_eq!(record.part.len(), record.length as usize);
        let Ok(Entry::Realm(realm)) = record::check(&path, &record.part) else {
            panic!("the realm's record");
        };
        assert_eq!(realm.emergency_key.as_deref(), Some(of_the_file.octets()));
        assert!(realm.founding_node.is_some());
    }
    node.secrets.push(emergency.octets().to_vec());
}

fn saved(node: &Node, realm: &ObjectId) -> (RootFile, RootSecrets) {
    // It may have been written to the disk that took the other's place.
    let mut usb = if has_root_key(&node.usb, realm) {
        node.usb.clone()
    } else {
        node.ceremonys_disk().clone()
    };
    let mut body = |area| read(&mut usb, area).unwrap().expect("it is there");
    let file = RootFile::read(body(Area::RootFile).octets()).expect("a root key's file");
    let recovery = body(Area::RecoveryKey);
    let recovery = recovery.as_recovery_key().unwrap();
    let recovery = aspis_keys::RecoveryKey::new(recovery.octets()).unwrap();
    let secrets = file.open(&recovery).expect("its recovery key opens it");
    assert_eq!(file.about().realm, *realm, "another realm's root key");
    (file, secrets)
}

/// The realm is whole, and everything of it is where it should be: the
/// newest epoch is signed, its three keys are there and no others, the root
/// key's file opens, and the results are its own.
pub fn is_whole(node: &mut Node, realm: &ObjectId) {
    node.idle(node.now() + 5 * super::MINUTE, |node| {
        node.authz.phase() == aspis_authz::service::Phase::Serving
            && node.keys.borrow().phase() == aspis_keys::service::Phase::Serving
    });
    let status = node.authz.status();
    assert_eq!(status.realm, Some(*realm));
    assert_eq!(status.signed_epoch, status.epoch, "it isn't signed");
    let mut purposes: Vec<_> = rows(node)
        .iter()
        // An earlier identity's own key stays, and signs nothing.
        .filter(|row| row.state != KeyState::FORMER)
        .map(|row| {
            assert_eq!(row.state, KeyState::LIVE, "{row:?}");
            row.purpose.unwrap().0
        })
        .collect();
    purposes.sort();
    assert_eq!(
        purposes,
        [1, 2, 3, 4],
        "the realm's keys, and the node's own"
    );
    let root = opens(node, realm);
    opens_copies(node, realm);

    let mut usb = node.usb.clone();
    let body = read(&mut usb, Area::Results).unwrap();
    let body = body.unwrap_or_else(|| panic!("no results:\n{}", node.all_logs.join("\n")));
    let results = body.as_results().unwrap();
    assert_eq!(results.realm, realm.octets());
    assert_eq!(results.crl_number, status.crl_number);
    let newest = node.authz.newest(&super::CEREMONY).unwrap();
    let signed = results.root.to_vec();
    assert_eq!(newest.root, Some(&signed[..]));
    // The files are the service's, octet for octet.
    let octets = results.octets.to_vec();
    let mut rest = &octets[..];
    for file in results.files.iter() {
        let (own, later) = rest.split_at(file.length as usize);
        rest = later;
        let theirs = node.public(file.kind.0);
        assert!(own == theirs, "file {}", file.kind.0);
        if file.kind.0 == 1 {
            let certificate = aspis_x509::Certificate::decode(own).unwrap();
            assert_eq!(certificate.public_key().unwrap().to_bytes()[..], root[..]);
        }
    }
    assert_eq!(results.files.iter().count(), 8);
}

impl Node {
    /// A public file of the realm.
    pub fn public(&mut self, kind: u8) -> Vec<u8> {
        let kind = aspis_interfaces::aspis::tree::v1::types::FileKind(kind);
        let mut out = Vec::new();
        loop {
            let from = out.len() as u32;
            let part = self.turn(|authz| authz.file(&super::CEREMONY, kind, from));
            let part = part.unwrap();
            out.extend(part.part);
            if out.len() == part.length as usize {
                return out;
            }
        }
    }

    /// After each run.
    pub fn check(&mut self) {
        if let Some(realm) = realm(self)
            && !self.watch.is_root_elsewhere
        {
            let root = opens(self, &realm);
            assert!(scheme::PUBLIC.contains(&root));
            opens_copies(self, &realm);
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
        let most = MOST_OPEN + self.watch.more_keys;
        assert!(open <= most, "{open} keys are open");
    }
}
