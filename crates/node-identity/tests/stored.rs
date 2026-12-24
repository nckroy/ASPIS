// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The record that a node stores.

#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod life;

use aspis_node_identity::{
    Address, State, Stored,
    stored::{Kept, Realm},
};
use aspis_object_id::Uuid;
use aspis_x509::Certificate;
use life::{
    machine::{Machine, address, domain, emergency},
    realm::{DAY, MADE, fingerprint},
};

/// A record with everything in it. The certificates needn't fit the keys
/// here.
fn full() -> Stored {
    let kept = |n: u8, certificate: &Certificate| {
        let der = certificate.as_der().to_vec();
        let ca = Some(MADE.rpc_ca.as_der().to_vec());
        Kept::new(MADE.ids.node, [n; 32], der, ca).unwrap()
    };
    Stored {
        node: common::node(),
        founding: false,
        domain: domain(),
        fingerprint: fingerprint(),
        key_number: 3,
        addresses: vec![address(1), address(2)],
        realm: Some(Realm {
            id: MADE.ids.realm,
            root_certificate: MADE.root.as_der().to_vec(),
            key_number: 2,
            crl_number: 9,
            tree_certificate: Some([4; 32]),
            root: Some((77, [5; 32])),
            forked: false,
            staleness_s: 600,
            emergency: Some(emergency(0)),
            registry: Some(MADE.ids.node),
        }),
        current: Some(kept(1, &MADE.node)),
        next: Some(kept(2, &MADE.tree)),
        ended: Some(MADE.ids.realm.authority()),
    }
}

#[test]
fn a_record_comes_back() {
    let full = full();
    let octets = full.encode().unwrap();
    println!("a full record: {} octets", octets.len());
    assert_eq!(Stored::decode(&octets), Some(full.clone()));
    let bare = Stored {
        realm: None,
        current: None,
        next: None,
        addresses: Vec::new(),
        ended: None,
        ..full
    };
    let octets = bare.encode().unwrap();
    assert_eq!(Stored::decode(&octets), Some(bare));
}

#[test]
fn a_record_that_is_refused() {
    let good = full();
    let refused = |what: &str, change: &dyn Fn(&mut Stored)| {
        let mut changed = good.clone();
        change(&mut changed);
        let read = changed.encode().and_then(|octets| Stored::decode(&octets));
        assert_eq!(read, None, "{what}");
    };
    refused("no key number", &|s| s.key_number = 0);
    refused("no address", &|s| s.addresses[0].port = 0);
    refused("too many addresses", &|s| s.addresses = vec![address(1); 5]);
    refused("no realm", &|s| s.realm = None);
    let realm = |s: &mut Stored, change: &dyn Fn(&mut Realm)| change(s.realm.as_mut().unwrap());
    refused("no wait", &|s| realm(s, &|r| r.staleness_s = 0));
    refused("a wait that is too long", &|s| {
        realm(s, &|r| r.staleness_s = 86_401);
    });
    refused("a tree's key without a number", &|s| {
        realm(s, &|r| r.key_number = 0);
    });
    refused("a number that is higher than the lowest", &|s| {
        realm(s, &|r| r.key_number = 4);
    });
    refused("a short emergency key", &|s| {
        realm(s, &|r| r.emergency = Some(vec![1; 1_215]));
    });
    refused("epoch 0 with a hash", &|s| {
        realm(s, &|r| r.root = Some((0, [1; 32])));
    });
    refused("no certificate", &|s| {
        s.current.as_mut().unwrap().certificate.truncate(100);
    });

    let octets = good.encode().unwrap();
    let mut later = octets.clone();
    later[1] = 2;
    assert_eq!(Stored::decode(&later), None, "a later version");
    assert_eq!(Stored::decode(&[&octets[..], &[0]].concat()), None);
    for len in 0..200 {
        assert_eq!(Stored::decode(&octets[..len]), None);
    }
}

/// The date of a renewal follows from the certificate alone, and is in the
/// tenth of its life that it should be in.
#[test]
fn when_a_certificate_is_renewed() {
    let full = full();
    let mut drawn = Vec::new();
    for certificate in [&MADE.node, &MADE.tree, &MADE.rpc_ca, &MADE.https_ca] {
        let der = certificate.as_der().to_vec();
        let ca = full.current.as_ref().unwrap().ca_certificate.clone();
        let kept = Kept::new(MADE.ids.node, [1; 32], der.clone(), ca.clone()).unwrap();
        let again = Kept::new(MADE.ids.node, [1; 32], der.clone(), ca).unwrap();
        assert_eq!(kept.renew_at, again.renew_at);
        let first = certificate.validity().not_before().seconds();
        let life = certificate.validity().seconds();
        let share = (kept.renew_at - first) as f64 / life as f64;
        assert!((0.4..=0.5).contains(&share), "{share}");
        drawn.push(share);
        // A founding node's first one is renewed at once.
        let first_one = Kept::new(MADE.ids.node, [1; 32], der, None).unwrap();
        assert_eq!(first_one.renew_at, first);
    }
    drawn.dedup();
    assert_eq!(drawn.len(), 4, "they differ");
}

#[test]
fn which_addresses_are_good() {
    let is_good = |ip: &str, port| {
        let ip = ip.parse().unwrap();
        Address { ip, port }.is_good()
    };
    for ip in ["fd00::1", "2001:db8::1", "fe80::1"] {
        assert!(is_good(ip, 853), "{ip}");
        assert!(!is_good(ip, 0), "{ip}");
    }
    for ip in ["::", "::1", "ff02::1", "::ffff:192.0.2.1"] {
        assert!(!is_good(ip, 853), "{ip}");
    }
}

/// What a real member stores, while both of its certificates are there.
#[test]
fn a_record_of_a_member() {
    let mut m = Machine::member(1);
    m.until("a next one", |m| {
        let record = m.at().record.clone().unwrap();
        Stored::decode(&record).unwrap().next.is_some()
    });
    let record = m.at().record.clone().unwrap();
    println!("a member's record: {} octets", record.len());
    assert!(record.len() < 48 << 10);
    let stored = Stored::decode(&record).unwrap();
    let current = stored.current.unwrap();
    assert_eq!(current.dates().seconds(), 7 * DAY);
    assert_ne!(stored.node, Uuid::from_octets([0; 16]));
    assert_eq!(m.state(), State::Member);
}
