// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of a CA's answer: whichever part is wrong, nothing is taken.

#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod life;

use aspis_node_identity::{
    Stored,
    answer::{Asked, Bad, Checked, MAX_ANSWER, Server, check, check_server, is_root},
};
use aspis_object_id::{ObjectId, Uuid, well_known::node_object};
use aspis_x509::{EnterpriseNumber, RealmDomain, UnixTime};
use life::{
    machine::{Machine, address, domain},
    realm::{Answer, DAY, MADE, Realm, fingerprint},
};

/// The authority of a node that isn't the founding one.
const ANOTHER: [u8; 16] = [
    0x0e, 0x8a, 0x3c, 0x1f, 0x5b, 0x7d, 0x8e, 0x2a, 0x9c, 0x4f, 0x6d, 0x1b, 0x3a, 0x5e, 0x7c, 0x90,
];

/// A realm that has given a node its certificate, and what the node knows.
struct Case {
    realm: Realm,
    node: Uuid,
    id: ObjectId,
    key_hash: [u8; 32],
    /// As it was before the node had an answer.
    stored: Stored,
    /// As it is after it.
    member: Stored,
    server: Server,
    now: i64,
}

impl Case {
    fn new() -> Self {
        let mut m = Machine::member(1);
        m.until("settled", Machine::is_settled);
        let node = m.uuid();
        let now = m.date();
        let member = Stored::decode(m.at().record.as_ref().unwrap()).unwrap();
        let mut realm = m.at().realm.clone();
        let chain = realm.chain(now);
        let server = check_server(&chain, &domain(), &fingerprint(), time(now)).unwrap();
        Self {
            key_hash: member.current.as_ref().unwrap().key_hash,
            stored: Stored {
                node,
                founding: false,
                domain: domain(),
                fingerprint: fingerprint(),
                key_number: 1,
                addresses: vec![address(1)],
                realm: None,
                current: None,
                next: None,
                ended: None,
            },
            id: node_object(node).unwrap(),
            member,
            realm,
            node,
            server,
            now,
        }
    }

    fn answer(&self) -> Answer {
        self.realm.parts(self.node)
    }

    fn check_at(&self, octets: &[u8], stored: &Stored, now: i64) -> Result<Checked, Bad> {
        let asked = Asked {
            node: &self.id,
            key_hash: &self.key_hash,
            server: Some(&self.server),
        };
        let number = Some(EnterpriseNumber::example());
        check(octets, stored, &asked, number, time(now))
    }

    fn check(&self, answer: &Answer) -> Result<Checked, Bad> {
        self.check_at(&answer.encode(), &self.stored, self.now)
    }
}

fn time(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).unwrap()
}

#[test]
fn a_good_answer() {
    let case = Case::new();
    let answer = case.answer();
    let octets = answer.encode();
    println!("an answer: {} octets", octets.len());
    assert!(octets.len() < MAX_ANSWER);
    let found = case.check(&answer).unwrap();
    assert_eq!(found.certificate, answer.certificate);
    assert_eq!(found.ca_certificate, answer.ca_certificate);
    assert_eq!(
        (found.realm.key_number, found.realm.id),
        (1, MADE.ids.realm)
    );
    // Somebody who knows the realm already takes it again.
    assert!(case.check_at(&octets, &case.member, case.now).is_ok());
}

/// One of an answer's fields.
type Part = fn(&mut Answer) -> &mut Vec<u8>;

#[test]
fn each_part_that_is_missing_or_wrong() {
    let case = Case::new();
    let good = case.answer();
    let refused = |what: &str, change: &dyn Fn(&mut Answer)| {
        let mut answer = good.clone();
        change(&mut answer);
        assert!(case.check(&answer).is_err(), "{what}");
        assert_eq!(case.check(&answer), case.check(&answer), "{what}");
    };
    let parts: [(&str, Part); 6] = [
        ("certificate", |a| &mut a.certificate),
        ("CA", |a| &mut a.ca_certificate),
        ("root", |a| &mut a.root_certificate),
        ("tree", |a| &mut a.tree_certificate),
        ("CRL", |a| &mut a.crl),
        ("signed root", |a| &mut a.root),
    ];
    for (what, part) in parts {
        refused(what, &|a| part(a).clear());
        refused(what, &|a| *part(a).last_mut().unwrap() ^= 1);
        refused(what, &|a| {
            let middle = part(a).len() / 3;
            part(a)[middle] ^= 0x10;
        });
        refused(what, &|a| {
            let other = MADE.https_ca.as_der();
            let most = if what == "signed root" {
                3_800
            } else {
                other.len()
            };
            *part(a) = other[..most].to_vec();
        });
    }
    assert_eq!(good.proofs.len(), 6, "each of the six is needed");
    for n in 0..good.proofs.len() {
        let what = format!("proof {n}");
        refused(&what, &|a| drop(a.proofs.remove(n)));
        refused(&what, &|a| a.proofs[n].1 = None);
        refused(&what, &|a| *a.proofs[n].2.last_mut().unwrap() ^= 1);
        refused(&what, &|a| {
            let record = a.proofs[n].1.as_mut().unwrap();
            *record.last_mut().unwrap() ^= 1;
        });
        refused(&what, &|a| a.proofs[n].2 = a.proofs[(n + 1) % 6].2.clone());
    }
    // Their order doesn't count.
    let mut turned = good.clone();
    turned.proofs.reverse();
    assert!(case.check(&turned).is_ok());

    let octets = good.encode();
    let is_wrong = |octets: &[u8]| {
        let found = case.check_at(octets, &case.stored, case.now);
        assert_eq!(found, Err(Bad::Wrong));
    };
    is_wrong(&[]);
    is_wrong(&octets[..octets.len() - 1]);
    is_wrong(&[&octets[..], &[0]].concat());
    is_wrong(&vec![0; MAX_ANSWER + 1]);
}

/// An answer that holds in itself, but isn't for this node, this key or this
/// day.
#[test]
fn an_answer_for_somebody_else() {
    let case = Case::new();
    let octets = case.answer().encode();
    let number = Some(EnterpriseNumber::example());
    let ask = |node: &ObjectId, key_hash: &[u8; 32], server, number| {
        let asked = Asked {
            node,
            key_hash,
            server,
        };
        check(&octets, &case.stored, &asked, number, time(case.now)).map(drop)
    };
    let server = Some(&case.server);
    let (id, hash) = (&case.id, &case.key_hash);
    assert_eq!(ask(id, hash, server, number), Ok(()));
    assert_eq!(ask(id, hash, None, number), Ok(()));
    let other = node_object(common::node()).unwrap();
    assert_eq!(ask(&other, hash, server, number), Err(Bad::Wrong));
    assert_eq!(ask(id, &[1; 32], server, number), Err(Bad::Wrong));
    assert_eq!(ask(id, hash, server, None), Err(Bad::Wrong));

    let at = |now| case.check_at(&octets, &case.stored, now).map(drop);
    assert_eq!(at(case.now + 6 * DAY), Ok(()));
    assert_eq!(at(case.now + 8 * DAY), Err(Bad::Ended));
    // One that the realm didn't sign has a wrong date, and says no more.
    let mut forged = case.answer();
    *forged.certificate.last_mut().unwrap() ^= 1;
    let forged = |now| case.check_at(&forged.encode(), &case.stored, now).map(drop);
    assert_eq!(forged(case.now + 8 * DAY), Err(Bad::Dates));
    assert_eq!(forged(case.now), Err(Bad::Wrong));
    // The clock of this node is late. The certificate will hold.
    assert_eq!(at(case.now - DAY), Err(Bad::Dates));
    assert_eq!(at(case.now - 120), Err(Bad::Dates), "by two minutes");
    assert_eq!(
        at(case.now + 1_200 * DAY),
        Err(Bad::Dates),
        "the CA has ended"
    );
}

/// Another realm, or the right one from before a repair.
#[test]
fn an_answer_of_the_wrong_realm() {
    let case = Case::new();
    let octets = case.answer().encode();
    let with = |change: &dyn Fn(&mut Stored)| {
        let mut stored = case.member.clone();
        change(&mut stored);
        case.check_at(&octets, &stored, case.now).map(drop)
    };
    assert_eq!(with(&|_| {}), Ok(()));
    let other = Err(Bad::OtherRealm);
    assert_eq!(with(&|s| s.fingerprint[0] ^= 1), other);
    let elsewhere = RealmDomain::parse("other.example").unwrap();
    assert_eq!(with(&|s| s.domain = elsewhere.clone()), other);
    assert_eq!(with(&|s| s.key_number = 2), Err(Bad::OldKeyNumber));
    let realm = |s: &mut Stored, change: &dyn Fn(&mut life::Known)| {
        change(s.realm.as_mut().unwrap());
    };
    let wrong = Err(Bad::Wrong);
    assert_eq!(with(&|s| realm(s, &|r| r.id = MADE.ids.node)), wrong);
    assert_eq!(with(&|s| realm(s, &|r| r.crl_number = 2)), wrong);
    // The tree went back, or was signed twice.
    let back = |s: &mut Stored| realm(s, &|r| r.root.as_mut().unwrap().0 += 5);
    assert_eq!(with(&back), wrong);
    let twice = |s: &mut Stored| realm(s, &|r| r.root.as_mut().unwrap().1[0] ^= 1);
    assert_eq!(with(&twice), wrong);
    assert_eq!(with(&|s| realm(s, &|r| r.forked = true)), wrong);
}

/// The realm's record names its founding node, where the registry is. An
/// answer that came from another node isn't believed, though that node is one
/// of the realm. If the record names none, the node that answered counts.
#[test]
fn the_founding_node_is_the_records() {
    let founder = node_object(common::node()).unwrap();
    let another = node_object(Uuid::from_octets(ANOTHER)).unwrap();
    // What the record names, who answers, what the node knew, and what it
    // takes the founding node to be.
    let (yes, no) = (Some(founder), None);
    let cases = [
        (yes, true, None, Ok(yes)),
        (yes, false, None, Ok(yes)),
        (yes, false, Some(another), Ok(yes)),
        (Some(another), true, None, Err(Bad::Wrong)),
        (Some(another), true, Some(founder), Err(Bad::Wrong)),
        (Some(another), false, Some(founder), Ok(Some(another))),
        (no, true, None, Ok(yes)),
        (no, true, Some(another), Ok(yes)),
        (no, false, Some(another), Ok(Some(another))),
        (no, false, None, Ok(None)),
    ];
    for (names, is_answered, knew, want) in cases {
        let mut case = Case::new();
        case.realm.set_own_record(None, names);
        case.realm.publish();
        let octets = case.answer().encode();
        let mut stored = case.member.clone();
        stored.realm.as_mut().unwrap().registry = knew;
        let asked = Asked {
            node: &case.id,
            key_hash: &case.key_hash,
            server: is_answered.then_some(&case.server),
        };
        let number = Some(EnterpriseNumber::example());
        let found = check(&octets, &stored, &asked, number, time(case.now));
        let found = found.map(|checked| checked.realm.registry);
        assert_eq!(found, want, "{names:?}, {is_answered}, {knew:?}");
        // The founding node knows nobody but itself.
        (stored.founding, stored.realm.as_mut().unwrap().registry) = (true, None);
        let asked = Asked {
            server: None,
            ..asked
        };
        let found = check(&octets, &stored, &asked, number, time(case.now));
        assert_eq!(found.unwrap().realm.registry, None);
    }
}

/// The founding node was removed, and poses as the CA for as long as its
/// certificate lasts.
#[test]
fn a_server_that_was_removed() {
    let mut case = Case::new();
    let founder = common::node();
    // The certificate goes, and the node's record stays.
    case.realm.unlist(founder);
    let answer = case.answer();
    assert_eq!(case.check(&answer), Err(Bad::Wrong));
}

/// The certificates that a server shows before the first call.
#[test]
fn a_servers_chain() {
    let case = Case::new();
    let chain = case.realm.clone().chain(case.now);
    let look = |chain: &_, now| {
        let found = check_server(chain, &domain(), &fingerprint(), time(now));
        found.map(|server| server.node)
    };
    let founder = node_object(common::node()).unwrap();
    assert_eq!(look(&chain, case.now), Ok(founder));
    assert_eq!(look(&chain, case.now + 8 * DAY), Err(Bad::Dates));
    assert_eq!(look(&chain, case.now - 8 * DAY), Err(Bad::Dates));
    assert_eq!(look(&chain, case.now + 9_000 * DAY), Err(Bad::Dates));
    assert!(is_root(&chain.root, &domain(), &fingerprint()));
    assert!(!is_root(&chain.root, &domain(), &[0; 32]));
    assert!(!is_root(&chain.ca, &domain(), &fingerprint()));
}
