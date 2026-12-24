// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lives of a modeled node in a modeled realm: it joins, renews, comes
//! back and takes a new identity, and hears everything that a realm can say.
//! At each of its calls the power goes, the call fails, or its answer is
//! lost.
//!
//! The key service is the real one, with real signatures. The realm's CA is a
//! stand-in (`life/realm.rs`).

#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod life;

use std::sync::atomic::{AtomicU64, Ordering};

use aspis_node_identity::{
    Node, Problem, State, Stored,
    node::{Declined, IDLE},
    outside::{FarError, Note, Refusal, Way},
};
use aspis_object_id::{Uuid, well_known::node_object};
use aspis_tree_replica::Time;
use aspis_x509::RealmDomain;
use life::{
    machine::*,
    model::{Bound, Rng},
    realm::{DAY, MADE, fingerprint},
};

const SECOND: u64 = 1_000_000_000;
const HOUR: u64 = 3_600 * SECOND;

fn stored(m: &Machine) -> Option<Stored> {
    let inner = m.at();
    inner.record.as_deref().map(|r| Stored::decode(r).unwrap())
}

// ---- Joining ----------------------------------------------------------------

#[test]
fn a_node_joins() {
    let mut m = Machine::new(1);
    assert_eq!(m.state(), State::None);
    let node = m.uuid();
    m.join();
    assert_eq!(m.state(), State::Joining);
    assert!(m.at().slot().unwrap().realm.is_none(), "it isn't tied yet");
    m.approve();
    m.until("a member", |m| m.state() == State::Member);
    m.until("settled", Machine::is_settled);
    assert_eq!(m.certificates(), 1);
    let status = m.status();
    assert_eq!(status.node, Some(node));
    assert_eq!(
        (status.domain, status.key_number),
        (Some(domain()), Some(1))
    );
    let stored = stored(&m).unwrap();
    let realm = stored.realm.unwrap();
    let founder = node_object(common::node());
    assert_eq!((realm.id, realm.registry), (MADE.ids.realm, founder));
    assert_eq!((realm.staleness_s, realm.crl_number), (600, 1));
    let shown = m.node.credentials().unwrap();
    assert_eq!((shown.domain, *shown.realm), (&domain(), MADE.ids.realm));
    assert_eq!(shown.ca_certificate, Some(MADE.rpc_ca.as_der()));
    assert_eq!(
        m.at().notes,
        [Note::Asks(node), Note::Certified(Way::Enroll)]
    );
}

/// It asks for as long as nobody approves it, and says so once an hour.
#[test]
fn a_node_waits_for_its_approval() {
    let mut m = Machine::new(2);
    let node = m.uuid();
    m.join();
    let from = m.now();
    let mut tries = Vec::new();
    let mut bound = Bound::new(20_000, 30);
    while m.now() < from + 6 * HOUR {
        bound.step();
        let was = m.at().ops;
        let now = m.now();
        m.turn();
        let inner = m.at();
        if inner.trace[was..].contains(&Op::Chain) {
            tries.push((now - from) / SECOND);
        }
    }
    let waits: Vec<_> = tries.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(waits[..5], [30, 60, 120, 240, 300]);
    assert!(
        waits[5..].iter().all(|w| (300..=301).contains(w)),
        "{waits:?}"
    );
    assert_eq!(m.problem(), Some(Problem::Ca(Refusal::NotApproved)));
    let asks = m
        .at()
        .notes
        .iter()
        .filter(|n| **n == Note::Asks(node))
        .count();
    assert_eq!(asks, 6, "at the first try and once an hour");
    m.approve();
    m.until("settled", Machine::is_settled);
}

/// Without a date it finds out whether it has the right realm, and waits.
#[test]
fn a_node_without_a_date() {
    let mut m = Machine::new(3);
    m.approve();
    m.at().has_date = false;
    m.join();
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::NoDate));
    let far = |m: &Machine| m.at().trace.iter().filter(|op| **op == Op::Chain).count();
    assert_eq!(far(&m), 1);
    for _ in 0..100 {
        m.turn();
    }
    assert_eq!(far(&m), 1, "it connects again only once there is a date");
    assert!(m.at().slot().unwrap().realm.is_none());
    m.at().has_date = true;
    m.node.woken();
    m.until("settled", Machine::is_settled);
}

/// Whoever mistyped the realm hears of it even without a date.
#[test]
fn another_realm_without_a_date() {
    let mut m = Machine::new(3);
    m.uuid();
    m.at().has_date = false;
    let mut wrong = fingerprint();
    wrong[0] ^= 1;
    let done = m.node.join(domain(), wrong, 1, &[address(1)]);
    assert_eq!(done, Ok(()));
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::OtherRealm));
    assert!(m.at().slot().unwrap().realm.is_none());
}

/// A record was stored, and the answer to that is lost. The node reads it
/// again before it does anything, and doesn't ask the realm twice.
#[test]
fn a_store_that_says_nothing() {
    let run = |fate| {
        let mut m = Machine::new(3);
        m.at().fate = fate;
        m.approve();
        m.join();
        m.until("settled", Machine::is_settled);
        m.at().trace.clone()
    };
    let trace = run(None);
    let last = trace.iter().rposition(|op| *op == Op::Save).unwrap();
    let trace = run(Some((last + 1, Fate::Lost)));
    assert_eq!(trace[last..last + 2], [Op::Save, Op::Load], "{trace:?}");
    assert_eq!(trace.iter().filter(|op| **op == Op::Enroll).count(), 1);
}

/// A server that isn't the realm's, or can't show that it is: nothing is
/// stored, and the identity is tied to nothing.
#[test]
fn a_server_that_is_not_the_realms() {
    type Change = fn(&mut aspis_node_identity::outside::Chain);
    let cases: [(&str, Problem, Change); 7] = [
        ("another realm's root", Problem::OtherRealm, |c| {
            c.root = MADE.tree.as_der().to_vec();
        }),
        ("no root", Problem::OtherRealm, |c| c.root.clear()),
        ("a changed root", Problem::OtherRealm, |c| {
            *c.root.last_mut().unwrap() ^= 1;
        }),
        ("no path", Problem::BadAnswer, |c| {
            c.ca = MADE.https_ca.as_der().to_vec();
        }),
        (
            "a server that has no certificate of the CA",
            Problem::BadAnswer,
            |c| {
                c.leaf = MADE.node.as_der().to_vec();
            },
        ),
        ("a changed certificate", Problem::BadAnswer, |c| {
            *c.leaf.last_mut().unwrap() ^= 1;
        }),
        ("the CA itself", Problem::BadAnswer, |c| {
            c.leaf = c.ca.clone()
        }),
    ];
    for (what, problem, change) in cases {
        let mut m = Machine::new(4);
        m.approve();
        m.at().chain = Some(Box::new(change));
        m.join();
        let before = m.at().record.clone();
        for _ in 0..60 {
            m.turn();
        }
        assert_eq!(m.problem(), Some(problem), "{what}");
        assert_eq!(m.at().record, before, "{what}");
        assert!(m.at().slot().unwrap().realm.is_none(), "{what}");
        assert!(!m.at().trace.contains(&Op::Enroll), "{what}");
        // The right one answers at last.
        m.at().chain = None;
        m.until("settled", Machine::is_settled);
    }
}

/// The person mistyped. The node says so, and takes a correction.
#[test]
fn what_a_person_mistypes() {
    let mut m = Machine::new(5);
    m.approve();
    let good = [address(1)];
    let mut wrong = fingerprint();
    wrong[31] ^= 1;
    let other = RealmDomain::parse("reaim.example").unwrap();
    for (domain, fingerprint) in [(domain(), wrong), (other, fingerprint())] {
        let done = m.node.join(domain, fingerprint, 1, &good);
        assert_eq!(done, Ok(()));
        m.until("a problem", |m| m.problem().is_some());
        assert_eq!(m.problem(), Some(Problem::OtherRealm));
        assert!(m.at().slot().unwrap().realm.is_none());
    }
    let mut join =
        |number, addresses: &[_]| m.node.join(domain(), fingerprint(), number, addresses);
    assert_eq!(join(0, &good), Err(Declined::BadKeyNumber));
    assert_eq!(join(1, &[]), Err(Declined::BadAddress));
    assert_eq!(join(1, &[address(0)]), Err(Declined::BadAddress));
    assert_eq!(join(1, &[address(1); 5]), Err(Declined::BadAddress));
    // A number that is too high is as bad as an old realm.
    assert_eq!(join(2, &good), Ok(()));
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::OldKeyNumber));
    assert!(stored(&m).unwrap().realm.is_none());
    // The server was the right one, so the identity is tied now. The number
    // can still be corrected.
    let other = RealmDomain::parse("other.example").unwrap();
    let elsewhere = m.node.join(other, fingerprint(), 1, &good);
    assert_eq!(elsewhere, Err(Declined::HasRealm));
    m.join();
    m.until("settled", Machine::is_settled);
    let again = m.node.join(domain(), fingerprint(), 1, &good);
    assert_eq!(again, Err(Declined::HasRealm));
}

/// An answer that is wrong anywhere. Nothing of it is stored. By then the
/// server has shown that it is the realm's, so the identity is tied to that
/// realm and to no other.
#[test]
fn an_answer_that_does_not_hold() {
    type Change = fn(&mut life::realm::Realm, Uuid) -> life::realm::Answer;
    let cases: [(&str, Problem, Change); 6] = [
        ("another root", Problem::OtherRealm, |r, n| {
            let mut a = r.parts(n);
            a.root_certificate = a.tree_certificate.clone();
            a
        }),
        ("an old key of the tree", Problem::BadAnswer, |r, n| {
            let old = r.parts(n);
            let mut r = r.clone();
            r.repair(life::realm::FOUNDED);
            let mut a = r.parts(n);
            a.tree_certificate = old.tree_certificate;
            a
        }),
        ("no CRL", Problem::BadAnswer, |r, n| {
            let mut a = r.parts(n);
            *a.crl.last_mut().unwrap() ^= 1;
            a
        }),
        ("a changed root of the tree", Problem::BadAnswer, |r, n| {
            let mut a = r.parts(n);
            a.root[130] ^= 1;
            a
        }),
        ("a proof is missing", Problem::BadAnswer, |r, n| {
            let mut a = r.parts(n);
            a.proofs.pop();
            a
        }),
        (
            "the certificate of another node",
            Problem::BadAnswer,
            |r, n| {
                let mut a = r.parts(n);
                a.certificate = r.chain(life::realm::FOUNDED).leaf;
                a
            },
        ),
    ];
    for (what, problem, change) in cases {
        let mut m = Machine::new(6);
        m.approve();
        let node = m.uuid();
        m.at().far = Some(Box::new(move |realm, _, octets| {
            *octets = change(realm, node).encode();
            None
        }));
        m.join();
        let before = m.at().record.clone();
        for _ in 0..60 {
            m.turn();
        }
        assert_eq!(m.problem(), Some(problem), "{what}");
        assert_eq!(m.at().record, before, "{what}: nothing is stored");
        assert_eq!(m.at().slot().unwrap().realm, Some(domain()));
        m.at().far = None;
        m.until("settled", Machine::is_settled);
        // It was the same key all along.
        assert_eq!(m.certificates(), 1, "{what}");
    }
}

/// Each word that a CA has for no.
#[test]
fn a_node_hears_each_refusal() {
    for refusal in REFUSALS {
        let mut m = Machine::new(7);
        let node = m.uuid();
        m.at().realm.word.insert(node, Err(refusal));
        m.join();
        m.until("a refusal", |m| m.problem().is_some());
        assert_eq!(m.problem(), Some(Problem::Ca(refusal)));
        assert_eq!(m.state(), State::Joining);
        assert!(stored(&m).unwrap().realm.is_none());
        m.approve();
        m.until("settled", Machine::is_settled);
        let ended = m.at().notes.contains(&Note::KeyEnded);
        assert_eq!(ended, refusal == Refusal::UsedKey, "{refusal:?}");
    }
}

/// An answer that was lost, and a node that was off for so long after it that
/// its certificate has ended. The CA would give the same one again.
#[test]
fn a_certificate_that_ended_on_the_way() {
    let mut m = Machine::new(8);
    m.approve();
    m.at().far = Some(Box::new(|_, _, _| Some(FarError::NoAnswer)));
    m.join();
    m.until("no answer", |m| m.problem() == Some(Problem::NoAnswer));
    assert_eq!(m.certificates(), 1);
    m.at().far = None;
    m.restart(8 * DAY as u64);
    m.until("settled", Machine::is_settled);
    assert_eq!(m.certificates(), 2);
    assert!(m.at().notes.contains(&Note::KeyEnded));
}

// ---- Renewing -----------------------------------------------------------------

/// It renews its certificate 20 times, each time with a new key, and is a
/// member at every moment.
#[test]
fn twenty_renewals() {
    let mut m = Machine::member(9);
    let mut from = stored(&m).unwrap().current.unwrap();
    for turn in 1..=20 {
        // The next certificate comes at 40% to 50% of the life of this one.
        m.until("a next one", |m| {
            assert_eq!(m.state(), State::Member);
            stored(m).unwrap().next.is_some()
        });
        let (asked, now) = (m.date(), m.now());
        let life = from.dates().seconds();
        let share = (asked - from.dates().not_before().seconds()) * 100 / life;
        assert!((40..=50).contains(&share), "{share}% of its life");
        let next = stored(&m).unwrap().next.unwrap();
        assert_ne!(next.key_hash, from.key_hash);
        // The old key signs until every node has to know the new certificate.
        m.until("the change", |m| {
            assert_eq!(m.state(), State::Member);
            stored(m).unwrap().next.is_none()
        });
        let waited = (m.now() - now) / SECOND;
        assert!((600..=1_800).contains(&waited), "{waited} s");
        m.until("settled", Machine::is_settled);
        from = stored(&m).unwrap().current.unwrap();
        assert_eq!(from.key, next.key);
        assert_eq!(m.certificates(), turn + 1);
    }
    let node = m.uuid();
    let heard = m.at().realm.nodes[&node].heard.clone();
    assert_eq!(heard.len(), 21);
    assert_eq!(heard[0].0, None, "the first one has no earlier key");
    assert!(heard[1..].iter().all(|(earlier, _)| *earlier == Some(node)));
    println!("the most open keys: {}", life::scheme::most_open());
    // The one that signs, and one more for as long as one call takes.
    assert_eq!(life::scheme::most_open(), 2);
}

/// Nobody answers for days. It asks after 1 minute, and then up to once an
/// hour. When the certificate has ended it asks as one that has none, and
/// comes back once somebody answers.
#[test]
fn a_certificate_that_lapses() {
    let mut m = Machine::member(10);
    let renew_at = stored(&m).unwrap().current.unwrap().renew_at;
    m.until("the time", |m| m.date() >= renew_at);
    m.at().is_away = true;
    let was = m.at().trace.len();
    m.until("its end", |m| m.state() == State::Returning);
    let tries = m.at().trace[was..]
        .iter()
        .filter(|op| **op == Op::Renew)
        .count();
    assert!(
        (85..=110).contains(&tries),
        "{tries} tries in 3.5 to 4.2 days"
    );
    assert_eq!(m.problem(), Some(Problem::NoAnswer));
    assert_eq!(m.node.credentials(), Err(Declined::NoCertificate));
    for _ in 0..50 {
        m.turn();
        assert_eq!(m.state(), State::Returning);
    }
    m.at().is_away = false;
    m.until("settled", Machine::is_settled);
    assert_eq!(m.certificates(), 2);
    let node = m.uuid();
    assert_eq!(m.at().realm.nodes[&node].heard[1].0, Some(node));
}

/// It has its next certificate, and is off until that one has ended too. The
/// node never begins to use a certificate that has ended.
#[test]
fn a_next_certificate_that_lapses() {
    let mut m = Machine::member(10);
    m.until("a next one", |m| stored(m).unwrap().next.is_some());
    let ended = stored(&m).unwrap().next.unwrap().key;
    m.restart(9 * DAY as u64);
    m.until("another", |m| {
        let current = stored(m).unwrap().current;
        assert!(current.is_none_or(|kept| kept.key != ended));
        m.certificates() == 3
    });
    m.until("settled", Machine::is_settled);
    let trace = m.at().trace.clone();
    let switches = trace.iter().filter(|op| **op == Op::SwitchKey).count();
    assert_eq!(switches, 1, "{trace:?}");
}

/// The realm doesn't take its certificate any more. After three refusals the
/// node asks as one that has none.
#[test]
fn a_certificate_that_is_not_taken() {
    let mut m = Machine::member(11);
    let node = m.uuid();
    let renew_at = stored(&m).unwrap().current.unwrap().renew_at;
    m.at().realm.unlist(node);
    m.until("the time", |m| m.date() >= renew_at);
    let was = m.at().trace.len();
    let from = m.now();
    m.until("settled", Machine::is_settled);
    let trace = m.at().trace[was..].to_vec();
    assert_eq!(trace.iter().filter(|op| **op == Op::Renew).count(), 3);
    assert_eq!(trace.iter().filter(|op| **op == Op::Enroll).count(), 1);
    assert!(
        m.now() - from < 700 * SECOND,
        "{}",
        (m.now() - from) / SECOND
    );

    // The network server says so when it notices first.
    let was = m.now();
    m.node.refused();
    m.node.refused();
    m.node.accepted();
    for _ in 0..2 {
        m.node.refused();
        assert_eq!(m.state(), State::Member);
    }
    m.node.refused();
    assert_eq!(m.state(), State::Returning);
    m.until("settled", Machine::is_settled);
    assert_eq!(m.certificates(), 3);
    assert!(m.now() - was < 60 * SECOND);
}

/// The CA says that the next key was used before.
#[test]
fn a_next_key_that_was_used() {
    let mut m = Machine::member(12);
    m.until("a next key", |m| m.at().trace.last() == Some(&Op::MakeNext));
    let next = {
        let inner = m.at();
        let sim = inner.world.see();
        let row = sim.disk.slot().unwrap().next.unwrap();
        let keys = sim.disk.keys();
        let row = keys.iter().find(|(n, _)| *n == usize::from(row)).unwrap();
        aspis_crypto::hash::sha3_256(row.1.public_key())
    };
    m.at().realm.used = Some(next);
    m.until("another", |m| m.at().notes.contains(&Note::KeyEnded));
    assert_eq!(m.state(), State::Member);
    m.until("a renewal", |m| m.certificates() == 2);
    m.until("settled", Machine::is_settled);
    assert_ne!(stored(&m).unwrap().current.unwrap().key_hash, next);
}

// ---- A new identity, and a repaired realm ------------------------------------

/// The realm removed it. A person ends its identity, and it comes back as
/// another node, which says who it was.
#[test]
fn a_new_identity() {
    let mut m = Machine::member(13);
    let old = m.uuid();
    m.at().realm.word.insert(old, Err(Refusal::Removed));
    for _ in 0..3 {
        m.node.refused();
    }
    m.until("the word", |m| {
        m.problem() == Some(Problem::Ca(Refusal::Removed))
    });
    assert_eq!(m.state(), State::Returning);
    let other = common::node();
    assert_eq!(m.node.start_over(&other), Err(Declined::OtherNode));
    assert_eq!(m.node.start_over(&old), Ok(()));
    assert!(m.at().keys.wants_reboot());
    // Nothing goes on before the reboot.
    for _ in 0..5 {
        m.turn();
    }
    assert_eq!(m.problem(), Some(Problem::Keys));
    assert_eq!(m.node.credentials(), Err(Declined::NoCertificate));
    m.restart(60);
    let new = m.uuid();
    assert_ne!(new, old);
    m.until("asking", |m| {
        m.problem() == Some(Problem::Ca(Refusal::NotApproved))
    });
    assert_eq!(m.state(), State::Joining);
    assert!(m.at().notes.contains(&Note::NewIdentity(new)));
    m.approve();
    m.until("settled", Machine::is_settled);
    // The former key said it, and is gone now.
    assert_eq!(m.at().realm.nodes[&new].heard, [(Some(old), 1)]);
}

/// The realm was repaired. Its old founding node still runs, and has the same
/// fingerprint. Only the number tells it from the right one.
#[test]
fn a_repaired_realm() {
    let mut m = Machine::member(14);
    let old = m.at().realm.clone();
    let now = m.date();
    let moved = |m: &mut Machine, number| m.node.realm_moved(&[address(2)], number);
    assert_eq!(moved(&mut m, 0), Err(Declined::BadKeyNumber));
    assert_eq!(m.node.realm_moved(&[], 1), Ok(()));
    let bad = m.node.realm_moved(&[address(0)], 2);
    assert_eq!(bad, Err(Declined::BadAddress));
    assert_eq!(moved(&mut m, 2), Ok(()));
    // The old one answers first.
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::OldKeyNumber));
    assert_eq!(m.state(), State::Member, "its certificate goes on");
    assert_eq!(moved(&mut m, 1), Err(Declined::BadKeyNumber));
    let mut new = old.clone();
    new.repair(now);
    let node = m.uuid();
    new.unlist(node);
    m.at().realm = new;
    m.until("settled", Machine::is_settled);
    let kept = stored(&m).unwrap();
    assert_eq!((kept.key_number, kept.realm.unwrap().crl_number), (2, 2));
    assert_eq!(kept.addresses, [address(2)]);

    // The old one can't win it back, though its proofs still hold.
    m.at().realm = old;
    let before = m.at().record.clone();
    for _ in 0..3 {
        m.node.refused();
    }
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::OldKeyNumber));
    assert_eq!(m.at().record, before);
}

/// It was repaired from an older copy, so its tree goes on from a lower epoch.
#[test]
fn a_realm_from_an_older_copy() {
    let mut m = Machine::member(14);
    let mut older = m.at().realm.clone();
    for _ in 0..5 {
        m.at().realm.publish();
    }
    m.until("a renewal", |m| m.certificates() == 2);
    m.until("settled", Machine::is_settled);
    let seen = stored(&m).unwrap().realm.unwrap().root.unwrap().0;
    older.repair(m.date());
    m.at().realm = older;
    m.approve();
    assert_eq!(m.node.realm_moved(&[address(2)], 2), Ok(()));
    m.until("the repaired one", |m| {
        let realm = stored(m).unwrap().realm.unwrap();
        realm.root.is_some() && realm.tree_certificate.is_some()
    });
    m.until("settled", Machine::is_settled);
    let now = stored(&m).unwrap().realm.unwrap().root.unwrap().0;
    assert!(now < seen, "epoch {now} after {seen}");
}

/// A node that isn't told finds the higher number in an answer, and keeps it.
#[test]
fn a_higher_number_is_kept() {
    let mut m = Machine::member(15);
    let now = m.date();
    m.at().realm.repair(now);
    m.until("a renewal", |m| m.certificates() == 2);
    m.until("settled", Machine::is_settled);
    assert_eq!(m.status().key_number, Some(2));
    assert!(m.at().notes.contains(&Note::KeyNumber(2)));
}

// ---- The founding node ---------------------------------------------------------

/// It begins with what the ceremony left, and renews at once.
#[test]
fn the_founding_node() {
    let mut m = Machine::founding(16);
    let node = m.uuid();
    assert_eq!(node, common::node(), "the ceremony's keys");
    m.until("its realm", |m| m.state() == State::Member);
    let first = stored(&m).unwrap();
    assert!(first.founding);
    assert_eq!(first.fingerprint, fingerprint());
    assert_eq!(m.node.credentials().unwrap().ca_certificate, None);
    // The policy decision point doesn't answer yet.
    m.at().realm.word.insert(node, Err(Refusal::NotNow));
    let from = m.now();
    m.until("a word", |m| {
        m.problem() == Some(Problem::Ca(Refusal::NotNow))
    });
    m.approve();
    m.until("settled", Machine::is_settled);
    assert!(m.now() - from < HOUR, "at once");
    let stored = stored(&m).unwrap();
    assert!(stored.founding && stored.current.unwrap().ca_certificate.is_some());
    assert!(!m.at().trace.contains(&Op::Chain), "it connects to nobody");

    let join = m.node.join(domain(), fingerprint(), 1, &[address(1)]);
    assert_eq!(join, Err(Declined::HasRealm));
    assert_eq!(m.node.start_over(&node), Err(Declined::FoundingNode));
}

/// Its first certificate ended while it was off.
#[test]
fn a_founding_node_that_was_off() {
    let mut m = Machine::founding(17);
    let node = m.uuid();
    m.at().realm.word.insert(node, Ok(()));
    m.restart(30 * DAY as u64);
    m.until("settled", Machine::is_settled);
    assert_eq!(
        m.at().trace.iter().filter(|op| **op == Op::Enroll).count(),
        1
    );
}

/// What the ceremony left is another node's.
#[test]
fn files_of_another_node() {
    let mut m = Machine::new(18);
    let founding = Machine::founding(18).at().founding.clone();
    m.uuid();
    m.at().founding = founding;
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(
        (m.state(), m.problem()),
        (State::None, Some(Problem::BadAnswer))
    );
    assert_eq!(m.at().saves, 0);
}

// ---- The emergency key --------------------------------------------------------

/// Each start compares the key service's emergency key with the realm's, and
/// repairs it.
#[test]
fn the_emergency_key_is_repaired() {
    let mut m = Machine::member(19);
    m.until("settled", Machine::is_settled);
    let mut kept = stored(&m).unwrap();
    kept.realm.as_mut().unwrap().emergency = Some(emergency(0));
    m.at().record = kept.encode();
    let has = |m: &Machine| {
        let slot = m.at().slot().unwrap();
        slot.emergency.map(|e| e.key.octets().to_vec())
    };
    assert_eq!(has(&m), None);
    m.restart(60);
    m.until("the key", |m| has(m).is_some());
    assert_eq!(has(&m), Some(emergency(0)));
    // Somebody puts another one onto the disk.
    m.restart(60);
    let done = {
        let mut inner = m.at();
        let other = emergency(1);
        inner.keys.take_emergency("realm.example", &other)
    };
    assert_eq!(done, Ok(()));
    m.until("the right key", |m| has(m) == Some(emergency(0)));
    let was = m.at().ops;
    for _ in 0..20 {
        m.turn();
    }
    let trace = m.at().trace[was..].to_vec();
    assert!(!trace.contains(&Op::TakeEmergency), "it does so once");
}

/// A node that joins takes it from the realm's own record, and a realm's new
/// one with the next renewal.
#[test]
fn the_emergency_key_of_the_realm() {
    let mut m = Machine::new(19);
    let has = |m: &Machine| {
        let slot = m.at().slot().unwrap();
        slot.emergency.map(|e| e.key.octets().to_vec())
    };
    let set = |m: &Machine, n| {
        let mut inner = m.at();
        inner.realm.set_emergency_key(Some(&emergency(n)));
        inner.realm.publish();
    };
    set(&m, 0);
    m.approve();
    m.join();
    m.until("settled", Machine::is_settled);
    m.until("the key", |m| has(m) == Some(emergency(0)));
    set(&m, 1);
    m.until("a renewal", |m| m.certificates() == 2);
    m.until("the new key", |m| has(m) == Some(emergency(1)));
}

// ---- What is wrong on the node ------------------------------------------------

/// A record that can't be read is never written over.
#[test]
fn a_damaged_record() {
    let mut m = Machine::member(20);
    m.until("settled", Machine::is_settled);
    let good = m.at().record.clone().unwrap();
    for bad in [good[..good.len() - 1].to_vec(), vec![], {
        let mut later = good.clone();
        later[1] = 2;
        later
    }] {
        m.at().record = Some(bad.clone());
        m.at().saves = 0;
        m.restart(1);
        for _ in 0..20 {
            m.turn();
        }
        assert_eq!(
            (m.state(), m.problem()),
            (State::None, Some(Problem::Damaged))
        );
        let join = m.node.join(domain(), fingerprint(), 1, &[address(1)]);
        assert_eq!(join, Err(Declined::NotNow));
        assert_eq!(m.at().record, Some(bad));
    }
    m.at().record = Some(good);
    m.restart(1);
    m.until("settled", Machine::is_settled);
}

/// Without an enterprise number no answer can be checked, so nothing is
/// taken.
#[test]
fn without_an_enterprise_number() {
    let mut m = Machine::new(21);
    m.approve();
    m.node = Node::new(m.around.clone(), None);
    m.join();
    m.until("a problem", |m| m.problem().is_some());
    assert_eq!(m.problem(), Some(Problem::BadAnswer));
    assert!(stored(&m).unwrap().realm.is_none());
}

/// The disk or the key service does nothing for hours. The machine asks a
/// few times, then once a minute, and says what is wrong.
#[test]
fn a_service_that_does_not_answer() {
    let mut m = Machine::new(22);
    m.uuid();
    let from = m.at().ops;
    let around = m.around.clone();
    let mut times = Vec::new();
    for _ in 0..12 {
        let at = m.at().ops + 1;
        around.at().fate = Some((at, Fate::Refused));
        times.push(m.now() / SECOND);
        m.node.woken();
        let now = m.now();
        let again = m.node.work(Time(now));
        assert!(again.0 <= now + IDLE);
        m.at().world.sim().now = again.0.max(now + 1);
    }
    assert!(m.at().ops - from <= 12);
    assert!(times[11] - times[0] > 400, "{times:?}");
    assert!(matches!(
        m.problem(),
        Some(Problem::Keys | Problem::Storage)
    ));
    m.at().fate = None;
    m.approve();
    m.join();
    m.until("settled", Machine::is_settled);
}

// ---- Trouble at every call ----------------------------------------------------

/// Runs a part of a life from `off` until `done`, once without trouble, and
/// then with each trouble at each call of it.
fn trouble_everywhere(
    what: &str,
    off: &Off,
    begin: fn(&mut Machine),
    done: fn(&mut Machine) -> bool,
) {
    let mut m = Machine::start_from(off.clone(), 23);
    begin(&mut m);
    m.until(what, done);
    let ops = m.at().ops;
    let trace = m.at().trace.clone();
    println!("{what}: {ops} calls");
    assert!((5..200).contains(&ops), "{what}: {ops} calls");
    for (n, op) in trace.iter().enumerate() {
        for fate in FATES {
            let mut m = Machine::start_from(off.clone(), 23);
            m.at().fate = Some((n + 1, fate));
            let label = format!("{what}: {fate:?} at {op:?}, call {}", n + 1);
            begin(&mut m);
            m.until(&label, done);
            assert!(m.at().ops > n || m.crashes == 1, "{label}: it never came");
        }
    }
}

#[test]
fn trouble_while_joining() {
    let mut m = Machine::new(23);
    m.approve();
    let off = m.off();
    trouble_everywhere("joining", &off, Machine::join, |m| {
        m.is_settled() && m.certificates() <= 2
    });
}

/// From the time at which the renewal is due.
#[test]
fn trouble_while_renewing() {
    let mut m = Machine::member(23);
    m.until("settled", Machine::is_settled);
    let renew_at = stored(&m).unwrap().current.unwrap().renew_at;
    m.until("the time", |m| m.date() >= renew_at);
    let off = m.off();
    trouble_everywhere(
        "renewing",
        &off,
        |_| {},
        |m| {
            assert_ne!(m.state(), State::Returning);
            m.certificates() == 2 && m.is_settled()
        },
    );
}

/// After its certificate has ended.
#[test]
fn trouble_while_returning() {
    let mut m = Machine::member(23);
    m.until("settled", Machine::is_settled);
    let mut off = m.off();
    off.now += 9 * 86_400 * SECOND;
    trouble_everywhere(
        "returning",
        &off,
        |_| {},
        |m| m.certificates() >= 2 && m.is_settled(),
    );
}

/// From the order to start over to its new certificate.
#[test]
fn trouble_with_a_new_identity() {
    let mut m = Machine::member(23);
    m.until("settled", Machine::is_settled);
    let off = m.off();
    let begin = |m: &mut Machine| {
        let old = m.uuid();
        let mut bound = Bound::new(100, 10);
        loop {
            bound.step();
            // The person orders it, looks at the screen, and orders again.
            let node = &mut m.node;
            let ordered = life::model::crashes(|| node.start_over(&old));
            if ordered.is_err() {
                m.crashes += 1;
            }
            if ordered.is_err() || m.at().keys.wants_reboot() {
                m.restart(30);
            } else {
                m.turn();
            }
            if m.uuid() != old {
                break;
            }
        }
        m.approve();
    };
    trouble_everywhere("a new identity", &off, begin, |m| {
        m.at().realm.nodes.len() == 2 && m.is_settled()
    });
}

/// From the ceremony on.
#[test]
fn trouble_on_the_founding_node() {
    let mut m = Machine::founding(23);
    m.approve();
    let off = m.off();
    trouble_everywhere(
        "the founding node",
        &off,
        |_| {},
        |m| m.certificates() >= 1 && m.is_settled(),
    );
}

/// The power goes in the middle of what the key service does, not only
/// between two calls.
#[test]
fn a_crash_inside_the_key_service() {
    use life::model::When;
    let mut m = Machine::member(24);
    m.until("settled", Machine::is_settled);
    let renew_at = stored(&m).unwrap().current.unwrap().renew_at;
    m.until("the time", |m| m.date() >= renew_at);
    let off = m.off();
    let mut m = Machine::start_from(off.clone(), 24);
    let from = m.at().world.see().ops;
    let is_done = |m: &mut Machine| m.certificates() == 2 && m.is_settled();
    m.until("a renewal", is_done);
    let to = m.at().world.see().ops;
    println!("{} calls of the key service", to - from);
    for at in from + 1..=to {
        for when in [When::Before, When::Half, When::After] {
            let mut m = Machine::start_from(off.clone(), 24);
            m.at().world.sim().crash_at = Some((at, when));
            let mut bound = Bound::new(2_000, 20);
            while !is_done(&mut m) {
                bound.step();
                if life::model::crashes(|| m.turn()).is_err() {
                    m.restart(1);
                }
            }
        }
    }
}

// ---- Seeded lives ----------------------------------------------------------------

/// Lives in which anything happens at any time. Each ends in the state that
/// was meant. `NODE_SEED` runs one alone.
#[test]
fn seeded_lives() {
    let count = life::runs("NODE_RUNS_SCALE", 24);
    let one = std::env::var("NODE_SEED").ok().and_then(|v| v.parse().ok());
    if let Some(seed) = one {
        println!("life {seed}: {:?}", one_life(seed));
        return;
    }
    let next = AtomicU64::new(0);
    let work = || {
        let mut total = [0; 4];
        loop {
            let seed = next.fetch_add(1, Ordering::Relaxed);
            if seed >= count {
                return total;
            }
            let found = std::panic::catch_unwind(|| one_life(seed));
            let found = found.unwrap_or_else(|e| {
                println!("life {seed} failed");
                std::panic::resume_unwind(e)
            });
            for (sum, n) in total.iter_mut().zip(found) {
                *sum += n;
            }
        }
    };
    let mut total = [0; 4];
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4).map(|_| scope.spawn(work)).collect();
        for thread in threads {
            for (sum, n) in total.iter_mut().zip(thread.join().unwrap()) {
                *sum += n;
            }
        }
    });
    let [crashes, certificates, identities, repairs] = total;
    println!(
        "{count} lives: {crashes} crashes, {certificates} certificates, \
         {identities} new identities, {repairs} repairs"
    );
    let least = [count as usize, 3 * count as usize, 1, 1];
    let enough = total.iter().zip(least).all(|(n, least)| *n >= least);
    assert!(enough, "too little happened");
}

fn one_life(seed: u64) -> [usize; 4] {
    let mut rng = Rng::new(seed ^ 0xc36);
    let mut m = Machine::new(seed);
    let mut repairs = 0;
    let node = m.uuid();
    m.approve();
    m.join();
    for _ in 0..12 {
        match rng.below(10) {
            0 => m.restart(rng.below(12 * DAY as u64)),
            1 => m.at().is_away = true,
            2 => {
                let node = m.uuid();
                m.at().realm.unlist(node);
            }
            3 => {
                let node = m.uuid();
                let word = REFUSALS[rng.below(7) as usize];
                m.at().realm.word.insert(node, Err(word));
            }
            4 => m.at().has_date = false,
            5 => {
                for _ in 0..rng.below(5) {
                    m.node.refused();
                }
            }
            6 if repairs == 0 && rng.percent(40) => {
                repairs += 1;
                let now = m.date();
                m.at().realm.repair(now);
            }
            7 if node == m.uuid() && rng.percent(40) => {
                m.at().fate = None;
                let _ = m.node.start_over(&node);
                m.restart(60);
                m.approve();
            }
            _ => {}
        }
        for _ in 0..rng.below(400) {
            if rng.percent(4) {
                let at = m.at().ops + 1 + rng.below(4) as usize;
                let fate = FATES[rng.below(4) as usize];
                m.at().fate = Some((at, fate));
            }
            if rng.percent(1) {
                // The word is heard for a while, and then it is another one.
                m.approve();
                let mut inner = m.at();
                (inner.is_away, inner.has_date) = (false, true);
            }
            m.turn();
        }
    }
    m.at().fate = None;
    m.approve();
    {
        let mut inner = m.at();
        (inner.is_away, inner.has_date) = (false, true);
    }
    m.node.woken();
    let ends = format!("the end of life {seed}");
    m.until(&ends, |m| {
        let node = m.uuid();
        let inner = m.at();
        let known = inner.realm.nodes.contains_key(&node);
        drop(inner);
        known && m.is_settled()
    });
    let inner = m.at();
    let certificates = inner.realm.nodes.values().map(|k| k.count).sum();
    [
        m.crashes,
        certificates,
        inner.realm.nodes.len() - 1,
        repairs,
    ]
}
