// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A restore of the node, at bad moments (ADR 0076, rule 8). A copy of the
//! machine would have the same random octets, so none of them may be on the
//! wire afterwards. Until there are new ones nothing goes out.
//!
//! What the old octets would have become is known from a twin: a world with
//! the same first draw that is never restored.

mod common;

use std::collections::BTreeSet;

use aspis_ip_server::Note;
use aspis_ip_server::draws::{TRY_MOST_MS, TRY_MS, Tries, rest};
use common::{ACCEPTED, NEAR, SECOND, World};

/// The worker's first draw in these tests.
const SEED: u8 = 1;

/// Every nonce and every transaction number that the first draw gives, for as
/// long as any test here runs and far beyond. The cable of the twin is pulled
/// again and again, so that it goes through its octets.
fn of_the_first_draw() -> (BTreeSet<Vec<u8>>, BTreeSet<Vec<u8>>) {
    let mut w = managed();
    for _ in 0..30 {
        w.run_for(20 * SECOND);
        for up in [false, true] {
            w.card.borrow_mut().plug(up);
            w.run_for(3 * SECOND);
        }
    }
    let only = |all: &[(u64, Vec<u8>)]| all.iter().map(|n| n.1.clone()).collect();
    let (nonces, transactions) = (only(&w.peer.nonces), only(&w.peer.transactions));
    let counts: (&BTreeSet<_>, &BTreeSet<_>) = (&nonces, &transactions);
    assert!(counts.0.len() >= 60 && counts.1.len() >= 30);
    (nonces, transactions)
}

/// A world whose router says that there is a DHCPv6 server, which never
/// answers.
fn managed() -> World {
    let mut w = World::with(common::PLAIN, None, SEED);
    w.peer.manages = true;
    w
}

/// How many probes and questions went out so far.
fn so_far(w: &World) -> [usize; 2] {
    [w.peer.nonces.len(), w.peer.transactions.len()]
}

/// What went out since `then` holds no old octet, and there was something to
/// see: every address was probed again.
fn check_fresh(w: &World, then: [usize; 2]) {
    let (nonces, transactions) = of_the_first_draw();
    let since = |all: &[(u64, Vec<u8>)], n: usize| -> Vec<Vec<u8>> {
        all[n..].iter().map(|n| n.1.clone()).collect()
    };
    let probes = since(&w.peer.nonces, then[0]);
    // The link-local address, and the one in the router's prefix.
    assert!(probes.len() >= 2, "{probes:?}");
    assert!(probes.iter().all(|n| !nonces.contains(n)), "an old nonce");
    let own: BTreeSet<_> = probes.iter().collect();
    assert_eq!(own.len(), probes.len(), "a nonce that comes twice");
    let questions = since(&w.peer.transactions, then[1]);
    assert!(questions.iter().all(|n| !transactions.contains(n)));
    if w.peer.manages {
        assert!(!questions.is_empty());
    }
}

fn restored(w: &World) -> Vec<Note> {
    let told = w.told.borrow();
    let ours = |n: &Note| matches!(n, Note::NoRandom | Note::Restored { .. });
    told.notes.iter().map(|n| n.1).filter(ours).collect()
}

const AGAIN: Note = Note::Restored { copied: false };

/// Without a restore the twin is right: it sends what this world does.
#[test]
fn a_twin_sends_the_same() {
    let (nonces, transactions) = of_the_first_draw();
    let mut w = managed();
    w.run_for(15 * SECOND);
    assert!(w.peer.nonces.len() >= 2 && !w.peer.transactions.is_empty());
    assert!(w.peer.nonces.iter().all(|n| nonces.contains(&n.1)));
    let mut all = w.peer.transactions.iter();
    assert!(all.all(|n| transactions.contains(&n.1)));
    assert!(restored(&w).is_empty());
    assert_eq!(w.entropy.borrow().draws, 0);
}

/// The first probe is out and nobody has objected yet.
#[test]
fn a_restore_while_an_address_is_checked() {
    let mut w = managed();
    for _ in 0..5_000 {
        if !w.peer.nonces.is_empty() {
            break;
        }
        w.run_for(1);
    }
    assert_eq!(w.peer.nonces.len(), 1);
    assert!(!w.is_usable());
    w.entropy.borrow_mut().restore();
    let then = so_far(&w);
    w.run_for(15 * SECOND);
    check_fresh(&w, then);
    assert!(w.is_usable());
    assert_eq!(restored(&w), [AGAIN]);
    assert_eq!(w.entropy.borrow().asked.len(), 1, "one draw is enough");
}

/// A node that resumes keeps its addresses, and its clients their flows.
#[test]
fn a_restore_within_a_clients_request() {
    let mut w = World::up();
    let mut c = w.network_server();
    c.open().unwrap();
    let (address, before) = (w.address(), c.state());
    assert_eq!(c.say(NEAR, b"before"), ACCEPTED);
    w.run_for(SECOND);
    // It comes when the request has begun, and before its datagram is out.
    w.restore_at(0);
    let then = so_far(&w);
    assert_eq!(c.say(NEAR, b"within"), ACCEPTED);
    assert_eq!(w.armed.get(), 0, "it came within the request");
    // The next turn follows at once.
    w.run_for(5 * SECOND);
    assert_eq!(w.entropy.borrow().draws, 1);
    check_fresh(&w, then);

    assert_eq!(w.address(), address);
    let after = c.state();
    assert!(after.link_up && after.generation > before.generation);
    assert_eq!(after.addresses, before.addresses);
    assert!(c.has_memory());
    assert_eq!(c.say(NEAR, b"after"), ACCEPTED);
    w.run_for(SECOND);
    let got = std::mem::take(&mut w.peer.got);
    let data: Vec<_> = got.iter().map(|d| &d.data[..]).collect();
    assert_eq!(data, [&b"before"[..], b"within", b"after"]);
    assert_eq!(w.told.borrow().keeps.len(), 1, "the record stays");
}

/// A client's request may be the first to see the restore. Then nothing of
/// the old octets is used in it.
#[test]
fn a_request_is_the_first_to_see_a_restore() {
    let mut w = World::up();
    let mut c = w.network_server();
    c.open().unwrap();
    w.entropy.borrow_mut().restore();
    let then = so_far(&w);
    let state = c.state();
    assert_eq!(w.entropy.borrow().draws, 1, "it drew within the request");
    // The addresses are to be checked again.
    assert!(state.addresses.iter().all(|a| a.1 == 1), "{state:?}");
    assert_ne!(c.say(NEAR, b"too early"), ACCEPTED);
    w.run_for(5 * SECOND);
    check_fresh(&w, then);
    assert_eq!(c.say(NEAR, b"later"), ACCEPTED);
}

/// The second comes before the first is dealt with, and another while the
/// octets are on their way.
#[test]
fn two_restores_in_a_row() {
    let mut w = managed();
    w.run_for(5 * SECOND);
    w.entropy.borrow_mut().restore();
    w.run();
    let first = so_far(&w);
    w.run_for(SECOND);
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.restore();
        entropy.meanwhile = 1;
    }
    let [early, _] = so_far(&w);
    w.run_for(15 * SECOND);
    check_fresh(&w, first);
    assert_eq!(restored(&w), [AGAIN, Note::NoRandom, AGAIN]);
    assert_eq!(w.entropy.borrow().draws, 2);
    // Those of the first new draw are old too, and none comes twice.
    let (old, new) = w.peer.nonces.split_at(early);
    assert!(new.iter().all(|n| old.iter().all(|o| o.1 != n.1)));
    assert!(new.len() >= 2 && w.is_usable());
}

/// The entropy service has no octets for half a minute. Nothing goes out,
/// clients hear that the link is down, and it isn't asked all the time.
#[test]
fn no_octets_for_half_a_minute() {
    let mut w = managed();
    w.run_for(10 * SECOND);
    let mut c = w.network_server();
    c.open().unwrap();
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.quiet = true;
        entropy.restore();
    }
    w.run();
    w.answer();
    let (then, frames) = (so_far(&w), w.peer.frames);
    for _ in 0..30 {
        for _ in 0..5 {
            assert!(!c.state().link_up);
            assert_ne!(c.say(NEAR, b"nothing goes out"), ACCEPTED);
            w.announce();
        }
        w.run_for(SECOND);
    }
    assert_eq!(w.peer.frames, frames, "a frame without fresh octets");
    let asked = w.entropy.borrow().asked.len();
    assert!((25..=35).contains(&asked), "asked {asked} times");
    assert!(!w.is_usable());
    assert_eq!(restored(&w), [Note::NoRandom], "it says so once");

    w.entropy.borrow_mut().quiet = false;
    w.run_for(15 * SECOND);
    check_fresh(&w, then);
    assert_eq!(restored(&w), [Note::NoRandom, AGAIN]);
    assert!(w.is_usable());
    assert_eq!(c.say(NEAR, b"at last"), ACCEPTED);
}

/// A copy of a machine takes other addresses than the original has, and no
/// client of the original's goes on in it.
#[test]
fn a_copy_of_the_machine() {
    let mut w = World::up();
    let mut c = w.network_server();
    c.open().unwrap();
    let (address, before) = (w.address(), c.state());
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.copied = true;
        entropy.restore();
    }
    let then = so_far(&w);
    w.run_for(5 * SECOND);
    check_fresh(&w, then);
    assert_eq!(restored(&w), [Note::Restored { copied: true }]);
    assert_ne!(w.address(), address);
    {
        let told = w.told.borrow();
        let [first, second] = &told.keeps[..] else {
            panic!("{} records", told.keeps.len());
        };
        assert_ne!(first.write(), second.write());
    }
    assert!(!c.has_memory());
    assert_eq!(c.sent(), Err("not_open"));
    let after = c.state();
    assert!(after.generation > before.generation, "{after:?}");
    c.open().unwrap();
    assert_eq!(c.say(NEAR, b"from the copy"), ACCEPTED);
    w.run_for(SECOND);
    let last = w.peer.got.last().expect("it went out");
    assert_eq!(
        (last.source, &last.data[..]),
        (w.address(), &b"from the copy"[..])
    );
}

/// The worker loses the driver while it waits for octets, and finds it again
/// afterwards.
#[test]
fn a_driver_that_ends_meanwhile() {
    let mut w = World::up();
    w.entropy.borrow_mut().quiet = true;
    w.entropy.borrow_mut().restore();
    w.run_for(3 * SECOND);
    w.card.borrow_mut().ends();
    w.run_for(3 * SECOND);
    let then = so_far(&w);
    w.entropy.borrow_mut().quiet = false;
    w.run_for(10 * SECOND);
    check_fresh(&w, then);
    assert!(w.is_usable());
}

/// The entropy service was started again, and a bind takes longer than the
/// first tries have. They grow, so one of them holds it.
#[test]
fn a_bind_that_takes_longer_than_the_first_tries() {
    for (takes, tries) in [
        (900, &[1_000][..]),
        (1_900, &[1_000, 2_000]),
        (3_900, &[1_000, 2_000, 4_000]),
    ] {
        let mut w = managed();
        w.run_for(10 * SECOND);
        let then = so_far(&w);
        let start = w.now();
        {
            let mut entropy = w.entropy.borrow_mut();
            entropy.takes = Some((takes, Tries::divided_by(1)));
            entropy.asked.clear();
            entropy.restore();
        }
        w.run_for(30 * SECOND);
        check_fresh(&w, then);
        assert!(w.is_usable());
        let asked = w.entropy.borrow().asked.clone();
        // Each rests for as long as it took.
        let mut at = asked[0];
        assert!(at < start + 3 * SECOND, "{at} is late");
        for (asked, limit) in asked.iter().zip(tries) {
            assert!((at..=at + 100).contains(asked), "{asked}, not {at}");
            at = asked + 2 * limit;
        }
        assert_eq!(asked.len(), tries.len(), "{asked:?}");
    }
}

/// A bind that takes longer than any try has never comes about, and the
/// clients are served meanwhile, for at least half of the time.
#[test]
fn a_bind_that_takes_too_long_leaves_half_of_the_time() {
    let mut w = managed();
    w.run_for(10 * SECOND);
    let mut c = w.network_server();
    c.open().unwrap();
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.takes = Some((60 * SECOND, Tries::divided_by(1)));
        entropy.asked.clear();
        entropy.restore();
    }
    let start = w.now();
    let (mut worst, mut waited) = (0, 0);
    while w.now() < start + 300 * SECOND {
        let before = w.now();
        assert!(!c.state().link_up);
        let took = w.now() - before;
        worst = worst.max(took);
        waited += took;
        w.run_for(100);
    }
    let asked = w.entropy.borrow().asked.len();
    assert!((36..=40).contains(&asked), "asked {asked} times");
    assert!(worst <= TRY_MOST_MS + 100, "a client waited {worst} ms");
    assert!(2 * waited <= 300 * SECOND, "waited {waited} ms in all");
}

#[test]
fn the_limits_of_the_tries() {
    let limits = |mut t: Tries, n| -> Vec<u64> {
        let mut next = || {
            let limit = t.limit_ms();
            t.late();
            limit
        };
        (0..n).map(|_| next()).collect()
    };
    let all = [1_000, 2_000, 4_000, 4_000, 4_000];
    assert_eq!(limits(Tries::divided_by(1), 5), all);
    assert_eq!(limits(Tries::divided_by(0), 5), all);
    assert_eq!(limits(Tries::divided_by(3), 4), [333, 666, 1_332, 1_333]);
    let mut t = Tries::divided_by(1);
    t.late();
    t.late();
    t.done();
    assert_eq!(t.limit_ms(), TRY_MS);
    assert_eq!([rest(5, 1_000), rest(4_000, 1_000)], [1_000, 4_000]);
}
