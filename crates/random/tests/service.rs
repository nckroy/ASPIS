// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Service`], on a false service: what it asks, what its errors say, and
//! how it waits.

mod common;

use aspis_random::{DRAW, Error, KEYS, Waits};
use aspis_session::Kernel;
use common::{Asked, Drawn, World};
use idl_rt::cap::Rights;

/// The first request binds and asks, and does nothing else.
#[test]
fn a_draw_is_one_request() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    assert!(w.c.asked.borrow().is_empty());
    let mut out = [0; 512];
    assert_eq!(s.generate(&mut out, s.within(1_000)), Ok(()));
    assert_eq!(Drawn::of(&out).number, 1);
    assert_eq!(s.generate(&mut out[..32], s.within(1_000)), Ok(()));
    assert_eq!(*w.c.asked.borrow(), [Asked::Generate; 2]);
    let status = s.status(s.within(1_000)).unwrap();
    assert!(status.open);
    assert_eq!((status.credit, status.generation), (7, 1));
    drop(s);
    w.check();
}

/// A refusal comes at once, says what the request waits for, and leaves
/// nothing in the buffer. A bad length comes before it.
#[test]
fn a_refusal_says_what_for() {
    let w = World::new();
    let mut s = w.service(KEYS);
    let by = s.within(1_000);
    let mut out = [9; 32];
    assert_eq!(s.generate(&mut out, by), Err(Error::NotYet(Waits::Gate)));
    assert_eq!(out, [0; 32]);
    let largest = 512;
    let bad = Err(Error::BadLength { largest });
    assert_eq!(s.generate(&mut [], by), bad);
    assert_eq!(s.generate(&mut [0; 513], by), bad);
    w.c.open();
    assert_eq!(s.generate(&mut out, by), Ok(()));
    let physical = Err(Error::NotYet(Waits::Physical));
    assert_eq!(s.generate_pr(&mut out, by), physical);
    w.c.bits();
    assert_eq!(s.generate_pr(&mut out, by), Ok(()));
    w.c.restore();
    let reseed = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(s.generate(&mut out, by), reseed);
    assert_eq!(s.generate_pr(&mut out, by), reseed);
    assert_eq!(w.node.now(), 1_000, "a refusal took time");
}

/// A wait ends when the count that the refusal names passes what it was
/// before the request, also when it did so before the wait began.
#[test]
fn a_wait_misses_nothing() {
    for early in [false, true] {
        let w = World::new();
        let mut s = w.service(DRAW);
        let by = s.within(10_000);
        s.wait_points(by).unwrap();
        let mut out = [0; 32];
        assert_eq!(s.generate(&mut out, by), Err(Error::NotYet(Waits::Gate)));
        if early {
            w.c.open();
        } else {
            let c = w.c.clone();
            w.node.at(4_000, move || c.open());
        }
        assert_eq!(s.wait_for(Waits::Gate, by), Ok(()));
        assert_eq!(w.node.now(), if early { 1_000 } else { 4_000 });
        assert_eq!(s.count(Waits::Gate), Some(1));
        assert_eq!(s.generate(&mut out, by), Ok(()));
        assert_eq!(w.c.asked.borrow().len(), 3);
    }
}

/// A client that has no wait points yet gets them when it has to wait, and
/// then asks once more before it does.
#[test]
fn a_wait_without_points_gets_them() {
    let w = World::new();
    let mut s = w.service(DRAW);
    let by = s.within(5_000);
    let mut out = [0; 32];
    assert_eq!(s.count(Waits::Gate), None);
    assert_eq!(s.generate(&mut out, by), Err(Error::NotYet(Waits::Gate)));
    assert_eq!(s.wait_for(Waits::Gate, by), Ok(()));
    assert_eq!(w.node.now(), 1_000);
    assert_eq!(s.generate(&mut out, by), Err(Error::NotYet(Waits::Gate)));
    let late = Err(Error::NotYet(Waits::Gate));
    assert_eq!(s.wait_for(Waits::Gate, by), late);
    assert_eq!(w.node.now(), by);
}

/// Time that runs out is told from a service that is gone, and both from a
/// refusal.
#[test]
fn late_is_not_gone() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    let mut out = [0; 32];
    assert_eq!(s.generate(&mut out, s.within(1_000)), Ok(()));
    w.stops();
    let by = s.within(2_000);
    assert_eq!(s.generate(&mut out, by), Err(Error::Late));
    assert_eq!((w.node.now(), out), (by, [0; 32]));
    assert_eq!(s.generate(&mut out, by), Err(Error::Late), "no time at all");
    // The same session goes on.
    w.answers();
    assert_eq!(s.generate(&mut out, s.within(1_000)), Ok(()));
    // Without a grant there is nobody to ask.
    drop(s);
    assert!(aspis_session::Kernel::delete(&w.client.k, w.grant));
    let mut s = w.service(DRAW);
    let r = s.generate(&mut out, s.within(60_000));
    assert_eq!(r, Err(Error::Gone));
}

/// An answer of the wrong length is none.
#[test]
fn a_short_answer_is_none() {
    let w = World::new();
    w.c.open();
    w.c.short.set(1);
    let mut s = w.service(DRAW);
    let mut out = [9; 32];
    assert_eq!(s.generate(&mut out, s.within(1_000)), Err(Error::Gone));
    assert_eq!(out, [0; 32]);
}

/// A session that is over is bound again, in the same request. What came
/// with the old one goes, and nothing is lost.
#[test]
fn a_session_that_is_over_is_bound_again() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    let by = s.within(20_000);
    s.wait_points(by).unwrap();
    s.watch_points(by).unwrap();
    assert_eq!(s.watch().unwrap().generation(), Some(1));
    w.ends_sessions();
    let mut out = [0; 32];
    assert_eq!(s.generate(&mut out, by), Ok(()));
    assert!(s.watch().is_none(), "the watch is the old session's");
    assert_eq!(s.count(Waits::Gate), None);
    s.watch_points(by).unwrap();
    assert_eq!(s.watch().unwrap().restores(), Some(0));
    assert_eq!(s.wait_for(Waits::Gate, by), Ok(()));
    assert_eq!(w.c.count(Asked::WatchPoints), 2);
    drop(s);
    w.check();
}

/// The watch sees a restore at once by its count, and by the generation
/// once the service noticed it.
#[test]
fn a_watch_needs_no_request() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    s.watch_points(s.within(1_000)).unwrap();
    let asked = w.c.asked.borrow().len();
    let look = |s: &aspis_random::Service<'_, _, _>| {
        let watch = s.watch().unwrap();
        (watch.generation().unwrap(), watch.restores().unwrap())
    };
    assert_eq!(look(&s), (1, 0));
    w.c.reseed();
    assert_eq!(look(&s), (2, 0));
    w.c.restore();
    assert_eq!(look(&s), (2, 1));
    assert_eq!(w.c.asked.borrow().len(), asked);
    let refused = s.generate(&mut [0; 8], s.within(1_000));
    assert_eq!(refused, Err(Error::NotYet(Waits::Reseed)));
    assert_eq!(look(&s), (3, 1));
}

/// A copy of the restores' eventcount counts for a thread that has no client,
/// and goes on when the client's session is gone.
#[test]
fn a_copy_counts_restores_for_another_thread() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    let by = s.within(20_000);
    s.watch_points(by).unwrap();
    let to = w.client.space.alloc().unwrap();
    w.client
        .k
        .copy(s.watch().unwrap().restore(), to, Rights::READ)
        .unwrap();
    assert_eq!(w.client.k.count(to), Some(0));
    w.c.restore();
    assert_eq!(w.client.k.count(to), s.watch().unwrap().restores());
    assert_eq!(w.client.k.count(to), Some(1));
    w.ends_sessions();
    let _ = s.generate(&mut [0; 8], by);
    assert!(s.watch().is_none(), "its session is over");
    w.c.restore();
    assert_eq!(w.client.k.count(to), Some(2));
}
