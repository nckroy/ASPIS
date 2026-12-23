// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ring through which another thread releases a server's badges (C83):
//! alone, between two threads of the host's, and under a real server on the
//! fake kernel.

#[path = "common/desk.rs"]
mod desk;
#[path = "common/threads.rs"]
mod threads;

use aspis_call::accounts::Payer;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, NotServing, Releaser, Ring, Space,
    kernel::WaitError,
    release::{Bounds, Given},
    server::RUNTIME_SLOTS,
    testing::{Node, Op, Thread},
};
use desk::{Client, Desk, LIMITS, Loop, OPEN, RUN, ask, call};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Deadline},
    error::Outcome,
};
use threads::Threads;

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
/// The badges of the desk's server.
const N: usize = 40;

/// A process's kernel, its space, and the ring's eventcount.
fn alone() -> (Threads, Space, CSlot) {
    let k = Threads::alone();
    let mut slots = Threads::slots();
    let wake = slots.slot(20).unwrap();
    k.eventcount(wake);
    (k, Space::new(&mut slots), wake)
}

// ---- The ring alone ---------------------------------------------------------

#[test]
fn a_badge_goes_through_the_ring() {
    let (k, space, wake) = alone();
    let ring = Ring::<4>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    assert!(ring.split(wake).is_none(), "its halves are taken once");
    assert_eq!((server.places(), server.waiting()), (4, 0));
    let a = space.alloc().unwrap();
    assert!(!helper.step(&k), "nothing waits");
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Given);
    assert_eq!((k.count(wake), server.waiting()), (Some(1), 1));
    // The slot is the ring's until the helper is done with it, and then until
    // the server takes it back.
    server.take_back(&space);
    assert_eq!(space.available(), 127);
    assert!(helper.step(&k));
    assert!(!helper.step(&k));
    assert_eq!((k.released(), server.waiting()), (vec![a.address], 0));
    assert_eq!(space.available(), 127);
    for _ in 0..2 {
        server.take_back(&space);
        assert_eq!(space.available(), 128);
    }
}

/// A badge that is given twice is released once, whether it waits or the
/// helper is done with it: its slot isn't the server's until it is taken
/// back.
#[test]
fn a_badge_given_twice_is_released_once() {
    let (k, space, wake) = alone();
    let ring = Ring::<4>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    let [a, b] = [(); 2].map(|()| space.alloc().unwrap());
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Given);
    assert_eq!(server.give(&k, b, Payer::SERVER), Given::Given);
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Twice);
    assert!(helper.step(&k));
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Twice);
    assert!(helper.step(&k));
    assert!(!helper.step(&k));
    assert_eq!(k.released(), [a.address, b.address]);
    server.take_back(&space);
    assert_eq!(space.available(), 128);
    // The slot is free, and holds another badge later.
    let again = space.alloc().unwrap();
    assert_eq!(server.give(&k, again, Payer::SERVER), Given::Given);
    assert!(helper.step(&k));
    assert_eq!(k.released().len(), 3);
}

/// A full ring takes no more, and nothing of what it has is lost. It has room
/// again once the server has taken a slot back, not when the helper is done.
#[test]
fn a_full_ring_takes_no_more() {
    let (k, space, wake) = alone();
    let ring = Ring::<3>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    let mut slots: Vec<_> = (0..20).map(|_| space.alloc().unwrap()).collect();
    slots.reverse();
    let mut given = Vec::new();
    // Many times around, with each number waiting.
    for round in 0..50 {
        while server.waiting() < 3 {
            let s = slots.pop().unwrap_or_else(|| space.alloc().unwrap());
            assert_eq!(
                server.give(&k, s, Payer::SERVER),
                Given::Given,
                "round {round}"
            );
            given.push(s.address);
        }
        assert!(server.is_full());
        let one = space.alloc().unwrap();
        assert_eq!(server.give(&k, one, Payer::SERVER), Given::Full);
        assert!(helper.step(&k));
        assert!(!server.is_full());
        assert_eq!(
            server.give(&k, one, Payer::SERVER),
            Given::Full,
            "not taken back yet"
        );
        server.take_back(&space);
        assert_eq!(server.give(&k, one, Payer::SERVER), Given::Given);
        given.push(one.address);
        for _ in 0..=round % 3 {
            assert!(helper.step(&k));
        }
        server.take_back(&space);
    }
    while helper.step(&k) {}
    server.take_back(&space);
    assert_eq!(k.released(), given, "each once, in order");
    assert_eq!(space.available() as usize + slots.len(), 128);
}

/// A badge that the kernel doesn't release keeps its slot from being used
/// again, and holds up no other.
#[test]
fn a_badge_that_cant_be_released_loses_its_slot() {
    let (k, space, wake) = alone();
    let ring = Ring::<4>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    let [a, b] = [(); 2].map(|()| space.alloc().unwrap());
    k.stick(a);
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Given);
    assert_eq!(server.give(&k, b, Payer::SERVER), Given::Given);
    assert!(helper.step(&k) && helper.step(&k));
    server.take_back(&space);
    assert_eq!((server.lost(), server.waiting()), (1, 0));
    assert_eq!((k.released(), space.available()), (vec![b.address], 127));
}

/// Rings of no places and of one.
#[test]
fn a_ring_without_places_takes_nothing() {
    let (k, space, wake) = alone();
    let a = space.alloc().unwrap();
    let ring = Ring::<0>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    assert!(server.is_full());
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Full);
    assert!(!helper.step(&k));
    server.take_back(&space);
    let ring = Ring::<1>::default();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Given);
    assert_eq!(server.give(&k, a, Payer::SERVER), Given::Twice);
    assert!(helper.step(&k));
}

/// The helper stops when its wait does, and with a deadline at that time,
/// though more badges wait. What comes later finds the next run.
#[test]
fn the_helper_runs_until_its_wait_ends() {
    let (_, space, wake) = alone();
    let k = Threads::new(Some(100), Box::new(|_, _| panic!("a call")));
    k.eventcount(wake);
    let ring = Ring::<8>::new();
    let (mut server, mut helper) = ring.split(wake).unwrap();
    let mut give = |n: usize| {
        for _ in 0..n {
            let s = space.alloc().unwrap();
            assert_eq!(server.give(&k, s, Payer::SERVER), Given::Given);
        }
    };
    give(3);
    assert_eq!(helper.run(&k, Some(200)), WaitError::TimedOut);
    assert_eq!((k.now(), k.released().len()), (200, 3));
    give(3);
    // The time is up: one more, and then the end.
    assert_eq!(helper.run(&k, Some(200)), WaitError::TimedOut);
    assert_eq!(k.released().len(), 4);
    k.cancel();
    assert_eq!(helper.run(&k, None), WaitError::Canceled);
    assert_eq!(k.released().len(), 6);
    // One whose eventcount is gone.
    let nothing = space.alloc().unwrap();
    let ring = Ring::<8>::new();
    let (_, mut helper) = ring.split(nothing).unwrap();
    assert_eq!(helper.run(&k, None), WaitError::Other);
}

/// Two threads of the host's: every badge is released once, and in order,
/// and each slot comes back only after that, while both run at once.
#[test]
fn two_threads_share_it_without_a_lock() {
    static RING: Ring<16> = Ring::new();
    const BADGES: usize = 20_000;
    let (k, space, wake) = alone();
    let (mut server, mut helper) = RING.split(wake).unwrap();
    let theirs = k.clone();
    let helper = std::thread::spawn(move || {
        assert_eq!(helper.run(&theirs, None), WaitError::Canceled);
    });
    let mut given = Vec::new();
    while given.len() < BADGES {
        server.take_back(&space);
        let Some(s) = space.alloc() else {
            std::thread::yield_now();
            continue;
        };
        match server.give(&k, s, Payer::SERVER) {
            Given::Given => given.push(s.address),
            Given::Full => {
                space.free(s);
                std::thread::yield_now();
            }
            Given::Twice => panic!("{s:?} is free, and still waits"),
        }
        assert!(server.waiting() <= 16);
        assert!(!helper.is_finished());
    }
    // Then one at a time, each to a helper that has nothing to do: it wakes
    // for one.
    for n in 0..=200 {
        while server.waiting() > 0 {
            assert!(!helper.is_finished());
            std::thread::yield_now();
        }
        server.take_back(&space);
        if n < 200 {
            let s = space.alloc().unwrap();
            assert_eq!(server.give(&k, s, Payer::SERVER), Given::Given);
            given.push(s.address);
        }
    }
    k.cancel();
    helper.join().unwrap();
    server.take_back(&space);
    assert_eq!(k.released(), given);
    assert_eq!(space.available(), 128);
}

// ---- Under a server ---------------------------------------------------------

/// A desk whose server hands its releases to another thread, with so many
/// places past its badges.
fn world<const P: usize>(how: Loop) -> (Desk, Client, Thread, Releaser<'static>, CSlot) {
    bounded_world::<P>(how, Bounds::NONE)
}

/// The same with bounds.
fn bounded_world<const P: usize>(
    how: Loop,
    bounds: Bounds,
) -> (Desk, Client, Thread, Releaser<'static>, CSlot) {
    let node = Node::new();
    let mut desk = Desk::new(&node, how);
    let wake = desk.process.fix(6);
    desk.k.eventcount(wake);
    let ring: &'static Ring<P> = Box::leak(Box::new(Ring::new()));
    let (server, helper) = ring.split(wake).unwrap();
    let mut of_desk = desk.server.borrow_mut();
    of_desk.hand_releases(server, bounds).unwrap();
    drop(of_desk);
    let client = Client::new(&node, 0);
    let e = desk.k.another();
    desk.did();
    (desk, client, e, helper, wake)
}

fn waiting(desk: &Desk) -> u64 {
    let mut server = desk.server.borrow_mut();
    server.split().1.releases_waiting().unwrap()
}

/// A close costs the server no revoke, and its client has the answer before
/// the helper does anything. The badge is over by then all the same.
#[test]
fn a_server_ends_a_session_without_a_revoke() {
    for how in [Loop::Run, Loop::Turn] {
        let (desk, client, e, mut helper, wake) = world::<{ N + 8 }>(how);
        let mut s = client.session(&desk, 0);
        call(&mut s, RUN, &NOW, ask(1), &[]).unwrap();
        // A copy that the client kept.
        let copy = client.process.space.alloc().unwrap();
        client.k.copy(*s.cap(), copy, Rights(15)).unwrap();
        desk.did();
        drop(s);
        let did = desk.did();
        assert!(!did.contains(&"revoke") && !did.contains(&"cancel_sends"));
        assert_eq!((desk.k.count(wake), waiting(&desk)), (Some(1), 1));
        // Its copy is still there, and names a session that has ended.
        assert!(client.is_session(copy));
        let mut old = client.open(copy);
        let r = call(&mut old, RUN, &NOW, ask(1), &[]).unwrap_err();
        assert_eq!((r.name, r.outcome), ("session_ended", Outcome::Refused));

        // The helper's revoke takes it away.
        e.take_ops();
        assert!(helper.step(&e));
        assert!(!helper.step(&e));
        let did = e.take_ops();
        let did: Vec<_> = did
            .iter()
            .map(|op| match op {
                Op::Revoke(_) => "revoke",
                Op::CancelSends(_) => "cancel",
                Op::Delete(_) => "delete",
                op => panic!("{op:?}"),
            })
            .collect();
        assert_eq!(did, ["revoke", "cancel", "delete"]);
        assert!(!client.is_session(copy));
        drop(old);
        // The slot is the server's again with its next message.
        let mut s = client.session(&desk, 0);
        call(&mut s, RUN, &NOW, ask(1), &[]).unwrap();
        desk.check_with_a_session();
        drop(s);
        assert!(helper.step(&e));
        assert_eq!(waiting(&desk), 0);
        assert!(desk.seen.borrow().is_empty());
        client.check();
    }
}

/// While as many badges wait as the ring has places for, no new one is made,
/// for a dup or for a method that opens a session, and everything else is
/// served. One that the helper releases makes room for one.
#[test]
fn a_dup_is_refused_while_the_ring_is_full() {
    const MOST: usize = 3;
    let (desk, client, e, mut helper, _) = world::<{ N + MOST }>(Loop::Turn);
    let mut s = client.session(&desk, 0);
    let other = Client::new(&desk.node, 1);
    let mut others = other.session(&desk, 1);
    for _ in 0..4 {
        for i in 0..MOST {
            assert_eq!(waiting(&desk), i as u64);
            let cap = *s.cap();
            let d = s.dup(&cap, Deadline::Inherit).unwrap();
            s.close(d);
        }
        assert_eq!(waiting(&desk), MOST as u64);
        let cap = *s.cap();
        let e1 = s.dup(&cap, Deadline::Inherit).unwrap_err();
        assert_eq!(e1.error.name(), Some("overloaded"));
        assert_eq!(e1.outcome, Outcome::Refused);
        // Another client's too, and the server's own.
        let cap = *others.cap();
        let e1 = others.dup(&cap, Deadline::Inherit).unwrap_err();
        assert_eq!(e1.error.name(), Some("overloaded"));
        let r = call(&mut others, OPEN, &NOW, ask(1), &[]).unwrap_err();
        r.is("own", Outcome::Failed);
        call(&mut s, RUN, &NOW, ask(1), &[]).unwrap();
        // One leaves, and one can be made.
        assert!(helper.step(&e));
        let cap = *others.cap();
        let d = others.dup(&cap, Deadline::Inherit).unwrap();
        others.close(d);
        let cap = *s.cap();
        assert!(s.dup(&cap, Deadline::Inherit).is_err());
        while helper.step(&e) {}
    }
    // Sessions end however many wait: the ring has a place for each.
    let more: Vec<_> = (0..5).map(|_| client.cap(&desk, 0)).collect();
    drop((s, others));
    assert_eq!(desk.end(0), 5);
    assert_eq!(waiting(&desk), 7);
    assert!(!desk.did().contains(&"revoke"));
    while helper.step(&e) {}
    for c in more {
        assert!(!client.is_session(c));
        client.delete(c);
    }
    // A turn that brings nothing takes the slots back too.
    let mut server = desk.server.borrow_mut();
    let t = server.turn_until(&mut desk.shop.borrow_mut(), &mut [0; 960], Some(1));
    assert_eq!(t, aspis_session::Turn::TimedOut);
    drop(server);
    desk.check();
    client.check();
}

/// A client that opens sessions, or badges, and closes them faster than the
/// helper releases them is refused once it has its part of the places. Others
/// go on, and so does the server, which has places that no client gets.
#[test]
fn one_client_cant_take_all_the_places() {
    const EACH: u64 = 2;
    const OWN: u64 = 3;
    const MOST: usize = 6;
    let (desk, client, e, mut helper, _) = bounded_world::<{ N + MOST }>(
        Loop::Turn,
        Bounds {
            each: EACH,
            own: OWN,
        },
    );
    let refused = |s: &mut aspis_session::Session<'static, Thread>| {
        let cap = *s.cap();
        let r = s.dup(&cap, Deadline::Inherit).unwrap_err();
        assert_eq!(r.error.name(), Some("overloaded"));
        assert_eq!(r.outcome, Outcome::Refused);
        // Nor a session that a method opens for it.
        let r = call(s, OPEN, &NOW, ask(1), &[]).unwrap_err();
        r.is("own", Outcome::Failed);
        call(s, RUN, &NOW, ask(1), &[]).unwrap();
    };
    let dup = |s: &mut aspis_session::Session<'static, Thread>| {
        let cap = *s.cap();
        let d = s.dup(&cap, Deadline::Inherit).unwrap();
        s.close(d);
    };
    let mut s = client.session(&desk, 0);
    let b = Client::new(&desk.node, 1);
    let mut bs = b.session(&desk, 1);
    for _ in 0..3 {
        (0..EACH).for_each(|_| dup(&mut s));
        assert_eq!(waiting(&desk), EACH);
        refused(&mut s);
        // The other one still can, until all that clients may have is used.
        dup(&mut bs);
        assert_eq!(waiting(&desk), MOST as u64 - OWN);
        refused(&mut bs);
        // The server makes its own, however many of the clients' wait.
        let own: Vec<_> = (0..4).map(|_| client.cap(&desk, 0)).collect();
        assert!(own.iter().all(|c| client.is_session(*c)));
        for c in own {
            drop(client.open(c));
        }
        // Four more wait, so the ring is full for the server too.
        assert_eq!(waiting(&desk), 7);
        let mut server = desk.server.borrow_mut();
        let (core, port) = server.split();
        let i = desk::session("client");
        assert!(core.issue(desk.accounts[2], i, port).is_err());
        drop(server);
        while helper.step(&e) {}
    }
    // The helper is done with one of its two, and it may have one more.
    (0..EACH).for_each(|_| dup(&mut s));
    assert!(helper.step(&e));
    dup(&mut s);
    refused(&mut s);
    // The client is gone, and another has its account now.
    let server = desk.server.borrow_mut().split().1.releases_waiting();
    assert_eq!(server, Some(EACH));
    let payer = desk.accounts[0];
    desk.server.borrow_mut().split().1.forget_releases(payer);
    assert_eq!(waiting(&desk), EACH, "they are released all the same");
    dup(&mut s);
    while helper.step(&e) {}
    drop((s, bs));
    while helper.step(&e) {}
    desk.server.borrow_mut().split().1.forget_releases(payer);
    assert_eq!(waiting(&desk), 0);
    client.check();
    b.check();
}

/// Bounds that leave the clients nothing are refused.
#[test]
fn a_ring_that_is_all_the_servers_is_refused() {
    let node = Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    for (own, ok) in [(6, false), (5, true)] {
        let ring: &'static Ring<{ N + 6 }> = Box::leak(Box::new(Ring::new()));
        let (server, _) = ring.split(desk.k.slot(6)).unwrap();
        let r = desk
            .server
            .borrow_mut()
            .hand_releases(server, Bounds { each: 1, own });
        assert_eq!(r.is_ok(), ok, "{r:?}");
    }
}

/// A server whose helper isn't given enough room doesn't take it, and
/// releases its own badges.
#[test]
fn a_ring_too_small_or_too_large_is_refused() {
    fn hand<const P: usize>(desk: &Desk) -> Result<(), NotServing> {
        let ring: &'static Ring<P> = Box::leak(Box::new(Ring::new()));
        let (server, _) = ring.split(desk.k.slot(6)).unwrap();
        desk.server.borrow_mut().hand_releases(server, Bounds::NONE)
    }
    let node = Node::new();
    let desk = Desk::new(&node, Loop::Turn);
    for (r, places) in [(hand::<0>(&desk), 0), (hand::<N>(&desk), N)] {
        assert_eq!(r, Err(NotServing::Releases { places, badges: N }));
    }
    // What the limits count on is there already, and the server receives in
    // three.
    let have = 128 - 3;
    let counted = u64::from(LIMITS.slots - LIMITS.runtime_slots + RUNTIME_SLOTS) - 1 - 3;
    let need = counted + 128 - N as u64;
    assert_eq!(hand::<128>(&desk), Err(NotServing::Slots { need, have }));
    let mut server = desk.server.borrow_mut();
    assert_eq!(server.split().1.releases_waiting(), None);
    drop(server);
    desk.did();
    let client = Client::new(&node, 0);
    drop(client.session(&desk, 0));
    assert!(desk.did().contains(&"revoke"));
    desk.check();
}

/// The slots of the badges that the helper is done with go back with the next
/// badge that is made, though no message comes between, and when the server
/// goes. The others stay the ring's.
#[test]
fn a_server_that_goes_takes_back_what_is_done() {
    let mut process = desk::Process::new(&Node::new());
    let [endpoint, reply, wake] = [1, 2, 6].map(|i| process.fix(i));
    process.k.endpoint(endpoint);
    process.k.reply_object(reply);
    process.k.eventcount(wake);
    let ring: &'static Ring<{ N + 4 }> = Box::leak(Box::new(Ring::new()));
    let (mine, mut helper) = ring.split(wake).unwrap();
    let mut server = desk::start(desk::parts(endpoint, reply), &process).unwrap();
    server.hand_releases(mine, Bounds::NONE).unwrap();
    let (core, port) = server.split();
    use aspis_call::{badge::Badge, port::Port};
    core.open_account().unwrap();
    let badge = |n: u64| Badge(1 << 63 | n);
    let free = process.space.available();
    let kept: Vec<CSlot> = (1..4).map(|n| port.mint(badge(n), None).unwrap()).collect();
    kept.iter()
        .for_each(|c| port.release_badge(*c, Payer::SERVER));
    assert!(helper.step(&process.k));
    let new = port.mint(badge(4), None).unwrap();
    assert_eq!(process.space.available(), free - 3, "two wait, one is new");
    port.release_badge(new, Payer::SERVER);
    assert!(helper.step(&process.k));
    assert!(helper.step(&process.k));
    drop(server);
    assert_eq!(process.space.available(), 127);
    assert!(helper.step(&process.k));
    assert_eq!(process.k.full().len(), 3);
}
