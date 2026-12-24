// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that calls the IP server, against one that does what the test
//! says.

mod common;

use aspis_interfaces::aspis::net::udp::v1::types::SendResult;
use aspis_network_server::net::{GOOD_MS, LONGEST_MS, LOOK_MS, Lost, Note, OFFER_MS};
use aspis_network_server::rings::{PLACES, Remote};
use common::{FAR, Lie, PORT, World};

fn octets(n: usize) -> Vec<u8> {
    (0..n).map(|i| (n * 7 + i * 13) as u8).collect()
}

/// A world with a flow that has been good for long.
fn open() -> World {
    let mut w = World::new();
    w.run_for(2 * GOOD_MS);
    assert!(w.net.is_open());
    w
}

fn send(w: &mut World, n: usize) {
    let to = Remote {
        port: 1_000 + n as u16,
        unproved: n.is_multiple_of(2),
        ..FAR
    };
    assert!(w.to_net.put_or_drop(&to, &octets(n)));
}

fn opens(w: &World) -> Vec<u64> {
    let ip = w.ip.borrow();
    let opens = ip.calls.iter().filter(|c| c.1 == "open");
    opens.map(|c| c.0).collect()
}

#[test]
fn datagrams_go_both_ways_in_their_order() {
    let mut w = open();
    assert_eq!(*w.seat.notes.borrow(), [Note::Open { port: PORT }]);
    let lengths = [0, 1, 7, 8, 9, 1_200, 2_047, 2_048];
    for n in lengths {
        send(&mut w, n);
        w.ip.borrow_mut().arrive(FAR, &octets(n));
    }
    w.run_for(100);
    let came = w.came();
    assert_eq!(came.len(), lengths.len());
    let sent = std::mem::take(&mut w.ip.borrow_mut().sent);
    for (i, n) in lengths.into_iter().enumerate() {
        assert_eq!(came[i], (FAR, octets(n)));
        let (to, data) = &sent[i];
        assert_eq!((to.port, to.unproved), (1_000 + n as u16, n % 2 == 0));
        assert_eq!((to.address, data), (FAR.address, &octets(n)));
    }
    assert!(w.seat.woken.get() > 0, "the engine hears of it");
    // Many times as many as there are slots.
    for n in 0..500 {
        send(&mut w, n);
        w.ip.borrow_mut().arrive(FAR, &octets(n));
        w.run_for(10);
        assert_eq!(w.came(), [(FAR, octets(n))]);
    }
    assert_eq!(w.ip.borrow().sent.len(), 500);
    assert_eq!(opens(&w).len(), 1);
    assert_eq!(w.rings[0].counts().dropped, 0);
}

/// With no news it asks nobody anything, and looks once in a while.
#[test]
fn it_waits_when_there_is_nothing_to_do() {
    let mut w = open();
    let calls = w.ip.borrow().calls.len();
    let waits = w.seat.waits.borrow().len();
    w.run_for(10 * LOOK_MS);
    assert_eq!(w.ip.borrow().calls.len(), calls);
    let more = w.seat.waits.borrow().len() - waits;
    assert!((10..=12).contains(&more), "{more} waits");
}

/// What finds no place in the engine's ring stays where it is.
#[test]
fn a_full_ring_to_the_engine_leaves_datagrams_with_the_ip_server() {
    let mut w = open();
    for n in 0..100 {
        w.ip.borrow_mut().arrive(FAR, &octets(n));
    }
    w.run_for(1_000);
    // A ring full, and every slot.
    assert_eq!(w.ip.borrow().waiting.len(), 100 - PLACES - 32);
    let waits = w.seat.waits.borrow().len();
    w.run_for(LOOK_MS);
    assert!(
        w.seat.waits.borrow().len() - waits <= 2,
        "it waits for room"
    );
    let mut all = Vec::new();
    for _ in 0..10 {
        all.extend(w.came());
        w.run_for(LOOK_MS);
    }
    let lengths: Vec<_> = all.iter().map(|(_, o)| o.len()).collect();
    assert_eq!(lengths, (0..100).collect::<Vec<_>>());
    assert_eq!(w.rings[1].counts().dropped, 0);
    assert_eq!(w.rings[1].counts().most, PLACES as u32);
}

/// An IP server that keeps every slot: the ring fills, and nobody spins.
#[test]
fn no_slot_to_send_with() {
    let mut w = open();
    w.ip.borrow_mut().hangs = true;
    let mut dropped = 0;
    for _ in 0..100 {
        dropped += u32::from(!w.to_net.put_or_drop(&FAR, &[1]));
        w.run_for(1);
    }
    assert_eq!(w.ip.borrow().sent.len(), 32);
    assert_eq!(dropped, 100 - 32 - PLACES as u32);
    let calls = w.ip.borrow().calls.len();
    w.run_for(LOOK_MS);
    assert!(w.ip.borrow().calls.len() - calls <= 6);
    w.ip.borrow_mut().hangs = false;
    w.run_for(2 * LOOK_MS);
    assert_eq!(w.ip.borrow().sent.len(), 32 + PLACES);
    assert_eq!(opens(&w).len(), 1);
}

/// The IP server may look at none of them, and at a few.
#[test]
fn what_was_not_looked_at_is_offered_again() {
    let mut w = open();
    w.ip.borrow_mut().takes = 0;
    (0..20).for_each(|n| send(&mut w, n));
    w.run_for(1_000);
    let offers = w.ip.borrow().count("send");
    assert!((9..=12).contains(&offers), "{offers} in {OFFER_MS} ms each");
    w.ip.borrow_mut().takes = 3;
    w.run_for(1_000);
    let ip = w.ip.borrow();
    let lengths: Vec<_> = ip.sent.iter().map(|(_, o)| o.len()).collect();
    assert_eq!(lengths, (0..20).collect::<Vec<_>>());
}

/// One with no route is lost, and its slot can be used again.
#[test]
fn what_the_ip_server_refuses_is_lost() {
    let mut w = open();
    w.ip.borrow_mut().result = SendResult::NO_ROUTE;
    for n in 0..200 {
        send(&mut w, n);
        w.run_for(5);
    }
    assert!(w.ip.borrow().sent.is_empty());
    w.ip.borrow_mut().result = SendResult::ACCEPTED;
    send(&mut w, 9);
    w.run_for(5);
    assert_eq!(w.ip.borrow().sent.len(), 1);
    assert_eq!(opens(&w).len(), 1);
}

// ---- The flow goes ------------------------------------------------------------

/// Each way to lose the flow: it is opened again at once, and works.
#[test]
fn a_flow_that_is_lost_is_opened_again() {
    type Way = (&'static str, fn(&mut World), Lost);
    let ways: [Way; 4] = [
        // Another session has it. Its memory goes with it.
        ("not open", |w| w.ip.borrow_mut().end_flow(), Lost::NotOpen),
        ("dead session", World::end_sessions, Lost::Session),
        ("moved", |w| w.ip.borrow_mut().moves(), Lost::Moved),
        (
            "lost flow",
            |w| {
                w.end_sessions();
                w.ip.borrow_mut().end_flow();
            },
            Lost::NotOpen,
        ),
    ];
    for (name, happens, why) in ways {
        let mut w = open();
        let free = w.space.available();
        w.ip.borrow_mut().hangs = true;
        send(&mut w, 5);
        w.run_for(5);
        happens(&mut w);
        send(&mut w, 6);
        w.ip.borrow_mut().arrive(FAR, &octets(9));
        let now = w.node.now();
        w.run_for(20);
        assert_eq!(opens(&w).len(), 2, "{name}");
        assert!(opens(&w)[1] <= now + 1, "{name}: at once");
        assert_eq!(w.seat.mapped.get(), 1, "{name}");
        assert_eq!(w.space.available(), free, "{name}: a slot is lost");
        let notes = w.seat.notes.borrow().clone();
        assert!(
            notes[1] == Note::Lost(why) && notes.len() == 3,
            "{name}: {notes:?}"
        );
        // What came is for whoever has the flow. What was to go is lost.
        w.ip.borrow_mut().hangs = false;
        send(&mut w, 7);
        w.ip.borrow_mut().arrive(FAR, &octets(8));
        w.run_for(20);
        assert_eq!(w.came().last(), Some(&(FAR, octets(8))), "{name}");
        assert_eq!(w.ip.borrow().sent.last().unwrap().1, octets(7), "{name}");
    }
}

/// With no news of its own the thread finds out that the flow is gone, since
/// nobody advances an eventcount that isn't there.
#[test]
fn a_flow_that_goes_silently_is_missed_within_a_look() {
    let mut w = open();
    w.end_sessions();
    w.ip.borrow_mut().end_flow();
    w.run_for(LOOK_MS + 10);
    assert_eq!(opens(&w).len(), 2);
    assert!(w.net.is_open());
}

/// The times of the attempts, with an IP server that can't be used.
#[test]
fn attempts_come_less_and_less_often() {
    let expected = |start: u64, n: usize| -> Vec<u64> {
        let waits = [0, 0, 100, 300, 700, 1_500, 3_100, 6_300];
        let more = (1..).map(|i| 6_300 + i * LONGEST_MS);
        let all = waits.into_iter().chain(more);
        all.map(|t| start + t).take(n).collect()
    };
    // It refuses every one.
    let mut w = World::new();
    w.ip.borrow_mut().refuses = true;
    let start = w.node.now();
    w.run_for(60_000);
    let all = opens(&w);
    assert_eq!(all, expected(start, all.len()));
    assert!((17..=19).contains(&all.len()), "{all:?}");
    assert_eq!(w.seat.notes.borrow().len(), 1, "one line is enough");
    // No round without a wait, and few of them.
    assert!(w.seat.waits.borrow().len() <= all.len() + 1);
    w.ip.borrow_mut().refuses = false;
    w.run_for(LONGEST_MS);
    assert!(w.net.is_open());

    // Another one takes the flow each time that it is there: that it opens is
    // no reason to begin again with the waits.
    let mut w = open();
    let start = w.node.now();
    let ip = w.ip.clone();
    w.ip.borrow_mut().end_flow();
    for t in 0..60_000 / 10 {
        let ip = ip.clone();
        w.node.at(start + 10 * t, move || {
            if let Ok(mut ip) = ip.try_borrow_mut() {
                ip.end_flow();
            }
        });
    }
    // Something to do, so that it notices.
    for _ in 0..600 {
        w.to_net.put_or_drop(&FAR, &[1]);
        w.run_for(100);
    }
    let n = opens(&w).len();
    assert!((10..=35).contains(&n), "{n} attempts in a minute");

    // Nobody is there at all.
    let mut w = open();
    w.server.destroy(w.server.slot(1));
    w.ip.borrow_mut().end_flow();
    let calls = w.ip.borrow().calls.len();
    let waits = w.seat.waits.borrow().len();
    w.run_for(60_000);
    assert_eq!(w.ip.borrow().calls.len(), calls);
    let waits = w.seat.waits.borrow().len() - waits;
    assert!((10..=22).contains(&waits), "{waits}");
    assert!(!w.net.is_open());
}

/// The memory isn't touched after something was wrong, and the flow is
/// opened anew.
#[test]
fn an_answer_that_cannot_be() {
    use Lie::*;
    for lie in [
        NoSlots, ManySlots, WrongKind, Twice, TooLong, NotSent, TooMany,
    ] {
        let mut w = open();
        let free = w.space.available();
        w.ip.borrow_mut().lie = Some(lie);
        if matches!(lie, NoSlots | ManySlots) {
            w.ip.borrow_mut().moves();
        }
        w.ip.borrow_mut().hangs = lie == WrongKind;
        send(&mut w, 1);
        w.run_for(2);
        send(&mut w, 2);
        w.ip.borrow_mut().arrive(FAR, &octets(3));
        w.run_for(20);
        let notes = w.seat.notes.borrow().clone();
        let bad = Note::Lost(Lost::Wrong);
        let moved = Note::Lost(Lost::Moved);
        assert!(notes[1] == bad || notes[1] == moved, "{lie:?}: {notes:?}");
        w.ip.borrow_mut().lie = None;
        w.ip.borrow_mut().hangs = false;
        w.run_for(2 * LONGEST_MS);
        assert!(w.net.is_open(), "{lie:?}");
        assert_eq!(w.space.available(), free, "{lie:?}");
        assert_eq!(w.seat.mapped.get(), 1);
        w.came();
        send(&mut w, 4);
        w.ip.borrow_mut().arrive(FAR, &octets(5));
        w.run_for(20);
        assert_eq!(w.came(), [(FAR, octets(5))], "{lie:?}");
        assert_eq!(w.ip.borrow().sent.last().unwrap().1, octets(4));
    }
}

/// Everything goes on when an answer takes long. The engine's datagrams wait
/// in the ring.
#[test]
fn a_slow_ip_server() {
    let mut w = open();
    w.ip.borrow_mut().slow = 5_000;
    send(&mut w, 1);
    w.ip.borrow_mut().arrive(FAR, &octets(2));
    let start = w.node.now();
    w.net.round();
    assert!(w.node.now() >= start + 10_000);
    assert!(w.net.is_open());
    w.ip.borrow_mut().slow = 0;
    w.run_for(100);
    assert_eq!(w.came(), [(FAR, octets(2))]);
    assert_eq!(w.ip.borrow().sent.len(), 1);
    // One that is stuck costs the time of a call.
    w.ip.borrow_mut().slow = 40_000;
    w.ip.borrow_mut().arrive(FAR, &octets(2));
    w.net.round();
    assert!(!w.net.is_open());
    let last = w.seat.notes.borrow().last().copied();
    assert_eq!(last, Some(Note::Lost(Lost::NoAnswer)));
}

/// However often the IP server is stuck for longer than a call may take, there
/// is a flow once it answers again. It gives this client four sessions at
/// most, so none may be lost with an answer.
#[test]
fn an_ip_server_that_is_stuck_again_and_again() {
    let mut w = open();
    for n in 1..=8 {
        let free = w.space.available();
        w.ip.borrow_mut().slow = 40_000;
        w.ip.borrow_mut().arrive(FAR, &octets(n));
        for _ in 0..3 {
            w.net.round();
        }
        assert!(!w.net.is_open(), "stall {n}");
        w.ip.borrow_mut().slow = 0;
        w.run_for(2 * LONGEST_MS);
        assert!(w.net.is_open(), "after {n} stalls");
        assert_eq!(w.space.available(), free, "after {n} stalls");
        w.came();
        send(&mut w, n);
        w.ip.borrow_mut().arrive(FAR, &octets(n));
        w.run_for(20);
        assert_eq!(w.came().last(), Some(&(FAR, octets(n))));
        assert_eq!(w.ip.borrow().sent.last().unwrap().1, octets(n));
    }
    // The same while it has no session yet, so that each bind is the call
    // that gets no answer.
    let mut w = World::new();
    w.ip.borrow_mut().slow = 40_000;
    for _ in 0..8 {
        w.net.round();
    }
    assert!(!w.net.is_open());
    w.ip.borrow_mut().slow = 0;
    w.run_for(2 * LONGEST_MS);
    assert!(w.net.is_open(), "after 8 binds without an answer");
}
