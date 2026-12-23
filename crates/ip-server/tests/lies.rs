// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A driver that lies: its device may have taken it over. After each lie its
//! session is gone, its memory is unmapped, every slot is free, and it is
//! tried again. Once it is honest, a datagram crosses within 10 s.

mod common;

use aspis_ip_server::{
    Note, Woken,
    link::{Lie as Known, Why},
    once,
    worker::{ADVANCES, FLOOD},
};
use common::{
    ACCEPTED, FAR, SECOND, World,
    card::{CLOSE, INFO, Lie, OPEN, RECEIVE, SEND, SENT},
    seeds::{Named, Rng, number, scale},
};

/// Has the worker make each call: a frame comes, and one goes out.
fn stir(w: &mut World, c: &mut common::Client) {
    if w.is_usable() {
        let port = c.open.as_ref().unwrap().port;
        w.datagram(FAR, port, b"stir");
        c.say(FAR, b"stir");
        for _ in 0..3 {
            c.sent().unwrap();
        }
    }
    c.take();
}

/// Whether a datagram went out and another came.
fn crosses(w: &mut World, c: &mut common::Client) -> bool {
    if !w.is_usable() {
        return false;
    }
    let port = c.open.as_ref().unwrap().port;
    w.peer.got.clear();
    c.take();
    if c.say(FAR, b"over") != ACCEPTED || !w.datagram(FAR, port, b"back") {
        return false;
    }
    w.run_for(100);
    c.sent().unwrap();
    w.peer.got.iter().any(|d| d.data == b"over") && c.take().iter().any(|d| d.data == b"back")
}

/// Tells one lie, and gives how the worker names it.
fn after(lie: Lie) -> Why {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    stir(&mut w, &mut c);
    // The server keeps the capabilities of an answer for a minute.
    w.run_for(61 * SECOND);
    c.state();
    let slots = w.space.available();
    if lie.method() == OPEN {
        // It lies to the next session.
        w.card.borrow_mut().ends();
    }
    w.card.borrow_mut().lie = Some(lie);
    let mut caught = None;
    for _ in 0..80 {
        stir(&mut w, &mut c);
        // Less than the first wait.
        w.run_for(50);
        if w.card.borrow().lied > 0 {
            caught = Some(w.now());
            break;
        }
    }
    let caught = caught.expect("it lied");
    let told = w.told.borrow();
    assert_eq!(told.attached, told.detached, "{lie:?}: it is dropped");
    drop(told);
    w.check_no_driver();
    let mut crossed = false;
    for _ in 0..100 {
        w.run_for(100);
        crossed = crossed || crosses(&mut w, &mut c);
    }
    assert!(crossed, "{lie:?}: nothing crosses 10 s after {caught}");
    assert_eq!(w.card.borrow().sessions.len(), 1);
    w.run_for(61 * SECOND);
    c.state();
    assert_eq!(w.space.available(), slots, "{lie:?}: a slot is lost");
    let told = w.told.borrow();
    let whys = told.notes.iter().filter_map(|n| match n.1 {
        Note::NoDriver(why) => Some(why),
        _ => None,
    });
    let whys: Vec<_> = whys.collect();
    whys.last().copied().expect("a line says why")
}

/// Any of them, by seed: 300 for each change. `IP_SERVER_SEED` runs one.
#[test]
fn lies_by_seed() {
    let seeds = match number("IP_SERVER_SEED") {
        Some(seed) => seed..seed + 1,
        None => 0..300 * scale(),
    };
    for seed in seeds {
        let _named = Named(seed);
        after(Lie::any(&mut Rng(seed)));
    }
}

#[test]
fn numbers_of_slots_that_cant_be() {
    for (r, s) in [
        (0, 32),
        (32, 0),
        (0, 0),
        (65, 32),
        (32, 65),
        (u16::MAX, u16::MAX),
    ] {
        assert_eq!(after(Lie::Slots(r, s)), Why::Lied(Known::Slots(r, s)));
    }
}

#[test]
fn memory_that_wont_do() {
    assert_eq!(after(Lie::ShortMemory), Why::NotAttached);
    // More slots than its memory has room for.
    assert_eq!(after(Lie::Slots(64, 64)), Why::NotAttached);
    for lie in [
        Lie::ReadOnly,
        Lie::OtherMemory,
        Lie::OtherEvents,
        Lie::NoCapabilities,
    ] {
        let why = after(lie);
        assert!(matches!(why, Why::Failed("open", _)), "{lie:?}: {why}");
    }
}

#[test]
fn a_longest_frame_that_cant_be() {
    for n in [0, 13, 2_049, u16::MAX] {
        assert_eq!(after(Lie::MaxFrame(n)), Why::Lied(Known::MaxFrame(n)));
    }
}

#[test]
fn frames_in_slots_that_arent_the_drivers() {
    // The first slot to send, the last, the first after the memory.
    for slot in [32, 63, 64, 65, 127, 255, u16::MAX] {
        let why = after(Lie::Frame(slot, 60));
        assert_eq!(why, Why::Lied(Known::Slot(slot)));
    }
}

#[test]
fn a_frame_that_comes_twice() {
    assert!(matches!(after(Lie::Twice), Why::Lied(Known::Slot(_))));
}

#[test]
fn frames_of_a_length_that_cant_be() {
    for n in [0, 13, 1_515, 2_048, 2_049, u16::MAX] {
        assert_eq!(after(Lie::Frame(31, n)), Why::Lied(Known::Length(n)));
    }
}

#[test]
fn slots_that_were_never_sent() {
    for slot in [0, 31, 63, 64, 95, 96, u16::MAX] {
        assert_eq!(after(Lie::Free(slot)), Why::Lied(Known::Slot(slot)));
    }
    assert!(matches!(after(Lie::FreeTwice), Why::Lied(Known::Slot(_))));
}

#[test]
fn more_frames_taken_than_sent() {
    for more in [1, 31, u16::MAX - 5] {
        assert!(matches!(
            after(Lie::Taken(more)),
            Why::Lied(Known::Taken(_))
        ));
    }
}

#[test]
fn a_link_that_isnt_ours() {
    assert_eq!(after(Lie::Closed), Why::TakenOver);
}

#[test]
fn each_error_and_answers_that_say_nothing() {
    for method in [OPEN, INFO, RECEIVE, SEND, SENT] {
        for code in 1..=3 {
            let why = after(Lie::Error(method, code));
            match code {
                3 if method == OPEN || method == INFO => {
                    // The interface doesn't have it there.
                    assert!(matches!(why, Why::Failed(..) | Why::TakenOver));
                }
                3 => assert_eq!(why, Why::TakenOver),
                _ => assert!(matches!(why, Why::Failed(..)), "{why}"),
            }
        }
        let why = after(Lie::Garbage(method));
        assert!(matches!(why, Why::Failed(..)), "{why}");
    }
}

/// A card with an address that no card has: there is a driver, and no link.
/// Another card's address is another link.
#[test]
fn another_cards_address() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    for mac in [[0; 6], [0xFF; 6], [1, 0, 0x5E, 0, 0, 1]] {
        w.card.borrow_mut().mac = mac;
        w.run_for(3 * SECOND);
        assert!(!c.state().link_up);
        assert!(!w.is_usable());
    }
    w.card.borrow_mut().mac = [2, 0, 0, 0, 0, 0x77];
    w.run_for(8 * SECOND);
    assert!(crosses(&mut w, &mut c));
    assert_eq!(w.told.borrow().attached, 1, "it was never dropped");
}

/// It advances its eventcount in each answer, for nothing and without end.
/// Each turn gives at most one round, and a client is served all the same.
#[test]
fn advances_without_end() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.card.borrow_mut().restless = true;
    w.asked();
    w.turns(400);
    let asked = w.asked();
    assert!(asked.len() <= 400 * 3, "{}", asked.len());
    for _ in 0..50 {
        w.asked();
        c.state();
        // The round after the message.
        assert!(w.asked().len() <= 3);
    }
    w.card.borrow_mut().restless = false;
    w.run_for(100);
    assert!(crosses(&mut w, &mut c));
}

/// It advances its eventcount again before each turn, so there is never a gap
/// for a message (ADR 0053, rule 5). It is lost then, and each client is
/// served within a fixed number of turns.
#[test]
fn advances_before_every_turn() {
    use aspis_session::testing::Op;
    const MOST: usize = (ADVANCES * FLOOD) as usize;
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.k.take_ops();
    let on = w.flood();
    c.state();
    let turns = w.k.take_ops().iter().filter(|op| **op == Op::Recv).count();
    assert!((MOST..=MOST + 1).contains(&turns), "{turns} turns");
    assert_eq!(w.inside.borrow().worker.counts().link.drivers, 1);
    let why = Note::NoDriver(Why::Lied(Known::Advances));
    assert!(w.told.borrow().notes.iter().any(|n| n.1 == why));
    // Each session ends so, and the wait before the next grows.
    w.card.borrow_mut().binds.clear();
    for _ in 0..60 {
        c.state();
        w.run_for(SECOND);
    }
    let binds = w.card.borrow().binds.len();
    assert!((10..=6 + 12).contains(&binds), "{binds} binds");
    on.set(false);
    w.run_for(10 * SECOND);
    assert!(crosses(&mut w, &mut c));
}

/// Two rounds in a row with no gap are fine.
#[test]
fn a_gap_after_two_rounds_is_enough() {
    let w = World::up();
    w.run();
    let mut inside = w.inside.borrow_mut();
    for _ in 0..5 {
        for _ in 0..ADVANCES * FLOOD - 1 {
            once(&mut inside.worker, &mut |_, _| Woken::Advance);
        }
        once(&mut inside.worker, &mut |_, _| Woken::TimedOut);
    }
    assert_eq!(inside.worker.counts().link.drivers, 0);
    for _ in 0..ADVANCES * FLOOD {
        once(&mut inside.worker, &mut |_, _| Woken::Advance);
    }
    assert_eq!(inside.worker.counts().link.drivers, 1);
    assert_eq!(w.told.borrow().detached, 1, "its eventcount is unbound");
}

/// The count of the link's changes goes up at each look, with no advance. The
/// worker looks again only when that is due, and rests in between.
#[test]
fn a_link_that_changes_at_each_look() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.card.borrow_mut().flaps = true;
    // One advance, which has it look.
    w.card.borrow_mut().plug(true);
    let turns = w.run();
    assert!(turns <= 10, "{turns} turns");
    w.asked();
    w.run_for(20 * SECOND);
    let looks = w.asked().iter().filter(|m| **m == INFO).count();
    // Every 2 s, and after what the stack asks the network after each
    // change, since each answer is an advance. That has the network's pace.
    assert!(looks <= 100, "{looks} looks");
    assert!(!w.is_usable());
    assert_eq!(w.told.borrow().attached, 1, "it isn't lost");
    w.card.borrow_mut().flaps = false;
    w.run_for(10 * SECOND);
    assert!(crosses(&mut w, &mut c));
}

/// The link changes every 20 ms. Every address starts over again and again,
/// and nothing breaks.
#[test]
fn a_link_that_changes_all_the_time() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    for _ in 0..200 {
        w.card.borrow_mut().plug(true);
        w.run_for(10);
        w.announce();
        w.run_for(10);
        c.state();
    }
    assert!(!w.is_usable());
    // The stack says at most ten lines in a minute, and the worker none.
    let lines = w.told.borrow().notes.len();
    assert!(lines <= 25, "{lines} lines");
    w.run_for(8 * SECOND);
    assert!(crosses(&mut w, &mut c));
}

/// A driver that opens its link each time and tells the same lie after it.
/// The wait doubles from 100 ms to 5 s, since it never behaved for 10 s.
#[test]
fn the_same_lie_in_each_session() {
    for lie in [Lie::MaxFrame(0), Lie::Frame(40, 60)] {
        let mut w = World::new();
        w.card.borrow_mut().lie = Some(lie);
        w.card.borrow_mut().liar = true;
        w.run_for(60 * SECOND);
        let at = w.card.borrow().binds.clone();
        let waits: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
        let first = [100, 200, 400, 800, 1_600, 3_200];
        assert_eq!(waits[..6], first, "{lie:?}");
        assert_eq!(waits.len(), 6 + 10, "{lie:?}: {waits:?}");
        assert!(waits[6..].iter().all(|w| *w == 5_000), "{waits:?}");
        // The reason is the same, but a driver that gave its link is news.
        let sessions = w.told.borrow().attached;
        assert_eq!(sessions, w.told.borrow().detached);
        assert_eq!(sessions as usize, at.len());
    }
}

/// A driver that lies in each session: the log gets no more than ten lines
/// about it in a minute, and the wait grows.
#[test]
fn a_driver_that_lies_all_the_time() {
    let mut w = World::new();
    let started = w.now();
    let lies = [
        Lie::MaxFrame(0),
        Lie::Slots(0, 0),
        Lie::Closed,
        Lie::ShortMemory,
    ];
    for n in 0..1_200 {
        w.card.borrow_mut().lie = Some(lies[n % 4]);
        w.run_for(100);
    }
    let passed = (w.now() - started) / SECOND;
    let binds = w.card.borrow().binds.len() as u64;
    assert!(binds <= 8 + passed / 5, "{binds} binds in {passed} s");
    let whys = w.told.borrow().notes.len() as u64;
    assert!(whys <= 10 * (passed / 60 + 1), "{whys} lines");
    let closes = w.asked().iter().filter(|m| **m == CLOSE).count() as u64;
    assert!((binds - 1..=binds).contains(&closes), "each is closed");
    w.card.borrow_mut().lie = None;
    let mut c = w.tester();
    c.open().unwrap();
    w.run_for(10 * SECOND);
    assert!(crosses(&mut w, &mut c));
}
