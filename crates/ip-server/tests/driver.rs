// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver's side with a driver that keeps the rules, and that ends, hangs
//! or has little room. The driver fails a test when the worker breaks a rule
//! of `aspis.net.link` (`common/card.rs`).

mod common;

use aspis_ip_server::{
    Note,
    link::{CALL_MS, Lie as Known, Limits, ROUND, TURN_MS, Why},
};
use aspis_net::testing::{Frame, PEER_MAC, link_option, neighbor, udp};
use aspis_session::testing::Fault;
use common::{
    ACCEPTED, FAR, NEAR, NO_ADDRESS, NO_ROUTE, PORT, SECOND, World,
    card::{BIND, CLOSE, INFO, Lie, OPEN, RECEIVE, SEND, SENT},
    fixed, go,
};

/// A datagram crosses each way.
fn crosses(w: &mut World, c: &mut common::Client) {
    if c.open.is_none() {
        c.open().expect("its flow");
    }
    c.take();
    all_sent(c);
    w.peer.got.clear();
    assert_eq!(c.say(NEAR, b"to near"), ACCEPTED);
    assert_eq!(c.say(FAR, b"to far"), ACCEPTED);
    w.run_for(50);
    let mut got = std::mem::take(&mut w.peer.got);
    // The first may have waited for its neighbor.
    got.sort_by_key(|d| d.remote);
    let port = c.open.as_ref().unwrap().port;
    assert_eq!(got.len(), 2, "both went out");
    for (d, (to, data)) in got.iter().zip([(NEAR, "to near"), (FAR, "to far")]) {
        assert_eq!((d.source, d.source_port), (w.address(), port));
        assert_eq!((d.remote, d.remote_port), (to, PORT));
        assert_eq!(d.data, data.as_bytes());
    }
    assert!(w.datagram(FAR, port, b"from far"));
    w.run_for(50);
    let came = c.take();
    assert_eq!(came.len(), 1);
    assert_eq!((came[0].from, came[0].port), (FAR, PORT));
    assert_eq!(came[0].to, w.address());
    assert_eq!(came[0].data, b"from far");
    all_sent(c);
}

/// Takes every send slot back that the worker is done with.
fn all_sent(c: &mut common::Client) {
    for _ in 0..3 {
        c.sent().expect("its flow");
    }
}

fn count(asked: &[u16], method: u16) -> usize {
    asked.iter().filter(|m| **m == method).count()
}

/// Why the driver was lost, of each line about that.
fn whys(w: &World) -> Vec<Why> {
    let told = w.told.borrow();
    let why = |n: &(u64, Note)| match n.1 {
        Note::NoDriver(why) => Some(why),
        _ => None,
    };
    told.notes.iter().filter_map(why).collect()
}

#[test]
fn datagrams_cross_each_way() {
    let mut w = World::up();
    assert_eq!(w.asked()[..4], [BIND, OPEN, INFO, RECEIVE]);
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    let mut n = w.network_server();
    crosses(&mut w, &mut n);
    let counts = w.inside.borrow().worker.counts();
    assert_eq!(counts.link, Default::default(), "nothing is lost");
    assert_eq!(w.told.borrow().made, [1, 0]);
}

/// At rest the worker holds nothing (`World::run` checks that), and only
/// looks at the link every two seconds.
#[test]
fn a_worker_at_rest_only_asks_how_the_link_is() {
    let mut w = World::up();
    w.run_for(20 * SECOND);
    w.asked();
    // Long after the last frame, before the neighbor's time is over.
    w.run_for(10 * SECOND);
    assert_eq!(w.asked(), [INFO; 5]);
}

/// A link that went down and up between two looks is another link.
#[test]
fn a_flap_starts_every_address_over() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    let (before, count) = (c.state(), c.count());
    assert!(before.link_up && before.addresses.iter().all(|a| a.1 == 2));

    w.card.borrow_mut().plug(true);
    w.run();
    let after = c.state();
    assert!(after.link_up);
    assert!(after.generation > before.generation);
    assert!(c.count() > count, "it hears of it");
    // The only address is the link-local one, which is checked again.
    assert_eq!(after.addresses.len(), 1);
    assert_eq!(after.addresses[0].1, 1);
    let usable: Vec<_> = w.told.borrow().usable.iter().map(|u| u.1).collect();
    assert_eq!(usable, [true, false]);
    w.run_for(5 * SECOND);
    crosses(&mut w, &mut c);
    assert!(w.is_usable());
}

/// What came before a change of the link isn't looked at after it: it is
/// from another network, perhaps.
#[test]
fn frames_from_before_a_change_are_skipped() {
    let mut w = World::up();
    let mut c = w.tester();
    let port = c.open().unwrap();
    // The change is seen by the look between the fourth frame and the
    // fifth.
    for n in 0..10 {
        assert!(w.datagram(NEAR, port, &[n]));
    }
    let card = w.card.clone();
    let k = w.k.clone();
    k.before(
        |op| matches!(op, aspis_session::testing::Op::Call(s) if s.method() == INFO),
        move || {
            card.borrow_mut().plug(true);
            None
        },
    );
    w.run();
    assert_eq!(c.take().len(), 4);
    let counts = w.inside.borrow().worker.counts();
    assert_eq!(counts.link.skipped, 6);
    assert_eq!(c.state().addresses[0].1, 1, "it starts over");
}

/// A driver may have more slots than one answer names. What waits in the
/// others is from before the change too: here the old network's router.
#[test]
fn all_slots_are_skipped_after_a_change() {
    for (slots, frames) in [(64, 39), (64, 63), (40, 39), (32, 31)] {
        let mut w = World::new();
        w.card.borrow_mut().slots = (slots, 32);
        w.run_for(6 * SECOND);
        assert!(w.has_address(), "{slots} slots");
        // The new network has no router.
        w.peer.routes = false;
        for n in 0..frames {
            assert!(w.datagram(NEAR, 9, &[n]));
        }
        w.announce();
        assert_eq!(w.card.borrow().waiting(), usize::from(frames) + 1);
        // A look comes before any of them is taken.
        w.card.borrow_mut().plug(true);
        w.node.pass(2 * SECOND);
        w.run();
        let skipped = w.inside.borrow().worker.counts().link.skipped;
        assert_eq!(skipped, u32::from(frames) + 1, "{slots} slots");
        w.run_for(5 * SECOND);
        assert!(!w.has_address(), "{slots} slots");
    }
}

#[test]
fn a_pulled_cable_is_down_until_it_is_back() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().plug(false);
    w.run_for(3 * SECOND);
    let s = c.state();
    assert!(!s.link_up && s.addresses.is_empty() && s.dns.is_empty());
    assert!(!w.is_usable());
    assert_eq!(c.say(NEAR, b"x"), NO_ROUTE);
    w.card.borrow_mut().plug(true);
    w.run_for(5 * SECOND);
    crosses(&mut w, &mut c);
    // It was never without its driver.
    assert_eq!(w.told.borrow().attached, 1);
}

/// While the link comes up, no address is in use.
#[test]
fn nothing_goes_out_before_an_address_is_checked() {
    let mut w = World::with(fixed(), None, 1);
    let mut c = w.tester();
    w.run();
    c.open().unwrap();
    assert_eq!(c.say(NEAR, b"x"), NO_ADDRESS);
    w.run_for(5 * SECOND);
    assert_eq!(c.say(NEAR, b"x"), ACCEPTED);
}

/// The wait doubles from 100 ms to 5 s, whatever fails, and starts again at
/// 100 ms after 10 s of good behavior.
#[test]
fn the_wait_for_a_driver_grows() {
    let mut w = World::new();
    w.card.borrow_mut().gone = true;
    w.run_for(40 * SECOND);
    let at = std::mem::take(&mut w.card.borrow_mut().binds);
    let waits: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(waits[..8], [100, 200, 400, 800, 1600, 3200, 5000, 5000]);
    // The reason is always the same, and is said once.
    assert_eq!(whys(&w), [Why::Failed("bind", Some("bind_refused"))]);

    w.card.borrow_mut().gone = false;
    w.run_for(9 * SECOND);
    assert!(w.is_usable());
    // It goes too soon: the wait is still the longest.
    w.card.borrow_mut().ends();
    w.card.borrow_mut().binds.clear();
    // The next look finds that out.
    w.run_for(2 * SECOND);
    assert_eq!(whys(&w).len(), 2);
    let lost = w.told.borrow().notes.last().expect("a line").0;
    w.run_for(lost + 4_800 - w.now());
    assert!(!w.card.borrow().is_open());
    w.run_for(400);
    assert!(w.card.borrow().is_open());
    assert_eq!(w.card.borrow().binds, [lost + 5_000]);
    w.run_for(12 * SECOND);
    // Now it behaved for more than ten seconds.
    w.asked();
    w.card.borrow_mut().ends();
    // At the next look it is seen, and 100 ms later it is there again.
    w.run_for(2 * SECOND + 100);
    assert!(w.card.borrow().is_open());
}

/// A driver that doesn't answer has a second for each call, and gets no new
/// session while the old one isn't closed.
#[test]
fn a_driver_that_hangs_costs_a_second() {
    let mut w = World::up();
    let started = w.now();
    w.card.borrow_mut().silent = true;
    w.asked();
    w.run_for(2 * SECOND);
    assert!(w.now() - started <= 3 * SECOND);
    assert!(!w.is_usable());
    assert!(matches!(whys(&w)[..], [Why::Late("info")]));
    w.run_for(60 * SECOND);
    // The harness's driver holds an open session for each bind, and fails
    // the test at the fifth.
    assert_eq!(w.card.borrow().sessions.len(), 1);
    w.card.borrow_mut().silent = false;
    w.run_for(11 * SECOND);
    assert!(w.is_usable());
    assert_eq!(w.card.borrow().sessions.len(), 1);
}

/// Ten rounds of a driver that hangs in its `open`, which leaves a session
/// each time.
#[test]
fn a_driver_that_hangs_at_open_leaves_no_sessions() {
    let mut w = World::new();
    for _ in 0..10 {
        // The bind is answered, and `open` isn't.
        w.fault(1, Fault::TimeOutBefore);
        w.run_for(20 * SECOND);
        assert_eq!(w.card.borrow().sessions.len(), 1);
        w.card.borrow_mut().ends();
    }
}

/// A client whose request needs the driver waits at most a second for it,
/// however many datagrams it sends.
#[test]
fn a_client_waits_a_second_for_a_driver_that_hangs() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().silent = true;
    let started = w.now();
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 100, NEAR)).collect();
    let r = c.send(&all).unwrap();
    // The first was taken and lost. Then there was no link.
    assert_eq!(r[0], ACCEPTED);
    assert_eq!(r[15], NO_ROUTE);
    let passed = w.now() - started;
    assert!((SECOND..=SECOND + 10).contains(&passed), "{passed} ms");
    let counts = w.inside.borrow().worker.counts();
    assert_eq!(counts.link.unsent, 1);
    assert_eq!(counts.link.drivers, 1);
}

/// The driver answers each call just in time. A client's request still has
/// only one second for all of them.
#[test]
fn a_slow_driver_has_one_second_for_a_whole_request() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().delay = 400;
    let started = w.now();
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 100, NEAR)).collect();
    c.send(&all).unwrap();
    // A turn that took too long is told of it at its end.
    assert!(w.now() - started <= SECOND + 400);
}

/// The driver answers each call just in time, and every receive slot has a
/// frame that needs an answer. All the calls of one turn have two seconds
/// together. It is lost then, so that it can't do this again and again.
#[test]
fn a_slow_driver_has_two_seconds_for_a_whole_turn() {
    for (delay, calls) in [(990, 3), (900, 3), (450, 5)] {
        let mut w = World::up();
        solicit(&w);
        w.card.borrow_mut().delay = delay;
        w.asked();
        let longest = longest_turn(&w, 20);
        // A turn that took too long is told of it when the answer comes.
        let most = TURN_MS + delay;
        assert!(longest <= most, "{longest} ms, each call {delay} ms");
        assert!(longest >= TURN_MS, "{longest} ms");
        assert!(w.asked().len() >= calls);
        assert!(matches!(whys(&w)[..], [Why::Late(_)]), "{:?}", whys(&w));
        assert_eq!(w.inside.borrow().worker.counts().link.drivers, 1);
        w.card.borrow_mut().delay = 0;
        w.run_for(5 * SECOND);
        assert!(w.is_usable());
    }
}

/// A boot test may divide the limits, and a program that doesn't ask for it has
/// the usual ones.
#[test]
fn the_limits_can_be_divided() {
    let usual = Limits::default();
    assert_eq!((usual.call_ms, usual.turn_ms), (CALL_MS, TURN_MS));
    assert_eq!(usual.divided_by(1), usual);
    let third = usual.divided_by(3);
    assert_eq!((third.call_ms, third.turn_ms), (333, 666));
    assert_eq!(usual.divided_by(0), usual);
    assert_eq!(usual.divided_by(u64::MAX).call_ms, 1);

    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.inside.borrow_mut().worker.limits(third);
    w.card.borrow_mut().silent = true;
    let started = w.now();
    c.send(&[go(32, 100, NEAR)]).unwrap();
    let passed = w.now() - started;
    assert!((333..=343).contains(&passed), "{passed} ms");
    assert!(matches!(whys(&w)[..], [Why::Late(_)]), "{:?}", whys(&w));
}

/// One that is slow, but not so slow, is kept.
#[test]
fn a_driver_that_takes_its_time_is_kept() {
    let mut w = World::up();
    solicit(&w);
    w.card.borrow_mut().delay = 300;
    let longest = longest_turn(&w, 20);
    assert!((SECOND..TURN_MS).contains(&longest), "{longest} ms");
    assert!(whys(&w).is_empty());
    w.card.borrow_mut().delay = 0;
    let mut c = w.tester();
    w.run_for(SECOND);
    crosses(&mut w, &mut c);
}

/// A slow machine, and somebody who fills every receive slot before each turn
/// with frames that are dropped as bad. What the server spends on them, and
/// on a client's request, is its own time and not the driver's: an honest
/// driver is never lost for it, and the clients are served.
#[test]
fn a_flood_on_a_slow_machine_is_no_fault_of_the_drivers() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    let generation = c.state().generation;
    let mac = w.card.borrow().mac;
    let mut bad = Frame::new(w.address(), 64, 17, udp(PORT, 9, &[7; 1_400])).from(FAR);
    (bad.sum, bad.to.0) = (false, mac);
    // 32 copies are nearly two seconds, and the 16 of a request nearly one.
    w.watch.cost.set(60);
    w.card.borrow_mut().delay = 30;
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 1_000, NEAR)).collect();
    let mut longest = 0;
    for turn in 0..200 {
        while w.arrive(&bad) {}
        longest = longest.max(longest_turn(&w, 1));
        assert!(whys(&w).is_empty(), "turn {turn}: {:?}", whys(&w));
        if turn % 20 == 19 {
            assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16], "turn {turn}");
            assert!(whys(&w).is_empty(), "turn {turn}: {:?}", whys(&w));
            w.answer();
            all_sent(&mut c);
        }
    }
    assert!(longest <= CALL_MS, "a client waits {longest} ms for a turn");
    assert_eq!(w.inside.borrow().worker.counts().link.drivers, 0);
    assert_eq!(c.state().generation, generation, "the link never fell");
    w.watch.cost.set(0);
    w.card.borrow_mut().delay = 0;
    w.run_for(SECOND);
    crosses(&mut w, &mut c);
}

/// One turn looks at a few frames of an answer, and the next turns at the
/// others.
#[test]
fn a_turn_looks_at_a_few_frames() {
    let w = World::up();
    w.run();
    // Nobody has this port.
    while w.datagram(FAR, 9, b"stray") {}
    let mut all = Vec::new();
    for _ in 0..8 {
        let before = w.watch.touched.get();
        w.turns(1);
        all.push(w.watch.touched.get() - before);
    }
    // The first turn only hears of the driver's advance.
    let round = ROUND as u64;
    assert_eq!(all, [0, round, round, round, round, 0, 0, 0]);
}

/// Each receive slot gets a frame that asks for the node's own card.
fn solicit(w: &World) {
    w.run();
    let options = link_option(1, PEER_MAC);
    let packet = neighbor(135, 0, w.address(), &options);
    let mac = w.card.borrow().mac;
    let frame = Frame::new(w.address(), 255, 58, packet).from(NEAR);
    for _ in 0..32 {
        assert!(w.arrive(&frame.clone().with(|f| f.to.0 = mac)));
    }
}

/// The longest of so many turns.
fn longest_turn(w: &World, turns: u32) -> u64 {
    let turn = |_| {
        let started = w.now();
        w.turns(1);
        w.now() - started
    };
    (0..turns).map(turn).max().unwrap_or(0)
}

/// The driver's calls don't have the client's deadline.
#[test]
fn a_clients_short_deadline_isnt_the_drivers() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().delay = 200;
    let deadline = w.now() + 50;
    c.write(40, b"late");
    let serving = {
        use aspis_session::Kernel;
        c.k.serve(Some(deadline))
    };
    // The client gives up, and the datagram goes all the same.
    assert_eq!(c.send(&[go(40, 4, NEAR)]), Err("deadline_passed"));
    drop(serving);
    w.card.borrow_mut().delay = 0;
    w.run_for(50);
    assert!(w.peer.got.iter().any(|d| d.data == b"late"));
    assert!(whys(&w).is_empty(), "the driver isn't lost");
}

/// A driver that takes only some of the frames: the rest are lost and
/// counted, and their slots are free.
#[test]
fn frames_that_the_driver_doesnt_take_are_lost() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().takes = 1;
    for _ in 0..10 {
        let all: Vec<_> = (0..16).map(|n| go(32 + n, 100, NEAR)).collect();
        assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
        w.run_for(1);
        assert_eq!(c.sent().unwrap().len(), 16);
    }
    assert_eq!(w.peer.got.len(), 40);
    assert_eq!(w.inside.borrow().worker.counts().link.unsent, 120);
}

/// A device that is done with nothing: after 32 frames there is no slot.
/// Each more is lost and counted, and the driver is asked once a turn.
#[test]
fn with_no_slot_free_frames_are_lost() {
    let mut w = World::up();
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    w.card.borrow_mut().keeps = true;
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 100, NEAR)).collect();
    for _ in 0..2 {
        assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
        assert_eq!(c.sent().unwrap().len(), 16);
    }
    w.asked();
    assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
    assert_eq!(count(&w.asked(), SEND), 0);
    assert_eq!(w.inside.borrow().worker.counts().link.unsent, 16);
    c.sent().unwrap();
    assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
    let asked = w.asked();
    // One in the request, and none for the 15 after the first.
    assert!(count(&asked, SENT) <= 2, "{asked:?}");
    w.card.borrow_mut().keeps = false;
    w.card.borrow_mut().finish();
    w.run_for(10);
    w.peer.got.clear();
    crosses(&mut w, &mut c);
}

/// Every number of slots that a driver may have works.
#[test]
fn drivers_with_few_or_many_slots() {
    for slots in [(1, 1), (3, 50), (64, 64), (33, 2)] {
        let mut w = World::new();
        w.card.borrow_mut().slots = slots;
        w.run_for(6 * SECOND);
        assert!(w.is_usable(), "{slots:?}");
        let mut c = w.tester();
        crosses(&mut w, &mut c);
        let port = c.open().unwrap();
        for n in 0..70 {
            w.datagram(NEAR, port, &[n]);
        }
        w.run();
        let came = c.take().len();
        assert_eq!(came, usize::from(slots.0).min(32), "{slots:?}");
        let all: Vec<_> = (0..16).map(|n| go(32 + n, 100, NEAR)).collect();
        assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
        w.run_for(1);
        assert_eq!(w.peer.got.len(), 16, "a slot is used again: {slots:?}");
    }
}

/// Frames that are longer than any of the stack's are skipped, and not
/// copied.
#[test]
fn a_frame_of_a_jumbo_link_is_skipped() {
    let mut w = World::new();
    w.card.borrow_mut().max_frame = 2_048;
    w.run_for(5 * SECOND);
    let mut c = w.tester();
    crosses(&mut w, &mut c);
    assert!(c.state().max_payload <= 1_452);
    let touched = w.watch.touched.get();
    assert!(w.card.borrow_mut().arrive(&[0; 2_048]));
    assert!(w.card.borrow_mut().arrive(&[0; 1_515]));
    w.run();
    assert_eq!(w.watch.touched.get(), touched);
    assert_eq!(w.inside.borrow().worker.counts().link.skipped, 2);
    // One that fits is looked at.
    assert!(w.card.borrow_mut().arrive(&[0; 1_514]));
    w.run();
    assert_eq!(w.watch.touched.get(), touched + 1);
    crosses(&mut w, &mut c);
}

/// Another client took the link over. The worker opens it again, since the
/// node's card is its own.
#[test]
fn a_link_that_was_taken_over_is_opened_again() {
    let mut w = World::up();
    w.card.borrow_mut().take_over();
    w.run_for(3 * SECOND);
    assert_eq!(whys(&w), [Why::TakenOver]);
    w.run_for(3 * SECOND);
    assert!(w.is_usable());
    assert_eq!(count(&w.asked(), CLOSE), 1);
}

// ---- A driver that ends --------------------------------------------------

/// A whole life of the driver's side: it is opened, frames come and go, and
/// it rests.
fn life(w: &mut World, c: &mut common::Client) {
    w.run_for(4 * SECOND);
    if c.open.is_none() {
        c.open().expect("its flow");
    }
    let port = c.open.as_ref().unwrap().port;
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 1_000, NEAR)).collect();
    // The driver may be gone.
    c.send(&all).expect("the slots are its own");
    if w.inside.borrow().worker.stack().is_up() && w.is_usable() {
        for n in 0..20 {
            w.datagram(NEAR, port, &[n; 700]);
        }
    }
    w.run_for(3 * SECOND);
    c.take();
}

/// The driver ends at the `n`th call of a life, before it has the call or
/// before its answer comes, or the call fails in another way. The worker
/// touches nothing after that (`Watch`), frees everything, and finds the
/// next driver.
fn ends_at(method: u16) {
    // Where the calls of this method are.
    let mut w = World::new();
    let mut c = w.tester();
    life(&mut w, &mut c);
    let asked = w.asked();
    let places: Vec<_> = (0..asked.len()).filter(|n| asked[*n] == method).collect();
    assert!(!places.is_empty(), "no call of {method}");
    // What a server with that client has free when there never was a driver.
    let free = {
        let mut w = World::new();
        w.card.borrow_mut().gone = true;
        let mut c = w.tester();
        w.run_for(61 * SECOND);
        c.state();
        w.space.available()
    };
    let mut whys_seen = Vec::new();
    for n in places {
        for how in 0..9 {
            let mut w = World::new();
            let n = n as u32;
            match how {
                0 => w.end_driver(n, true),
                1 => w.end_driver(n, false),
                2 => w.fault(n, Fault::Refuse),
                3 => w.fault(n, Fault::TimeOutBefore),
                4 => w.fault(n, Fault::TimeOutAfter),
                5 => w.fault(n, Fault::CancelBefore),
                6 => w.fault(n, Fault::Unreadable),
                7 => w.fault(n, Fault::Unknown),
                _ => w.fault(n, Fault::Exit),
            }
            let mut c = w.tester();
            life(&mut w, &mut c);
            w.run_for(12 * SECOND);
            assert!(w.is_usable(), "call {n}, {how}: {:?}", whys(&w));
            crosses(&mut w, &mut c);
            let told = w.told.borrow();
            assert_eq!(told.attached, told.detached + 1);
            drop(told);
            assert_eq!(w.card.borrow().sessions.len(), 1, "call {n}, {how}");
            assert_eq!(w.node.lost(), 0);
            whys_seen.extend(whys(&w));
            // It lets go of everything once more.
            w.card.borrow_mut().gone = true;
            w.card.borrow_mut().ends();
            w.run_for(3 * SECOND);
            w.check_no_driver();
            // The server keeps an answer's capabilities for a minute.
            w.run_for(61 * SECOND);
            c.state();
            let flows = 4 * w.told.borrow().made.len() as u64;
            assert_eq!(w.space.available() + flows, free, "call {n}, {how}");
        }
    }
    assert!(!whys_seen.is_empty());
    assert!(!whys_seen.iter().any(|w| matches!(w, Why::Lied(_))));
}

#[test]
fn the_driver_ends_at_a_bind() {
    ends_at(BIND);
}

#[test]
fn the_driver_ends_at_open() {
    ends_at(OPEN);
}

#[test]
fn the_driver_ends_at_info() {
    ends_at(INFO);
}

#[test]
fn the_driver_ends_at_receive() {
    ends_at(RECEIVE);
}

#[test]
fn the_driver_ends_at_send() {
    ends_at(SEND);
}

#[test]
fn the_driver_ends_at_sent() {
    ends_at(SENT);
}

/// It ends or hangs at the close of a session, after a lie.
#[test]
fn the_driver_ends_at_a_close() {
    for how in 0..3 {
        let mut w = World::up();
        w.card.borrow_mut().lie = Some(Lie::MaxFrame(13));
        // The look that finds the lie, and then the close.
        match how {
            0 => w.end_driver(1, true),
            1 => w.end_driver(1, false),
            _ => w.fault(1, Fault::TimeOutBefore),
        }
        w.run_for(12 * SECOND);
        assert!(w.is_usable(), "{how}");
        assert_eq!(whys(&w)[0], Why::Lied(Known::MaxFrame(13)));
        assert_eq!(w.card.borrow().sessions.len(), 1, "{how}");
    }
}
