// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worker's loop: that neither the clients nor the wire waits for the
//! other, what it does first after it woke, what it tells its process, and
//! how large it is.

mod common;

use core::net::Ipv6Addr;

use aspis_interfaces::aspis::lifecycle::v1::methods::{alive, stop};
use aspis_ip_server::{Note, Woken, link::Why, once, serving::Tables};
use aspis_net::{
    Keep,
    keep::KEEP_OCTETS,
    policy::TEST_CLIENT,
    stack::Line,
    testing::{NODES, PEER_MAC, announcement, claim_frame, link_option, prefix_option},
};
use aspis_session::{Rt, testing::Thread};
use common::{
    ACCEPTED, FAR, FIXED, Host, NEAR, NET, PLAIN, SECOND, World,
    card::{INFO, RECEIVE, SENT},
    fixed,
};
use idl_rt::{channel::CallOptions, view::Unknown};

/// The root server's question whether it still takes calls is answered with no
/// call to the driver first, whether there is a network or not, and before and
/// after a client's. Nobody but the root server gets a session for it.
#[test]
fn the_root_server_asks_whether_it_takes_calls() {
    let mut w = World::new();
    let mut root = w.lifecycle();
    let alive = |unknown_| alive::Request { unknown_ };
    let now = CallOptions::default();
    root.alive(&now, alive(Unknown::default())).unwrap();
    w.run_for(5 * SECOND);
    assert!(w.is_usable());
    let mut c = w.tester();
    c.open().unwrap();
    for _ in 0..20 {
        root.alive(&now, alive(Unknown::default())).unwrap();
        c.state();
    }
    let unknown_ = Unknown::default();
    root.stop(&now, stop::Request { unknown_ }).unwrap();
    // It has nothing to finish, and serves on.
    c.state();
    assert!(w.is_usable());
}

/// A flood of messages: each is followed by one round of the wire.
#[test]
fn clients_dont_keep_the_wire_waiting() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.run();
    w.asked();
    for n in 0..100_u8 {
        w.datagram(FAR, TEST_CLIENT.port, &[n]);
        // It runs only for messages.
        c.state();
        let asked = w.asked();
        assert_eq!(asked.iter().filter(|m| **m == RECEIVE).count(), 1);
        assert_eq!(w.card.borrow().waiting(), 0);
        let came = c.receive(&[]).unwrap();
        assert_eq!(came[0].data, [n]);
        c.receive(&[came[0].slot]).unwrap();
        w.asked();
    }
}

/// A flood from the wire: a client's request is answered in its own turn,
/// and what comes after it is one round.
#[test]
fn the_wire_doesnt_keep_clients_waiting() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.run();
    for _ in 0..50 {
        for n in 0..32 {
            assert!(w.datagram(FAR, TEST_CLIENT.port, &[n]));
        }
        w.asked();
        let touched = w.watch.touched.get();
        c.state();
        // One `receive`, eight frames, and an `info` after four of them.
        let asked = w.asked();
        assert_eq!(asked.iter().filter(|m| **m == RECEIVE).count(), 1);
        assert!(asked.iter().filter(|m| **m == INFO).count() <= 1);
        assert_eq!(w.watch.touched.get() - touched, 8);
        // The next rounds take the others, one after each turn.
        w.run();
    }
}

/// Advances set a flag. The fortieth in a row has a round, and so has a
/// timeout after one. What comes after three rounds in a row is in
/// `lies.rs`.
#[test]
fn forty_advances_get_a_round() {
    let w = World::up();
    w.run();
    w.asked();
    let mut inside = w.inside.borrow_mut();
    let worker = &mut inside.worker;
    assert!(worker.due() > w.now(), "it rests");
    for _ in 0..2 {
        for _ in 0..39 {
            assert!(once(worker, &mut |_, _| Woken::Advance));
            assert!(w.asked().is_empty());
            assert_eq!(worker.due(), 0, "it doesn't rest");
        }
        assert!(once(worker, &mut |_, _| Woken::Advance));
        assert_eq!(w.asked(), [RECEIVE, INFO]);
        assert!(worker.due() > w.now());
    }
    once(worker, &mut |_, _| Woken::Advance);
    once(worker, &mut |_, due| {
        assert_eq!(due, 0);
        Woken::TimedOut
    });
    assert_eq!(w.asked(), [RECEIVE, INFO]);
    // A timeout with nothing to do does nothing.
    once(worker, &mut |_, _| Woken::TimedOut);
    assert!(w.asked().is_empty());
    assert!(!once(worker, &mut |_, _| Woken::Stopped));
    assert!(w.asked().is_empty());
}

/// Frames in every slot, over and over: a few rounds take them all and give
/// them all back, so none that comes later is dropped.
#[test]
fn no_frame_is_dropped_while_the_worker_keeps_up() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    let dropped = w.card.borrow().dropped;
    let mut all = 0;
    for _ in 0..40 {
        for n in 0..32 {
            assert!(w.datagram(FAR, TEST_CLIENT.port, &[n]));
        }
        w.run();
        all += c.take().len();
    }
    assert_eq!(all, 40 * 32);
    assert_eq!(w.card.borrow().dropped, dropped);
}

/// A prefix that ends in 20 s.
fn announce_short(w: &World) {
    let mut options = link_option(1, PEER_MAC);
    options.extend(prefix_option(NET, 64, 0xc0, 20, 20));
    let packet = announcement(0, &options);
    w.arrive(&aspis_net::testing::Frame::new(NODES, 255, 58, packet));
}

/// A client's request may be what wakes the worker, long after a timer was
/// due. The timers come first: nothing leaves from an address that ended.
#[test]
fn a_request_serves_the_timers_first() {
    let mut w = World::new();
    w.peer.routes = false;
    w.run();
    announce_short(&w);
    let mut c = w.tester();
    c.open().unwrap();
    w.run_for(5 * SECOND);
    assert_eq!(c.say(FAR, b"in time"), ACCEPTED);
    w.run_for(20);
    let address = w.address();
    assert_eq!(w.peer.got[0].source, address);
    // The worker gets no time meanwhile.
    w.node.pass(16 * SECOND);
    w.peer.got.clear();
    assert_ne!(c.say(FAR, b"too late"), ACCEPTED);
    assert!(c.state().addresses.iter().all(|a| a.0 != address));
    w.run_for(SECOND);
    assert!(w.peer.got.iter().all(|d| d.source != address));
}

/// It had no time for two hours. It serves what is due, and is itself again.
#[test]
fn a_worker_that_was_stopped_for_long() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    w.node.pass(7_200 * SECOND);
    let turns = w.run();
    assert!(turns <= 100, "{turns} turns");
    w.announce();
    w.run_for(5 * SECOND);
    assert!(w.is_usable());
    assert_eq!(c.say(FAR, b"x"), ACCEPTED);
}

/// The network is usable once an address above link-local is in use, and
/// with no router once that is known.
#[test]
fn usable_is_told_once_for_each_change() {
    let mut w = World::new();
    w.run_for(5 * SECOND);
    let told = w.told.borrow().usable.clone();
    assert_eq!(told.len(), 1);
    assert!(told[0].1);
    assert!((1_000..4_000).contains(&(told[0].0 - 1_000)), "{told:?}");

    let mut w = World::new();
    w.peer.routes = false;
    w.run_for(6 * SECOND);
    assert!(w.told.borrow().usable.is_empty(), "it still asks");
    w.run_for(14 * SECOND);
    assert!(w.is_usable());
    assert!(w.peer.searches >= 3);
    // Neighbors on the link can be reached.
    let mut c = w.tester();
    c.open().unwrap();
    let near: Ipv6Addr = "fe80::99".parse().unwrap();
    assert_eq!(c.say(near, b"x"), ACCEPTED);
    w.run_for(20);
    assert_eq!(w.peer.got.len(), 1);
}

/// The first run writes its record, and the next takes the same addresses.
/// A record that is there isn't written again.
#[test]
fn a_run_keeps_its_addresses() {
    let first = World::up();
    let keep = first.told.borrow().keeps.clone();
    assert_eq!(keep.len(), 1);
    let octets: [u8; KEEP_OCTETS] = keep[0].write();
    let again = Keep::read(&octets).expect("a record");
    // Another draw, and the same addresses.
    let mut next = World::with(PLAIN, Some(again), 77);
    next.run_for(5 * SECOND);
    assert_eq!(next.address(), first.address());
    assert!(next.told.borrow().keeps.is_empty());
    // Without the record they are others.
    let mut other = World::with(PLAIN, None, 77);
    other.run_for(5 * SECOND);
    assert_ne!(other.address(), first.address());
}

/// Somebody has our address already. The worker takes another, and writes
/// that down.
#[test]
fn a_collision_is_written_down() {
    let mut w = World::new();
    w.run();
    let at = w.inside.borrow().worker.stack().addresses().next();
    let ours = at.expect("a link-local address").0;
    for _ in 0..300 {
        w.run_for(10);
        w.arrive(&claim_frame(ours));
        if w.told.borrow().keeps.len() > 1 {
            break;
        }
    }
    assert_eq!(w.told.borrow().keeps.len(), 2);
    let told = w.told.borrow();
    let said = |n: &(u64, Note)| matches!(n.1, Note::Stack(Line::Collision(ip, mac)) if ip == ours && mac == PEER_MAC);
    assert!(told.notes.iter().any(said));
}

#[test]
fn a_fixed_address_is_used() {
    let mut w = World::with(fixed(), None, 1);
    let mut c = w.tester();
    c.open().unwrap();
    w.run_for(5 * SECOND);
    assert!(c.state().addresses.contains(&(FIXED, 2)));
    assert_eq!(c.say(NEAR, b"x"), ACCEPTED);
}

/// The driver is lost for another reason each time. The worker says at most
/// ten lines in any minute about it, and counts the others.
#[test]
fn at_most_ten_lines_in_a_minute() {
    use aspis_session::testing::Fault;
    let mut w = World::new();
    w.card.borrow_mut().gone = true;
    for n in 0..1_000 {
        // Each bind ends in one of two ways.
        let fault = [Fault::Refuse, Fault::TimeOutBefore][n % 2];
        w.fault(0, fault);
        w.run_for(5 * SECOND);
        if n == 100 {
            break;
        }
    }
    let told = w.told.borrow();
    let times: Vec<_> = told
        .notes
        .iter()
        .filter(|n| matches!(n.1, Note::NoDriver(Why::Late(_) | Why::Failed(..))))
        .map(|n| n.0)
        .collect();
    assert!(times.len() > 20);
    for t in times.windows(11) {
        assert!(t[10] - t[0] >= 60 * SECOND, "{t:?}");
    }
    let held = w.inside.borrow().worker.counts().link.lines_held;
    assert_eq!(held > 0, times.len() < 100);
}

/// The same seed gives the same frames, and another one others.
#[test]
fn one_draw_is_enough() {
    let digest = |seed| {
        let mut w = World::with(PLAIN, None, seed);
        w.run_for(20 * SECOND);
        w.peer.digest
    };
    assert_eq!(digest(1), digest(1));
    assert_ne!(digest(1), digest(2));
}

/// The plan of C75 gives the worker 64 KiB with its stack and buffers.
#[test]
fn its_size() {
    let worker = size_of::<aspis_ip_server::Worker<'static, Rt, Host>>();
    let tables = size_of::<Tables<'static, Rt>>();
    let tests = size_of::<aspis_ip_server::Worker<'static, Thread, Host>>();
    println!("the worker {worker}, in tests {tests}, the server's tables {tables} octets");
    assert!(worker < 64 * 1024, "{worker} octets");
    assert!(tables < 64 * 1024, "{tables} octets");
}

/// After a full round the send slots that the driver is done with are taken
/// back without a frame to send.
#[test]
fn send_slots_come_back_with_a_round() {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    c.say(FAR, b"x");
    w.asked();
    w.run();
    assert_eq!(w.asked()[0], SENT);
}
