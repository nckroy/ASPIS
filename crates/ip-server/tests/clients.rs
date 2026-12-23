// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients' side: `aspis.net.udp` as its interface says, for three rows
//! of the table, with clients that break its rules, take nothing, or change
//! a slot that they handed over.

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    policy::{NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED},
    testing::Frame,
};
use common::{
    ACCEPTED, CONFINED, Client, DEAD, FAR, NEAR, NO_ADDRESS, NO_ROUTE, NOT_ALLOWED, PORT, SECOND,
    TOO_LONG, UNREACHABLE, World,
    card::{SEND, SENT},
    go,
};

const ANY: Ipv6Addr = Ipv6Addr::UNSPECIFIED;

/// A world whose router's card is known, so that a datagram to somewhere
/// behind it goes out at once.
fn warm() -> (World, Client) {
    let mut w = World::up();
    let mut c = w.tester();
    c.open().unwrap();
    assert_eq!(c.say(FAR, b"warm"), ACCEPTED);
    w.run_for(20);
    assert_eq!(c.sent().unwrap(), [32]);
    w.peer.got.clear();
    (w, c)
}

/// Every slot is where a client that was refused believes it to be: it can
/// still send from all of its own.
fn has_all_send_slots(w: &mut World, c: &mut Client) {
    for first in [32, 48] {
        let all: Vec<_> = (first..first + 16).map(|n| go(n, 1, FAR)).collect();
        assert_eq!(c.send(&all).expect("each is its own"), [ACCEPTED; 16]);
        w.run_for(1);
    }
    let mut free = c.sent().unwrap();
    free.extend(c.sent().unwrap());
    assert_eq!(free, (32..64).collect::<Vec<_>>());
}

#[test]
fn each_role_has_its_port() {
    let mut w = World::up();
    for row in [NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED] {
        let mut c = w.client(Some(row.role));
        assert_eq!(c.open(), Ok(row.port));
    }
    assert_eq!(w.told.borrow().made, [0, 1, 2]);
}

/// A session with no role, or one that has no flow, sees the state and
/// opens nothing. The time's flows (C34c) are such ones in a build without
/// them.
#[test]
fn a_session_without_a_flow() {
    let time: &[u32] = match cfg!(feature = "time-flows") {
        true => &[],
        false => &[4, 5],
    };
    let none = [None, Some(0), Some(99)].into_iter();
    for role in none.chain(time.iter().copied().map(Some)) {
        let mut w = World::up();
        let mut c = w.client(role);
        assert_eq!(c.open(), Err("not_allowed"));
        assert_eq!(c.receive(&[]), Err("not_open"));
        assert_eq!(c.send(&[go(32, 1, FAR)]), Err("not_open"));
        assert_eq!(c.sent(), Err("not_open"));
        assert!(c.state().link_up);
        assert!(w.told.borrow().made.is_empty());
    }
}

#[test]
fn nothing_works_before_an_open() {
    let mut w = World::up();
    let mut c = w.tester();
    assert_eq!(c.receive(&[]), Err("not_open"));
    assert_eq!(c.receive(&[0]), Err("not_open"));
    assert_eq!(c.send(&[]), Err("not_open"));
    assert_eq!(c.send(&[go(0, 5_000, FAR)]), Err("not_open"));
    assert_eq!(c.sent(), Err("not_open"));
}

#[test]
fn the_state_says_where_the_node_is() {
    let mut w = World::new();
    w.card.borrow_mut().up = false;
    let mut c = w.tester();
    c.open().unwrap();
    let s = c.state();
    assert!(!s.link_up && s.addresses.is_empty() && s.dns.is_empty());
    w.card.borrow_mut().plug(true);
    let mut last = (s.generation, c.count());
    let mut seen = Vec::new();
    for _ in 0..500 {
        w.run_for(10);
        let s = c.state();
        if s.generation != last.0 {
            assert!(s.generation > last.0);
            assert!(c.count() > last.1, "it advances for each generation");
            seen.push(s.clone());
        }
        last = (s.generation, c.count());
    }
    // The link, the router's prefix, and each address as it comes into use.
    assert!(seen.len() >= 4, "{}", seen.len());
    let s = seen.last().unwrap();
    assert!(s.link_up);
    assert_eq!(s.max_payload, 1_452);
    assert_eq!(s.addresses.len(), 2);
    assert!(s.addresses.iter().all(|a| a.1 == 2));
    assert!(s.addresses.iter().any(|a| a.0 == w.address()));
}

/// Name servers come from the router.
#[test]
fn the_state_names_the_name_servers() {
    let mut w = World::up();
    let packet = aspis_net::testing::announcement(0, &aspis_net::testing::announced());
    w.arrive(&Frame::new(aspis_net::testing::NODES, 255, 58, packet));
    w.run_for(10);
    let mut c = w.client(None);
    assert_eq!(c.state().dns, [FAR]);
}

/// The session that opened last has the flow. What the one before it had is
/// taken back, and nothing of its datagrams is left.
#[test]
fn a_later_open_takes_the_flow() {
    let (mut w, mut a) = warm();
    let mut b = w.tester();
    let port = TEST_CLIENT.port;
    a.write(40, b"secret");
    w.datagram(FAR, port, b"for a");
    // It waits for a neighbor that is never found.
    assert_eq!(a.send(&[go(40, 6, DEAD)]).unwrap(), [ACCEPTED]);
    w.run();
    assert_eq!(b.open(), Ok(port));
    assert!(!a.has_memory(), "its mapping is gone");
    for r in [a.receive(&[]).err(), a.send(&[]).err(), a.sent().err()] {
        assert_eq!(r, Some("not_open"));
    }
    assert!(b.receive(&[]).unwrap().is_empty());
    assert!(b.sent().unwrap().is_empty());
    for slot in 0..64 {
        assert!(b.read(slot, 2_048).iter().all(|o| *o == 0), "slot {slot}");
    }
    w.run_for(10 * SECOND);
    // The datagram that waited is given up for nobody.
    assert!(b.sent().unwrap().is_empty());
    has_all_send_slots(&mut w, &mut b);
    // And back again. The memory is the same, and was made once.
    a.open().unwrap();
    assert!(!b.has_memory());
    assert_eq!(b.sent(), Err("not_open"));
    assert_eq!(w.told.borrow().made, [1]);
    w.datagram(FAR, port, b"for a");
    w.run();
    assert_eq!(a.take()[0].data, b"for a");
}

/// A session that opens its own flow again starts anew too.
#[test]
fn a_second_open_of_the_same_session() {
    let (mut w, mut c) = warm();
    for n in 0..8 {
        w.datagram(FAR, TEST_CLIENT.port, &[n]);
        w.run();
        c.say(FAR, b"x");
        // The server keeps an answer's capabilities until the client says
        // that it has them.
        c.open().expect("again");
        assert!(c.receive(&[]).unwrap().is_empty());
        assert!(c.sent().unwrap().is_empty());
        has_all_send_slots(&mut w, &mut c);
    }
}

/// A client that ended comes back with another session, and may do so for
/// ever.
#[test]
fn a_client_that_starts_again() {
    let (mut w, mut c) = warm();
    for n in 0..20 {
        c.close();
        c.bind();
        assert_eq!(c.receive(&[]), Err("not_open"), "{n}");
        c.open().unwrap();
        c.say(FAR, &[n]);
        w.run_for(10);
        assert_eq!(w.peer.got.last().unwrap().data, [n]);
    }
    assert_eq!(w.told.borrow().made, [1]);
}

/// The root server ends a client's sessions, and the client's process goes
/// on. Its flow is gone: it can't read what comes for its port any more, it
/// hears nothing, and what it had sent and still waits never goes out.
#[test]
fn a_client_whose_sessions_were_ended_has_nothing_left() {
    let (mut w, mut c) = warm();
    let port = c.open.as_ref().unwrap().port;
    // This one waits for its neighbor.
    c.write(40, b"waits");
    assert_eq!(c.send(&[go(40, 5, NEAR)]).unwrap(), [ACCEPTED]);
    assert!(c.has_memory());
    w.end_sessions(c.number);
    assert!(!c.has_memory());
    assert_eq!(c.count_if_any(), None);
    assert_eq!(c.receive(&[]), Err("session_ended"));
    let nobody = w.inside.borrow().worker.counts().stack.nobody;
    w.peer.got.clear();
    assert!(w.datagram(FAR, port, b"secret"));
    w.run_for(10 * SECOND);
    assert!(w.peer.got.is_empty(), "it was sent");
    let counts = w.inside.borrow().worker.counts();
    assert_eq!(counts.stack.nobody, nobody + 1);
    assert_eq!(counts.undelivered, 0);
    // Its grant is still good, and its next session starts anew.
    c.bind();
    assert_eq!(c.receive(&[]), Err("not_open"));
    c.open().unwrap();
    assert!(c.take().is_empty());
    has_all_send_slots(&mut w, &mut c);
    w.datagram(FAR, port, b"for it");
    w.run();
    assert_eq!(c.take()[0].data, b"for it");
}

/// The end of one client's sessions is nothing to the others, and nor is the
/// close of a session that lost its flow to a later one.
#[test]
fn the_end_of_a_session_takes_only_its_own_flow() {
    let (mut w, mut a) = warm();
    let mut other = w.network_server();
    other.open().unwrap();
    let mut b = w.tester();
    b.open().unwrap();
    a.close();
    let gone = w.confined();
    w.end_sessions(gone.number);
    for (c, row) in [(&mut b, &TEST_CLIENT), (&mut other, &NETWORK_SERVER)] {
        assert!(c.has_memory());
        w.datagram(FAR, row.port, b"x");
        w.run();
        assert_eq!(c.take()[0].data, b"x");
        assert_eq!(c.say(FAR, b"y"), ACCEPTED);
    }
    // One that closes its session has no flow either.
    b.close();
    assert!(!b.has_memory());
}

// ---- Slots ---------------------------------------------------------------

/// Slots to give back that aren't its own, aren't receive slots, or are
/// named twice. Nothing is done then: the others stay the client's, and no
/// datagram is lost.
#[test]
fn receive_refuses_a_slot_that_isnt_the_clients() {
    let (w, mut c) = warm();
    for n in 0..3 {
        w.datagram(FAR, TEST_CLIENT.port, &[n]);
    }
    w.run();
    let had = c.receive(&[]).unwrap();
    assert_eq!(had.iter().map(|g| g.slot).collect::<Vec<_>>(), [0, 1, 2]);
    w.datagram(FAR, TEST_CLIENT.port, b"next");
    w.run();
    // Slot 3 holds one that it doesn't have yet, and slot 4 is empty.
    for back in [
        &[3][..],
        &[4],
        &[31],
        &[32],
        &[63],
        &[64],
        &[u16::MAX],
        &[0, 0],
        &[0, 1, 2, 0],
        &[0, 1, 4],
        &[4, 0],
    ] {
        assert_eq!(c.receive(back), Err("bad_slot"), "{back:?}");
    }
    let next = c.receive(&[2, 0, 1]).unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].data, b"next");
    assert_eq!(c.receive(&[0]), Err("bad_slot"), "it gave it back");
    assert!(c.receive(&[3]).unwrap().is_empty());
}

/// The same for a send, and a length over a slot's. Nothing is sent then.
#[test]
fn send_refuses_what_isnt_the_clients() {
    let (mut w, mut c) = warm();
    let wrong = [
        (vec![go(0, 1, FAR)], "bad_slot"),
        (vec![go(31, 1, FAR)], "bad_slot"),
        (vec![go(64, 1, FAR)], "bad_slot"),
        (vec![go(u16::MAX, 1, FAR)], "bad_slot"),
        (
            vec![go(32, 1, FAR), go(33, 1, FAR), go(32, 1, FAR)],
            "bad_slot",
        ),
        (vec![go(32, 1, FAR), go(33, 2_049, FAR)], "bad_length"),
        (vec![go(32, u16::MAX, FAR)], "bad_length"),
        // The slots are looked at first.
        (vec![go(32, 2_049, FAR), go(32, 1, FAR)], "bad_slot"),
    ];
    for (all, error) in wrong {
        assert_eq!(c.send(&all), Err(error), "{all:?}");
    }
    w.run_for(10);
    assert!(w.peer.got.is_empty(), "nothing went out");
    assert!(c.sent().unwrap().is_empty());
    // One that was accepted isn't its own until `sent` gives it back.
    assert_eq!(c.send(&[go(40, 1, FAR)]).unwrap(), [ACCEPTED]);
    assert_eq!(c.send(&[go(40, 1, FAR)]), Err("bad_slot"));
    assert_eq!(c.send(&[go(41, 1, FAR), go(40, 1, FAR)]), Err("bad_slot"));
    assert_eq!(c.sent().unwrap(), [40]);
    has_all_send_slots(&mut w, &mut c);
}

/// What the server doesn't accept stays the client's, and `sent` never
/// names it. The others of the same call go out.
#[test]
fn each_datagram_has_its_result() {
    let (mut w, mut c) = warm();
    c.write(38, b"good");
    let mut local = go(35, 1, FAR);
    local.local = "2001:db8:75::1234".parse().unwrap();
    let mut port = go(36, 1, FAR);
    port.port = 0;
    let all = [
        go(32, 1_453, FAR),
        go(33, 1, ANY),
        go(34, 1, "ff02::1".parse().unwrap()),
        local,
        port,
        go(37, 1_452, FAR),
        go(38, 4, FAR),
        go(39, 0, FAR),
    ];
    let r = c.send(&all).unwrap();
    let want = [
        TOO_LONG,
        NOT_ALLOWED,
        NOT_ALLOWED,
        NO_ADDRESS,
        NOT_ALLOWED,
        ACCEPTED,
        ACCEPTED,
        ACCEPTED,
    ];
    assert_eq!(r, want);
    w.run_for(1);
    assert_eq!(c.sent().unwrap(), [37, 38, 39]);
    let got: Vec<_> = w.peer.got.iter().map(|d| d.data.len()).collect();
    assert_eq!(got, [1_452, 4, 0]);
    has_all_send_slots(&mut w, &mut c);
}

/// The confined client reaches its prefix and nothing else, either way.
#[test]
fn a_confined_client_keeps_to_its_prefix() {
    let (mut w, _c) = warm();
    let mut c = w.confined();
    let port = c.open().unwrap();
    assert_eq!(c.say(FAR, b"x"), NOT_ALLOWED);
    assert_eq!(c.say(NEAR, b"x"), NOT_ALLOWED);
    assert_eq!(c.say(CONFINED, b"mine"), ACCEPTED);
    w.datagram(FAR, port, b"no");
    w.datagram(CONFINED, port, b"yes");
    w.run_for(10);
    assert_eq!(w.peer.got.len(), 1);
    let came = c.take();
    assert_eq!(came.len(), 1);
    assert_eq!((came[0].from, &came[0].data[..]), (CONFINED, &b"yes"[..]));
}

/// A datagram's addresses, ports and congestion bits cross as they are.
#[test]
fn what_a_datagram_says_crosses() {
    let (mut w, mut c) = warm();
    c.write(32, b"out");
    let mut g = go(32, 3, FAR);
    // The bits above the two are ignored.
    (g.ecn, g.port, g.local) = (0xFE, 9, w.address());
    assert_eq!(c.send(&[g]).unwrap(), [ACCEPTED]);
    w.run_for(1);
    let d = &w.peer.got[0];
    assert_eq!((d.source, d.source_port), (w.address(), TEST_CLIENT.port));
    assert_eq!((d.remote, d.remote_port, d.ecn), (FAR, 9, 2));

    let packet = aspis_net::testing::udp(77, TEST_CLIENT.port, b"in");
    let f = Frame::new(w.address(), 60, 17, packet).from(FAR);
    w.arrive(&f.with(|f| f.first_word |= 3 << 20));
    w.run();
    let came = c.take();
    assert_eq!((came[0].from, came[0].port, came[0].ecn), (FAR, 77, 3));
    assert_eq!((came[0].to, &came[0].data[..]), (w.address(), &b"in"[..]));
}

/// A client that writes into a slot which it handed over harms its own
/// datagram: the server reads each octet once, so what it checked is what it
/// sends.
#[test]
fn a_slot_is_read_once() {
    let (mut w, mut c) = warm();
    w.told.borrow_mut().scribble = true;
    let before = w.told.borrow().read;
    c.write(33, &[7; 1_000]);
    assert_eq!(c.send(&[go(33, 1_000, FAR)]).unwrap(), [ACCEPTED]);
    w.run_for(1);
    // `World::look_at` checks the checksum.
    assert_eq!(w.peer.got[0].data, [7; 1_000]);
    assert_eq!(w.told.borrow().read - before, 1_000);
    // One that waits is read when it goes, and not before.
    c.write(34, b"early");
    assert_eq!(c.send(&[go(34, 5, NEAR)]).unwrap(), [ACCEPTED]);
    c.write(34, b"later");
    w.peer.got.clear();
    w.run_for(10);
    assert_eq!(w.peer.got[0].data, b"later");
}

// ---- One that takes nothing ----------------------------------------------

/// Two flows at once. One client never takes a datagram or a slot. Its 32
/// slots fill, then its datagrams are lost, and the other notices nothing.
#[test]
fn a_client_that_takes_nothing_harms_only_itself() {
    let (mut w, mut lazy) = warm();
    let mut busy = w.network_server();
    busy.open().unwrap();
    for n in 0..100_u8 {
        w.datagram(FAR, TEST_CLIENT.port, &[n]);
        w.datagram(FAR, NETWORK_SERVER.port, &[n]);
        w.run_for(1);
        assert_eq!(busy.take()[0].data, [n]);
        assert_eq!(busy.say(FAR, &[n]), ACCEPTED);
        assert_eq!(busy.sent().unwrap().len(), 1);
    }
    let counts = w.inside.borrow().worker.counts();
    assert_eq!(counts.undelivered, 68);
    // What it has are the first 32, in order, 16 at a time.
    let first = lazy.receive(&[]).unwrap();
    let second = lazy.receive(&[]).unwrap();
    assert_eq!((first.len(), second.len()), (16, 16));
    let data: Vec<_> = first.iter().chain(&second).map(|g| g.data[0]).collect();
    assert_eq!(data, (0..32).collect::<Vec<_>>());
    // All slots are its own now, so nothing comes until it gives some back.
    w.datagram(FAR, TEST_CLIENT.port, b"lost");
    w.run();
    assert!(lazy.receive(&[]).unwrap().is_empty());
    w.datagram(FAR, TEST_CLIENT.port, b"lost too");
    w.run();
    assert!(lazy.receive(&[5]).unwrap().is_empty());
    w.datagram(FAR, TEST_CLIENT.port, b"there");
    w.run();
    assert_eq!(lazy.receive(&[]).unwrap()[0].slot, 5);
}

/// It sends from every slot and never asks for one back.
#[test]
fn a_client_that_never_takes_its_send_slots() {
    let (mut w, mut lazy) = warm();
    let mut busy = w.network_server();
    busy.open().unwrap();
    for n in 0..32 {
        assert_eq!(lazy.send(&[go(32 + n, 1, FAR)]).unwrap(), [ACCEPTED]);
    }
    for n in 32..64 {
        assert_eq!(lazy.send(&[go(n, 1, FAR)]), Err("bad_slot"));
    }
    assert_eq!(busy.say(FAR, b"x"), ACCEPTED);
    w.run_for(1);
    assert_eq!(w.peer.got.len(), 33);
    assert_eq!(lazy.sent().unwrap().len(), 16);
    assert_eq!(lazy.sent().unwrap().len(), 16);
    has_all_send_slots(&mut w, &mut lazy);
}

/// Datagrams that wait for a neighbor that never answers are given up, and
/// their slots come back. Those of others don't wait for them.
#[test]
fn a_datagram_that_waits_gives_its_slot_back() {
    let (mut w, mut c) = warm();
    let count = c.count();
    assert_eq!(c.send(&[go(32, 1, DEAD)]).unwrap(), [ACCEPTED]);
    assert!(c.sent().unwrap().is_empty(), "it waits");
    assert_eq!(c.count(), count);
    // Another isn't held up.
    assert_eq!(c.send(&[go(33, 1, FAR)]).unwrap(), [ACCEPTED]);
    w.run_for(1);
    assert_eq!(w.peer.got.len(), 1);
    assert_eq!(c.sent().unwrap(), [33]);
    let count = c.count();
    w.run_for(5 * SECOND);
    assert!(c.count() > count, "it hears of it");
    assert_eq!(c.sent().unwrap(), [32]);
    assert_eq!(c.say(DEAD, b"x"), UNREACHABLE);
    has_all_send_slots(&mut w, &mut c);
}

/// The same when the link goes away under them.
#[test]
fn a_datagram_that_waits_when_the_link_goes() {
    let (mut w, mut c) = warm();
    assert_eq!(c.send(&[go(32, 1, DEAD)]).unwrap(), [ACCEPTED]);
    w.card.borrow_mut().plug(false);
    w.run();
    assert_eq!(c.sent().unwrap(), [32]);
    assert_eq!(c.say(FAR, b"x"), NO_ROUTE);
    w.card.borrow_mut().plug(true);
    w.run_for(5 * SECOND);
    assert_eq!(c.say(FAR, b"x"), ACCEPTED);
    w.run_for(20);
    c.sent().unwrap();
    has_all_send_slots(&mut w, &mut c);
}

/// A client that waits past the count that it read before a call misses
/// nothing: when a call leaves something behind, the count goes up again.
#[test]
fn what_is_left_behind_is_told_again() {
    let (w, mut c) = warm();
    for n in 0..20 {
        w.datagram(FAR, TEST_CLIENT.port, &[n]);
    }
    w.run();
    let count = c.count();
    assert_eq!(c.receive(&[]).unwrap().len(), 16);
    assert!(c.count() > count);
    let count = c.count();
    assert_eq!(c.receive(&[]).unwrap().len(), 4);
    assert_eq!(c.count(), count, "nothing is left");
    for n in 0..20 {
        c.send(&[go(32 + n, 1, FAR)]).unwrap();
    }
    let count = c.count();
    assert_eq!(c.sent().unwrap().len(), 16);
    assert!(c.count() > count);
    let count = c.count();
    assert_eq!(c.sent().unwrap().len(), 4);
    assert_eq!(c.count(), count);
}

/// A full call takes four calls of the driver's `send`, and no more than
/// four frames are touched for each (`common/card.rs`).
#[test]
fn sixteen_datagrams_take_four_calls() {
    let (mut w, mut c) = warm();
    w.asked();
    let all: Vec<_> = (0..16).map(|n| go(32 + n, 1_452, FAR)).collect();
    assert_eq!(c.send(&all).unwrap(), [ACCEPTED; 16]);
    let asked = w.asked();
    assert_eq!(asked.iter().filter(|m| **m == SEND).count(), 4);
    assert!(asked.iter().filter(|m| **m == SENT).count() <= 2);
    w.run_for(1);
    assert_eq!(w.peer.got.len(), 16);
    assert!(w.peer.got.iter().all(|d| d.remote_port == PORT));
}

/// The table's own port isn't another flow's: a datagram for a port that
/// nobody has open goes to nobody.
#[test]
fn a_datagram_for_nobody() {
    let (w, mut c) = warm();
    w.datagram(FAR, NETWORK_SERVER.port, b"x");
    w.datagram(FAR, 9, b"x");
    w.run();
    assert!(c.take().is_empty());
    assert_eq!(w.inside.borrow().worker.counts().stack.nobody, 2);
}
