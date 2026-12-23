// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two flows of `network-time` at the server (C34c; feature
//! `time-flows`): a client that lies in its TCP header, segments that aren't
//! quite its own, random ports, and what these flows and the network server's
//! can't take from each other.

mod common;

use core::net::Ipv6Addr;
use std::collections::BTreeSet;

use aspis_net::testing::{Frame, checksum};
use common::{
    ACCEPTED, Client, DEAD, FAR, Go, NEAR, NET, NOT_ALLOWED, PORT, SECOND, TOO_LONG, UNREACHABLE,
    World, go,
};

const UDP: u32 = 4;
const TCP: u32 = 5;
const KE: u16 = 4460;

/// An address on the link.
fn on(n: u16) -> Ipv6Addr {
    let mut segments = NET.segments();
    segments[7] = n;
    segments.into()
}

/// A world whose router's card is known, and the client of a role.
fn warm(role: u32) -> (World, Client) {
    let mut w = World::up();
    let mut c = w.network_server();
    c.open().unwrap();
    assert_eq!(c.say(FAR, b"warm"), ACCEPTED);
    w.run_for(20);
    w.peer.got.clear();
    let mut c = w.client(Some(role));
    c.open().unwrap();
    (w, c)
}

fn port(c: &Client) -> u16 {
    c.open.as_ref().expect("it is open").port
}

/// A segment as a client writes it, with lies for its ports and checksum.
fn lies(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC9, 0x3B, 0, 22, 1, 2, 3, 4, 5, 6, 7, 8];
    out.extend([0x50, 0x18, 0x40, 0, 0xBA, 0xD0, 0, 0]);
    out.extend(data);
    out
}

fn segment(slot: u16, length: usize, to: Ipv6Addr) -> Go {
    let to = go(slot, length as u16, to);
    Go { port: KE, ..to }
}

/// The TCP segments on the cable: from, to, and the segment.
fn segments(w: &mut World) -> Vec<(Ipv6Addr, Ipv6Addr, Vec<u8>)> {
    let wire: Vec<_> = w.card.borrow_mut().wire.drain(..).collect();
    let ip = |f: &[u8], at: usize| <[u8; 16]>::try_from(&f[at..at + 16]).unwrap().into();
    let tcp = wire.iter().filter(|f| f[20] == 6);
    tcp.map(|f| (ip(f, 22), ip(f, 38), f[54..].to_vec()))
        .collect()
}

/// A segment comes from `from` and its port to our address and port.
fn arrives(w: &World, from: (Ipv6Addr, u16), to: (Ipv6Addr, u16), data: &[u8]) -> Vec<u8> {
    let mut packet = lies(data);
    packet[..2].copy_from_slice(&from.1.to_be_bytes());
    packet[2..4].copy_from_slice(&to.1.to_be_bytes());
    packet[16..18].fill(0);
    let sum = checksum(from.0, to.0, 6, &packet);
    packet[16..18].copy_from_slice(&sum.to_be_bytes());
    raw(w, from.0, to.0, &packet);
    packet
}

fn raw(w: &World, from: Ipv6Addr, to: Ipv6Addr, packet: &[u8]) {
    let mac = w.card.borrow().mac;
    let frame = Frame::new(to, 60, 6, packet.to_vec()).from(from);
    assert!(w.arrive(&frame.with(|f| {
        f.to.0 = mac;
        f.sum = false;
    })));
}

// ---- What goes -----------------------------------------------------------

/// Its header says that it is the network server, that it talks to port 22,
/// and has a wrong checksum. None of that goes out.
#[test]
fn a_client_that_lies_in_its_header() {
    let (mut w, mut c) = warm(TCP);
    let own = w.address();
    segments(&mut w);
    for (n, data) in [&b""[..], b"x", b"a client hello", &[7; 1212]]
        .into_iter()
        .enumerate()
    {
        let slot = 32 + n as u16;
        let theirs = lies(data);
        c.write(slot, &theirs);
        assert_eq!(c.send(&[segment(slot, theirs.len(), FAR)]), Ok(vec![1]));
        w.run();
        let all = segments(&mut w);
        let [(source, destination, sent)] = &all[..] else {
            panic!("one segment: {all:?}")
        };
        assert_eq!((*source, *destination), (own, FAR));
        assert_eq!(sent[..2], port(&c).to_be_bytes());
        assert_eq!(sent[2..4], KE.to_be_bytes());
        assert_eq!(checksum(*source, *destination, 6, sent), 0);
        assert_eq!(sent[4..16], theirs[4..16]);
        assert_eq!(sent[18..], theirs[18..]);
    }
}

/// 19 octets are no segment. The call is refused, and so is all else in it.
#[test]
fn a_segment_without_a_header() {
    let (mut w, mut c) = warm(TCP);
    segments(&mut w);
    for length in [0, 1, 19] {
        let good = segment(32, 20, FAR);
        let calls = [
            vec![segment(33, length, FAR)],
            vec![good, segment(33, length, FAR)],
        ];
        for call in calls {
            assert_eq!(c.send(&call), Err("bad_length"), "{length} octets");
        }
    }
    w.run();
    assert_eq!(segments(&mut w), []);
    assert_eq!(c.sent().unwrap(), [] as [u16; 0], "every slot is its own");
    assert_eq!(c.send(&[segment(33, 20, FAR)]), Ok(vec![ACCEPTED]));
    // A slot that isn't its own is looked at first.
    assert_eq!(c.send(&[segment(31, 19, FAR)]), Err("bad_slot"));
    // UDP has no such limit.
    let (_w, mut c) = warm(UDP);
    assert_eq!(c.send(&[go(32, 0, FAR)]), Ok(vec![ACCEPTED]));
}

#[test]
fn a_segment_to_another_port() {
    let (mut w, mut c) = warm(TCP);
    segments(&mut w);
    let most = usize::from(c.state().max_payload);
    let mut results = Vec::new();
    for port in [22, KE - 1, KE + 1, 443, 0, KE] {
        let to = Go {
            port,
            ..segment(32, 20, FAR)
        };
        results.push(c.send(&[to]).unwrap()[0]);
    }
    let refused = NOT_ALLOWED;
    assert_eq!(
        results,
        [refused, refused, refused, refused, refused, ACCEPTED]
    );
    w.run();
    assert_eq!(segments(&mut w).len(), 1);
    let long = [segment(33, most, FAR), segment(34, most + 1, FAR)];
    assert_eq!(c.send(&long), Ok(vec![ACCEPTED, TOO_LONG]));
}

// ---- What comes ----------------------------------------------------------

/// The right one comes whole. With an address or a port wrong by one, or a
/// wrong checksum, nothing comes, and nobody ever answers.
#[test]
fn segments_that_are_not_quite_its_own() {
    let (mut w, mut c) = warm(TCP);
    let mut node = w.network_server();
    node.open().unwrap();
    let mut udp = w.client(Some(UDP));
    udp.open().unwrap();
    segments(&mut w);
    let (own, ours) = (w.address(), port(&c));
    let next = |ip: Ipv6Addr, by: u128| Ipv6Addr::from_bits(ip.to_bits().wrapping_add(by));
    let down = u128::MAX;

    for (what, from, to) in [
        ("their port + 1", (FAR, KE + 1), (own, ours)),
        ("their port - 1", (FAR, KE - 1), (own, ours)),
        ("our port + 1", (FAR, KE), (own, ours ^ 1)),
        ("the network server's port", (FAR, KE), (own, 51515)),
        ("the other flow's port", (FAR, KE), (own, port(&udp))),
        ("our address + 1", (FAR, KE), (next(own, 1), ours)),
        ("our address - 1", (FAR, KE), (next(own, down), ours)),
        ("ports the wrong way round", (FAR, ours), (own, KE)),
    ] {
        arrives(&w, from, to, b"no");
        w.run();
        assert_eq!(c.take(), [], "{what}");
    }
    // A checksum that is right for the address next to theirs, or to ours.
    let right = arrives(&w, (FAR, KE), (own, ours), b"yes");
    for by in [1, down] {
        raw(&w, next(FAR, by), own, &right);
    }
    raw(&w, FAR, own, &right[..19]);
    let mut wrong = right.clone();
    wrong[20] ^= 1;
    raw(&w, FAR, own, &wrong);
    // A datagram for that port isn't TCP's.
    w.datagram(FAR, ours, b"UDP");
    w.run();
    let came = c.take();
    let [got] = &came[..] else {
        panic!("the right one alone: {came:?}")
    };
    assert_eq!((got.from, got.port, got.to), (FAR, KE, own));
    assert_eq!(got.data, right, "with its header");

    // The address there isn't the server's to compare: it knows of no
    // connection.
    let other = arrives(&w, (next(FAR, 1), KE), (own, ours), b"somebody");
    w.run();
    let came = c.take();
    assert_eq!((came[0].from, &came[0].data), (next(FAR, 1), &other));

    assert_eq!((node.take(), udp.take()), (vec![], vec![]));
    w.run_for(3 * SECOND);
    assert_eq!(segments(&mut w), [], "it answers nobody");
    let counts = w.inside.borrow().worker.counts().stack;
    // The first five with a port, the last, and the datagram.
    assert_eq!(counts.nobody, 7);
}

/// The name server's and the time server's answers, and their ports.
#[test]
fn datagrams_of_the_time() {
    let (mut w, mut c) = warm(UDP);
    let ours = port(&c);
    for to in [53, 123, 4123] {
        c.write(32, b"question");
        let to = Go {
            port: to,
            ..go(32, 8, FAR)
        };
        assert_eq!(c.send(&[to]), Ok(vec![ACCEPTED]));
        w.run_for(5);
        assert_eq!(c.sent().unwrap(), [32]);
        let got = w.peer.got.pop().unwrap();
        assert_eq!((got.source_port, got.remote_port), (ours, to.port));
    }
    assert!(w.datagram(FAR, ours, b"answer"));
    w.run();
    let came = c.take();
    assert_eq!((came[0].from, came[0].port), (FAR, PORT));
    assert_eq!(came[0].data, b"answer");
}

// ---- Ports ---------------------------------------------------------------

#[test]
fn ports_are_random_and_distinct() {
    let mut w = World::up();
    let mut node = w.network_server();
    assert_eq!(node.open(), Ok(51515));
    let (mut a, mut b) = (w.client(Some(UDP)), w.client(Some(TCP)));
    let mut all = BTreeSet::new();
    let mut last = [0; 2];
    for _ in 0..40 {
        let ports = [a.open().unwrap(), b.open().unwrap()];
        for port in ports {
            assert!((49152..=65535).contains(&port), "{port}");
            assert!(![51515, 51516, 51517].contains(&port));
            assert!(!last.contains(&port));
            all.insert(port);
        }
        assert_ne!(ports[0], ports[1]);
        last = ports;
    }
    assert!(all.len() > 70, "{} of 80", all.len());
    // What comes for the port from before is nobody's.
    let before = last[0];
    let now = a.open().unwrap();
    w.datagram(FAR, before, b"late");
    w.datagram(FAR, now, b"in time");
    w.run();
    let came = a.take();
    assert_eq!((came.len(), &came[0].data[..]), (1, &b"in time"[..]));
    // Another run of the server draws others.
    let mut other = World::with(common::PLAIN, None, 2);
    let mut c = other.client(Some(UDP));
    assert_ne!(c.open(), Ok(*all.iter().next().unwrap()));
}

/// Only a flow with a random port takes octets from the server's chain. So
/// the runs that a seed gives are the same as before for everybody else.
#[test]
fn a_fixed_port_draws_nothing() {
    let first = |opens: usize| {
        let mut w = World::up();
        let mut node = w.network_server();
        for _ in 0..opens {
            node.open().unwrap();
        }
        let now = w.now();
        (w.client(Some(TCP)).open().unwrap(), now)
    };
    let (port, now) = first(0);
    for opens in [1, 5] {
        assert_eq!(first(opens), (port, now));
    }
}

/// Nobody but the time's program has these flows: not the network server, a
/// test's client, a session with no role, or one with a role that has none.
#[test]
fn nobody_else_has_the_flows() {
    for role in [Some(1), Some(2), Some(3), None, Some(0), Some(6), Some(9)] {
        let mut w = World::up();
        let mut c = w.client(role);
        match role {
            Some(n @ 1..=3) => {
                let fixed = [51515, 51516, 51517][n as usize - 1];
                assert_eq!(c.open(), Ok(fixed), "{role:?}");
                // It sends datagrams, whatever it says that they are.
                w.run_for(20);
                c.write(32, &lies(b"x"));
                let _ = c.send(&[segment(32, 21, FAR)]);
                w.run_for(20);
                assert_eq!(segments(&mut w), [], "{role:?}");
            }
            _ => {
                assert_eq!(c.open(), Err("not_allowed"), "{role:?}");
                assert_eq!(c.send(&[segment(32, 20, FAR)]), Err("not_open"));
            }
        }
    }
}

// ---- A restore -----------------------------------------------------------

/// Without new octets after a restore a random port would be one that a copy
/// of the machine has. So there is none for a while, and the fixed ports of
/// the others open as ever.
#[test]
fn no_random_port_without_random_octets() {
    let mut w = World::up();
    let mut clients = [UDP, TCP].map(|role| w.client(Some(role)));
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.quiet = true;
        entropy.restore();
    }
    for _ in 0..3 {
        for c in &mut clients {
            assert_eq!(c.open(), Err("overloaded"));
            assert_eq!(c.sent(), Err("not_open"));
        }
        w.run_for(SECOND);
    }
    assert_eq!(w.network_server().open(), Ok(51515));
    w.entropy.borrow_mut().quiet = false;
    w.run_for(2 * SECOND);
    let ports = clients.each_mut().map(|c| c.open().unwrap());
    // None that the first draw would have given.
    let mut twin = World::up();
    let olds = [UDP, TCP].map(|role| twin.client(Some(role)).open().unwrap());
    assert!(ports.iter().all(|port| !olds.contains(port)));
}

/// The first draw's octets go to no port either when an `open` is the first
/// to see the restore.
#[test]
fn an_open_is_the_first_to_see_a_restore() {
    let open = |restored: bool| {
        let mut w = World::up();
        let mut c = w.client(Some(TCP));
        if restored {
            w.entropy.borrow_mut().restore();
        }
        c.open().unwrap()
    };
    assert_ne!(open(true), open(false));
}

/// A copy of the machine has another stack. The operator's name servers are
/// in it, and the flows of the original's clients aren't.
#[test]
fn a_copy_has_the_operators_name_servers() {
    let mut w = World::up();
    let servers = [on(0x53), on(0x54)];
    let set = [Some(servers[0]), Some(servers[1]), None];
    w.inside.borrow_mut().worker.name_servers(set);
    let mut clients = [UDP, TCP].map(|role| w.client(Some(role)));
    let before = clients.each_mut().map(|c| c.open().unwrap());
    let own = |c: &mut Client| c.state().dns[..2].to_vec();
    assert_eq!(own(&mut clients[0]), servers);
    {
        let mut entropy = w.entropy.borrow_mut();
        entropy.copied = true;
        entropy.restore();
    }
    w.run_for(5 * SECOND);
    assert_eq!(own(&mut clients[0]), servers);
    for (c, before) in clients.iter_mut().zip(before) {
        assert!(!c.has_memory());
        assert_ne!(c.open().unwrap(), before);
    }
    // A name server on the link may still be asked.
    let mut c = w.client(Some(UDP));
    c.open().unwrap();
    assert_eq!(c.say(servers[0], b"where?"), ACCEPTED);
}

// ---- Shares --------------------------------------------------------------

/// The client says that each address is one that it knows. The server doesn't
/// believe it: at most 8 datagrams wait, at most 4 for one.
#[test]
fn the_strangers_limits() {
    let (mut w, mut c) = warm(UDP);
    let dead = [on(0xdead), on(0xd1), on(0xd2)];
    w.peer.dead.extend(dead);
    assert_eq!(DEAD, dead[0]);
    let mut inside = w.inside.borrow_mut();
    inside.worker.name_servers(dead.map(Some));
    drop(inside);
    assert_eq!(c.state().dns, dead);
    for (n, ip) in dead.into_iter().enumerate() {
        for i in 0..5 {
            let slot = 32 + (5 * n + i) as u16;
            let sent = c.send(&[go(slot, 1, ip)]).unwrap()[0];
            assert!([ACCEPTED, UNREACHABLE].contains(&sent), "{sent}");
        }
    }
    let free = c.sent().unwrap().len();
    assert_eq!(15 - free, 8, "so many wait");
    // The network server has all of its own places.
    let mut node = w.network_server();
    node.open().unwrap();
    let peers = [NEAR, on(0x91), on(0x92), on(0x93)];
    let all = (0..8).map(|n| go(32 + n, 1, peers[n as usize % 4]));
    assert_eq!(node.send(&all.collect::<Vec<_>>()), Ok(vec![ACCEPTED; 8]));
    w.run_for(SECOND);
    assert_eq!(w.peer.got.len(), 8, "within a second");
    assert!(w.peer.got.iter().all(|d| d.source_port == 51515));
}

/// Somebody gives the time's program 300 addresses on the link. None is even
/// looked for, and the network server reaches a new peer within a second.
#[test]
fn a_flood_of_addresses_on_the_link() {
    for role in [UDP, TCP] {
        let (mut w, mut c) = warm(role);
        let mut node = w.network_server();
        node.open().unwrap();
        w.run();
        w.answer();
        let before = w.peer.solicitations;
        for n in 0..300 {
            let to = match n % 3 {
                0 => on(0x1000 + n),
                1 => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x1000 + n),
                _ => w.address(),
            };
            let sent = c.send(&[segment(32, 20, to)]);
            assert_eq!(sent, Ok(vec![NOT_ALLOWED]), "{to}");
        }
        w.run();
        w.answer();
        assert_eq!(w.peer.solicitations, before, "none was looked for");
        assert_eq!(node.say(NEAR, b"hello"), ACCEPTED);
        w.run_for(SECOND);
        let got: Vec<_> = w.peer.got.iter().map(|d| (d.remote, &d.data[..])).collect();
        assert_eq!(got, [(NEAR, &b"hello"[..])]);
        let counts = w.inside.borrow().worker.counts().stack;
        assert_eq!(counts.neighbors_replaced, 0);
    }
}

/// The other way round: strangers from all over the link call the network
/// server, which answers them. That can cost the time a name server for a
/// while. What goes to a time server isn't kept waiting.
#[test]
fn a_flood_at_the_network_server() {
    let (mut w, mut tcp) = warm(TCP);
    let name = on(0x53);
    let mut inside = w.inside.borrow_mut();
    inside.worker.name_servers([Some(name), None, None]);
    drop(inside);
    let mut udp = w.client(Some(UDP));
    udp.open().unwrap();
    let mut node = w.network_server();
    node.open().unwrap();
    // These don't answer.
    w.peer.dead.extend((0x2000..0x2200).map(on));
    for n in 0..400u16 {
        let slot = 32 + n % 32;
        let stranger = Go {
            unproved: true,
            ..go(slot, 1, on(0x2000 + n))
        };
        // It may have none of its slots free.
        let _ = node.send(&[stranger]);
        node.sent().unwrap();
        if n % 40 == 0 {
            assert_eq!(tcp.send(&[segment(32, 20, FAR)]), Ok(vec![ACCEPTED]));
            w.run();
            assert_eq!(segments(&mut w).len(), 1, "after {n}");
            assert_eq!(tcp.sent().unwrap(), [32]);
        }
        w.run_for(10);
    }
    // Once it is over, the name server is asked again.
    w.run_for(10 * SECOND);
    w.peer.got.clear();
    udp.sent().unwrap();
    assert_eq!(udp.say(name, b"where?"), ACCEPTED);
    w.run_for(SECOND);
    let got: Vec<_> = w.peer.got.iter().map(|d| (d.remote, &d.data[..])).collect();
    assert_eq!(got, [(name, &b"where?"[..])]);
}
