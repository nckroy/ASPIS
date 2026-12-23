// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a flow for strangers can't do in the stack, and what it and the
//! network server's flow can't take from each other (C34c; feature
//! `time-flows`).

mod common;

use core::net::Ipv6Addr;

use aspis_net::{
    Keep, Stack,
    stack::{Config, Headers, Inbound, Line, Out, Outbound, Refused, Sent, Session},
    testing::{
        FAR,
        watch::{Seen, to, to_stranger},
    },
};
use common::*;

const NET: &str = "2001:db8:5::";
/// The network server's session, and those of the time's two flows.
const NODE: Session = 7;
const UDP: Session = 8;
const TCP: Session = 9;

/// What the stack did.
#[derive(Default)]
struct Did {
    frames: Vec<Vec<u8>>,
    /// The session and the slot of each datagram that went out.
    went: Vec<(Session, u16, Headers)>,
    given_up: Vec<(Session, u16)>,
}

impl Out for Did {
    fn frame(&mut self, frame: &[u8]) {
        self.frames.push(frame.to_vec());
    }
    fn datagram(&mut self, session: Session, slot: u16, headers: &Headers) {
        self.went.push((session, slot, *headers));
    }
    fn given_up(&mut self, session: Session, slot: u16) {
        self.given_up.push((session, slot));
    }
    fn deliver(&mut self, _: Session, _: &Inbound<'_>) {}
    fn keep(&mut self, _: &Keep) {}
    fn log(&mut self, _: Line) {}
}

/// A stack with the three flows of a production build.
struct Node {
    stack: Stack,
    now: u64,
    did: Did,
    slot: u16,
}

impl Node {
    /// 3 s after its link came up, and with a router that has answered if
    /// `router` says so.
    fn new(config: Config, router: bool) -> Self {
        let mut w = settled(config);
        if router {
            let now = w.now;
            w.frame(&announce(1, 1800, &prefix(NET)), now);
            live(&mut w, now + 5 * SECOND, &[1], |_, _| None);
        }
        let mut stack = w.stack.clone();
        for (role, session) in [(4, UDP), (5, TCP)] {
            let random = [session as u8; 32];
            assert!(stack.open_random(Some(role), session, &random).is_some());
        }
        assert!(stack.flow(NODE).is_some());
        Self {
            stack,
            now: w.now,
            did: Did::default(),
            slot: 0,
        }
    }

    /// Sends, and gives the slot too.
    fn send(&mut self, session: Session, d: Outbound) -> (u16, Sent) {
        self.slot += 1;
        let slot = self.slot;
        let d = Outbound {
            slot,
            length: 20,
            // As the server sets it for these flows.
            unproved: d.unproved || session != NODE,
            remote_port: if session == TCP { 4460 } else { 51515 },
            ..d
        };
        let sent = self.stack.send(session, &d, self.now, &mut self.did);
        self.stack.audit().unwrap();
        (slot, sent)
    }

    fn frame(&mut self, frame: &[u8]) {
        self.stack.frame(frame, self.now, &mut self.did);
    }

    /// Lets the time pass, and gives whom it asked for since the last call.
    /// The routers' and `alive`'s answers come at once.
    fn run(&mut self, until: u64, alive: &[Ipv6Addr]) -> Vec<(u64, Ipv6Addr)> {
        let mut all = Vec::new();
        for _ in 0..5_000 {
            let frames = std::mem::take(&mut self.did.frames);
            for target in asked(&frames) {
                all.push((self.now, target));
                if alive.contains(&target) || target == near(1) {
                    let own = self.stack.addresses().next().unwrap().0;
                    let flags = if target == near(1) { 0xe0 } else { 0x60 };
                    self.frame(&advert(target, mac(9), own, flags));
                }
            }
            if !self.did.frames.is_empty() {
                continue;
            }
            match self.stack.next() {
                Some(at) if at <= until => {
                    self.now = self.now.max(at);
                    let random = [self.now as u8; 32];
                    self.stack.tick(self.now, &random, &mut self.did);
                }
                _ => {
                    self.now = until;
                    return all;
                }
            }
        }
        panic!("no end before {until}");
    }

    fn went(&self, session: Session, slot: u16) -> bool {
        self.did.went.iter().any(|w| (w.0, w.1) == (session, slot))
    }
}

/// An address in the link's prefix.
fn on(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 1, n)
}

const NOT_ALLOWED: Sent = Sent::Refused(Refused::NotAllowed);

/// The stack but for the number that goes up with each `send`.
fn all_of(stack: &Stack) -> String {
    let text = format!("{stack:?}");
    let (before, after) = text.split_once(", order: ").expect("its field");
    let after = after.split_once(',').unwrap().1;
    format!("{before}{after}")
}

/// Whatever address on the link it is told of, nothing is asked, nothing goes
/// out, and the table of neighbors stays as it was.
#[test]
fn a_flood_of_addresses_on_the_link() {
    let mut n = Node::new(config(), true);
    let before = all_of(&n.stack);
    let own: Vec<_> = n.stack.addresses().map(|a| a.0).collect();
    assert_eq!(own.len(), 2);
    let linked = (1..=120).map(|i| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 9, i));
    let flood: Vec<_> = (1..=200).map(on).chain(linked).chain(own).collect();
    for (i, ip) in flood.iter().enumerate() {
        let session = if i % 2 == 0 { UDP } else { TCP };
        assert_eq!(n.send(session, to(*ip)).1, NOT_ALLOWED, "{ip}");
    }
    assert_eq!(all_of(&n.stack), before);
    // The network server's datagram to a new peer isn't kept waiting.
    let peer = on(0x999);
    let (slot, sent) = n.send(NODE, to(peer));
    assert_eq!(sent, Sent::Parked);
    let start = n.now;
    let asked = n.run(start + SECOND, &[peer]);
    assert_eq!(asked, [(start, peer)]);
    assert!(n.went(NODE, slot));
    assert_eq!(n.stack.counts().neighbors_replaced, 0);
}

/// What is behind the router goes to it.
#[test]
fn a_server_behind_the_router() {
    let mut n = Node::new(config(), true);
    for session in [UDP, TCP] {
        let (slot, sent) = n.send(session, to(FAR));
        assert_eq!(sent, Sent::Out);
        let (from, its, headers) = n.did.went.pop().unwrap();
        assert_eq!((from, its), (session, slot));
        assert_eq!(headers.path.to, mac(1));
        assert_eq!(Some(headers.local_port), n.stack.flow_port(session));
        let network = |ip: Ipv6Addr| ip.segments()[..4].to_vec();
        assert_eq!(network(headers.path.source), network(ip(NET)));
    }
}

/// The name servers are all that it reaches on the link, wherever they are
/// from, and with a time server's lies beside them it takes no more places.
#[test]
fn the_name_servers_are_the_exception() {
    let mut n = Node::new(config(), true);
    let servers = [on(0x53), near(0x53), on(0x54)];
    n.stack.name_servers(servers.map(Some));
    for ip in servers {
        for _ in 0..3 {
            assert_eq!(n.send(UDP, to(ip)).1, Sent::Parked, "{ip}");
        }
        assert_eq!(n.send(UDP, to(on(0x55))).1, NOT_ALLOWED);
    }
    let start = n.now;
    let asked = n.run(start + 3 * SECOND, &[]);
    let whom: std::collections::BTreeSet<_> = asked.iter().map(|a| a.1).collect();
    assert_eq!(whom, servers.into());
    assert_eq!(n.did.given_up.len(), 9, "nobody answers");
    // It is no name server any more.
    n.stack.name_servers([None; 3]);
    for ip in servers {
        assert_eq!(n.send(UDP, to(ip)).1, NOT_ALLOWED, "{ip}");
    }
    // Our own address isn't reached, also if somebody calls it a name server.
    let own = n.stack.addresses().last().unwrap().0;
    n.stack.name_servers([Some(own), None, None]);
    assert_eq!(n.send(UDP, to(own)).1, Sent::Refused(Refused::NoRoute));
}

/// Dead name servers take no more than strangers' places, and a call of the
/// network server's is asked for first.
#[test]
fn dead_name_servers_delay_no_peer() {
    let mut n = Node::new(config(), true);
    let servers = [on(0x53), on(0x54), on(0x55)];
    n.stack.name_servers(servers.map(Some));
    for i in 0..60 {
        n.send(UDP, to(servers[i % 3]));
    }
    // 8 of 16 wait, and at most 4 for one.
    assert_eq!(n.did.given_up.len(), 60 - 8);
    let peers: Vec<_> = (0x900..0x907).map(on).collect();
    let slots: Vec<_> = peers
        .iter()
        .map(|p| n.send(NODE, to(*p)))
        .inspect(|(_, sent)| assert_eq!(*sent, Sent::Parked))
        .collect();
    let start = n.now;
    let asked = n.run(start + SECOND, &peers);
    let first: Vec<_> = asked.iter().take(7).map(|a| a.1).collect();
    assert_eq!(first, peers, "peers come first");
    assert!(asked[..7].iter().all(|a| a.0 == start));
    for (slot, _) in slots {
        assert!(n.went(NODE, slot));
    }
}

/// The other way round: strangers who call the network server push a name
/// server out, and no more. What goes to a time server goes on.
#[test]
fn strangers_of_the_network_server() {
    let mut n = Node::new(config(), true);
    let name = on(0x53);
    n.stack.name_servers([Some(name), None, None]);
    let (question, sent) = n.send(UDP, to(name));
    assert_eq!(sent, Sent::Parked);
    let start = n.now;
    for i in 1..=100 {
        n.now = start + u64::from(i) * 20;
        n.send(NODE, to_stranger(on(0x4000 + i)));
        for session in [UDP, TCP] {
            assert_eq!(n.send(session, to(FAR)).1, Sent::Out, "after {i}");
        }
        n.run(n.now, &[]);
    }
    assert!(
        n.did.given_up.contains(&(UDP, question)),
        "it cost that one"
    );
    // It comes again, as `network-time` does after a while.
    n.now += 10 * SECOND;
    n.run(n.now, &[]);
    let (question, sent) = n.send(UDP, to(name));
    assert_eq!(sent, Sent::Parked);
    let start = n.now;
    n.run(start + SECOND, &[name]);
    assert!(n.went(UDP, question));
}

/// Somebody announces the prefix of the address that a segment waits to go to.
/// It then doesn't go to that neighbor.
#[test]
fn a_prefix_that_comes_while_it_waits() {
    // The gateway's card isn't known, so the segment waits for it.
    let own = fixed("2001:db8:5::7", 64, Some("2001:db8:5::1"));
    for announced in [false, true] {
        let mut n = Node::new(own, false);
        let (slot, sent) = n.send(TCP, to(FAR));
        let (peers, _) = n.send(NODE, to(FAR));
        assert_eq!(sent, Sent::Parked);
        if announced {
            let options = prefix("2001:db8:ffff::");
            n.frame(&announce(2, 1800, &options));
        }
        let gateway = ip("2001:db8:5::1");
        n.run(n.now + SECOND, &[gateway, near(2), FAR]);
        assert_eq!(n.went(TCP, slot), !announced);
        assert_eq!(n.did.given_up.contains(&(TCP, slot)), announced);
        // The network server's goes to the neighbor.
        assert!(n.went(NODE, peers));
    }
}

/// The port is the flow's own at the time, and what waited for the session
/// before is forgotten.
#[test]
fn a_flow_that_opens_again() {
    let mut n = Node::new(config(), true);
    let name = on(0x53);
    n.stack.name_servers([Some(name), None, None]);
    n.send(UDP, to(name));
    let before = n.stack.flow_port(UDP).unwrap();
    let opened = n.stack.open_random(Some(4), 80, &[1; 32]).unwrap();
    assert_eq!(opened.before, Some(UDP));
    assert_eq!(n.send(UDP, to(name)).1, Sent::Refused(Refused::NotOpen));
    let (slot, _) = n.send(80, to(name));
    n.run(n.now + SECOND, &[name]);
    assert_eq!(n.did.went.len(), 1, "one was forgotten");
    let (session, went, headers) = n.did.went[0];
    assert_eq!((session, went, headers.local_port), (80, slot, opened.port));
    assert_ne!(headers.local_port, before);
}

/// A segment for nobody is counted, and nobody answers it.
#[test]
fn a_segment_for_nobody() {
    let mut n = Node::new(config(), true);
    let own = n.stack.addresses().last().unwrap().0;
    let port = n.stack.flow_port(TCP).unwrap();
    let mut segment = vec![0; 20];
    segment[..2].copy_from_slice(&4460u16.to_be_bytes());
    segment[2..4].copy_from_slice(&(port ^ 1).to_be_bytes());
    segment[13] = 2;
    let sum = aspis_net::testing::checksum(FAR, own, 6, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let frame = aspis_net::testing::Frame::new(own, 60, 6, segment)
        .from(FAR)
        .with(|f| f.sum = false);
    let (nobody, dropped) = (n.stack.counts().nobody, n.stack.counts().dropped.clone());
    n.frame(&frame.octets());
    assert_eq!(n.stack.counts().nobody, nobody + 1);
    assert_eq!(n.stack.counts().dropped, dropped);
    n.run(n.now + 2 * SECOND, &[]);
    let kinds: Vec<_> = n.did.frames.iter().map(|f| Seen::new(f).kind).collect();
    assert!(kinds.is_empty() && n.did.went.is_empty(), "{kinds:?}");
}
