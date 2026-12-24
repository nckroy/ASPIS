// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each run's scenes with the node's own stack at the other end, in a time
//! that these tests make up. So a scene that can't be done, or a check that
//! can't be passed, shows here and not in a boot.

use aspis_net::keep::Keep;
use aspis_net::policy::NETWORK_SERVER;
use aspis_net::stack::{
    AddressState, Config, Headers, Inbound, Line, Out, Outbound, Sent, Session, Stack,
};

use super::scenes::{
    self, AGAIN, DRIVERS, FLOODS, LEASE, LEASE_LIES, PEER, ROUTERS, SCENES, SERVERS,
};
use super::*;

const CARD: Mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
/// A step of the time, in milliseconds.
const STEP: u64 = 10;
/// The client's session.
const CLIENTS: Session = 1;

/// What the stack hands out, and the client that has slot 0 for its echoes
/// and slot 1 for a dead neighbor.
#[derive(Default)]
struct Hands {
    frames: Vec<Vec<u8>>,
    data: Vec<u8>,
    /// The datagram that is on its way: to whom, and since when.
    asked: Option<(Ipv6Addr, u64)>,
    parked: [bool; 2],
    back: usize,
    /// How many came back while the one for a dead neighbor waited.
    beside: usize,
    lines: Vec<String>,
    /// What the node's next run would find.
    kept: Option<Keep>,
}

impl Out for Hands {
    fn frame(&mut self, frame: &[u8]) {
        self.frames.push(frame.to_vec());
    }
    fn datagram(&mut self, _: Session, slot: u16, headers: &Headers) {
        self.parked[usize::from(slot)] = false;
        let mut frame = [0; 1514];
        let n = headers.write(&mut frame, &self.data).unwrap();
        self.frames.push(frame[..n].to_vec());
    }
    fn given_up(&mut self, _: Session, slot: u16) {
        self.parked[usize::from(slot)] = false;
    }
    fn deliver(&mut self, _: Session, d: &Inbound<'_>) {
        let peers = [NEIGHBOR, NEAR, BEYOND];
        let fine = peers.contains(&d.remote) && d.remote_port == ECHO && d.data == self.data;
        assert!(fine, "not asked for: {d:?}");
        if self.asked.take_if(|(to, _)| *to == d.remote).is_some() {
            self.back += 1;
            self.beside += usize::from(self.parked[1]);
        }
    }
    fn keep(&mut self, keep: &Keep) {
        self.kept = Some(keep.clone());
    }
    fn log(&mut self, line: Line) {
        self.lines.push(format!("{line:?}"));
    }
}

struct Play {
    link: Link,
    stack: Stack,
    hands: Hands,
    /// The time in milliseconds, which is the stack's clock too.
    now: u64,
    turn: usize,
    /// When the client sent last.
    last: u64,
    random: u8,
}

impl Play {
    fn new() -> Play {
        let stack = Play::run(None, 7);
        let hands = Hands {
            data: vec![0x5a; 240],
            kept: Some(stack.keep().clone()),
            ..Hands::default()
        };
        Play {
            link: Link::new(),
            stack,
            hands,
            now: 0,
            turn: 0,
            last: 0,
            random: 0,
        }
    }

    /// A run of the node's, with its client.
    fn run(kept: Option<Keep>, random: u8) -> Stack {
        let config = Config {
            counts: 1000,
            address: None,
            gateway: None,
        };
        let mut stack = Stack::new(config, kept, &[random; 32]);
        assert!(stack.open(Some(NETWORK_SERVER.role), CLIENTS).is_some());
        stack
    }

    /// The IP server is started again, and has what the last run kept.
    fn starts_again(&mut self, random: u8) {
        self.stack = Play::run(self.hands.kept.clone(), random);
        self.hands.parked = [false; 2];
        self.cable(true);
    }

    fn at(&self) -> Duration {
        Duration::from_millis(self.now)
    }

    fn cable(&mut self, up: bool) {
        let mac = aspis_net::Mac(CARD);
        self.stack.link(up, mac, 1514, self.now, &mut self.hands);
        self.hands.parked = [false; 2];
    }

    /// The client's next datagram, if the last is back or a second old.
    fn asks(&mut self) {
        // A node answers about five a second.
        let old = |(_, at): (_, u64)| self.now - at >= 1000;
        let soon = self.now - self.last < 200;
        if soon || self.hands.parked[0] || !self.hands.asked.is_none_or(old) {
            return;
        }
        let used = |wide: bool| {
            let mut all = self.stack.addresses();
            all.any(|(ip, state)| {
                ip.is_unicast_link_local() != wide
                    && [AddressState::Preferred, AddressState::Deprecated].contains(&state)
            })
        };
        let (wide, near) = (used(true), used(false));
        self.turn += 1;
        let to = match (wide, near) {
            (true, _) => [NEIGHBOR, BEYOND][self.turn % 2],
            (false, true) => NEAR,
            _ => return,
        };
        self.sends(0, to);
        self.hands.asked = Some((to, self.now));
        self.last = self.now;
        if wide && self.turn.is_multiple_of(5) && !self.hands.parked[1] {
            self.sends(1, DEAD);
        }
    }

    fn sends(&mut self, slot: u16, remote: Ipv6Addr) {
        let datagram = Outbound {
            slot,
            length: self.hands.data.len() as u16,
            remote,
            remote_port: ECHO,
            local: Ipv6Addr::UNSPECIFIED,
            ecn: 0,
            unproved: false,
        };
        let sent = self
            .stack
            .send(CLIENTS, &datagram, self.now, &mut self.hands);
        self.hands.parked[usize::from(slot)] = sent == Sent::Parked;
    }

    fn step(&mut self) {
        self.now += STEP;
        let mut to_node = self.link.tick(self.at());
        // A flood is as fast as the node reads.
        for _ in 0..4 {
            if let Some(junk) = self.link.junk() {
                to_node.push(junk);
                self.link.junk_taken();
            }
        }
        for frame in std::mem::take(&mut self.hands.frames) {
            to_node.extend(self.link.hears(&frame, Duration::from_millis(self.now)));
        }
        for frame in to_node {
            self.stack.frame(&frame, self.now, &mut self.hands);
        }
        self.asks();
        loop {
            self.random = self.random.wrapping_add(1);
            let random = [self.random.wrapping_mul(37); 32];
            if !self.stack.tick(self.now, &random, &mut self.hands) {
                break;
            }
        }
        assert_eq!(self.stack.audit(), Ok(()));
    }

    /// Goes on until so many more echoes are back.
    fn echoes(&mut self, n: usize) {
        self.echoes_if(n, true);
    }

    /// The same, and until the last is to an address that isn't link-local.
    fn echoes_if(&mut self, n: usize, any: bool) {
        let (start, had) = (self.now, self.hands.back);
        while self.hands.back < had + n || !any && self.link.node.wide.is_none() {
            self.step();
            assert!(
                self.now - start < 100_000,
                "no echoes: {:#?}",
                self.hands.lines
            );
        }
    }

    fn asks_for(&mut self, name: &str) {
        self.link.play(scenes::named(name).unwrap(), self.at());
    }

    /// Goes on until the scene is done.
    fn done(&mut self, name: &str) {
        let start = self.now;
        while self.link.playing.is_some() {
            self.step();
            assert!(self.now - start < 1_000_000);
        }
        let lines = std::mem::take(&mut self.link.lines);
        let why = || {
            let (counts, lines) = (self.stack.counts(), &self.hands.lines);
            format!("{}\n{counts:?}\n{lines:#?}", self.link.t.said())
        };
        assert_eq!(lines, [format!("link-peer: {name} done")], "{}", why());
    }

    /// The scenes after the first, each once the client has what a script
    /// waits for.
    fn plays(&mut self, names: &[&str]) {
        for name in names {
            self.echoes(10);
            self.asks_for(name);
            self.done(name);
        }
    }

    fn judged(mut self, check: Check) -> Tally {
        self.link.t.card = CARD;
        let t = self.link.t;
        assert_eq!(check(&t), Ok(()), "{}\n{:#?}", t.said(), self.hands.lines);
        t
    }
}

#[test]
fn the_scenes_of_a_hostile_link() {
    let mut p = Play::new();
    p.asks_for(PEER[0]);
    p.done(PEER[0]);
    p.cable(true);
    // The node asks three times, 4 s apart, and waits once more.
    while p.now < 13_000 {
        p.step();
    }
    p.plays(&PEER[1..]);
    // The lie about the MTU ended with the router's next word.
    p.echoes(10);
    assert_eq!(p.stack.max_payload(), 1452);
    assert!(p.hands.beside >= 5, "{} beside a dead one", p.hands.beside);
    let t = p.judged(peer);
    println!("{}", t.said());
    assert!(t.of(NEAR).count() >= 10);

    // Each thing that the check is for.
    let fails = |change: fn(&mut Tally), why: &str| {
        let mut t = t.clone();
        change(&mut t);
        let e = peer(&t).unwrap_err();
        assert!(e.contains(why), "{e}");
    };
    fails(|t| t.replies = 1, "bad echo request");
    fails(|t| t.errors = 1, "error message");
    fails(|t| t.asked = 2, "for a router");
    fails(|t| t.failed = Some("bad: why".into()), "bad: why");
    fails(|t| _ = t.scenes.pop(), "the scenes");
    fails(|t| t.defenses.clear(), "defense");
    fails(|t| t.defenses.push(t.defenses[0]), "defense");
    fails(|t| t.solicited.clear(), "dead");
    fails(
        |t| {
            let last = t.solicited.last().unwrap().0;
            t.solicited.extend([(last, DEAD); 4]);
        },
        "too often",
    );
    fails(
        |t| {
            let mut e = t.echoes[0];
            e.from.0 = t.taken[0];
            t.echoes.push(e);
        },
        "the addresses",
    );
}

#[test]
fn the_scenes_with_more_routers() {
    let mut p = Play::new();
    p.asks_for(ROUTERS[0]);
    p.cable(true);
    p.done(ROUTERS[0]);
    p.plays(&ROUTERS[1..4]);
    // The second claim comes at once.
    p.asks_for(ROUTERS[4]);
    p.done(ROUTERS[4]);
    p.plays(&ROUTERS[5..6]);
    // Once the new network is in use nothing goes out from the old one.
    p.echoes(1);
    let had = p.link.t.echoes.len();
    p.plays(&ROUTERS[6..]);
    let mut after = p.link.t.echoes[had..].iter().filter(|e| e.to.0 == BEYOND);
    assert!(after.all(|e| is_renumbered(e.from.0)));
    let t = p.judged(routers);
    println!("{}", t.said());
    let mut late = t.clone();
    late.scenes[0].met += Duration::from_secs(75);
    assert!(routers(&late).unwrap_err().contains("honest router"));
    let mut late = t.clone();
    late.scenes[2].met += Duration::from_secs(60);
    assert!(routers(&late).unwrap_err().contains("other router"));
}

#[test]
fn the_scenes_with_a_lease() {
    let mut p = Play::new();
    p.asks_for(LEASE[0]);
    p.cable(true);
    p.done(LEASE[0]);
    p.plays(&LEASE[1..]);
    let t = p.judged(lease);
    println!("{}", t.said());
    let mut named = t.clone();
    for h in &mut named.dhcp {
        if let Some(name) = &mut h.asked.client {
            name.extend(CARD);
        }
    }
    assert!(lease(&named).unwrap_err().contains("card's address"));
    let mut two = t.clone();
    two.dhcp[0].asked.client.as_mut().unwrap()[5] ^= 1;
    assert!(lease(&two).unwrap_err().contains("not one"));
    let mut never = t.clone();
    never.did.retain(|d| !matches!(d.2, Did::Extended(_)));
    assert!(lease(&never).unwrap_err().contains("no lease"));
}

#[test]
fn the_scenes_with_a_rogue_server() {
    let mut p = Play::new();
    p.asks_for(LEASE_LIES[0]);
    p.cable(true);
    p.done(LEASE_LIES[0]);
    p.plays(&LEASE_LIES[1..2]);
    for n in [2, 4] {
        p.echoes(10);
        p.cable(false);
        p.asks_for(LEASE_LIES[n]);
        p.done(LEASE_LIES[n]);
        p.cable(true);
        if n == 2 {
            p.asks_for(LEASE_LIES[3]);
            p.done(LEASE_LIES[3]);
        }
    }
    while p.stack.dns_servers().next() != Some(scenes::NAME_SERVER) {
        p.step();
        assert!(p.now < 1_000_000);
    }
    p.plays(&LEASE_LIES[5..]);
    let t = p.judged(lease_lies);
    println!("{}", t.said());
    let mut told = t.clone();
    let named = t.dhcp[0].asked.client.clone();
    let last = told.dhcp.iter_mut().rfind(|h| h.asked.client.is_none());
    last.unwrap().asked.client = named;
    assert!(lease_lies(&told).unwrap_err().contains("who asks"));
}

#[test]
fn the_scenes_with_floods() {
    let mut p = Play::new();
    p.asks_for(FLOODS[0]);
    p.done(FLOODS[0]);
    p.cable(true);
    p.echoes_if(10, false);
    p.plays(&FLOODS[1..]);
    let t = p.judged(floods);
    println!("{}", t.said());
    let mut few = t.clone();
    few.floods[1].1 = 99;
    assert!(floods(&few).is_err());
    // With 400 frames of a flood in a second, and no frame lost, every
    // question has its answer.
    assert_eq!(t.checks.len(), 3);
    for c in &t.checks {
        assert!(
            c.in_vain == 0 && c.answered.iter().all(|n| *n >= 5),
            "{c:?}"
        );
    }
}

#[test]
fn the_scenes_with_restarts_and_a_lease() {
    let mut p = Play::new();
    p.asks_for(AGAIN[0]);
    p.cable(true);
    p.done(AGAIN[0]);
    p.plays(&AGAIN[1..2]);
    p.starts_again(8);
    p.echoes(10);
    // The driver, the bus and a restore each take the link away.
    for _ in 0..3 {
        p.cable(false);
        p.step();
        p.cable(true);
        p.echoes(10);
    }
    p.plays(&AGAIN[2..]);
    let t = p.judged(again);
    println!("{}", t.said());
    let mut few = t.clone();
    let at = few.did.iter().position(|d| matches!(d.2, Did::Granted(_)));
    few.did.remove(at.unwrap());
    assert!(again(&few).unwrap_err().contains("4 leases"));
    // Without what the last run kept it has another name.
    let mut other = t.clone();
    let last = other.dhcp.last_mut().unwrap();
    last.asked.client.as_mut().unwrap()[5] ^= 1;
    assert!(again(&other).unwrap_err().contains("not one"));
}

#[test]
fn the_scenes_with_a_driver_that_ends() {
    let mut p = Play::new();
    p.asks_for(DRIVERS[0]);
    p.done(DRIVERS[0]);
    p.cable(true);
    for n in 0..5 {
        if n == 3 {
            p.plays(&DRIVERS[1..2]);
        }
        p.echoes_if(10, false);
        p.cable(false);
        p.step();
        p.cable(true);
        // Some of them take the server with them.
        if n % 2 == 1 {
            p.starts_again(n);
        }
    }
    p.plays(&DRIVERS[2..]);
    let t = p.judged(drivers);
    println!("{}", t.said());
    let mut two = t.clone();
    let mut e = two.echoes.last().copied().unwrap();
    e.from.0 = DEAD;
    two.echoes.push(e);
    assert!(drivers(&two).unwrap_err().contains("not one"));
}

/// The frames never arrive, or the node says nothing.
#[test]
fn a_scene_that_the_node_never_answers_fails() {
    let mut l = Link::new();
    l.play(scenes::named("bad").unwrap(), Duration::ZERO);
    assert_eq!(
        l.lines,
        ["link-peer: failed: bad: the node's address isn't known"]
    );
    for (name, after) in [("over", 31), ("taken", 61)] {
        let mut l = Link::new();
        l.play(scenes::named(name).unwrap(), Duration::ZERO);
        for s in 0..after {
            l.tick(Duration::from_secs(s));
            assert!(l.lines.is_empty(), "{name} at {s} s: {:?}", l.lines);
        }
        l.tick(Duration::from_secs(after));
        assert!(l.lines[0].starts_with(&format!("link-peer: failed: {name}: ")));
        assert!(l.t.failed.is_some());
    }
}

/// What the node may never do ends the run at once, whatever the scene.
#[test]
fn a_frame_for_the_liar_fails() {
    let from: Ipv6Addr = "2001:db8:c75:1::99".parse().unwrap();
    let liar = link::LIAR_CARD;
    let sent = |card: Mac, to, next, body| {
        let way = ((CARD, card), (from, to));
        frames::packet(way, next, 255, body)
    };
    let datagram = sent(liar, NEIGHBOR, frames::UDP, frames::udp(CLIENT, ECHO, b"x"));
    let looks = frames::solicitation(BEYOND, CARD);
    let looks = sent(frames::ALL_NODES_CARD, BEYOND, frames::ICMPV6, looks);
    for (frame, why) in [(datagram, "the liar"), (looks, "on the link")] {
        let mut l = Link::new();
        l.play(scenes::named("open").unwrap(), Duration::ZERO);
        l.lines.clear();
        for _ in 0..2 {
            l.hears(&frame, Duration::ZERO);
        }
        assert_eq!(l.lines.len(), 1, "{:?}", l.lines);
        assert!(l.lines[0].starts_with("link-peer: failed: the node: "));
        assert!(l.lines[0].ends_with(why));
    }
}

/// After a flood the peer asks again and again, and the first answer ends the
/// scene. The others may come later, each once.
#[test]
fn an_answer_may_come_after_its_scene() {
    let mut l = Link::new();
    let node: Ipv6Addr = "fe80::99".parse().unwrap();
    let answers = |l: &mut Link, number| {
        let mut body = frames::echo_request(link::BARRIER, number, b"barrier");
        body[0] = frames::ECHO_REPLY;
        let way = ((CARD, link::PROBER_CARD), (node, link::PROBER));
        l.hears(
            &frames::packet(way, frames::ICMPV6, 64, body),
            Duration::ZERO,
        );
        l.t.replies
    };
    l.barrier(1);
    l.barrier(2);
    assert_eq!(answers(&mut l, 1), 0);
    assert_eq!(answers(&mut l, 2), 0);
    assert_eq!(answers(&mut l, 2), 1, "twice");
    assert_eq!(answers(&mut l, 3), 2, "never asked");
}

/// Another scene has to wait for the end of the first.
#[test]
fn a_scene_during_another_fails() {
    let mut l = Link::new();
    l.play(scenes::named("over").unwrap(), Duration::ZERO);
    l.play(scenes::named("alone").unwrap(), Duration::ZERO);
    assert_eq!(l.lines, ["link-peer: failed: alone: asked for during over"]);
}

#[test]
fn every_scene_has_its_own_name_and_a_run() {
    let all = [
        PEER, ROUTERS, LEASE, LEASE_LIES, FLOODS, AGAIN, DRIVERS, SERVERS,
    ]
    .concat();
    for (n, scene) in SCENES.iter().enumerate() {
        assert!(SCENES[..n].iter().all(|s| s.name != scene.name));
        assert!(all.contains(&scene.name), "{}", scene.name);
    }
    assert!(all.iter().all(|name| scenes::named(name).is_some()));
    assert!(scenes::named("nonsense").is_none());
}
