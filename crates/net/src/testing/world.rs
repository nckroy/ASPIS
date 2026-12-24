// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A link with two nodes, two routers, two other hosts and an attacker,
//! driven by a seed.
//!
//! Both nodes run the real [`Stack`](crate::Stack), each [`Watched`]. The
//! others build their frames with [`super::Frame`]. The link loses frames,
//! delays them, repeats them, reorders them and gives them back to their
//! sender. In half of the seeds it has a switch that filters multicast: it
//! gives a node only the groups that this node reported lately, so that a
//! node that doesn't report can't be found. Time is a number that jumps to the next event,
//! so nothing here waits, and **a run has at most [`STEPS`] steps**: one that
//! needs more panics.

mod servers;

extern crate alloc;

use servers::{Dhcp, SERVERS, Says, is_question};

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::net::Ipv6Addr;

use super::{
    Frame, NODES, announcement, group_mac, group_of, icmp, link_option, neighbor, prefix_option,
    query, query_frame, repair, udp,
    watch::{Rng, Seen, Watched, to, to_stranger},
};
use crate::{
    Mac, Prefix,
    stack::{AddressState, Config, Line, Sent},
};

/// Most steps of a run. A step handles one event: a frame that arrives, a
/// node's timers, or something that a router, a client or the attacker does.
pub const STEPS: u32 = 10_000;

/// A node that isn't on the link. Whatever is sent there comes back.
pub const FAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);
/// The fixed address that both nodes may be given.
const FIXED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xf, 0, 0, 0, 0, 7);

const ATTACKER: Mac = Mac([2, 0, 0, 0, 0, 0x66]);
const QUERIER: Mac = Mac([2, 0, 0, 0, 0, 0x77]);

/// How often the switch asks for groups, how soon it wants the answer, and
/// for how long it knows a group, in seconds: twice the one and twice the
/// other (RFC 9777, section 9.4). The usual values are 125, 10 and 270 s.
const QUERY_EVERY: u64 = 10;
const QUERY_ANSWER: u64 = 2;
const GROUP_FOR: u64 = 24;

/// The marks of the addresses that the attacker invents, in their sixth
/// part.
const FORGED: u16 = 0xbad;
/// Peers that prove their address, and then say no more.
const CALLER: u16 = 0xca11;
/// Routers that say that they route no longer when they are asked.
const PASSING: u16 = 0x9a55;

/// What a run is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// No attacker, and a link that loses nothing.
    Calm,
    /// No attacker, and a bad link that heals.
    Healing,
    /// An attacker, and a link that loses nothing.
    Attack,
    /// An attacker and a bad link.
    AttackAndLoss,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::Calm, Self::Healing, Self::Attack, Self::AttackAndLoss];
}

/// What an attacker does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Trick {
    /// Datagrams from invented addresses on the link, which the nodes'
    /// clients answer.
    Strangers,
    /// The same, but it answers for them, and proves to the clients that it
    /// is there.
    Callers,
    /// Solicitations with invented sources.
    Solicitations,
    /// Advertisements that nobody asked for, for the routers and the nodes.
    Advertisements,
    /// Announcements from routers that don't exist.
    Routers,
    /// The same, and it answers for them.
    AnsweringRouters,
    /// A flood of announcements, each from another router, which says that it
    /// is none when it is asked.
    PassingRouters,
    /// Announcements that seem to come from an honest router.
    HonestRouter,
    /// Claims on the nodes' addresses.
    Objections,
    /// Frames from the link again.
    Replays,
    /// Frames from the link with some octets changed.
    Changes,
    /// Echo requests and multicast queries.
    Echoes,
    /// A DHCPv6 server that grants addresses of no use, for no time or for
    /// ever.
    RogueServer,
    /// Messages of a server that nobody asked for.
    ServerFlood,
    /// Answers in the honest server's name.
    ForgedAnswers,
    /// A server that offers an address, and then says no more.
    SilentServer,
    /// The same, with another name each time, and it says no.
    ChangingServers,
    /// Claims on leased addresses.
    LeaseObjections,
}

/// A router that does what a router should.
struct Router {
    mac: Mac,
    ip: Ipv6Addr,
    prefix: Ipv6Addr,
    alive: bool,
    /// When it announces itself next, and when it did last.
    next: u64,
    last: Option<u64>,
}

/// A node with no stack, which answers when somebody looks for it.
struct Host {
    mac: Mac,
    ip: Ipv6Addr,
    alive: bool,
    /// When it last got a datagram from each node.
    got: [Option<u64>; 2],
}

/// How bad the link is.
#[derive(Clone, Copy)]
struct Quality {
    /// In percent.
    loss: u64,
    repeats: u64,
    loops: u64,
    /// The longest delay, in ms.
    delay: u64,
}

const GOOD: Quality = Quality {
    loss: 0,
    repeats: 5,
    loops: 0,
    delay: 100,
};

/// A link and everybody on it.
pub struct World {
    kind: Kind,
    rng: Rng,
    now: u64,
    second: u64,
    steps: u32,
    nodes: [Watched; 2],
    routers: [Router; 2],
    /// The first is called all the time, until it dies in the middle of an
    /// attack. The second calls the nodes for the first time once that is
    /// over.
    hosts: [Host; 2],
    dies: Option<u64>,
    /// How long after that a node may still think that it is there.
    noticed_within: Option<u64>,
    noticed: u64,
    newcomers: u64,
    full: u64,
    /// A switch that filters: until when each node's groups are known.
    switch: Option<BTreeMap<(usize, Mac), u64>>,
    /// When it asks next.
    asks: Option<u64>,
    filtered: u64,
    quality: Quality,
    /// Frames on their way: when they arrive, their number, and at whom.
    wire: BTreeMap<(u64, u64), (usize, Vec<u8>)>,
    number: u64,
    /// When the clients send next.
    clients: u64,
    /// When the datagram was sent that came last, to each node: from the
    /// other one, and back from [`FAR`].
    near: [Option<u64>; 2],
    far: [Option<u64>; 2],
    /// The other node's address that a node has as a usable neighbor.
    usable: [Option<Ipv6Addr>; 2],
    /// The honest routers that a node has had.
    known: [[bool; 2]; 2],

    tricks: Vec<Trick>,
    /// When the attacker acts next. None once it is silent.
    attack: Option<u64>,
    heard: Vec<Vec<u8>>,
    invented: u16,
    /// It objected to addresses, or may have.
    objected: bool,
    /// It spoke as an honest router, or may have.
    posed: bool,
    /// It asked so much that a node may have had no answer left for others.
    flooded: bool,
    /// Its routers answered.
    answered: bool,
    /// It does [`Trick::PassingRouters`].
    passing: bool,
    dhcp: Dhcp,

    /// A hash of every frame.
    pub digest: u64,
    /// How long a node needed to be reachable through the honest router
    /// after an attack, in ms.
    recovered: Option<u64>,
}

/// What a client sends: when it did.
fn data(kind: u8, now: u64) -> Vec<u8> {
    [&[kind][..], &now.to_be_bytes()].concat()
}

fn sent_at(data: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(1..9)?.try_into().ok()?))
}

/// Node 0's and 1's address in an invented place on the link.
fn invented(n: u16, of: Ipv6Addr) -> Ipv6Addr {
    marked(n, of, FORGED)
}

fn marked(n: u16, of: Ipv6Addr, mark: u16) -> Ipv6Addr {
    let [a, b, c, d, ..] = of.segments();
    Ipv6Addr::new(a, b, c, d, 0, mark, 0, n)
}

impl World {
    pub fn new(kind: Kind, seed: u64) -> Self {
        let mut rng = Rng::seeded(seed);
        // Real rates, and one that makes rounding show.
        let second = *rng.pick(&[1000, 999_983, 62_500_000, 1_000_000_000]);
        let same = rng.chance(30);
        let node = |i: usize, rng: &mut Rng| {
            let fixed = same || rng.chance(20);
            let mut own = FIXED;
            if !same {
                own = Ipv6Addr::from_bits(own.to_bits() + i as u128);
            }
            let config = Config {
                counts: second,
                address: fixed.then(|| (own, Prefix::slash_64(&own))),
                gateway: rng.chance(20).then(|| router_ip(0)),
            };
            let mac = Mac([2, 0, 0, 0, 0, 0x10 + i as u8]);
            Watched::new(config, None, mac, rng.draw())
        };
        let nodes = [node(0, &mut rng), node(1, &mut rng)];
        let router = |i: u8, rng: &mut Rng| Router {
            mac: Mac([2, 0, 0, 0, 0, 0x20 + i]),
            ip: router_ip(i),
            prefix: Ipv6Addr::new(0x2001, 0xdb8, 0xa, i.into(), 0, 0, 0, 0),
            // An attacker always meets the first one.
            alive: rng.chance(60) || (i == 0 && matches!(kind, Kind::Attack | Kind::AttackAndLoss)),
            next: rng.below(20 * second),
            last: None,
        };
        let routers = [router(0, &mut rng), router(1, &mut rng)];
        let bad = matches!(kind, Kind::Healing | Kind::AttackAndLoss);
        let host = |i: u8| Host {
            mac: Mac([2, 0, 0, 0, 0, 0x30 + i]),
            ip: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xb, i.into()),
            alive: true,
            got: [None; 2],
        };
        let filters = rng.chance(50);
        let quality = Quality {
            loss: if bad { rng.below(50) } else { 0 },
            repeats: rng.below(20),
            loops: if rng.chance(30) { rng.below(30) } else { 0 },
            delay: if bad { 1 + rng.below(3000) } else { 100 },
        };
        let mut w = Self {
            kind,
            rng,
            now: 0,
            second,
            steps: 0,
            nodes,
            routers,
            hosts: [host(0), host(1)],
            dies: None,
            noticed_within: None,
            noticed: 0,
            newcomers: 0,
            full: 0,
            switch: filters.then(BTreeMap::new),
            asks: filters.then_some(0),
            filtered: 0,
            quality,
            wire: BTreeMap::new(),
            number: 0,
            clients: 0,
            near: [None; 2],
            far: [None; 2],
            usable: [None; 2],
            known: [[false; 2]; 2],
            tricks: Vec::new(),
            attack: None,
            heard: Vec::new(),
            invented: 0,
            objected: false,
            posed: false,
            flooded: false,
            answered: false,
            passing: false,
            dhcp: Dhcp::new(Says::Nothing, false, &[]),
            digest: 0xcbf2_9ce4_8422_2325,
            recovered: None,
        };
        // What is about DHCPv6 has its own randomness, so that the rest of a
        // seed stays what it was without it.
        let mut choices = Rng::seeded(!seed);
        w.clients = w.rng.below(second);
        if matches!(kind, Kind::Attack | Kind::AttackAndLoss) {
            let all = [
                Trick::Strangers,
                Trick::Strangers,
                Trick::Callers,
                Trick::Solicitations,
                Trick::Advertisements,
                Trick::Routers,
                Trick::Routers,
                Trick::AnsweringRouters,
                Trick::PassingRouters,
                Trick::HonestRouter,
                Trick::Objections,
                Trick::Replays,
                Trick::Changes,
                Trick::Echoes,
            ];
            for _ in 0..1 + w.rng.below(3) {
                let trick = *w.rng.pick(&all);
                w.tricks.push(trick);
            }
            // In a quarter of the seeds a server's trick comes with them.
            if choices.chance(25) {
                let trick = *choices.pick(&Trick::SERVERS);
                w.tricks.push(trick);
            }
            let has = |t| w.tricks.contains(&t);
            let changes = has(Trick::Changes);
            (w.objected, w.posed, w.flooded, w.answered) = (
                changes || has(Trick::Objections),
                changes || has(Trick::HonestRouter),
                changes || has(Trick::Solicitations),
                has(Trick::AnsweringRouters),
            );
            w.passing = has(Trick::PassingRouters);
            // An answer of the dead host may come again, or may be made up.
            if !changes && !has(Trick::Replays) {
                // 30 s while its last answer holds, 5 s, three tries, the
                // time to the next datagram, and some for the limits. A
                // forged announcement can make that 60 s and tries 2 s
                // apart.
                let forged = has(Trick::Routers) || w.answered || w.posed;
                w.noticed_within = Some(w.seconds(if forged { 80 } else { 45 }));
            }
            w.dies = Some(w.seconds(8) + w.rng.below(5 * second));
            w.attack = Some(w.rng.below(5 * second));
        }
        // A third of the seeds have addresses from DHCPv6, a third have other
        // settings, and router 0 never says anything of it.
        let mut says = *choices.pick(&[Says::Nothing, Says::Managed, Says::Other]);
        if w.tricks.iter().any(|t| t.is_a_servers()) {
            says = Says::Managed;
            w.routers[1].alive = true;
        }
        w.dhcp = Dhcp::new(says, choices.chance(30), &w.tricks);
        // The nodes start within 3 s of each other.
        let late = w.rng.below(3 * second);
        w.nodes[0].up(0);
        w.up_later(late);
        w
    }

    /// Node 1's link comes up at `at`: until then its timers don't run.
    fn up_later(&mut self, at: u64) {
        // An empty frame that node 1 drops marks the time.
        self.number += 1;
        self.wire.insert((at, self.number), (1, Vec::new()));
    }

    fn seconds(&self, n: u64) -> u64 {
        n * self.second
    }

    /// The whole run. It panics when something is wrong.
    pub fn run(&mut self) {
        match self.kind {
            Kind::Calm => {
                let dies = self.seconds(5) + self.rng.below(self.seconds(20));
                self.until(dies);
                self.routers[0].alive &= self.rng.chance(50);
                // Both have been up for 30 s by now.
                self.until(dies.max(self.seconds(33)));
                self.nodes_reach_each_other();
                // A router in use is given up within 38 s of its last
                // answer, or within 63 s if it isn't in use.
                self.until(dies + self.seconds(70));
                self.nodes_reach_each_other();
                if self.routers.iter().any(|r| r.alive) {
                    self.far_comes_back();
                }
            }
            Kind::Healing => {
                let heals = self.seconds(10) + self.rng.below(self.seconds(30));
                self.until(heals);
                self.quality = GOOD;
                self.until(heals + self.seconds(33));
                self.nodes_reach_each_other();
            }
            Kind::Attack | Kind::AttackAndLoss => self.attacked(),
        }
    }

    /// The attacker does what it does, falls silent, and at least 10 s later
    /// the honest router announces itself. A minute after that the nodes are
    /// reachable through it.
    fn attacked(&mut self) {
        // A flood of routers must last until a death has to be noticed.
        let (least, more) = if self.passing { (60, 8) } else { (10, 20) };
        let ends = self.seconds(least) + self.rng.below(self.seconds(more));
        self.until(ends);
        self.attack = None;
        for node in &self.nodes {
            let others = node.stack.neighbors().count() - node.stack.routers().count();
            self.full += u64::from(others >= 60);
        }
        self.quality = GOOD;
        self.until(ends + self.seconds(10));
        let router = &mut self.routers[0];
        // Its next announcement, at the latest 20 s later.
        router.next = router.next.min(self.now + self.rng.below(20 * self.second));
        let after = self.now;
        while self.routers[0].last.is_none_or(|at| at < after) {
            self.step();
        }
        if self.objected || self.posed || !self.dhcp.honest {
            // Its claims have ended addresses for 10 minutes, or it holds
            // places in the name of the router that is alive, or a node has a
            // liar's lease and no address of router 1's: for up to a week, or
            // while it rests (ADR 0089, rule 4).
            return self.a_newcomer_is_answered(ends);
        }
        let announced = self.routers[0].last.unwrap();
        let most = if self.answered { 90 } else { 60 };
        let end = announced + self.seconds(most);
        while !self
            .far
            .iter()
            .all(|at| at.is_some_and(|at| at > announced))
        {
            assert!(
                self.now <= end,
                "no way through the honest router after {most} s: {:?}, announced at {announced}, now {}",
                self.far,
                self.now
            );
            self.step();
        }
        self.recovered = Some((self.now - announced) / (self.second / 1000));
        self.a_newcomer_is_answered(ends);
    }

    /// A minute after the attack, a peer on the link that nobody knows calls
    /// both nodes, and each finds it to answer.
    fn a_newcomer_is_answered(&mut self, ends: u64) {
        self.until(ends + self.seconds(65));
        if self.objected {
            // A node may have no address left.
            return;
        }
        let start = self.now;
        for i in 0..2 {
            let own = self.nodes[i].link_local().expect("an address");
            let (from, ip, to) = (self.hosts[1].mac, self.hosts[1].ip, self.nodes[i].mac);
            let packet = udp(4000, 51515, &data(b's', start));
            let frame = Frame::new(own, 64, 17, packet).from(ip);
            let frame = frame.with(|f| (f.from, f.to) = (from, to));
            self.transmit(5, frame.octets());
        }
        self.until(start + self.seconds(3));
        let got = self.hosts[1].got;
        assert!(got.iter().all(Option::is_some), "a newcomer got {got:?}");
        self.newcomers += 1;
    }

    /// What the run came to, so that a test can tell that the seeds reach
    /// what they are for.
    pub fn came_to(&self) -> Vec<(&'static str, u64)> {
        let mut all = vec![
            ("steps", self.steps.into()),
            (
                match self.answered {
                    true => "ms-after-answers",
                    false => "ms-after-silence",
                },
                self.recovered.unwrap_or(0),
            ),
            ("recoveries", self.recovered.is_some().into()),
            ("deaths-noticed", self.noticed),
            ("newcomers", self.newcomers),
            ("full-tables", self.full),
            ("filtered", self.filtered),
        ];
        for node in &self.nodes {
            let counts = node.stack.counts();
            let dropped = counts.dropped.iter().map(|(_, n)| u64::from(n)).sum();
            all.extend([
                ("dropped", dropped),
                ("loops", counts.loops.into()),
                ("routers-refused", counts.routers_refused.into()),
                ("prefixes-refused", counts.prefixes_refused.into()),
                ("unanswered", counts.unanswered.into()),
                ("neighbors-replaced", counts.neighbors_replaced.into()),
                ("given-up", node.given_up),
                ("parked", node.parked),
            ]);
            for line in &node.lines {
                let name = match line {
                    Line::Collision(..) => "collision",
                    Line::Defended(..) => "defended",
                    Line::Failed(_) => "failed",
                    Line::RouterGone(_) => "router-gone",
                    Line::Managed(..) => "managed",
                    _ => continue,
                };
                all.push((name, 1));
            }
        }
        all.extend(self.dhcp_came_to());
        all
    }

    /// A datagram of the last 3 s came, each way.
    fn nodes_reach_each_other(&self) {
        for (i, at) in self.near.iter().enumerate() {
            let lately = |at: u64| at + 3 * self.second > self.now;
            assert!(
                at.is_some_and(lately),
                "node {i} got {at:?} at {}",
                self.now
            );
        }
    }

    fn far_comes_back(&self) {
        for (i, at) in self.far.iter().enumerate() {
            let lately = |at: u64| at + 3 * self.second > self.now;
            assert!(
                at.is_some_and(lately),
                "node {i} got {at:?} at {}",
                self.now
            );
        }
    }

    fn until(&mut self, end: u64) {
        while self.next().is_some_and(|at| at <= end) {
            self.step();
        }
        self.now = self.now.max(end);
    }

    /// When the next event is.
    fn next(&self) -> Option<u64> {
        let wire = self.wire.first_key_value().map(|((at, _), _)| *at);
        let nodes = self.nodes.iter().map(|n| n.next);
        let routers = self.routers.iter().map(|r| r.alive.then_some(r.next));
        nodes
            .chain(routers)
            .chain([wire, self.attack, self.asks, Some(self.clients)])
            .flatten()
            .min()
    }

    /// Handles one event.
    pub fn step(&mut self) {
        self.steps += 1;
        assert!(self.steps <= STEPS, "over {STEPS} steps at {}", self.now);
        self.now = self.next().unwrap_or(self.now).max(self.now);
        let now = self.now;
        if self
            .wire
            .first_key_value()
            .is_some_and(|((at, _), _)| *at <= now)
        {
            if let Some((_, (to, frame))) = self.wire.pop_first() {
                self.arrives(to, &frame);
            }
        } else if let Some(i) = (0..2).find(|i| self.is_due(self.nodes[*i].next)) {
            self.nodes[i].tick(now);
        } else if let Some(i) =
            (0..2).find(|i| self.routers[*i].alive && self.routers[*i].next <= now)
        {
            self.announces(i);
        } else if self.clients <= now {
            self.clients_send();
        } else if self.is_due(self.asks) {
            self.asks = Some(now + self.seconds(QUERY_EVERY));
            self.asks_for(Ipv6Addr::UNSPECIFIED, 1000 * QUERY_ANSWER as u16);
        } else if self.is_due(self.attack) {
            self.attacks();
        }
        for i in 0..2 {
            for frame in core::mem::take(&mut self.nodes[i].frames) {
                self.transmit(i, frame);
            }
        }
        self.check();
    }

    fn is_due(&self, at: Option<u64>) -> bool {
        at.is_some_and(|at| at <= self.now)
    }

    /// What must hold between the nodes.
    fn check(&mut self) {
        // Two nodes never both keep one address, when nothing is lost and
        // everything arrives in a tenth of a second.
        if self.kind == Kind::Calm {
            for ip in self.nodes[0].used() {
                assert!(!self.nodes[1].uses(ip), "both nodes use {ip}");
            }
        }
        self.leases_come();
        // A router that answers is never lost.
        if self.kind == Kind::Calm || (self.kind == Kind::Attack && !self.objected && !self.posed) {
            for (i, node) in self.nodes.iter().enumerate() {
                for (r, router) in self.routers.iter().enumerate() {
                    let has = node.stack.routers().any(|ip| ip == router.ip);
                    assert!(
                        has || !self.known[i][r] || !router.alive,
                        "node {i} lost router {r} at {}",
                        self.now
                    );
                    self.known[i][r] |= has;
                }
            }
        }
    }

    // ---- The link ------------------------------------------------------

    /// The cards: 0 and 1 are the nodes', then the routers' and the hosts'.
    /// 6 is the attacker's, and 7 the switch's own.
    fn mac(&self, card: usize) -> Mac {
        match card {
            0 | 1 => self.nodes[card].mac,
            2 | 3 => self.routers[card - 2].mac,
            4 | 5 => self.hosts[card - 4].mac,
            _ => ATTACKER,
        }
    }

    /// Puts a frame from a card on the link.
    fn transmit(&mut self, from: usize, frame: Vec<u8>) {
        for octet in &frame {
            self.digest = (self.digest ^ u64::from(*octet)).wrapping_mul(0x100_0000_01b3);
        }
        let to = Mac(frame[..6].try_into().unwrap());
        if from < 2 && frame[54] == 135 && frame[20] == 58 {
            // Whoever says that the whole Internet is on the link, a node
            // sends to it through a router.
            assert_ne!(Seen::new(&frame).target(), FAR, "looked for on the link");
        }
        if from < 2 && !self.rng.chance(self.quality.loss) {
            self.learns(from, &frame);
        }
        for card in 0..6 {
            let group = to.0[0] & 1 == 1;
            let own = card == from;
            if own && !(card < 2 && self.rng.chance(self.quality.loops)) {
                continue;
            }
            // Nodes listen to no group of routers, and to none of servers.
            let routers =
                to.0[..5] == [0x33, 0x33, 0, 0, 0] && to.0[5] != 1 || to == group_mac(SERVERS);
            if !(own || to == self.mac(card) || group && (card >= 2 || !routers)) {
                continue;
            }
            let hears = match card {
                0 | 1 => self.lets_through(card, to),
                // Its servers read what a node wrote, and nothing that the
                // attacker changed.
                3 if from < 2 && is_question(&frame) => self.routers[1].alive,
                2 | 3 => self.interests(card - 2, &frame, to),
                _ => self.host_interests(card - 4, &frame, to),
            };
            if !hears {
                continue;
            }
            let times = 1 + usize::from(self.rng.chance(self.quality.repeats));
            for _ in 0..times {
                if self.rng.chance(self.quality.loss) {
                    continue;
                }
                let most = self.second * self.quality.delay / 1000;
                let at = self.now + self.rng.below(most.max(1));
                self.number += 1;
                self.wire.insert((at, self.number), (card, frame.clone()));
            }
        }
        if from < 6 && self.attack.is_some() {
            self.attacker_answers(&frame);
            if self.heard.len() == 32 {
                self.heard.remove(0);
            }
            self.heard.push(frame);
        }
    }

    /// The switch reads a node's report. For a group that is left it asks if
    /// somebody still wants it (RFC 9777, section 7.4.2).
    fn learns(&mut self, card: usize, frame: &[u8]) {
        let (now, known) = (self.now, self.seconds(GROUP_FOR));
        let last = self.seconds(2);
        let Some(switch) = &mut self.switch else {
            return;
        };
        let seen = Seen::new(frame);
        let mut left = Vec::new();
        for (kind, group) in match seen.kind {
            Some(143) => seen.records(),
            _ => Vec::new(),
        } {
            let until = switch.entry((card, group_mac(group))).or_insert(0);
            if kind == 3 {
                *until = (now + last).min(*until);
                left.push(group);
            } else {
                *until = now + known;
            }
        }
        for group in left {
            self.asks_for(group, 1000);
        }
    }

    /// Whether the switch gives a node this frame. A node's own come back
    /// only from a loop beyond it.
    fn lets_through(&mut self, card: usize, to: Mac) -> bool {
        let Some(switch) = &self.switch else {
            return true;
        };
        let until = switch.get(&(card, to)).copied().unwrap_or(0);
        let through = to.0[..3] != [0x33, 0x33, 0xff] || self.now < until;
        self.filtered += u64::from(!through);
        through
    }

    /// The switch asks for groups.
    fn asks_for(&mut self, group: Ipv6Addr, ms: u16) {
        let frame = query_frame(query(ms, group, &[])).with(|f| f.from = QUERIER);
        self.transmit(7, frame.octets());
    }

    fn host_interests(&self, host: usize, frame: &[u8], to: Mac) -> bool {
        let h = &self.hosts[host];
        h.alive
            && frame.len() > 54
            && match (frame[20], frame[54]) {
                (17, _) => to == h.mac,
                (58, 135) => frame.get(62..78) == Some(&h.ip.octets()[..]),
                _ => false,
            }
    }

    fn host_hears(&mut self, i: usize, frame: &[u8]) {
        let now = self.now;
        let from = Mac(frame[6..12].try_into().unwrap());
        let source: [u8; 16] = frame[22..38].try_into().unwrap();
        let source = Ipv6Addr::from(source);
        let host = &mut self.hosts[i];
        if !host.alive {
            return;
        }
        if frame[20] == 17 {
            for (got, node) in host.got.iter_mut().zip(&self.nodes) {
                if node.mac == from {
                    *got = Some(now);
                }
            }
        } else if !source.is_unspecified() {
            let packet = neighbor(136, 0x60, host.ip, &link_option(2, host.mac));
            let answer = Frame::new(source, 255, 58, packet).from(host.ip);
            let mac = host.mac;
            let answer = answer.with(|f| (f.from, f.to) = (mac, from));
            self.transmit(4 + i, answer.octets());
        }
    }

    /// Whether a router does anything with a frame.
    fn interests(&self, router: usize, frame: &[u8], to: Mac) -> bool {
        let r = &self.routers[router];
        r.alive
            && frame.len() > 54
            && match frame[20] {
                17 => to == r.mac,
                58 => match frame[54] {
                    133 => true,
                    135 => frame.get(62..78) == Some(&r.ip.octets()[..]),
                    _ => false,
                },
                _ => false,
            }
    }

    fn arrives(&mut self, card: usize, frame: &[u8]) {
        let now = self.now;
        match card {
            0 | 1 => {}
            2 | 3 => return self.router_hears(card - 2, frame),
            _ => return self.host_hears(card - 4, frame),
        }
        if frame.is_empty() {
            return self.nodes[card].up(now);
        }
        self.nodes[card].frame(frame, now);
        for got in core::mem::take(&mut self.nodes[card].got) {
            match (got.data.first(), sent_at(&got.data)) {
                (Some(b'n'), Some(at)) => self.near[card] = self.near[card].max(Some(at)),
                (Some(b'f'), Some(at)) if got.remote == FAR => {
                    self.far[card] = self.far[card].max(Some(at));
                }
                // A stranger calls, and the client answers.
                (Some(b's'), _) => {
                    let mut d = to_stranger(got.remote);
                    d.local = got.local;
                    self.nodes[card].send(&d, b"who?", now);
                }
                // One that has proved where it is.
                (Some(b'v'), _) => {
                    self.nodes[card].send(&to(got.remote), b"hello", now);
                }
                _ => {}
            }
        }
    }

    // ---- The routers ---------------------------------------------------

    fn announces(&mut self, i: usize) {
        let router = &mut self.routers[i];
        router.last = Some(self.now);
        router.next = self.now + 10 * self.second + self.rng.below(20 * self.second);
        let (flags, of) = match self.dhcp.says {
            Says::Managed if i == 1 => (0x80, 0x80),
            Says::Other if i == 1 => (0x40, 0xc0),
            _ => (0, 0xc0),
        };
        let options = [
            link_option(1, router.mac),
            prefix_option(router.prefix, 64, of, 86_400, 14_400),
        ];
        let packet = announcement(flags, &options.concat());
        let frame = Frame::new(NODES, 255, 58, packet)
            .from(router.ip)
            .with(|f| f.from = router.mac);
        self.transmit(2 + i, frame.octets());
    }

    fn router_hears(&mut self, i: usize, frame: &[u8]) {
        let router = &mut self.routers[i];
        if !router.alive {
            return;
        }
        if i == 1 && is_question(frame) {
            return self.servers_hear(frame);
        }
        // The attacker's frames may be anything.
        let ip = |at: usize| {
            let octets: [u8; 16] = frame[at..at + 16].try_into().unwrap();
            Ipv6Addr::from(octets)
        };
        let from = Mac(frame[6..12].try_into().unwrap());
        let source = ip(22);
        match (frame[20], frame[54]) {
            (17, _) if frame.len() >= 62 && ip(38) == FAR => {
                // Only what a node sends from this router's prefix, or from
                // its fixed address, is passed on.
                let near = |of: Ipv6Addr| of.segments()[..4] == source.segments()[..4];
                if !near(router.prefix) && !near(FIXED) {
                    return;
                }
                let packet = udp(51515, 51515, &frame[62..]);
                let answer = Frame::new(source, 60, 17, packet).from(FAR);
                let mac = router.mac;
                let answer = answer.with(|f| (f.from, f.to) = (mac, from));
                self.transmit(2 + i, answer.octets());
            }
            (58, 133) => {
                // At most one announcement in 3 s (RFC 4861, section 6.2.6).
                let earliest = router.last.map_or(0, |at| at + 3 * self.second);
                let at = self.now.max(earliest) + self.rng.below(self.second / 2);
                router.next = router.next.min(at);
            }
            (58, 135) if !source.is_unspecified() => {
                let packet = neighbor(136, 0xe0, router.ip, &link_option(2, router.mac));
                let answer = Frame::new(source, 255, 58, packet).from(router.ip);
                let mac = router.mac;
                let answer = answer.with(|f| (f.from, f.to) = (mac, from));
                self.transmit(2 + i, answer.octets());
            }
            _ => {}
        }
    }

    // ---- The clients ---------------------------------------------------

    /// Each node's client calls the other node, and [`FAR`].
    fn clients_send(&mut self) {
        let now = self.now;
        self.clients = now + self.second * (15 + self.rng.below(10)) / 10;
        self.hosts[0].alive &= self.dies.is_none_or(|at| now < at);
        for i in 0..2 {
            let Some(peer) = self.nodes[1 - i].link_local() else {
                self.usable[i] = None;
                continue;
            };
            if !self.nodes[i].stack.is_up() {
                continue;
            }
            // Whatever strangers do, a neighbor that answers stays usable.
            let steady = self.kind == Kind::Calm
                || self.kind == Kind::Attack && !self.objected && !self.posed && !self.flooded;
            for _ in 0..1 + self.rng.below(2) {
                let (_, sent) = self.nodes[i].send(&to(peer), &data(b'n', now), now);
                if steady && self.usable[i] == Some(peer) && self.nodes[i].link_local().is_some() {
                    assert_eq!(sent, Sent::Out, "node {i} to {peer} at {now}");
                }
                self.usable[i] = (sent == Sent::Out).then_some(peer);
            }
            self.nodes[i].send(&to(FAR), &data(b'f', now), now);
            if let Some(dies) = self.dies {
                let host = self.hosts[0].ip;
                let (_, sent) = self.nodes[i].send(&to(host), &data(b'h', now), now);
                if self.noticed_within.is_some_and(|most| now > dies + most) {
                    assert_ne!(sent, Sent::Out, "node {i} calls a dead host at {now}");
                    self.noticed += 1;
                }
            }
        }
    }

    // ---- The attacker --------------------------------------------------

    fn attacks(&mut self) {
        let trick = *self.rng.pick(&self.tricks.clone());
        if self.passing {
            // A steady flood, 14 in a second: in a gap a node could ask for
            // the peer that died. Its other tricks come between.
            let frame = self.trick(Trick::PassingRouters);
            self.transmit(6, frame);
            if trick != Trick::PassingRouters && self.rng.chance(20) {
                let frame = self.trick(trick);
                self.transmit(6, frame);
            }
            self.attack = Some(self.now + self.second * 7 / 100);
            return;
        }
        // Up to 20 frames at once, about 300 in a run.
        let most = if self.rng.chance(20) { 20 } else { 5 };
        let burst = 1 + self.rng.below(most);
        for _ in 0..burst {
            let frame = self.trick(trick);
            self.transmit(6, frame);
        }
        let wait = self.rng.below(burst * self.second / 4) + 1;
        self.attack = Some(self.now + wait);
    }

    fn address(&mut self, node: usize) -> Ipv6Addr {
        let all: Vec<_> = self.nodes[node].stack.addresses().collect();
        let all: Vec<_> = all
            .iter()
            .filter(|(_, s)| *s != AddressState::Failed)
            .collect();
        match all.is_empty() {
            true => NODES,
            false => self.rng.pick(&all).0,
        }
    }

    fn trick(&mut self, trick: Trick) -> Vec<u8> {
        let node = self.rng.below(2) as usize;
        let mac = self.nodes[node].mac;
        let own = self.address(node);
        self.invented = self.invented.wrapping_add(1);
        let n = self.invented;
        let forged = |to: Ipv6Addr, hops, packet| {
            Frame::new(to, hops, 58, packet).with(|f| {
                f.from = ATTACKER;
                if !to.is_multicast() {
                    f.to = mac;
                }
            })
        };
        match trick {
            Trick::Strangers => {
                let packet = udp(4000, 51515, &data(b's', self.now));
                Frame::new(own, 64, 17, packet)
                    .from(invented(n, own))
                    .with(|f| (f.from, f.to) = (ATTACKER, mac))
                    .octets()
            }
            Trick::Callers => {
                let packet = udp(4000, 51515, &data(b'v', self.now));
                Frame::new(own, 64, 17, packet)
                    .from(marked(n, own, CALLER))
                    .with(|f| (f.from, f.to) = (ATTACKER, mac))
                    .octets()
            }
            Trick::PassingRouters => {
                let packet = announcement(0, &link_option(1, ATTACKER));
                let ip = marked(n, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), PASSING);
                let frame = Frame::new(NODES, 255, 58, packet).from(ip);
                frame.with(|f| f.from = ATTACKER).octets()
            }
            Trick::Solicitations => {
                let packet = neighbor(135, 0, own, &link_option(1, ATTACKER));
                forged(group_of(own), 255, packet)
                    .from(invented(n, own))
                    .octets()
            }
            Trick::Advertisements => {
                let router = self.routers[self.rng.below(2) as usize].ip;
                let other = self.address(1 - node);
                let of = *self.rng.pick(&[router, other]);
                let of = if of.is_multicast() { router } else { of };
                // The other node's address isn't claimed by that: this one
                // hears it alone. A target of its own would be a claim.
                let of = if self.nodes[node].stack.addresses().any(|(ip, _)| ip == of) {
                    router
                } else {
                    of
                };
                let own = if own.is_multicast() || self.nodes[node].link_local().is_none() {
                    return self.junk();
                } else {
                    own
                };
                // It doesn't say that it answers: a node that is asking just
                // then would believe that.
                let flags = 0x80 | *self.rng.pick(&[0, 0x20]);
                let packet = neighbor(136, flags, of, &link_option(2, ATTACKER));
                forged(own, 255, packet).from(of).octets()
            }
            Trick::Routers | Trick::AnsweringRouters => {
                let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xbad, 0, self.rng.below(12) as u16);
                let lifetime = match self.rng.chance(20) {
                    true => 0,
                    false => 1 + self.rng_u16(65_535),
                };
                self.forged_announcement(ip, lifetime)
            }
            Trick::HonestRouter => {
                let ip = self.routers[self.rng.below(2) as usize].ip;
                let lifetime = if self.rng.chance(50) { 0 } else { 9000 };
                self.forged_announcement(ip, lifetime)
            }
            Trick::Objections => {
                if self.rng.chance(50) {
                    let packet = neighbor(136, 0x20, own, &link_option(2, ATTACKER));
                    forged(NODES, 255, packet).from(own).octets()
                } else {
                    let nonce = [&[14, 1][..], &self.rng.octets::<6>()].concat();
                    let packet = neighbor(135, 0, own, &nonce);
                    forged(group_of(own), 255, packet)
                        .from(Ipv6Addr::UNSPECIFIED)
                        .octets()
                }
            }
            Trick::Replays if !self.heard.is_empty() => self.rng.pick(&self.heard).clone(),
            Trick::Changes if !self.heard.is_empty() => {
                let mut frame = self.rng.pick(&self.heard).clone();
                for _ in 0..1 + self.rng.below(4) {
                    let at = self.rng.below(frame.len() as u64) as usize;
                    frame[at] = self.rng.draw() as u8;
                }
                repair(&mut frame);
                frame
            }
            Trick::Echoes if self.rng.chance(50) => {
                let body = vec![0; 4 + self.rng.below(200) as usize];
                forged(own, 64, icmp(128, 0, &body))
                    .from(invented(n, own))
                    .octets()
            }
            Trick::Echoes => {
                // Half of them ask for an answer within hours.
                let code = match self.rng.chance(50) {
                    true => self.rng_u16(3000),
                    false => self.rng.draw() as u16,
                };
                let packet = query(code, Ipv6Addr::UNSPECIFIED, &[]);
                query_frame(packet).with(|f| f.from = ATTACKER).octets()
            }
            Trick::Replays | Trick::Changes => self.junk(),
            Trick::RogueServer
            | Trick::ServerFlood
            | Trick::ForgedAnswers
            | Trick::SilentServer
            | Trick::ChangingServers
            | Trick::LeaseObjections => self.servers_trick(trick, node),
        }
    }

    fn rng_u16(&mut self, below: u16) -> u16 {
        self.rng.below(below.into()) as u16
    }

    /// Octets that are no packet, for everybody.
    fn junk(&mut self) -> Vec<u8> {
        let mut frame = group_mac(NODES).0.to_vec();
        frame.extend(self.rng.octets::<60>());
        frame
    }

    /// An announcement with prefixes and values that no honest router sends.
    fn forged_announcement(&mut self, from: Ipv6Addr, lifetime: u16) -> Vec<u8> {
        let mut options = Vec::new();
        if self.rng.chance(80) {
            options.extend(link_option(1, ATTACKER));
        }
        for _ in 0..self.rng.below(4) {
            let n = self.rng_u16(40);
            let of = *self.rng.pick(&[
                Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n, 0, 0, 0, 0),
                Ipv6Addr::new(0x2001, 0xdb8, 0xbad, n, 0, 0, 0, 0),
                Ipv6Addr::UNSPECIFIED,
                self.routers[0].prefix,
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            ]);
            let length = match of.is_unspecified() {
                true => *self.rng.pick(&[0, 1, 3]),
                false => *self.rng.pick(&[64, 64, 64, 32, 128, 129, 255]),
            };
            let valid = *self.rng.pick(&[0, 1, 600, 86_400, u32::MAX]);
            let preferred = *self.rng.pick(&[0, 1, valid, u32::MAX]);
            let flags = *self.rng.pick(&[0xc0, 0xc0, 0x80, 0x40]);
            options.extend(prefix_option(of, length, flags, valid, preferred));
        }
        if self.rng.chance(30) {
            let mtu: u32 = *self.rng.pick(&[0, 100, 1280, 1500, 9000]);
            options.extend([5, 1, 0, 0]);
            options.extend(mtu.to_be_bytes());
        }
        let mut packet = announcement(*self.rng.pick(&[0, 0x80]), &options);
        packet[4] = self.rng.draw() as u8;
        packet[6..8].copy_from_slice(&lifetime.to_be_bytes());
        for at in [8, 12] {
            let value: u32 = *self.rng.pick(&[0, 1, 1000, 30_000, u32::MAX]);
            packet[at..at + 4].copy_from_slice(&value.to_be_bytes());
        }
        Frame::new(NODES, 255, 58, packet)
            .from(from)
            .with(|f| f.from = ATTACKER)
            .octets()
    }

    /// Answers a node's solicitation for one of its own routers or peers.
    fn attacker_answers(&mut self, frame: &[u8]) {
        self.attacker_serves(frame);
        if frame.len() < 78 || frame[20] != 58 || frame[54] != 135 || frame[22] == 0 {
            return;
        }
        let seen = Seen::new(frame);
        let target = seen.target();
        // A node's own address may have a mark in its sixth part by chance.
        let flags = match target.segments() {
            [_, _, _, _, 0, FORGED, 0, _] if self.answered => 0xe0,
            [_, _, _, _, 0, CALLER | PASSING, 0, _] => 0x60,
            _ => return,
        };
        let packet = neighbor(136, flags, target, &link_option(2, ATTACKER));
        let answer = Frame::new(seen.source, 255, 58, packet)
            .from(target)
            .with(|f| (f.from, f.to) = (ATTACKER, seen.from));
        self.transmit(6, answer.octets());
    }
}

/// An honest router's link-local address.
fn router_ip(i: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xa, i.into())
}
