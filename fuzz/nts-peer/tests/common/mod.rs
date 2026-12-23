// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! All of it together, on one fake kernel (C34c): the program with its time
//! service and entropy service (`crates/network-time/tests/common`), the
//! real network server with its driver and its cable
//! (`crates/ip-server/tests/common`), a router, a name server and five time
//! servers behind the router.
//!
//! A count is a millisecond. **Nothing here waits without an end:** a run has
//! a bound of turns, and the kernel one of operations.

// Each test binary uses a part of it.
#![allow(dead_code)]

#[path = "../../../../crates/ip-server/tests/common/mod.rs"]
pub mod ip;
#[path = "../../../../crates/network-time/tests/common/mod.rs"]
pub mod node;
pub mod quiet;

use std::net::Ipv6Addr;
use std::sync::OnceLock;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_net::testing::{self, Frame, PEER_MAC};
use aspis_network_time::Wait;
use aspis_nts::dns;
use aspis_public_cert::Root;
use aspis_public_cert::servers::{COUNT, Server as Listed};
use idl_rt::cap::Rights;
use nts_peer::server::{Plan, TimeServer};
use nts_peer::{issue, names};

use node::clocks::{BUILD, DAY, MS, Rng, S};
use node::{On, Rig, keeper};
use quiet::Quiet;

/// The heap of `network-time`, in octets.
pub const HEAP: usize = 1 << 20;

pub const NAMES: [&str; COUNT] = [
    "one.example.test",
    "two.example.test",
    "three.example.test",
    "four.example.test",
    "five.example.test",
];

/// Three under one root, as in the real list, and two with others.
pub const ROOTS: [&str; COUNT] = ["Root A", "Root A", "Root B", "Root A", "Root C"];

/// Where a server is, behind the router.
pub fn address(server: usize) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0x100 + server as u16, 0, 0, 0, 0, 1)
}

/// The name server, which the router announces.
pub const RESOLVER: Ipv6Addr = ip::FAR;

/// The dates of every certificate: a month before the true time and two
/// months after it.
pub fn dates() -> issue::Dates {
    let now = (keeper::truth(0) / i128::from(S)) as i64;
    let month = 30 * (DAY / S) as i64;
    (now - month, now + 2 * month)
}

/// The list that the program has.
pub fn list() -> &'static [Listed<'static>] {
    static LIST: OnceLock<Vec<Listed<'static>>> = OnceLock::new();
    LIST.get_or_init(|| {
        let year = 366 * (DAY / S) as i64;
        let root = |name| {
            let made = issue::root(name, (BUILD - year, BUILD + 5 * year));
            Root::new(name, made.leak())
        };
        let both = NAMES.iter().zip(ROOTS);
        both.map(|(name, r)| Listed {
            name,
            operator: "a test",
            root: root(r),
        })
        .collect()
    })
}

enum Event {
    /// A packet to the node, from its IPv6 header on.
    ToNode(Vec<u8>),
    /// A segment to a server.
    ToServer(usize, Vec<u8>),
    /// A datagram to a server, or to the name server.
    Question(ip::Datagram),
}

pub type Program = On<Quiet>;

pub struct World {
    pub ip: ip::World,
    pub rig: Rig,
    pub servers: Vec<TimeServer>,
    /// The addresses that each name has.
    pub names: Vec<Vec<Ipv6Addr>>,
    /// What becomes of the server that is asked first, of the next, and so
    /// on.
    pub fates: Vec<fn(&mut Plan)>,
    /// The servers in the order in which their names were asked for.
    pub order: Vec<usize>,
    /// How many of a hundred packets get lost between the router and the
    /// servers, and how long one takes at most, in counts.
    pub loses: u64,
    pub late: u64,
    pub rng: Rng,
    /// Packets on their way, with the count at which they arrive.
    way: Vec<(u64, Event)>,
    /// When the router announces the name server.
    announces: u64,
    /// The numbers of the program's grants at the network server.
    pub grants: [u32; 2],
    /// Datagrams of others.
    pub got: Vec<ip::Datagram>,
    /// What the program waits for.
    wait: Option<Wait>,
    /// Its turns, and those of the world.
    pub turns: u32,
    pub steps: u32,
}

/// A network's roles for the time (ADR 0089, rule 2).
const ROLES: [u32; 2] = [4, 5];

impl World {
    /// A world in which every server is right. The router speaks from the
    /// start.
    pub fn new(seed: u64) -> World {
        World::with(ip::World::with(ip::PLAIN, None, seed as u8), seed)
    }

    fn with(mut ip: ip::World, seed: u64) -> World {
        let clients = ROLES.map(|role| ip.client(Some(role)));
        let grants = [clients[0].number, clients[1].number];
        let node = ip.node.clone();
        let rig = Rig::new(&node, |k, slots| {
            for (c, slot) in clients.iter().zip(slots) {
                node.give((&c.k, c.k.slot(3)), (k, slot), Rights(14), 0);
            }
        });
        // Those clients only had the grants made.
        drop(clients);
        let plan = |n| Plan::honest(NAMES[n], ROOTS[n], address(n));
        let servers = (0..COUNT).map(|n| TimeServer::new(plan(n), dates()));
        World {
            ip,
            rig,
            servers: servers.collect(),
            names: (0..COUNT).map(|n| vec![address(n)]).collect(),
            fates: Vec::new(),
            order: Vec::new(),
            loses: 0,
            late: 20,
            rng: Rng::seeded(seed),
            way: Vec::new(),
            announces: 0,
            grants,
            got: Vec::new(),
            wait: None,
            turns: 0,
            steps: 0,
        }
    }

    pub fn program(&self) -> Program {
        quiet::forget();
        quiet::count(|| {
            self.rig
                .program_on(Quiet(self.rig.own.k.clone()), list(), None)
        })
    }

    pub fn now(&self) -> u64 {
        self.rig.now()
    }

    fn put(&mut self, event: Event) {
        if self.rng.below(100) >= self.loses {
            let at = self.now() + 1 + self.rng.below(self.late);
            self.way.push((at, event));
        }
    }

    /// A packet arrives at the node's card, from the router.
    fn arrives(&self, packet: &[u8]) {
        let mac = self.ip.card.borrow().mac;
        let mut frame = mac.to_vec();
        frame.extend(PEER_MAC.0);
        frame.extend([0x86, 0xdd]);
        frame.extend(packet);
        // One for which there is no room is lost.
        self.ip.card.borrow_mut().arrive(&frame);
    }

    /// Takes what the node sent. Whether there was anything.
    fn carry(&mut self) -> bool {
        let mut card = self.ip.card.borrow_mut();
        let all: Vec<_> = card.wire.drain(..).collect();
        let (segments, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|f| f[20] == 6);
        card.wire.extend(rest);
        drop(card);
        let mut any = self.ip.answer();
        if self.ip.peer.silent {
            return any;
        }
        for frame in segments {
            any = true;
            let to: [u8; 16] = frame[38..54].try_into().unwrap();
            let to = Ipv6Addr::from(to);
            let server = self.servers.iter().position(|s| s.is_at(to));
            let server = server.unwrap_or_else(|| panic!("a segment to {to}"));
            self.put(Event::ToServer(server, frame[14..].to_vec()));
        }
        for d in std::mem::take(&mut self.ip.peer.got) {
            let known = self.servers.iter().any(|s| s.is_at(d.remote));
            if known || (d.remote, d.remote_port) == (RESOLVER, dns::PORT) {
                self.put(Event::Question(d));
            } else {
                self.got.push(d);
            }
        }
        any
    }

    fn answer(&mut self, d: &ip::Datagram) {
        let answer = if d.remote == RESOLVER {
            let (_, name) = names::asked(&d.data);
            let name = NAMES.iter().position(|n| *n == name);
            let server = name.expect("a name of the list");
            if !self.order.contains(&server) {
                if let Some(fate) = self.fates.get(self.order.len()) {
                    fate(&mut self.servers[server].plan);
                }
                self.order.push(server);
            }
            Some(names::answer(&d.data, &self.names[server]))
        } else {
            let truth = keeper::truth(self.now());
            let server = self.servers.iter_mut().find(|s| s.is_at(d.remote));
            let to = (d.remote, d.remote_port);
            server.expect("one").datagram(to, &d.data, truth)
        };
        let Some(answer) = answer else { return };
        let packet = testing::udp(d.remote_port, d.source_port, &answer);
        let frame = Frame::new(d.source, 60, 17, packet).from(d.remote);
        self.put(Event::ToNode(frame.octets()[14..].to_vec()));
    }

    /// Everybody but the program does what there is to do now.
    fn step(&mut self) {
        self.steps += 1;
        loop {
            self.ip.run();
            let mut any = self.carry();
            let now = self.now();
            if self.ip.is_usable() && self.ip.peer.routes && self.announces <= now {
                self.announces = now + 600 * ip::SECOND;
                let mut options = testing::link_option(1, PEER_MAC);
                // A name server, for half an hour (RFC 8106, section 5.1).
                options.extend([25, 3, 0, 0, 0, 0, 0x07, 0x08]);
                options.extend(RESOLVER.octets());
                let packet = testing::announcement(0, &options);
                self.ip.arrive(&Frame::new(testing::NODES, 255, 58, packet));
                any = true;
            }
            let (due, later) = std::mem::take(&mut self.way)
                .into_iter()
                .partition(|w| w.0 <= now);
            self.way = later;
            let mut due: Vec<(u64, Event)> = due;
            due.sort_by_key(|w| w.0);
            for (_, event) in due {
                any = true;
                match event {
                    Event::ToNode(packet) => self.arrives(&packet),
                    Event::ToServer(n, packet) => self.servers[n].segment(&packet),
                    Event::Question(d) => self.answer(&d),
                }
            }
            for n in 0..self.servers.len() {
                for packet in self.servers[n].poll(now * MS) {
                    any = true;
                    self.put(Event::ToNode(packet));
                }
            }
            if !any {
                return;
            }
        }
    }

    /// When somebody but the program has something to do.
    fn due(&mut self) -> u64 {
        let now = self.now() * MS;
        let servers = self.servers.iter_mut().filter_map(|s| s.due(now));
        let servers = servers.map(|due| due.div_ceil(MS));
        let way = self.way.iter().map(|w| w.0);
        let worker = self.ip.inside.borrow().worker.due();
        servers.chain(way).min().unwrap_or(u64::MAX).min(worker)
    }

    /// Everybody goes on until `done`, or for this many counts. Whether it
    /// was done.
    pub fn go(
        &mut self,
        program: &mut Program,
        counts: u64,
        mut done: impl FnMut(&World) -> bool,
    ) -> bool {
        let end = self.now() + counts;
        let bound = self.steps + 20_000;
        loop {
            assert!(self.steps < bound, "it doesn't end");
            self.step();
            if done(self) {
                return true;
            }
            if self.now() >= end {
                return false;
            }
            if self.wait.is_none_or(|wait| self.rig.is_over(&wait)) {
                self.turns += 1;
                self.wait = Some(quiet::count(|| program.turn()));
                continue;
            }
            let wait = self.wait.map_or(u64::MAX, |w| w.until);
            let next = self.due().min(wait).min(end);
            self.rig.node.pass(next.saturating_sub(self.now()).max(1));
        }
    }

    /// Runs until the time service has a date, or for so long at most.
    /// Whether it has one.
    pub fn go_for_a_date(&mut self, program: &mut Program, counts: u64) -> bool {
        self.go(program, counts, |w| w.off().is_some())
    }

    /// How far the time service's date is from the true time.
    pub fn off(&self) -> Option<i128> {
        self.rig.time.service.borrow().off()
    }

    /// The date that the time service has is right, to within what it says
    /// of itself, and so was each time that was handed in, to within a
    /// second.
    pub fn is_right(&self) {
        let time = self.rig.time.service.borrow();
        let off = time.off().expect("a date").unsigned_abs();
        let status = time.clock.status(self.now() * MS);
        let guess = status.guess.expect("a date");
        assert!(off <= u128::from(guess.uncertainty), "{off} ns");
        self.no_false_time(&time);
    }

    /// There is no date, and nobody ever handed in a false one.
    pub fn has_no_date(&self) {
        let time = self.rig.time.service.borrow();
        assert_eq!(time.off(), None);
        self.no_false_time(&time);
    }

    fn no_false_time(&self, time: &keeper::Keeper) {
        for (wrong, _) in &time.handed {
            assert!(wrong.unsigned_abs() < u128::from(S), "{wrong} ns");
        }
    }

    /// What the program told the time service.
    pub fn said(&self) -> Vec<NetworkState> {
        self.rig.time.service.borrow().said.clone()
    }

    /// How many lines of the log have this.
    pub fn lines(&self, part: &str) -> usize {
        let lines = self.rig.lines();
        lines.iter().filter(|l| l.contains(part)).count()
    }

    /// All connections that came to the servers.
    pub fn connections(&self) -> u32 {
        self.servers.iter().map(|s| s.did.connections).sum()
    }

    /// The program is over. What was its own is given back, and its heap
    /// stayed under its bound.
    pub fn end(self, program: Program) {
        quiet::count(|| drop(program));
        self.rig.check();
        let most = quiet::most();
        assert!(most < HEAP, "{most} octets");
    }
}
