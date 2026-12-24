// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worker on the kernel for tests: a process of its own with the real
//! server of `aspis-session`, the driver beside it ([`card`]), clients with
//! the generated client of `aspis.net.udp`, and on the cable a peer, which
//! is a router and every other node.
//!
//! A count is a millisecond. Time passes only where a test says so
//! ([`World::run_for`]) and where something waits.

// Each test binary uses a part of it.
#![allow(dead_code)]

pub mod card;
pub mod seeds;

use core::net::Ipv6Addr;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    rc::Rc,
};

use aspis_call::{
    MAX_INLINE, authorize::Bootstrap, grants::Groups, limits::Timing, server::Issue,
    session::Object,
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    lifecycle::v1 as lifecycle,
    net::udp::v1::{
        self as udp,
        errors::Error,
        methods::{open, receive, send, sent, state},
        types,
    },
};
use aspis_ip_server::{
    Flow, Fresh, Machine, Note, Slots, Woken, Worker, clients,
    draws::Tries,
    serve,
    serving::{LIFECYCLE, LIMITS, SERVED, Tables},
};
use aspis_net::{
    Keep, Prefix,
    policy::{NETWORK_SERVER, TEST_CLIENT, TEST_CONFINED},
    stack::Config,
    testing::{self, Frame, announcement, neighbor, prefix_option},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Caller, Kernel, Parts, Server, Session, Space, Stop, Turn, Until, Want,
    testing::{Fault, Node, Op, Thread, Window},
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Deadline},
    error::{CallError, RpcError},
    view::{Array, Seq, Unknown},
};

use card::{SLOT, Shared, Watch};

pub const HZ: u64 = 1_000;
pub const SECOND: u64 = HZ;

/// The prefix that the peer announces as a router, and a node in it.
pub const NET: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x75, 0, 0, 0, 0, 0);
pub const NEAR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x75, 0, 0, 0, 0, 0x99);
/// A node behind the router.
pub const FAR: Ipv6Addr = testing::FAR;
/// The only prefix of [`TEST_CONFINED`], and a node in it.
pub const CONFINED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc75, 3, 0, 0, 0, 9);
/// Nobody answers for this address, which is on the link.
pub const DEAD: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x75, 0, 0, 0, 0, 0xdead);
/// The other end's port.
pub const PORT: u16 = 4_433;

/// The worker's slots.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const GRANT: u64 = 3;
/// An eventcount that never advances, which stands for none.
const QUIET: u64 = 4;
/// A client's.
const ITS_GRANT: u64 = 3;

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

fn space(k: &Thread) -> &'static Space {
    // The worker is the node's as long as the node lasts.
    Box::leak(Box::new(Space::new(&mut k.slots())))
}

// ---- The process ---------------------------------------------------------

/// What the worker told its process.
#[derive(Default)]
pub struct Told {
    pub notes: Vec<(u64, Note)>,
    pub keeps: Vec<Keep>,
    pub usable: Vec<(u64, bool)>,
    /// The places whose flows were made.
    pub made: Vec<usize>,
    pub attached: u32,
    pub detached: u32,
    /// Overwrites each slot of a client's once it was read, as a client that
    /// writes into what it handed over.
    pub scribble: bool,
    /// The octets that were read from clients' slots.
    pub read: u64,
}

/// The entropy service, as the worker's process sees it.
#[derive(Default)]
pub struct Entropy {
    /// How often the node was restored, and how often when the worker's
    /// octets were drawn.
    pub restores: u64,
    pub seen: u64,
    /// It has no new octets, as before its reseed.
    pub quiet: bool,
    /// The next restore that is noticed makes this machine a copy.
    pub copied: bool,
    /// So many restores come while the next octets are drawn.
    pub meanwhile: u32,
    /// The last answer was "not yet".
    pub waits: bool,
    /// Draws, each of which gives other octets, and when each was asked for.
    pub draws: u32,
    pub asked: Vec<u64>,
    /// How long a draw takes, the bind and all, and the limits of the tries.
    /// Without them it takes no time.
    pub takes: Option<(u64, Tries)>,
}

impl Entropy {
    /// The node was restored.
    pub fn restore(&mut self) {
        self.restores += 1;
    }

    /// Whether the octets are still good, or else how long the next draw
    /// takes, and whether it has that long.
    fn draw(&mut self) -> Option<(u64, bool)> {
        if !self.waits && self.restores == self.seen {
            return None;
        }
        let Some((takes, tries)) = &mut self.takes else {
            return Some((0, true));
        };
        let limit = tries.limit_ms();
        if *takes <= limit {
            tries.done();
            Some((*takes, true))
        } else {
            tries.late();
            Some((limit, false))
        }
    }

    fn fresh(&mut self, now: u64, in_time: bool) -> Fresh {
        self.asked.push(now);
        if !in_time {
            self.waits = true;
            return Fresh::NotYet;
        }
        self.waits = self.quiet || self.meanwhile > 0;
        if self.meanwhile > 0 {
            self.meanwhile -= 1;
            self.restores += 1;
        }
        if self.waits {
            return Fresh::NotYet;
        }
        self.draws += 1;
        self.seen = self.restores;
        let mut octets = [0xC7; 32];
        octets[..4].copy_from_slice(&self.draws.to_be_bytes());
        Fresh::Drawn {
            octets,
            copied: std::mem::take(&mut self.copied),
        }
    }
}

pub struct Host {
    entropy: Rc<RefCell<Entropy>>,
    k: Thread,
    space: &'static Space,
    card: Shared,
    watch: Rc<Watch>,
    told: Rc<RefCell<Told>>,
}

/// The driver's memory, as the worker's process maps it.
pub struct Mapped {
    k: Thread,
    window: Window,
    caps: [CSlot; 2],
    card: Shared,
    watch: Rc<Watch>,
}

impl Mapped {
    /// Checks a touch: that an answer covers it, that the memory is there,
    /// and that the slot is the worker's.
    fn touch(&self, at: usize, len: usize, writes: bool) {
        self.watch.touch();
        assert!(self.window.is_there(), "the driver's memory has gone");
        assert!(at.is_multiple_of(SLOT) && len <= SLOT);
        self.card.borrow().check_touch(at / SLOT, writes);
        self.k.node().pass(self.watch.cost.get());
    }
}

impl Slots for Mapped {
    fn read(&mut self, at: usize, to: &mut [u8]) -> bool {
        self.touch(at, to.len(), false);
        self.window.read(at as u64, to)
    }

    fn write(&mut self, at: usize, from: &[u8]) -> bool {
        self.touch(at, from.len(), true);
        self.k.write(&self.window, at as u64, from)
    }
}

/// A flow's memory and its eventcount.
pub struct Lent {
    k: Thread,
    space: &'static Space,
    /// What it was made with, and what a client gets.
    memory: [CSlot; 2],
    events: [CSlot; 2],
    window: Window,
    told: Rc<RefCell<Told>>,
}

impl Lent {
    fn share(&self) {
        let both = Rights(Rights::READ.0 | Rights::WRITE.0);
        self.k.copy(self.memory[0], self.memory[1], both).unwrap();
        let read = Rights::READ;
        self.k.copy(self.events[0], self.events[1], read).unwrap();
    }
}

impl Flow for Lent {
    fn take_back(&mut self) {
        for lent in [self.memory[1], self.events[1]] {
            assert!(self.k.revoke(lent) && self.k.delete(lent));
        }
        self.share();
    }

    fn clear(&mut self) {
        let zeros = vec![0; clients::OCTETS];
        assert!(self.k.write(&self.window, 0, &zeros));
    }

    fn read(&mut self, at: usize, to: &mut [u8]) {
        assert!(self.window.read(at as u64, to));
        let mut told = self.told.borrow_mut();
        told.read += to.len() as u64;
        if told.scribble {
            let other = vec![0xEE; SLOT];
            assert!(self.k.write(&self.window, at as u64, &other));
        }
    }

    fn write(&mut self, at: usize, from: &[u8]) {
        assert!(self.k.write(&self.window, at as u64, from));
    }

    fn advance(&mut self) {
        assert!(self.k.advance(self.events[0]));
    }

    fn lend(&mut self) -> (&CSlot, &CSlot) {
        (&self.memory[1], &self.events[1])
    }
}

impl Machine for Host {
    type Slots = Mapped;
    type Flow = Lent;

    fn attach(&mut self, frames: CSlot, events: CSlot, octets: usize) -> Option<Mapped> {
        let caps = [frames, events];
        let pages = octets.div_ceil(4096) as u64;
        let window = self.k.map(frames, 0, pages, true);
        let (Some(window), Some(_)) = (window, self.k.count(events)) else {
            caps.iter().for_each(|c| self.space.discard(&self.k, *c));
            return None;
        };
        self.k.node().bind(&self.k, self.k.slot(ENDPOINT), events);
        self.told.borrow_mut().attached += 1;
        Some(Mapped {
            k: self.k.clone(),
            window,
            caps,
            card: self.card.clone(),
            watch: self.watch.clone(),
        })
    }

    fn detach(&mut self, slots: Mapped) {
        let k = &self.k;
        k.unmap(&slots.window);
        k.node().bind(k, k.slot(ENDPOINT), k.slot(QUIET));
        slots.caps.iter().for_each(|c| self.space.discard(k, *c));
        self.told.borrow_mut().detached += 1;
    }

    fn flow(&mut self, place: usize) -> Lent {
        self.told.borrow_mut().made.push(place);
        let alloc = || self.space.alloc().expect("a free slot");
        let (memory, events) = ([alloc(), alloc()], [alloc(), alloc()]);
        let pages = clients::OCTETS / 4096;
        self.k.memory(memory[0], pages);
        self.k.eventcount(events[0]);
        let window = self.k.map(memory[0], 0, pages as u64, true);
        let lent = Lent {
            k: self.k.clone(),
            space: self.space,
            memory,
            events,
            window: window.expect("its own memory"),
            told: self.told.clone(),
        };
        lent.share();
        lent
    }

    fn keep(&mut self, keep: &Keep) {
        self.told.borrow_mut().keeps.push(keep.clone());
    }

    fn fresh(&mut self) -> Fresh {
        let start = self.k.now();
        let Some((takes, in_time)) = self.entropy.borrow_mut().draw() else {
            return Fresh::Same;
        };
        // One count is a millisecond here.
        self.k.node().pass(takes);
        self.entropy.borrow_mut().fresh(start, in_time)
    }

    fn log(&mut self, note: Note) {
        let _ = note.to_string();
        self.told.borrow_mut().notes.push((self.k.now(), note));
    }

    fn usable(&mut self, is: bool) {
        self.told.borrow_mut().usable.push((self.k.now(), is));
    }
}

/// The worker's process.
pub struct Inside {
    server: Tables<'static, Thread>,
    pub worker: Worker<'static, Thread, Host>,
    buf: [u8; MAX_INLINE],
}

/// One turn of the server. None when there is nothing.
fn turn(
    server: &mut Tables<'static, Thread>,
    worker: &mut Worker<'static, Thread, Host>,
    buf: &mut [u8; MAX_INLINE],
    watch: &Watch,
) -> Option<Woken> {
    // What was answered before a wait covers nothing after it.
    watch.left.set(0);
    let turn = server.turn(worker, buf);
    watch.left.set(0);
    match turn {
        Turn::Message => {
            let (core, _) = server.split();
            worker.drop_ended(|badge| core.knows(badge));
            Some(Woken::Message)
        }
        Turn::Advance(_) => Some(Woken::Advance),
        Turn::TimedOut => unreachable!("a turn without a deadline"),
        Turn::Stop(Stop::Canceled) => None,
        Turn::Stop(why) => panic!("the server stopped: {why:?}"),
    }
}

// ---- The world -----------------------------------------------------------

/// A datagram on the cable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Datagram {
    pub source: Ipv6Addr,
    pub source_port: u16,
    pub remote: Ipv6Addr,
    pub remote_port: u16,
    pub ecn: u8,
    pub data: Vec<u8>,
}

/// The node at the other end of the cable: a router, and everybody else.
pub struct Peer {
    /// It answers those that look for a router.
    pub routes: bool,
    /// It says that there is a DHCPv6 server.
    pub manages: bool,
    /// It says nothing at all.
    pub silent: bool,
    /// Addresses for which nobody answers.
    pub dead: BTreeSet<Ipv6Addr>,
    /// What it was sent.
    pub got: Vec<Datagram>,
    /// Frames of each kind: solicitations for a router and for a neighbor.
    pub searches: u64,
    pub solicitations: u64,
    /// The nonce of each probe for an address, and the number of each
    /// question to a DHCPv6 server.
    pub nonces: Vec<(u64, Vec<u8>)>,
    pub transactions: Vec<(u64, Vec<u8>)>,
    /// How many frames came, and a hash of all.
    pub frames: u64,
    pub digest: u64,
}

pub struct World {
    pub node: Node,
    pub card: Shared,
    pub watch: Rc<Watch>,
    pub k: Thread,
    pub space: &'static Space,
    pub inside: Rc<RefCell<Inside>>,
    pub told: Rc<RefCell<Told>>,
    pub entropy: Rc<RefCell<Entropy>>,
    pub peer: Peer,
    root: Thread,
    minter: grants::Client<Session<'static, Thread>>,
    minted: u32,
    /// The driver's calls go wrong: how many since the last look.
    pub faults: Rc<Cell<u32>>,
    /// Those that a test asked for, and that didn't happen yet.
    pub armed: Rc<Cell<u32>>,
}

fn caller(
    k: &Thread,
    space: &'static Space,
    prefix: fn() -> Option<[u8; 8]>,
) -> Caller<'static, Thread> {
    Caller {
        kernel: k.clone(),
        space,
        prefix,
        timing: Timing::at(HZ),
    }
}

pub const PLAIN: Config = Config {
    counts: HZ,
    address: None,
    gateway: None,
};

impl World {
    pub fn new() -> World {
        World::with(PLAIN, None, 1)
    }

    /// `seed` is the worker's draw from the entropy service.
    pub fn with(config: Config, keep: Option<Keep>, seed: u8) -> World {
        let node = Node::new();
        let card = card::start(&node);
        let k = node.process();
        let endpoint = k.slot(ENDPOINT);
        k.endpoint(endpoint);
        k.reply_object(k.slot(REPLY));
        k.eventcount(k.slot(QUIET));
        card.borrow().grant(&k, k.slot(GRANT));
        let space = space(&k);
        let of = caller(&k, space, || Some(*b"server01"));
        let parts = Parts {
            endpoint,
            reply: k.slot(REPLY),
            limits: LIMITS,
            epoch: 1,
            served: &SERVED,
            long: None,
        };
        let mut server: Tables<'static, Thread> =
            Server::start(parts, &of, Bootstrap).expect("it starts");
        let watch = card.borrow().watch.clone();
        let told: Rc<RefCell<Told>> = Rc::default();
        let entropy: Rc<RefCell<Entropy>> = Rc::default();
        let host = Host {
            entropy: entropy.clone(),
            k: k.clone(),
            space,
            card: card.clone(),
            watch: watch.clone(),
            told: told.clone(),
        };
        let worker = Worker::new(&of, k.slot(GRANT), config, keep, &[seed; 32], host);

        // The root server has the session that mints grants.
        let root = node.process();
        let its = root.slot(1);
        let (core, port) = server.split();
        let minter = core.issue_minter(port).expect("a minter").cap;
        node.give((&k, minter), (&root, its), Rights(15), 0);
        space.discard(&k, minter);
        let minter = grants::Client {
            channel: Session::new(
                &caller(&root, self::space(&root), || Some(*b"rootserv")),
                its,
                0,
            ),
        };

        let inside = Rc::new(RefCell::new(Inside {
            server,
            worker,
            buf: [0; MAX_INLINE],
        }));
        let w = World {
            node,
            card,
            watch,
            k,
            space,
            inside,
            told,
            entropy,
            peer: Peer {
                routes: true,
                manages: false,
                silent: false,
                dead: [DEAD].into(),
                got: Vec::new(),
                searches: 0,
                solicitations: 0,
                nonces: Vec::new(),
                transactions: Vec::new(),
                frames: 0,
                digest: 0,
            },
            root,
            minter,
            minted: 0,
            faults: Rc::default(),
            armed: Rc::default(),
        };
        w.answers();
        w
    }

    /// The root server's session, to ask whether the server still takes calls.
    pub fn lifecycle(&self) -> lifecycle::Client<Session<'static, Thread>> {
        let issue = Issue {
            served: LIFECYCLE,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "root server",
        };
        let mut inside = self.inside.borrow_mut();
        let (core, port) = inside.server.split();
        let payer = core.open_account().expect("an account");
        let made = core.issue(payer, issue, port).expect("a session").cap;
        // There is one for the root server, and no more.
        assert!(core.open_account().is_none());
        let its = self.root.slot(2);
        self.node
            .give((&self.k, made), (&self.root, its), Rights(15), 0);
        self.space.discard(&self.k, made);
        lifecycle::Client {
            channel: Session::new(
                &caller(&self.root, space(&self.root), || Some(*b"rootserv")),
                its,
                lifecycle::MINOR,
            ),
        }
    }

    /// The worker serves whoever calls: it takes turns until the message was
    /// served, and does what follows it.
    pub fn answers(&self) {
        let (inside, watch) = (self.inside.clone(), self.watch.clone());
        self.node.serve(&self.k, self.k.slot(ENDPOINT), move || {
            let mut inside = inside.borrow_mut();
            let Inside {
                server,
                worker,
                buf,
            } = &mut *inside;
            let mut served = false;
            serve(worker, |worker, _| {
                if served {
                    return Woken::Stopped;
                }
                let woken = turn(server, worker, buf, &watch);
                served = woken == Some(Woken::Message);
                woken.unwrap_or(Woken::Stopped)
            });
        });
    }

    pub fn now(&self) -> u64 {
        self.node.now()
    }

    /// Runs the worker until it rests, and no time passes but what its calls
    /// take. How many turns there were.
    pub fn run(&self) -> u32 {
        self.run_until(u64::MAX)
    }

    /// The same, but until this count at most: with a slow driver the worker
    /// may never rest.
    fn run_until(&self, end: u64) -> u32 {
        let mut turns = 0;
        let mut rests = false;
        let mut inside = self.inside.borrow_mut();
        let Inside {
            server,
            worker,
            buf,
        } = &mut *inside;
        serve(worker, |worker, due| {
            turns += 1;
            assert!(turns <= 2_000, "the worker doesn't rest");
            if turns > 1 && self.node.now() >= end {
                return Woken::Stopped;
            }
            match turn(server, worker, buf, &self.watch) {
                Some(woken) => woken,
                None if due <= self.node.now() => Woken::TimedOut,
                None => {
                    rests = true;
                    Woken::Stopped
                }
            }
        });
        if rests {
            assert!(!worker.is_busy(), "it rests with work left");
            let told = self.told.borrow();
            if told.attached > told.detached {
                assert_eq!(self.card.borrow().held(), 0, "it rests with a slot");
            }
        }
        worker.audit().expect("each slot is in one place");
        turns
    }

    /// So many turns at most, which may end anywhere.
    pub fn turns(&self, most: u32) {
        let mut turns = 0;
        let mut inside = self.inside.borrow_mut();
        let Inside {
            server,
            worker,
            buf,
        } = &mut *inside;
        serve(worker, |worker, due| {
            turns += 1;
            if turns > most {
                return Woken::Stopped;
            }
            match turn(server, worker, buf, &self.watch) {
                Some(woken) => woken,
                None if due <= self.node.now() => Woken::TimedOut,
                None => Woken::Stopped,
            }
        });
        worker.audit().expect("each slot is in one place");
    }

    /// Lets this much time pass, with everybody at work.
    pub fn run_for(&mut self, counts: u64) {
        let end = self.now() + counts;
        for _ in 0..4_000 {
            self.run_until(end.max(self.now() + 1));
            let answered = self.answer();
            let now = self.now();
            if now >= end && (!answered || now > end) {
                return;
            }
            if answered {
                continue;
            }
            let due = self.inside.borrow().worker.due();
            self.node.pass(due.min(end).saturating_sub(now));
        }
        panic!("the world doesn't rest");
    }

    /// A world whose network is usable, from an address that the router's
    /// prefix gave.
    pub fn up() -> World {
        let mut w = World::new();
        w.run_for(5 * SECOND);
        assert!(w.is_usable(), "{:?}", w.told.borrow().notes);
        w
    }

    pub fn is_usable(&self) -> bool {
        self.told.borrow().usable.last().is_some_and(|u| u.1)
    }

    /// The node's own address in the router's prefix.
    pub fn address(&self) -> Ipv6Addr {
        self.its_address().expect("an address")
    }

    pub fn has_address(&self) -> bool {
        self.its_address().is_some()
    }

    fn its_address(&self) -> Option<Ipv6Addr> {
        let inside = self.inside.borrow();
        let mut all = inside.worker.stack().addresses().map(|a| a.0);
        all.find(|ip| ip.segments()[..4] == NET.segments()[..4])
    }

    /// The peer looks at what came, and answers. Whether there was anything.
    pub fn answer(&mut self) -> bool {
        let mut any = false;
        for _ in 0..2_000 {
            let Some(frame) = self.card.borrow_mut().wire.pop_front() else {
                return any;
            };
            any = true;
            self.look_at(&frame);
        }
        panic!("the peer has frames without end");
    }

    pub fn arrive(&self, frame: &Frame) -> bool {
        self.card.borrow_mut().arrive(&frame.octets())
    }

    fn look_at(&mut self, f: &[u8]) {
        self.peer.frames += 1;
        for o in f {
            self.peer.digest = (self.peer.digest ^ u64::from(*o)).wrapping_mul(0x100_0000_01b3);
        }
        let mac = self.card.borrow().mac;
        assert_eq!(f[6..12], mac, "a frame from another card");
        assert_eq!(f[12..14], [0x86, 0xdd]);
        let ip = |at: usize| -> Ipv6Addr {
            let o: [u8; 16] = f[at..at + 16].try_into().unwrap();
            o.into()
        };
        let (source, to) = (ip(22), ip(38));
        let now = self.now();
        match (f[20], f.get(54), source.is_unspecified()) {
            // Its only option.
            (58, Some(135), true) => {
                assert_eq!(f[78..80], [14, 1]);
                self.peer.nonces.push((now, f[80..86].to_vec()));
            }
            (17, _, _) if f[56..58] == 547u16.to_be_bytes() => {
                self.peer.transactions.push((now, f[63..66].to_vec()));
            }
            _ => {}
        }
        if self.peer.silent {
            return;
        }
        let near = |d: Ipv6Addr, packet| Frame::new(d, 255, 58, packet);
        match (f[20], f.get(54)) {
            (17, _) => {
                let packet = &f[54..];
                assert_eq!(testing::checksum(source, to, 17, packet), 0);
                let port = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
                let length = usize::from(port(4));
                assert_eq!(length, packet.len(), "its own length");
                // What it asks a DHCPv6 server isn't a client's.
                if port(2) != 547 {
                    self.peer.got.push(Datagram {
                        source,
                        source_port: port(0),
                        remote: to,
                        remote_port: port(2),
                        ecn: f[15] >> 4 & 3,
                        data: packet[8..].to_vec(),
                    });
                }
            }
            (58, Some(133)) => {
                self.peer.searches += 1;
                if self.peer.routes {
                    self.announce();
                }
            }
            (58, Some(135)) => {
                self.peer.solicitations += 1;
                let target = ip(62);
                let ours = source.is_unspecified();
                if !ours && !self.peer.dead.contains(&target) {
                    let mut options = vec![2, 1];
                    options.extend(testing::PEER_MAC.0);
                    // Without the first flag a router would be none any more.
                    let flags = if target == testing::PEER { 0xe0 } else { 0x60 };
                    let packet = neighbor(136, flags, target, &options);
                    self.arrive(&near(source, packet).from(target).with(|f| f.to.0 = mac));
                }
            }
            _ => {}
        }
    }

    /// The router announces itself and its prefix.
    pub fn announce(&self) {
        let mut options = testing::link_option(1, testing::PEER_MAC);
        options.extend(prefix_option(NET, 64, 0xc0, 86_400, 14_400));
        let flags = if self.peer.manages { 0xc0 } else { 0 };
        let packet = announcement(flags, &options);
        self.arrive(&Frame::new(testing::NODES, 255, 58, packet));
    }

    /// A datagram comes for the port of a flow.
    pub fn datagram(&self, from: Ipv6Addr, port: u16, data: &[u8]) -> bool {
        let packet = testing::udp(PORT, port, data);
        let mac = self.card.borrow().mac;
        let frame = Frame::new(self.address(), 60, 17, packet).from(from);
        self.arrive(&frame.with(|f| f.to.0 = mac))
    }

    /// The worker's `n`th call to the driver from now, from 0, goes wrong.
    pub fn fault(&self, n: u32, fault: Fault) {
        let (watch, faults) = (self.watch.clone(), self.faults.clone());
        self.armed.set(self.armed.get() + 1);
        arm(self.k.clone(), n, fault, watch, faults, self.armed.clone());
    }

    /// The node is restored just before the worker's `n`th call to the driver
    /// from now.
    pub fn restore_at(&self, n: u32) {
        let (entropy, armed) = (self.entropy.clone(), self.armed.clone());
        armed.set(armed.get() + 1);
        after(self.k.clone(), n, move || {
            armed.set(armed.get() - 1);
            entropy.borrow_mut().restore();
            None
        });
    }

    /// The driver's run ends, just before it gets the worker's `n`th call
    /// from now, or just before its answer comes. Another begins at once.
    pub fn end_driver(&self, n: u32, before: bool) {
        let (k, card) = (self.k.clone(), self.card.clone());
        let (faults, armed) = (self.faults.clone(), self.armed.clone());
        armed.set(armed.get() + 1);
        after(k, n, move || {
            armed.set(armed.get() - 1);
            faults.set(faults.get() + 1);
            card.borrow_mut().ends();
            card.borrow().watch.deaf.set(!before);
            Some(if before { Fault::Gone } else { Fault::Exit })
        });
    }

    /// The driver advances its eventcount just before each of the worker's
    /// receives, for as long as this says so.
    pub fn flood(&self) -> Rc<Cell<bool>> {
        let on = Rc::new(Cell::new(true));
        advances(self.k.clone(), self.card.clone(), on.clone());
        on
    }

    /// The root server ends every session of a client, by its grant's
    /// number. The client's process goes on.
    pub fn end_sessions(&mut self, number: u32) {
        let req = minting::end_sessions::Request {
            number,
            unknown_: u(),
        };
        self.minter.end_sessions(&NOW, req).expect("they end");
    }

    /// Every slot of the process that the driver's side had is free again,
    /// but for a session that waits to be closed.
    pub fn check_no_driver(&self) {
        assert_eq!(self.k.mappings(), self.told.borrow().made.len());
        let told = self.told.borrow();
        assert_eq!(told.attached, told.detached);
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }

    // ---- Clients -------------------------------------------------------

    /// A client with a grant of this role.
    pub fn client(&mut self, role: Option<u32>) -> Client {
        let mut c = self.stranger(role);
        c.bind();
        c
    }

    /// The network server, and the two tests' clients.
    pub fn network_server(&mut self) -> Client {
        self.client(Some(NETWORK_SERVER.role))
    }

    pub fn tester(&mut self) -> Client {
        self.client(Some(TEST_CLIENT.role))
    }

    pub fn confined(&mut self) -> Client {
        self.client(Some(TEST_CONFINED.role))
    }

    fn stranger(&mut self, role: Option<u32>) -> Client {
        self.minted += 1;
        let number = self.minted;
        let k = self.node.process();
        let req = minting::mint::Request {
            number,
            object: None,
            role,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = self.minter.mint(&NOW, req).expect("a grant");
        let cap = got.caps.take(got.reply.grant).expect("a grant");
        let from = (&self.root, cap);
        self.node.give(from, (&k, k.slot(ITS_GRANT)), Rights(14), 0);
        let req = minting::allow::Request {
            number,
            allows: grants::types::Allowed {
                interface: udp::ID,
                major: 1,
                groups: None,
                unknown_: u(),
            },
            unknown_: u(),
        };
        self.minter.allow(&NOW, req).expect("it is allowed");
        let space = space(&k);
        let of = caller(&k, space, || Some(*b"client01"));
        Client {
            k,
            space,
            of,
            number,
            session: None,
            open: None,
            next: 0,
        }
    }

    /// The driver's calls since the last time.
    pub fn asked(&self) -> Vec<u16> {
        std::mem::take(&mut self.card.borrow_mut().asked)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // The closures have the node, and the node has them.
        self.node.stop(&self.k, self.k.slot(ENDPOINT));
        self.card.borrow().stop();
        self.node.end();
    }
}

fn is_call(op: &Op) -> bool {
    matches!(op, Op::Call(_))
}

fn advances(k: Thread, card: Shared, on: Rc<Cell<bool>>) {
    let again = k.clone();
    k.before(
        |op| matches!(op, Op::Recv),
        move || {
            if on.get() {
                card.borrow().advance();
                advances(again, card, on);
            }
            None
        },
    );
}

/// Runs `f` just before the worker's `n`th call from now.
fn after(k: Thread, n: u32, f: impl FnOnce() -> Option<Fault> + 'static) {
    let again = k.clone();
    k.before(is_call, move || {
        if n == 0 {
            return f();
        }
        after(again, n - 1, f);
        None
    });
}

fn arm(
    k: Thread,
    n: u32,
    fault: Fault,
    watch: Rc<Watch>,
    faults: Rc<Cell<u32>>,
    armed: Rc<Cell<u32>>,
) {
    after(k, n, move || {
        armed.set(armed.get() - 1);
        watch.left.set(0);
        // The driver answers what it got, and nobody hears it.
        use Fault::{CancelBefore, Gone, Refuse, TimeOutBefore};
        let unsent = matches!(fault, CancelBefore | Gone | Refuse | TimeOutBefore);
        watch.deaf.set(!unsent);
        faults.set(faults.get() + 1);
        Some(fault)
    });
}

/// Calls that wait as long as they may.
pub const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

/// What a client's call came to, if not an answer: the error's name.
pub type Refused = &'static str;

fn name(e: &CallError<'_, Error<'_>>) -> Refused {
    match e.app() {
        Some(Error::NotAllowed(_)) => "not_allowed",
        Some(Error::BadSlot(_)) => "bad_slot",
        Some(Error::BadLength(_)) => "bad_length",
        Some(Error::NotOpen(_)) => "not_open",
        Some(_) => "unknown",
        None => e.rpc().and_then(RpcError::name).unwrap_or("?"),
    }
}

/// What a client opened.
pub struct Opened {
    pub window: Window,
    pub events: CSlot,
    memory: CSlot,
    pub port: u16,
}

/// A client's process.
pub struct Client {
    pub k: Thread,
    space: &'static Space,
    of: Caller<'static, Thread>,
    /// Its grant's.
    pub number: u32,
    session: Option<udp::Client<Session<'static, Thread>>>,
    pub open: Option<Opened>,
    /// The next slot that [`Client::say`] takes.
    next: u16,
}

/// A datagram to send: its slot, its length, where to, and whether that is
/// unproved.
#[derive(Clone, Copy, Debug)]
pub struct Go {
    pub slot: u16,
    pub length: u16,
    pub to: Ipv6Addr,
    pub port: u16,
    pub local: Ipv6Addr,
    pub ecn: u8,
    pub unproved: bool,
}

pub fn go(slot: u16, length: u16, to: Ipv6Addr) -> Go {
    Go {
        slot,
        length,
        to,
        port: PORT,
        local: Ipv6Addr::UNSPECIFIED,
        ecn: 0,
        unproved: false,
    }
}

/// One that came.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Got {
    pub slot: u16,
    pub from: Ipv6Addr,
    pub port: u16,
    pub to: Ipv6Addr,
    pub ecn: u8,
    pub data: Vec<u8>,
}

/// What `state` says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Place {
    pub generation: u64,
    pub link_up: bool,
    pub max_payload: u16,
    pub addresses: Vec<(Ipv6Addr, u8)>,
    pub dns: Vec<Ipv6Addr>,
}

fn ip(octets: &types::Ip<'_>) -> Ipv6Addr {
    let all: Vec<u8> = octets.iter().collect();
    <[u8; 16]>::try_from(all).unwrap().into()
}

impl Client {
    pub fn bind(&mut self) {
        self.session = None;
        let grant = self.k.slot(ITS_GRANT);
        let mut b = Binder::new(&self.of, grant);
        let until = Until::At(self.k.now() + 5 * SECOND);
        let s = b.bind(&Want::all(&udp::META, "client"), until);
        self.session = Some(udp::Client {
            channel: s.expect("a session"),
        });
    }

    fn session(&mut self) -> &mut udp::Client<Session<'static, Thread>> {
        self.session.as_mut().expect("it is bound")
    }

    pub fn open(&mut self) -> Result<u16, Refused> {
        let space = self.space;
        let k = self.k.clone();
        let r = self.session().open(&NOW, open::Request { unknown_: u() });
        let mut got = r.map_err(|e| name(&e))?;
        let memory = got.caps.take(got.reply.datagrams).expect("memory");
        let events = got.caps.take(got.reply.events).expect("an eventcount");
        let port = got.reply.port;
        let slots = (got.reply.receive_slots, got.reply.send_slots);
        assert_eq!(slots, (32, 32));
        drop(got);
        if let Some(old) = self.open.take() {
            k.unmap(&old.window);
            space.discard(&k, old.memory);
            space.discard(&k, old.events);
        }
        let window = k.map(memory, 0, 32, true).expect("128 KiB");
        self.open = Some(Opened {
            window,
            events,
            memory,
            port,
        });
        self.next = 0;
        Ok(port)
    }

    pub fn state(&mut self) -> Place {
        let r = self.session().state(&NOW, state::Request { unknown_: u() });
        let r = r.expect("a state");
        Place {
            generation: r.generation,
            link_up: r.link_up,
            max_payload: r.max_payload,
            addresses: r
                .addresses
                .iter()
                .map(|a| (ip(&a.address), a.state.0))
                .collect(),
            dns: r.dns.iter().map(|d| ip(&d)).collect(),
        }
    }

    fn window(&self) -> &Window {
        &self.open.as_ref().expect("it is open").window
    }

    pub fn write(&self, slot: u16, data: &[u8]) {
        let at = u64::from(slot) * SLOT as u64;
        assert!(self.k.write(self.window(), at, data));
    }

    pub fn read(&self, slot: u16, length: u16) -> Vec<u8> {
        let mut data = vec![0; length.into()];
        assert!(self.window().read(u64::from(slot) * SLOT as u64, &mut data));
        data
    }

    /// Sends, and gives one result for each.
    pub fn send(&mut self, all: &[Go]) -> Result<Vec<u8>, Refused> {
        let ips: Vec<_> = all
            .iter()
            .map(|g| (g.to.octets(), g.local.octets()))
            .collect();
        let datagrams: Vec<_> = all
            .iter()
            .zip(&ips)
            .map(|(g, (to, local))| types::Datagram {
                slot: g.slot,
                length: g.length,
                remote: Array(Seq::Slice(to)),
                remote_port: g.port,
                local: Array(Seq::Slice(local)),
                ecn: g.ecn,
                unproved: g.unproved,
            })
            .collect();
        let req = send::Request {
            datagrams: Seq::Slice(&datagrams),
            unknown_: u(),
        };
        let r = self.session().send(&NOW, req).map_err(|e| name(&e))?;
        let results: Vec<u8> = r.results.iter().map(|r| r.0).collect();
        assert_eq!(usize::from(r.taken), results.len());
        assert_eq!(results.len(), all.len(), "it looks at all of them");
        Ok(results)
    }

    /// Writes this into the next send slot in turn, and sends it.
    pub fn say(&mut self, to: Ipv6Addr, data: &[u8]) -> u8 {
        let slot = 32 + self.next;
        self.next = (self.next + 1) % 32;
        self.write(slot, data);
        let r = self.send(&[go(slot, data.len() as u16, to)]);
        r.expect("the slot is its own")[0]
    }

    pub fn receive(&mut self, back: &[u16]) -> Result<Vec<Got>, Refused> {
        let req = receive::Request {
            give_back: Seq::Slice(back),
            unknown_: u(),
        };
        let r = self.session().receive(&NOW, req).map_err(|e| name(&e))?;
        let all: Vec<_> = r
            .datagrams
            .iter()
            .map(|d| {
                assert!(!d.unproved);
                let ends = (ip(&d.remote), d.remote_port, ip(&d.local));
                (d.slot, d.length, ends, d.ecn)
            })
            .collect();
        let all = all
            .into_iter()
            .map(|(slot, length, (from, port, to), ecn)| {
                let data = self.read(slot, length);
                Got {
                    slot,
                    from,
                    port,
                    to,
                    ecn,
                    data,
                }
            });
        Ok(all.collect())
    }

    /// Takes everything that came, and gives every slot back.
    pub fn take(&mut self) -> Vec<Got> {
        let mut all = Vec::new();
        let mut back = Vec::new();
        for _ in 0..20 {
            let some = self.receive(&back).expect("it has the flow");
            back = some.iter().map(|g| g.slot).collect();
            if some.is_empty() {
                return all;
            }
            all.extend(some);
        }
        panic!("datagrams without end");
    }

    pub fn sent(&mut self) -> Result<Vec<u16>, Refused> {
        let r = self.session().sent(&NOW, sent::Request { unknown_: u() });
        Ok(r.map_err(|e| name(&e))?.free.iter().collect())
    }

    /// How often its eventcount advanced.
    pub fn count(&self) -> u64 {
        self.count_if_any().expect("its eventcount")
    }

    /// The same. None once the eventcount was taken back.
    pub fn count_if_any(&self) -> Option<u64> {
        let events = self.open.as_ref().expect("it is open").events;
        self.k.count(events)
    }

    /// Its slots of what it opened last are still there.
    pub fn has_memory(&self) -> bool {
        self.window().is_there()
    }

    /// Closes its session.
    pub fn close(&mut self) {
        self.session = None;
    }
}

/// The accepted result, and the others.
pub const ACCEPTED: u8 = types::SendResult::ACCEPTED.0;
pub const NO_ROUTE: u8 = types::SendResult::NO_ROUTE.0;
pub const NO_ADDRESS: u8 = types::SendResult::NO_ADDRESS.0;
pub const UNREACHABLE: u8 = types::SendResult::UNREACHABLE.0;
pub const TOO_LONG: u8 = types::SendResult::TOO_LONG.0;
pub const NOT_ALLOWED: u8 = types::SendResult::NOT_ALLOWED.0;

/// A fixed address in [`NET`].
pub const FIXED: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x75, 0, 0, 0, 0, 7);
pub fn fixed() -> Config {
    Config {
        address: Some((FIXED, Prefix::slash_64(&NET))),
        ..PLAIN
    }
}
