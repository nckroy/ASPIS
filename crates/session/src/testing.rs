// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A kernel for host tests, behind the `testing` feature. No product crate
//! turns it on.
//!
//! A [`Node`] has a clock, kernel objects and processes. A [`Thread`] of a
//! process is a [`Kernel`], and every thread runs in the one host thread that
//! the test does.
//!
//! **A server runs inside its client's call.** A test registers the server's
//! turn ([`Node::serve`]): a closure that receives and answers with the
//! server's own `Thread`. A client's call queues its message and runs turns
//! until the call has ended. A receive with nothing queued and no deadline
//! returns [`RecvError::Canceled`], where a real one would wait, so a server
//! that loops until it is stopped serves as a turn too. One with a deadline
//! waits until then. While a turn runs, its
//! server is busy: a call to it from inside waits as a real one would.
//!
//! **Time passes only when something waits**, or when a test or a server says
//! so ([`Node::pass`]). A wait that nothing ends jumps to its deadline.
//! Without one it would last for ever, so it panics. A test can have
//! something happen at a count ([`Node::at`]), during a wait or a turn. A
//! caller whose deadline comes during a turn is told of it once the turn
//! ends, so the count has gone further by then than a real one would.
//!
//! **Failures** are scripted for each thread: for its next call or send
//! ([`Thread::fault`]), or for any operation by its number
//! ([`Thread::fault_at`]) or by what it is ([`Thread::before`]), which can
//! also have something else happen just before it.
//!
//! **A passive server's guardian** is one that never fails ([`Thread::mark`]):
//! a caller that leaves its delivered call is a rescue, counted at once. The
//! budgets of callers have no counterpart here.
//!
//! **Memory objects** have contents, and pages that are there once somebody
//! wrote or read them ([`Thread::memory`]). A mapping is a child of the
//! capability that it was made with, so a revoke takes it away, as the
//! kernel's does ([`Thread::map`]). A copy out of an object is one map, a read
//! for each piece and one unmap, and each is an operation that can fail, with
//! `aspis_rt::window::Copier`'s rules of whose doing it is. A write or a read
//! through a mapping is no operation. Where a real one would fault, a write
//! panics.
//!
//! What it holds to the kernel's rules: rights, badges, the derivation tree,
//! what a transfer does with receive slots, when a reply finds no caller, and
//! what destroying an object ends. `tests/fake.rs` holds its capability
//! operations to `kcap`'s, and those of its mappings. It has no scheduler, and
//! no preemption.

// A test's helper stops the test.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::indexing_slicing
)]

use std::{
    boxed::Box,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
    vec::Vec,
};

use aspis_call::{client::Stopped, header::peek, port::ALL_RIGHTS};
use aspis_rt::{
    ipc::Delivered,
    slots::{CSlot, Slots},
    window::CopyError,
};
use aspis_startup_block::SelfRecord;
use idl_rt::{
    cap::Rights,
    error::{LocalError, Outcome, RpcError},
    kernel::{Bounded, Bytes},
    meta::{Identity, Kind},
    rpc::v1::{errors::detail, types::SessionEnd},
};

use crate::{
    kernel::{Caps, Kernel, RecvError, ReplyError, WaitError, internal, unknown},
    space::Three,
};

/// The kernel interfaces of objects that tests use besides endpoints.
pub const MEMORY: &str = "aspis.kernel.memory";
pub const EVENTCOUNT: &str = "aspis.kernel.eventcount";
pub const REPLY: &str = "aspis.kernel.reply";
/// Memory that maps as any other, and that the kernel reads for nobody.
pub const DEVICE_MEMORY: &str = "aspis.kernel.device_memory";

/// A page of a memory object, in octets.
const PAGE: u64 = 4096;
/// The most octets of one read.
const PIECE: usize = 512;

/// What goes wrong with an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The kernel refuses it, and nothing is done.
    Refuse,
    /// The capability it is made on is gone. Any operation but a call or a
    /// send is refused. A map or a read fails as it does when the object is
    /// destroyed, which is its owner's doing. Any other fault of theirs is
    /// the copying process's own.
    Gone,
    /// The wait ends before the message is delivered.
    TimeOutBefore,
    CancelBefore,
    /// The server gets the message, and does what it does. The wait ends just
    /// before its answer comes.
    TimeOutAfter,
    CancelAfter,
    /// The same, but the server's reply object is destroyed.
    Exit,
    /// The answer comes, with its capabilities, and can't be read.
    Unreadable,
    /// The server gets the message, and the kernel returns a status that the
    /// library doesn't know.
    Unknown,
}

impl Fault {
    pub const ALL: [Fault; 9] = [
        Fault::Refuse,
        Fault::Gone,
        Fault::TimeOutBefore,
        Fault::CancelBefore,
        Fault::TimeOutAfter,
        Fault::CancelAfter,
        Fault::Exit,
        Fault::Unreadable,
        Fault::Unknown,
    ];
}

/// A message that a thread sent, whatever came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The address of the capability it was sent on.
    pub on: u64,
    pub octets: Vec<u8>,
    /// The addresses of its capabilities.
    pub caps: Vec<u64>,
    /// The kernel's deadline, not the header's.
    pub deadline: Option<u64>,
}

impl Sent {
    /// The method in its header.
    pub fn method(&self) -> u16 {
        peek(&self.octets).expect("a header").method
    }

    /// The request ID in a request's header.
    pub fn id(&self) -> [u8; 16] {
        self.octets[16..32].try_into().unwrap()
    }
}

/// An operation that a thread made, with the addresses of the slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Sleep(u64),
    Call(Sent),
    Send(Sent),
    NbSend(Sent),
    Recv,
    Reply {
        octets: Vec<u8>,
        caps: Vec<u64>,
    },
    ReplyRecv {
        octets: Vec<u8>,
        caps: Vec<u64>,
    },
    Mint {
        from: u64,
        to: u64,
        badge: u64,
    },
    Copy {
        from: u64,
        to: u64,
        rights: Rights,
    },
    Move {
        from: u64,
        to: u64,
    },
    Revoke(u64),
    Delete(u64),
    CancelSends(u64),
    Identify(u64),
    CallsOnly(u64),
    Advance(u64),
    Count(u64),
    Wait {
        target: u64,
        deadline: Option<u64>,
    },
    /// Of a copy: it maps these pages of the object in the slot, reads so
    /// many octets, and unmaps.
    Map {
        from: u64,
        first: u64,
        pages: u64,
    },
    ReadMemory(usize),
    Unmap,
}

/// What a slot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// The object, by a number of the node's.
    pub object: usize,
    /// None for an endpoint.
    pub interface: Option<&'static str>,
    pub badge: u64,
    pub rights: Rights,
}

/// A slot of a process: its process and its address.
type Place = (usize, u64);

/// The addresses from here on are those of a process's mappings, each of
/// which holds a capability, as in the kernel. No slot has one.
const MAPPINGS: u64 = 1 << 63;

/// A process's mapping of pages of a memory object, for as long as it is
/// there. Clones are the same mapping.
#[derive(Clone)]
pub struct Window {
    node: Node,
    at: Place,
    /// The object's first page that it maps, and how many.
    first: u64,
    pages: u64,
}

/// What a process copies out of others' objects with.
#[derive(Debug)]
pub struct Copier {
    /// The pages of its area. None once an unmap has failed.
    pages: Option<u64>,
}

impl Copier {
    /// The most octets that it copies at once.
    pub fn longest(&self) -> u64 {
        self.pages.map_or(0, |n| (n - 1) * PAGE + 1)
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    object: usize,
    badge: u64,
    rights: Rights,
    parent: Option<Place>,
}

enum Object {
    Endpoint {
        /// Messages that wait for a receive.
        queue: VecDeque<usize>,
        /// An eventcount bound to the server's thread, and the count that
        /// the last receive told of.
        bound: Option<(usize, u64)>,
        /// Marked calls-only, and then the count of its server's guardian.
        guarded: Option<&'static AtomicU64>,
    },
    /// The call it holds.
    Reply(Option<usize>),
    Eventcount(u64),
    Memory(Memory),
    Other(&'static str, bool),
    Destroyed,
}

struct Memory {
    /// None for one that isn't there. It reads as zeros once somebody
    /// touches it.
    pages: Vec<Option<Box<[u8; PAGE as usize]>>>,
    immutable: bool,
}

impl Memory {
    fn object(pages: usize, immutable: bool) -> Object {
        let pages = (0..pages).map(|_| None).collect();
        Object::Memory(Memory { pages, immutable })
    }

    /// The page that octet `at` is on, and where on it, once touched.
    fn touch(&mut self, at: u64) -> (&mut [u8; PAGE as usize], usize) {
        let page = &mut self.pages[usize::try_from(at / PAGE).unwrap()];
        let page = page.get_or_insert_with(|| Box::new([0; PAGE as usize]));
        (page, usize::try_from(at % PAGE).unwrap())
    }
}

/// How a message's wait ended.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum End {
    /// A send: the receiver has it.
    Taken,
    Answer(Delivered),
    TimedOut,
    Canceled,
    /// The reply object was destroyed.
    Exited,
    /// The capability or the endpoint is gone.
    Gone,
    Refused,
    Unknown,
}

struct Message {
    by: usize,
    is_call: bool,
    on: Place,
    endpoint: usize,
    badge: u64,
    octets: Vec<u8>,
    caps: Vec<u64>,
    grant: bool,
    receive: Vec<u64>,
    deadline: Option<u64>,
    delivered: bool,
    end: Option<End>,
    fault: Option<Fault>,
}

#[derive(Default)]
struct ThreadState {
    process: usize,
    served: u64,
    /// Operations so far.
    ops: usize,
    faults: Vec<(usize, Fault)>,
    next: VecDeque<Option<Fault>>,
    hooks: Vec<Hook>,
    arrivals: VecDeque<Event>,
    /// It waits for something other than a message.
    waits: bool,
    canceled: bool,
}

/// The most operations that a turn makes, with the turns that run within it.
/// Far more than any test needs: a server that loops fails its test here, and
/// doesn't fill the memory with its log.
const TURN_OPS: usize = 10_000;
/// The same for all that a node's threads do: a client that loops makes the
/// server run a turn each time.
const NODE_OPS: usize = 100_000;

type Turn = Box<dyn FnMut()>;
type Event = Box<dyn FnOnce()>;
/// Which operation it comes before, and what it does.
type Hook = (fn(&Op) -> bool, Box<dyn FnOnce() -> Option<Fault>>);

#[derive(Default)]
struct State {
    now: u64,
    objects: Vec<Object>,
    slots: BTreeMap<Place, Entry>,
    messages: Vec<Message>,
    threads: Vec<ThreadState>,
    processes: usize,
    turns: BTreeMap<usize, Turn>,
    /// The endpoints whose servers run a turn, which isn't in `turns` then.
    running: BTreeSet<usize>,
    /// Operations since the outermost turn began.
    turn_ops: usize,
    ops: usize,
    events: Vec<(u64, Event)>,
    log: Vec<(usize, Op)>,
    lost: usize,
    /// How many mappings were ever made.
    mapped: u64,
}

impl State {
    /// Ends a message's wait, once.
    fn end(&mut self, message: usize, end: End) {
        let m = &mut self.messages[message];
        if m.end.is_none() {
            let left = m.delivered && !matches!(end, End::Answer(_));
            m.end = Some(end);
            let endpoint = m.endpoint;
            if let Object::Endpoint { queue, guarded, .. } = &mut self.objects[endpoint] {
                queue.retain(|q| *q != message);
                // The caller took its context along, and the guardian lends
                // the server the spare before the server's next instruction.
                if let Some(rescues) = guarded.filter(|_| left) {
                    rescues.fetch_add(1, Ordering::Release);
                }
            }
        }
    }

    fn expire(&mut self) {
        for i in 0..self.messages.len() {
            if self.messages[i].deadline.is_some_and(|d| self.now >= d) {
                self.end(i, End::TimedOut);
            }
        }
    }

    /// Whether a receive on an endpoint would bring something, or find that
    /// it is gone.
    fn comes(&self, endpoint: usize) -> bool {
        match &self.objects[endpoint] {
            Object::Endpoint { queue, bound, .. } => {
                let advanced = |(ec, seen): &(usize, u64)| match self.objects[*ec] {
                    Object::Eventcount(n) => n > *seen,
                    _ => false,
                };
                !queue.is_empty() || bound.as_ref().is_some_and(advanced)
            }
            _ => true,
        }
    }

    fn put(&mut self, at: Place, e: Entry) {
        assert!(!self.slots.contains_key(&at), "slot {at:?} is full");
        self.slots.insert(at, e);
    }

    /// Empties a slot. What derives from it then derives from its parent.
    fn remove(&mut self, at: Place) {
        let Some(gone) = self.slots.remove(&at) else {
            return;
        };
        for e in self.slots.values_mut() {
            if e.parent == Some(at) {
                e.parent = gone.parent;
            }
        }
        if !self.slots.values().any(|e| e.object == gone.object) {
            self.destroy(gone.object);
        }
    }

    fn revoke(&mut self, at: Place) {
        let child = |s: &State| {
            let mut all = s.slots.iter();
            all.find(|(_, e)| e.parent == Some(at)).map(|(p, _)| *p)
        };
        while let Some(c) = child(self) {
            self.revoke(c);
            self.remove(c);
        }
    }

    fn destroy(&mut self, object: usize) {
        match std::mem::replace(&mut self.objects[object], Object::Destroyed) {
            Object::Endpoint { queue, .. } => {
                for m in queue {
                    self.end(m, End::Gone);
                }
            }
            Object::Reply(Some(m)) => self.end(m, End::Exited),
            _ => {}
        }
    }

    /// The kernel's transfer (`kcap::transfer`). Returns the count, the mask
    /// of those unwrapped, and the badges.
    fn transfer(
        &mut self,
        (from, caps): (usize, &[u64]),
        grant: bool,
        unwrap: Option<usize>,
        (to, receive): (usize, &[u64]),
    ) -> (u8, u8, Bounded<u64, 3>) {
        let mut badges = Bounded::new();
        let found: Vec<_> = caps.iter().map(|c| (from, *c)).collect();
        if !grant || found.iter().any(|c| !self.slots.contains_key(c)) {
            self.lost += caps.len();
            return (0, 0, badges);
        }
        let (mut count, mut unwrapped) = (0, 0);
        let mut free = receive.iter();
        for place in found {
            let e = self.slots[&place];
            if Some(e.object) == unwrap {
                unwrapped |= 1 << count;
                badges.push(e.badge).unwrap();
            } else {
                let Some(slot) = free.next().map(|s| (to, *s)) else {
                    break;
                };
                if self.slots.contains_key(&slot) {
                    break;
                }
                let parent = Some(place);
                self.put(slot, Entry { parent, ..e });
                badges.push(0).unwrap();
            }
            count += 1;
        }
        self.lost += caps.len() - usize::from(count);
        (count, unwrapped, badges)
    }
}

/// A node (module docs). Clones are the same one.
#[derive(Clone, Default)]
pub struct Node(Rc<RefCell<State>>);

impl Node {
    /// A node whose count is 1,000.
    pub fn new() -> Node {
        let n = Node::default();
        n.0.borrow_mut().now = 1_000;
        n
    }

    /// A new process, by its one thread. Its root CNode is a spawned
    /// process's.
    pub fn process(&self) -> Thread {
        let mut s = self.0.borrow_mut();
        s.processes += 1;
        let process = s.processes;
        s.threads.push(ThreadState {
            process,
            ..ThreadState::default()
        });
        Thread {
            node: self.clone(),
            id: s.threads.len() - 1,
        }
    }

    /// Another thread of a process, which has the same slots.
    pub fn thread(&self, of: &Thread) -> Thread {
        let mut s = self.0.borrow_mut();
        let process = s.threads[of.id].process;
        s.threads.push(ThreadState {
            process,
            ..ThreadState::default()
        });
        Thread {
            node: self.clone(),
            id: s.threads.len() - 1,
        }
    }

    pub fn now(&self) -> u64 {
        self.0.borrow().now
    }

    /// Empties the objects' memory and forgets the log, for a test that makes
    /// many nodes. A server that serves is its node's, and has the node, so
    /// neither ever goes.
    pub fn end(&self) {
        let mut s = self.0.borrow_mut();
        s.log = Vec::new();
        s.messages = Vec::new();
        for o in &mut s.objects {
            if let Object::Memory(m) = o {
                m.pages = Vec::new();
            }
        }
    }

    /// Lets time pass.
    pub fn pass(&self, counts: u64) {
        let now = self.now();
        self.go_to(now + counts);
    }

    /// Has something happen once the count reaches this.
    pub fn at(&self, count: u64, f: impl FnOnce() + 'static) {
        self.0.borrow_mut().events.push((count, Box::new(f)));
    }

    /// Lets the server of an endpoint, which a slot of `by` names, run this
    /// for each message, until [`Node::stop`].
    pub fn serve(&self, by: &Thread, endpoint: CSlot, turn: impl FnMut() + 'static) {
        let mut s = self.0.borrow_mut();
        let object = s.slots[&by.place(&s, endpoint)].object;
        s.turns.insert(object, Box::new(turn));
    }

    /// The endpoint's server stops answering. One that a turn stops ends
    /// with that turn.
    pub fn stop(&self, by: &Thread, endpoint: CSlot) {
        let mut s = self.0.borrow_mut();
        let object = s.slots[&by.place(&s, endpoint)].object;
        s.running.remove(&object);
        let turn = s.turns.remove(&object);
        drop(s);
        drop(turn);
    }

    /// Reports an eventcount's advances to whoever receives on an endpoint,
    /// as one bound to the receiver's thread.
    pub fn bind(&self, by: &Thread, endpoint: CSlot, eventcount: CSlot) {
        let mut s = self.0.borrow_mut();
        let of = s.slots[&by.place(&s, endpoint)].object;
        let ec = s.slots[&by.place(&s, eventcount)].object;
        let Object::Endpoint { bound, .. } = &mut s.objects[of] else {
            panic!("{endpoint:?} is no endpoint");
        };
        *bound = Some((ec, 0));
    }

    /// Gives another process a copy of a capability, with a badge if it isn't
    /// 0, as whoever spawned both does.
    pub fn give(&self, from: (&Thread, CSlot), to: (&Thread, CSlot), rights: Rights, badge: u64) {
        let mut s = self.0.borrow_mut();
        let (from, to) = (from.0.place(&s, from.1), to.0.place(&s, to.1));
        let e = s.slots[&from];
        let made = Entry {
            rights: Rights(e.rights.0 & rights.0),
            badge: if badge == 0 { e.badge } else { badge },
            parent: Some(from),
            ..e
        };
        s.put(to, made);
    }

    /// How many capabilities transfers left out, for want of an empty slot,
    /// of a right or of a capability.
    pub fn lost(&self) -> usize {
        self.0.borrow().lost
    }

    /// Moves the count on, and has what is due happen.
    fn go_to(&self, count: u64) {
        loop {
            let mut s = self.0.borrow_mut();
            let due = s.events.iter().enumerate().filter(|(_, e)| e.0 <= count);
            let Some(next) = due.min_by_key(|(i, e)| (e.0, *i)).map(|(i, _)| i) else {
                s.now = s.now.max(count);
                s.expire();
                return;
            };
            let (at, event) = s.events.remove(next);
            s.now = s.now.max(at);
            s.expire();
            drop(s);
            event();
        }
    }

    /// Waits until `done`, or until the deadline. False when that came first.
    fn wait(&self, deadline: Option<u64>, mut done: impl FnMut() -> bool) -> bool {
        loop {
            if done() {
                return true;
            }
            let next = self.0.borrow().events.iter().map(|e| e.0).min();
            let now = self.now();
            match (next, deadline) {
                (_, Some(d)) if now >= d => return false,
                (Some(n), d) if d.is_none_or(|d| n <= d) => self.go_to(n),
                (_, Some(d)) => self.go_to(d),
                (None, None) => panic!("a wait that nothing ends, with no deadline"),
                (Some(_), None) => unreachable!(),
            }
        }
    }

    /// Runs the turns of an endpoint's server while they get anywhere.
    fn run(&self, endpoint: usize, message: usize) {
        loop {
            let mut s = self.0.borrow_mut();
            if s.messages[message].end.is_some() {
                return;
            }
            let waiting = |s: &State| match &s.objects[endpoint] {
                Object::Endpoint { queue, .. } => queue.len(),
                _ => 0,
            };
            let before = waiting(&s);
            if before == 0 {
                return;
            }
            // While it runs it is taken out: a server that is busy.
            let Some(mut turn) = s.turns.remove(&endpoint) else {
                return;
            };
            if s.running.is_empty() {
                s.turn_ops = 0;
            }
            s.running.insert(endpoint);
            drop(s);
            turn();
            let mut s = self.0.borrow_mut();
            // It may have been stopped, or replaced.
            if s.running.remove(&endpoint) && !s.turns.contains_key(&endpoint) {
                s.turns.insert(endpoint, turn);
            }
            if waiting(&s) >= before {
                return;
            }
        }
    }
}

impl std::fmt::Debug for Window {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} pages from {}", self.pages, self.first)
    }
}

impl Window {
    /// Whether it is still mapped.
    pub fn is_there(&self) -> bool {
        self.node.0.borrow().slots.contains_key(&self.at)
    }

    /// What it maps, in octets.
    fn size(&self) -> u64 {
        self.pages * PAGE
    }

    /// Has `f` do something with each octet that lies in the range, which
    /// must be mapped. False when it isn't.
    fn each(&self, at: u64, len: usize, mut f: impl FnMut(usize, &mut u8)) -> bool {
        let mut s = self.node.0.borrow_mut();
        let Some(object) = s.slots.get(&self.at).map(|e| e.object) else {
            return false;
        };
        let Object::Memory(m) = &mut s.objects[object] else {
            return false;
        };
        if at.checked_add(len as u64).is_none_or(|e| e > self.size()) {
            return false;
        }
        for i in 0..len {
            let (page, on) = m.touch(self.first * PAGE + at + i as u64);
            f(i, &mut page[on]);
        }
        true
    }

    /// Reads through the mapping, as whoever has it can. False when it is
    /// gone, where a real read would fault.
    pub fn read(&self, at: u64, out: &mut [u8]) -> bool {
        self.each(at, out.len(), |i, b| out[i] = *b)
    }

    /// Reads as the kernel does for a copier: what isn't there stays so.
    fn resident(&self, at: u64, out: &mut [u8]) -> bool {
        let there = {
            let s = self.node.0.borrow();
            let object = s.slots.get(&self.at).map(|e| &s.objects[e.object]);
            let (first, last) = (at / PAGE, (at + out.len() as u64 - 1) / PAGE);
            match object {
                Some(Object::Memory(m)) => (self.first + first..=self.first + last)
                    .all(|p| m.pages[usize::try_from(p).unwrap()].is_some()),
                _ => false,
            }
        };
        there && self.read(at, out)
    }
}

/// A thread of a process of a node's: a [`Kernel`]. Clones are the same
/// thread.
#[derive(Clone)]
pub struct Thread {
    node: Node,
    id: usize,
}

/// What [`Kernel::serve`] returns.
pub struct Served {
    thread: Thread,
    before: u64,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.thread.state(|t| t.served = self.before);
    }
}

impl Thread {
    pub fn node(&self) -> &Node {
        &self.node
    }

    /// The kernel's transfer of capabilities, between slots of this process:
    /// how many moved, the mask of those that named the endpoint in `unwrap`,
    /// and the badges.
    pub fn transfer(
        &self,
        caps: &[CSlot],
        grant: bool,
        unwrap: Option<CSlot>,
        receive: &Three,
    ) -> (u8, u8, Bounded<u64, 3>) {
        let mut s = self.node.0.borrow_mut();
        let me = s.threads[self.id].process;
        let unwrap = unwrap.map(|e| s.slots[&(me, e.address)].object);
        let caps: Vec<u64> = caps.iter().map(|c| c.address).collect();
        let receive = receive.map(|r| r.address);
        s.transfer((me, &caps), grant, unwrap, (me, &receive))
    }

    /// Makes an anonymous memory object, with every right. None of its pages
    /// is there.
    pub fn memory(&self, at: CSlot, pages: usize) {
        self.create(at, Memory::object(pages, false), ALL_RIGHTS);
    }

    /// Maps pages of the object in a slot, as `memory/map` does: `write` asks
    /// for the write right too. None when the kernel would refuse.
    pub fn map(&self, from: CSlot, first: u64, pages: u64, write: bool) -> Option<Window> {
        let e = self.look(from, Rights::READ)?;
        let mut s = self.node.0.borrow_mut();
        let has = match &s.objects[e.object] {
            Object::Memory(m) if write && m.immutable => return None,
            Object::Memory(m) => m.pages.len() as u64,
            // Its size is nobody's business here.
            Object::Other(DEVICE_MEMORY, _) => u64::MAX / PAGE,
            _ => return None,
        };
        if pages == 0
            || first.checked_add(pages).is_none_or(|end| end > has)
            || (write && !e.rights.contains(Rights::WRITE))
        {
            return None;
        }
        s.mapped += 1;
        let parent = Some(self.place(&s, from));
        let at = (s.threads[self.id].process, MAPPINGS + s.mapped);
        s.put(at, Entry { parent, ..e });
        Some(Window {
            node: self.node.clone(),
            at,
            first,
            pages,
        })
    }

    /// Ends a mapping, and what derives from it.
    pub fn unmap(&self, w: &Window) {
        let mut s = self.node.0.borrow_mut();
        s.revoke(w.at);
        s.remove(w.at);
    }

    /// How many mappings the process has.
    pub fn mappings(&self) -> usize {
        let s = self.node.0.borrow();
        let mine = s.threads[self.id].process;
        s.slots
            .keys()
            .filter(|p| p.0 == mine && p.1 >= MAPPINGS)
            .count()
    }

    /// What copies out of others' objects, with room for so many pages.
    pub fn copier(&self, pages: u64) -> Copier {
        assert!(pages > 0);
        Copier { pages: Some(pages) }
    }

    /// How many pages of the memory object in a slot are there.
    pub fn resident(&self, at: CSlot) -> usize {
        let mut s = self.node.0.borrow_mut();
        let m = self.memory_at(&mut s, at);
        m.pages.iter().flatten().count()
    }

    /// Drops a page of the memory object in a slot, as `memory/decommit`
    /// does.
    pub fn decommit(&self, at: CSlot, page: usize) {
        let mut s = self.node.0.borrow_mut();
        self.memory_at(&mut s, at).pages[page] = None;
    }

    /// Destroys the object in a slot: every capability to it goes, and every
    /// mapping, as when the memory it was made from is revoked.
    pub fn destroy(&self, at: CSlot) {
        let mut s = self.node.0.borrow_mut();
        let object = s.slots[&self.place(&s, at)].object;
        s.slots.retain(|_, e| e.object != object);
        s.destroy(object);
    }

    fn memory_at<'s>(&self, s: &'s mut State, at: CSlot) -> &'s mut Memory {
        let object = s.slots[&self.place(s, at)].object;
        match &mut s.objects[object] {
            Object::Memory(m) => m,
            _ => panic!("{at:?} is no memory object"),
        }
    }

    /// What [`Kernel::copy_out`] does before it clears what it can't fill.
    /// The order of the checks is `aspis_rt::window::Copier`'s.
    fn copy_pieces(
        &self,
        copier: &mut Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        let len = out.len() as u64;
        if len == 0 {
            return Ok(());
        }
        if len > copier.longest() {
            return Err(CopyError::Ours);
        }
        let end = offset.checked_add(len).ok_or(CopyError::Theirs)?;
        let first = offset / PAGE;
        let pages = end.div_ceil(PAGE) - first;
        let whose = |f| match f {
            None => Ok(()),
            Some(Fault::Gone) => Err(CopyError::Theirs),
            Some(_) => Err(CopyError::Ours),
        };
        whose(self.op(Op::Map {
            from: from.address,
            first,
            pages,
        }))?;
        let window = self.map(from, first, pages, false);
        let window = window.ok_or(CopyError::Theirs)?;
        let mut at = offset - first * PAGE;
        let mut r = Ok(());
        for piece in out.chunks_mut(PIECE) {
            if !go_on() {
                r = Err(CopyError::Stopped);
                break;
            }
            r = whose(self.op(Op::ReadMemory(piece.len())));
            if r.is_ok() && !window.resident(at, piece) {
                r = Err(CopyError::Theirs);
            }
            if r.is_err() {
                break;
            }
            at += piece.len() as u64;
        }
        if self.op(Op::Unmap).is_some() {
            copier.pages = None;
        } else {
            self.unmap(&window);
        }
        r
    }

    /// The process's free slots, all 128 of them. Call it once.
    pub fn slots(&self) -> Slots {
        Slots::from_self(&SelfRecord {
            root_cnode: 1,
            radix: 8,
            guard_size: 56,
            first_free: 128,
            ..SelfRecord::default()
        })
        .unwrap()
    }

    /// A slot below the free ones, where a spawner puts what it gives.
    pub fn slot(&self, index: u64) -> CSlot {
        assert!((1..128).contains(&index));
        self.slots().slot(index).unwrap()
    }

    fn state<R>(&self, f: impl FnOnce(&mut ThreadState) -> R) -> R {
        f(&mut self.node.0.borrow_mut().threads[self.id])
    }

    fn place(&self, s: &State, slot: CSlot) -> Place {
        (s.threads[self.id].process, slot.address)
    }

    fn create(&self, at: CSlot, o: Object, rights: Rights) {
        let mut s = self.node.0.borrow_mut();
        s.objects.push(o);
        let object = s.objects.len() - 1;
        let at = self.place(&s, at);
        let e = Entry {
            object,
            badge: 0,
            rights,
            parent: None,
        };
        s.put(at, e);
    }

    /// Makes an endpoint, with every right.
    pub fn endpoint(&self, at: CSlot) {
        let queue = VecDeque::new();
        let o = Object::Endpoint {
            queue,
            bound: None,
            guarded: None,
        };
        self.create(at, o, ALL_RIGHTS);
    }

    /// Marks an endpoint calls-only. Its server is passive, and has a
    /// guardian that never fails: `rescues` grows by one each time the caller
    /// of a delivered call stops waiting before the answer.
    pub fn mark(&self, at: CSlot, rescues: &'static AtomicU64) {
        let mut s = self.node.0.borrow_mut();
        let object = s.slots[&self.place(&s, at)].object;
        match &mut s.objects[object] {
            Object::Endpoint { guarded, .. } => *guarded = Some(rescues),
            _ => panic!("{at:?} is no endpoint"),
        }
    }

    /// Puts a call in an endpoint's queue, that nobody of the test's waits
    /// for. Returns its number, for [`Thread::ended`].
    pub fn post(&self, on: CSlot, octets: &[u8]) -> usize {
        let e = self.look(on, Rights::WRITE).expect("a session");
        let mut s = self.node.0.borrow_mut();
        let on = self.place(&s, on);
        let number = s.messages.len();
        s.messages.push(Message {
            by: self.id,
            is_call: true,
            on,
            endpoint: e.object,
            badge: e.badge,
            octets: octets.into(),
            caps: Vec::new(),
            grant: false,
            receive: Vec::new(),
            deadline: None,
            delivered: false,
            end: None,
            fault: None,
        });
        if let Object::Endpoint { queue, .. } = &mut s.objects[e.object] {
            queue.push_back(number);
        }
        number
    }

    /// The answer to a posted call. None: it has none, and `Some(None)`: it
    /// ended without one.
    pub fn ended(&self, posted: usize) -> Option<Option<Vec<u8>>> {
        let s = self.node.0.borrow();
        s.messages[posted].end.as_ref().map(|e| match e {
            End::Answer(d) => Some(d.data.as_slice().into()),
            _ => None,
        })
    }

    /// Ends the wait of a posted call, as its deadline does.
    pub fn leave(&self, posted: usize) {
        self.node.0.borrow_mut().end(posted, End::TimedOut);
    }

    /// Runs `f` once, as soon as the thread's next receive has brought a
    /// message, before the thread's next instruction.
    pub fn on_arrival(&self, f: impl FnOnce() + 'static) {
        self.state(|t| t.arrivals.push_back(Box::new(f)));
    }

    /// Makes a reply object, with every right.
    pub fn reply_object(&self, at: CSlot) {
        self.create(at, Object::Reply(None), ALL_RIGHTS);
    }

    /// Makes an eventcount, whose count is 0, with every right.
    pub fn eventcount(&self, at: CSlot) {
        self.create(at, Object::Eventcount(0), ALL_RIGHTS);
    }

    /// Sets an eventcount's count, as that many advances would.
    pub fn count_to(&self, at: CSlot, count: u64) {
        let mut s = self.node.0.borrow_mut();
        let object = s.slots[&self.place(&s, at)].object;
        s.objects[object] = Object::Eventcount(count);
    }

    /// Makes an object of any other kind, by its interface, or a memory
    /// object of one page.
    pub fn object(&self, at: CSlot, interface: &'static str, rights: Rights, immutable: bool) {
        let o = match interface {
            MEMORY => Memory::object(1, immutable),
            _ => Object::Other(interface, immutable),
        };
        self.create(at, o, rights);
    }

    /// What a slot holds.
    pub fn holds(&self, at: CSlot) -> Option<Held> {
        let s = self.node.0.borrow();
        let e = s.slots.get(&self.place(&s, at))?;
        Some(Held {
            object: e.object,
            interface: match &s.objects[e.object] {
                Object::Endpoint { .. } => None,
                Object::Reply(_) => Some(REPLY),
                Object::Eventcount(_) => Some(EVENTCOUNT),
                Object::Memory(_) => Some(MEMORY),
                Object::Other(name, _) => Some(name),
                Object::Destroyed => panic!("a capability to an object that is gone"),
            },
            badge: e.badge,
            rights: e.rights,
        })
    }

    /// The addresses of the process's slots that hold something.
    pub fn full(&self) -> Vec<u64> {
        let s = self.node.0.borrow();
        let mine = s.threads[self.id].process;
        let slots = s.slots.keys().filter(|p| p.0 == mine && p.1 < MAPPINGS);
        slots.map(|p| p.1).collect()
    }

    /// Another thread of the same process. It has no slots of its own.
    pub fn another(&self) -> Thread {
        let mut s = self.node.0.borrow_mut();
        let process = s.threads[self.id].process;
        s.threads.push(ThreadState {
            process,
            ..ThreadState::default()
        });
        Thread {
            node: self.node.clone(),
            id: s.threads.len() - 1,
        }
    }

    /// The thread's next calls and sends go wrong like this, one each. With
    /// None, one goes well.
    pub fn fault<F: Into<Option<Fault>>>(&self, faults: impl IntoIterator<Item = F>) {
        self.state(|t| t.next.extend(faults.into_iter().map(Into::into)));
    }

    /// Forgets the faults of the thread's next calls and sends.
    pub fn no_faults(&self) {
        self.state(|t| t.next.clear());
    }

    /// The operation after `n` more goes wrong like this. One that a fault
    /// doesn't fit is refused.
    pub fn fault_at(&self, n: usize, fault: Fault) {
        self.state(|t| t.faults.push((t.ops + n, fault)));
    }

    /// Runs `f` once, just before the thread's next operation that `which`
    /// picks. That one then goes wrong as `f` says. Of several for one
    /// operation, only the first runs.
    pub fn before(&self, which: fn(&Op) -> bool, f: impl FnOnce() -> Option<Fault> + 'static) {
        self.state(|t| t.hooks.push((which, Box::new(f))));
    }

    /// Cancels what the thread waits for, if it waits.
    pub fn cancel(&self) {
        let mut s = self.node.0.borrow_mut();
        let mut all = s.messages.iter();
        let waits = all.position(|m| m.by == self.id && m.end.is_none());
        if let Some(m) = waits {
            s.end(m, End::Canceled);
        } else if s.threads[self.id].waits {
            s.threads[self.id].canceled = true;
        }
    }

    /// The operations that the thread made since the last time.
    pub fn take_ops(&self) -> Vec<Op> {
        let mut s = self.node.0.borrow_mut();
        let (mine, others) = std::mem::take(&mut s.log)
            .into_iter()
            .partition(|(t, _)| *t == self.id);
        s.log = others;
        let mine: Vec<(usize, Op)> = mine;
        mine.into_iter().map(|(_, op)| op).collect()
    }

    /// Records an operation, and says what goes wrong with it.
    fn op(&self, op: Op) -> Option<Fault> {
        let hook = self.state(|t| {
            let i = t.hooks.iter().position(|h| (h.0)(&op))?;
            Some(t.hooks.remove(i).1)
        });
        let hooked = hook.and_then(|f| f());
        let mut s = self.node.0.borrow_mut();
        let message = matches!(op, Op::Call(_) | Op::Send(_));
        if !s.running.is_empty() && !std::thread::panicking() {
            s.turn_ops += 1;
            assert!(s.turn_ops <= TURN_OPS, "a server's turn doesn't end");
        }
        if !std::thread::panicking() {
            s.ops += 1;
            assert!(s.ops <= NODE_OPS, "the test doesn't end");
        }
        s.log.push((self.id, op));
        let t = &mut s.threads[self.id];
        let n = t.ops;
        t.ops += 1;
        if let Some(i) = t.faults.iter().position(|f| f.0 == n) {
            return Some(t.faults.remove(i).1);
        }
        if hooked.is_some() {
            return hooked;
        }
        if message {
            t.next.pop_front().flatten()
        } else {
            None
        }
    }

    /// The capability in a slot, if it has these rights.
    fn look(&self, at: CSlot, rights: Rights) -> Option<Entry> {
        let s = self.node.0.borrow();
        let e = s.slots.get(&self.place(&s, at)).copied()?;
        e.rights.contains(rights).then_some(e)
    }

    /// Sends a message, and waits.
    fn message(&self, sent: Sent, on: CSlot, receive: Option<&Three>) -> Result<End, End> {
        let is_call = receive.is_some();
        let deadline = sent.deadline;
        let fault = self.op(if is_call {
            Op::Call(sent.clone())
        } else {
            Op::Send(sent.clone())
        });
        assert!(sent.octets.len() <= 960, "a message fits the kernel's");
        match fault {
            Some(Fault::Refuse) => return Err(End::Refused),
            Some(Fault::Gone) => return Err(End::Gone),
            Some(Fault::TimeOutBefore) => {
                self.node.go_to(deadline.unwrap_or(self.node.now() + 10));
                return Err(End::TimedOut);
            }
            Some(Fault::CancelBefore) => return Err(End::Canceled),
            _ => {}
        }
        let mut s = self.node.0.borrow_mut();
        let on = self.place(&s, on);
        let Some(e) = s.slots.get(&on).copied() else {
            return Err(End::Gone);
        };
        let Rights(r) = e.rights;
        let calls = Rights::GRANT.0 | Rights::GRANT_REPLY.0;
        let takes = match s.objects[e.object] {
            Object::Endpoint { guarded, .. } => is_call || guarded.is_none(),
            _ => false,
        };
        if !takes || r & Rights::WRITE.0 == 0 || (is_call && r & calls == 0) {
            return Err(End::Refused);
        }
        // A send that needn't wait goes, whatever its deadline: a server that
        // runs no turn waits in a receive. A call always waits.
        let late = deadline.is_some_and(|d| s.now >= d);
        if late && (is_call || !s.turns.contains_key(&e.object)) {
            return Err(End::TimedOut);
        }
        let message = s.messages.len();
        s.messages.push(Message {
            by: self.id,
            is_call,
            on,
            endpoint: e.object,
            badge: e.badge,
            octets: sent.octets,
            caps: sent.caps,
            grant: e.rights.contains(Rights::GRANT),
            receive: receive.map_or(Vec::new(), |r| r.iter().map(|s| s.address).collect()),
            deadline,
            delivered: false,
            end: None,
            fault,
        });
        if let Object::Endpoint { queue, .. } = &mut s.objects[e.object] {
            queue.push_back(message);
        }
        drop(s);
        let deadline = match fault {
            // It is over when the server's turn is, answer or none.
            Some(_) => deadline.or(Some(self.node.now() + 10)),
            None => deadline,
        };
        let ended = self.node.wait(deadline, || {
            self.node.run(e.object, message);
            self.node.0.borrow().messages[message].end.is_some()
        });
        let mut s = self.node.0.borrow_mut();
        if !ended {
            s.end(message, End::TimedOut);
        }
        let m = &mut s.messages[message];
        let delivered = m.delivered;
        let end = m.end.clone().unwrap();
        // One that ended for want of an answer ends as it was to.
        let end = match (fault, end) {
            (Some(f), End::TimedOut) if delivered => lost(f).unwrap_or(End::TimedOut),
            (_, end) => end,
        };
        if delivered { Ok(end) } else { Err(end) }
    }

    fn sent(&self, on: CSlot, octets: &[u8], caps: &Caps, deadline: Option<u64>) -> Sent {
        Sent {
            on: on.address,
            octets: octets.into(),
            caps: addresses(caps),
            deadline,
        }
    }

    /// A wait of the thread's for something other than a message.
    fn wait(&self, deadline: Option<u64>, mut done: impl FnMut() -> bool) -> Result<(), WaitError> {
        self.state(|t| t.waits = true);
        let mut canceled = false;
        let ended = self.node.wait(deadline, || {
            canceled = self.state(|t| std::mem::take(&mut t.canceled));
            canceled || done()
        });
        self.state(|t| t.waits = false);
        match (canceled, ended) {
            (true, _) => Err(WaitError::Canceled),
            (_, true) => Ok(()),
            (_, false) => Err(WaitError::TimedOut),
        }
    }

    /// Hands a message to the thread, which receives.
    fn deliver(&self, message: usize, reply: usize, receive: &Three) -> Delivered {
        let mut s = self.node.0.borrow_mut();
        let me = s.threads[self.id].process;
        let m = &mut s.messages[message];
        m.delivered = true;
        let (endpoint, badge, grant, is_call) = (m.endpoint, m.badge, m.grant, m.is_call);
        let data = Bytes::from_slice(&m.octets).unwrap();
        let (caps, by) = (m.caps.clone(), m.on.0);
        let slots = receive.map(|s| s.address);
        let (transferred, unwrapped, badges) =
            s.transfer((by, &caps), grant, Some(endpoint), (me, &slots));
        if is_call {
            s.objects[reply] = Object::Reply(Some(message));
        } else {
            s.end(message, End::Taken);
        }
        Delivered {
            data,
            transferred,
            unwrapped,
            badges,
            badge,
            ..Delivered::default()
        }
    }

    /// What a receive looks at before it does anything: the endpoint's
    /// capability and the reply object's.
    fn receives_with(&self, on: CSlot, reply: CSlot) -> Result<(Entry, Entry), RecvError> {
        let there = |c| self.look(c, Rights::NONE).ok_or(RecvError::NoCapability);
        let (on, reply) = (there(on)?, there(reply)?);
        if !on.rights.contains(Rights::READ) {
            return Err(RecvError::Other);
        }
        Ok((on, reply))
    }

    /// Whether this endpoint is marked calls-only.
    fn is_marked(&self, endpoint: usize) -> bool {
        matches!(
            self.node.0.borrow().objects[endpoint],
            Object::Endpoint {
                guarded: Some(_),
                ..
            }
        )
    }

    fn receive(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
        fault: Option<Fault>,
    ) -> Result<Delivered, RecvError> {
        match fault {
            None => {}
            Some(Fault::TimeOutBefore | Fault::TimeOutAfter) if deadline.is_some() => {
                self.node.go_to(deadline.unwrap_or(0));
                return Err(RecvError::TimedOut);
            }
            Some(Fault::CancelBefore | Fault::CancelAfter) => return Err(RecvError::Canceled),
            Some(Fault::Gone) => return Err(RecvError::EndpointGone),
            Some(_) => return Err(RecvError::Other),
        }
        let (on, reply) = self.receives_with(on, reply)?;
        // The kernel refuses a deadline on an endpoint for calls only.
        if deadline.is_some() && self.is_marked(on.object) {
            return Err(RecvError::Other);
        }
        let mut s = self.node.0.borrow_mut();
        match s.objects[reply.object] {
            Object::Reply(Some(m)) if s.messages[m].end.is_none() => return Err(RecvError::Busy),
            Object::Reply(_) => s.objects[reply.object] = Object::Reply(None),
            _ => return Err(RecvError::Other),
        }
        drop(s);
        if deadline.is_some() {
            let came = || self.node.0.borrow().comes(on.object);
            match self.wait(deadline, came) {
                Ok(()) => {}
                Err(WaitError::TimedOut) => return Err(RecvError::TimedOut),
                Err(_) => return Err(RecvError::Canceled),
            }
        }
        let mut s = self.node.0.borrow_mut();
        let Object::Endpoint { queue, bound, .. } = &s.objects[on.object] else {
            return Err(RecvError::EndpointGone);
        };
        if let Some((ec, seen)) = *bound
            && let Object::Eventcount(n) = s.objects[ec]
            && n > seen
        {
            if let Object::Endpoint { bound, .. } = &mut s.objects[on.object] {
                *bound = Some((ec, n));
            }
            return Ok(Delivered {
                advance: true,
                badge: n,
                ..Delivered::default()
            });
        }
        let next = queue.front().copied();
        if let Object::Endpoint { queue, .. } = &mut s.objects[on.object] {
            queue.pop_front();
        }
        drop(s);
        let message = next.ok_or(RecvError::Canceled)?;
        let d = self.deliver(message, reply.object, receive);
        if let Some(f) = self.state(|t| t.arrivals.pop_front()) {
            f();
        }
        Ok(d)
    }

    fn answer(
        &self,
        reply: CSlot,
        octets: &[u8],
        caps: &[u64],
        fault: Option<Fault>,
    ) -> Result<(), ReplyError> {
        if fault.is_some() {
            return Err(ReplyError::Other);
        }
        let held = self.look(reply, Rights::NONE).ok_or(ReplyError::Other)?;
        let s = self.node.0.borrow();
        let Object::Reply(call) = s.objects[held.object] else {
            return Err(ReplyError::Other);
        };
        let call = call.filter(|m| s.messages[*m].end.is_none());
        drop(s);
        let call = call.ok_or(ReplyError::NoCaller)?;
        let fault = self.node.0.borrow().messages[call].fault;
        if fault == Some(Fault::TimeOutAfter) {
            let d = self.node.0.borrow().messages[call].deadline;
            self.node.go_to(d.unwrap_or(self.node.now() + 10));
        }
        let mut s = self.node.0.borrow_mut();
        s.objects[held.object] = Object::Reply(None);
        if let Some(end) = fault.and_then(lost) {
            s.end(call, end);
        }
        if s.messages[call].end.is_some() {
            return Err(ReplyError::NoCaller);
        }
        let me = s.threads[self.id].process;
        let (to, receive) = (s.messages[call].on.0, s.messages[call].receive.clone());
        let grant = held.rights.contains(Rights::GRANT);
        let (transferred, unwrapped, badges) = s.transfer((me, caps), grant, None, (to, &receive));
        let d = Delivered {
            data: Bytes::from_slice(octets).unwrap(),
            transferred,
            unwrapped,
            badges,
            ..Delivered::default()
        };
        let d = if fault == Some(Fault::Unreadable) {
            Delivered::default()
        } else {
            d
        };
        s.end(call, End::Answer(d));
        Ok(())
    }

    /// A capability operation from one slot to another.
    fn derive(
        &self,
        fault: Option<Fault>,
        from: CSlot,
        to: CSlot,
        f: impl FnOnce(&Entry) -> Option<Entry>,
    ) -> Result<(), LocalError> {
        let mut s = self.node.0.borrow_mut();
        let (from, to) = (self.place(&s, from), self.place(&s, to));
        let made = match s.slots.get(&from) {
            Some(e) if fault.is_none() && !s.slots.contains_key(&to) => f(e),
            _ => None,
        };
        let e = made.ok_or(internal(Outcome::Refused))?;
        s.put(to, e);
        Ok(())
    }

    fn eventcount_at(&self, at: CSlot, rights: Rights) -> Option<usize> {
        let e = self.look(at, rights)?;
        let s = self.node.0.borrow();
        matches!(s.objects[e.object], Object::Eventcount(_)).then_some(e.object)
    }
}

/// How a message that was delivered ends without its answer.
fn lost(f: Fault) -> Option<End> {
    match f {
        Fault::TimeOutAfter => Some(End::TimedOut),
        Fault::CancelAfter => Some(End::Canceled),
        Fault::Exit => Some(End::Exited),
        Fault::Unknown => Some(End::Unknown),
        _ => None,
    }
}

fn addresses(caps: &Caps) -> Vec<u64> {
    caps.iter().flatten().map(|c| c.address).collect()
}

/// What a client is told of an end, as `crate::kernel::stopped` says.
fn told(end: Result<End, End>) -> Result<Option<Delivered>, Stopped> {
    let gone = LocalError {
        outcome: Outcome::Unreachable,
        error: RpcError::SessionEnded(detail::SessionEnded {
            reason: SessionEnd::UNKNOWN,
            unknown_: unknown(),
        }),
    };
    let after = end.is_ok();
    let (Ok(end) | Err(end)) = end;
    Err(match end {
        End::Taken => return Ok(None),
        End::Answer(d) => return Ok(Some(d)),
        End::TimedOut if after => Stopped::TimedOutAfter,
        End::TimedOut => Stopped::TimedOutBefore,
        End::Canceled if after => Stopped::CanceledAfter,
        End::Canceled => Stopped::CanceledBefore,
        End::Exited => Stopped::ServerExited,
        End::Gone => Stopped::Other(gone),
        End::Refused => Stopped::Other(internal(Outcome::Refused)),
        End::Unknown => Stopped::Other(internal(Outcome::Indeterminate)),
    })
}

impl Kernel for Thread {
    type Serving = Served;
    type Copier = Copier;
    type Window = Window;

    fn now(&self) -> u64 {
        self.node.now()
    }

    fn sleep_until(&self, count: u64) -> bool {
        if self.op(Op::Sleep(count)).is_some() {
            return false;
        }
        self.wait(Some(count), || false) == Err(WaitError::TimedOut)
    }

    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        let sent = self.sent(on, message, caps, deadline);
        told(self.message(sent, on, Some(receive))).map(Option::unwrap)
    }

    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        let sent = self.sent(on, message, caps, deadline);
        told(self.message(sent, on, None)).map(|_| ())
    }

    fn nb_send(&self, on: CSlot, message: &[u8]) {
        let sent = self.sent(on, message, &[None; 3], None);
        let fault = self.op(Op::NbSend(sent.clone()));
        let Some(e) = self.look(on, Rights::WRITE) else {
            return;
        };
        let mut s = self.node.0.borrow_mut();
        let marked = matches!(
            s.objects[e.object],
            Object::Endpoint {
                guarded: Some(_),
                ..
            }
        );
        // It arrives only if the server waits in a receive now.
        if fault.is_some() || marked || !s.turns.contains_key(&e.object) {
            return;
        }
        let on = self.place(&s, on);
        let number = s.messages.len();
        s.messages.push(Message {
            by: self.id,
            is_call: false,
            on,
            endpoint: e.object,
            badge: e.badge,
            octets: sent.octets,
            caps: Vec::new(),
            grant: false,
            receive: Vec::new(),
            deadline: None,
            delivered: false,
            end: None,
            fault: None,
        });
        if let Object::Endpoint { queue, .. } = &mut s.objects[e.object] {
            queue.push_back(number);
        }
        drop(s);
        self.node.run(e.object, number);
        self.node.0.borrow_mut().end(number, End::Gone);
    }

    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError> {
        let fault = self.op(Op::Recv);
        self.receive(on, reply, receive, deadline, fault)
    }

    fn reply(&self, reply: CSlot, message: &[u8], caps: &Caps) -> Result<(), ReplyError> {
        let caps = addresses(caps);
        let fault = self.op(Op::Reply {
            octets: message.into(),
            caps: caps.clone(),
        });
        self.answer(reply, message, &caps, fault)
    }

    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError> {
        let caps = addresses(caps);
        let fault = self.op(Op::ReplyRecv {
            octets: message.into(),
            caps: caps.clone(),
        });
        // The kernel checks everything first. A cancel, and the endpoint's
        // end, find the thread receiving.
        let waits = matches!(
            fault,
            None | Some(Fault::CancelBefore | Fault::CancelAfter | Fault::Gone)
        );
        if !waits {
            return Err(RecvError::Other);
        }
        let (at, _) = self.receives_with(on, reply)?;
        let marked = self.is_marked(at.object);
        match self.answer(reply, message, &caps, None) {
            Err(ReplyError::NoCaller) if marked => Err(RecvError::NoCaller),
            Ok(()) | Err(ReplyError::NoCaller) => self.receive(on, reply, receive, None, fault),
            Err(ReplyError::Other) => Err(RecvError::Other),
        }
    }

    fn calls_only(&self, on: CSlot) -> Option<bool> {
        let fault = self.op(Op::CallsOnly(on.address));
        let e = self.look(on, Rights::READ)?;
        match self.node.0.borrow().objects[e.object] {
            Object::Endpoint { guarded, .. } if fault.is_none() => Some(guarded.is_some()),
            _ => None,
        }
    }

    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        let fault = self.op(Op::Mint {
            from: from.address,
            to: to.address,
            badge,
        });
        let e = self.look(from, Rights::NONE);
        let endpoint = e.is_some_and(|e| {
            let s = self.node.0.borrow();
            matches!(s.objects[e.object], Object::Endpoint { .. })
        });
        let parent = Some(self.place(&self.node.0.borrow(), from));
        self.derive(fault, from, to, |e| {
            let fits = endpoint && e.badge == 0 && badge != 0;
            fits.then_some(Entry {
                badge,
                parent,
                ..*e
            })
        })
    }

    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        let fault = self.op(Op::Copy {
            from: from.address,
            to: to.address,
            rights,
        });
        let parent = Some(self.place(&self.node.0.borrow(), from));
        self.derive(fault, from, to, |e| {
            Some(Entry {
                rights: Rights(e.rights.0 & rights.0),
                parent,
                ..*e
            })
        })
    }

    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        let fault = self.op(Op::Move {
            from: from.address,
            to: to.address,
        });
        self.derive(fault, from, to, |e| Some(*e))?;
        let mut s = self.node.0.borrow_mut();
        let (from, to) = (self.place(&s, from), self.place(&s, to));
        s.slots.remove(&from);
        for e in s.slots.values_mut() {
            if e.parent == Some(from) {
                e.parent = Some(to);
            }
        }
        Ok(())
    }

    fn revoke(&self, slot: CSlot) -> bool {
        if self.op(Op::Revoke(slot.address)).is_some() {
            return false;
        }
        let mut s = self.node.0.borrow_mut();
        let at = self.place(&s, slot);
        s.revoke(at);
        true
    }

    fn delete(&self, slot: CSlot) -> bool {
        if self.op(Op::Delete(slot.address)).is_some() {
            return false;
        }
        let mut s = self.node.0.borrow_mut();
        let at = self.place(&s, slot);
        s.remove(at);
        true
    }

    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        let fault = self.op(Op::CancelSends(on.address));
        let Some(e) = self.look(on, ALL_RIGHTS) else {
            return false;
        };
        let mut s = self.node.0.borrow_mut();
        let Object::Endpoint { queue, .. } = &s.objects[e.object] else {
            return false;
        };
        if fault.is_some() || e.badge == 0 {
            return false;
        }
        for m in queue.clone() {
            // A sender whose capability is still there sends again.
            let sender = &s.messages[m];
            if sender.badge == e.badge && !s.slots.contains_key(&sender.on) {
                s.end(m, End::Gone);
            }
        }
        true
    }

    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        if self.op(Op::Identify(slot.address)).is_some() {
            return None;
        }
        let held = self.holds(slot)?;
        let s = self.node.0.borrow();
        Some(Identity {
            kind: held.interface.map_or(Kind::Endpoint, Kind::Object),
            rights: held.rights,
            immutable: match &s.objects[held.object] {
                Object::Memory(m) => m.immutable,
                Object::Other(_, immutable) => *immutable,
                _ => false,
            },
        })
    }

    fn advance(&self, eventcount: CSlot) -> bool {
        let fault = self.op(Op::Advance(eventcount.address));
        let Some(ec) = self.eventcount_at(eventcount, Rights::WRITE) else {
            return false;
        };
        let mut s = self.node.0.borrow_mut();
        match &mut s.objects[ec] {
            Object::Eventcount(n) if fault.is_none() => {
                *n += 1;
                true
            }
            _ => false,
        }
    }

    fn count(&self, eventcount: CSlot) -> Option<u64> {
        let fault = self.op(Op::Count(eventcount.address));
        let ec = self.eventcount_at(eventcount, Rights::READ)?;
        match self.node.0.borrow().objects[ec] {
            Object::Eventcount(n) if fault.is_none() => Some(n),
            _ => None,
        }
    }

    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        match self.op(Op::Wait { target, deadline }) {
            None => {}
            Some(Fault::TimeOutBefore | Fault::TimeOutAfter) => return Err(WaitError::TimedOut),
            Some(Fault::CancelBefore | Fault::CancelAfter) => return Err(WaitError::Canceled),
            Some(_) => return Err(WaitError::Other),
        }
        let ec = self
            .eventcount_at(eventcount, Rights::READ)
            .ok_or(WaitError::Other)?;
        // A wait is linked to the eventcount: losing the capability doesn't
        // end it, and the end of the object does.
        let count = || match self.node.0.borrow().objects[ec] {
            Object::Eventcount(n) => Some(n),
            _ => None,
        };
        self.wait(deadline, || count().is_none_or(|n| n >= target))?;
        count().ok_or(WaitError::Other)
    }

    fn served_deadline(&self) -> Option<u64> {
        match self.state(|t| t.served) {
            0 => None,
            d => Some(d),
        }
    }

    fn serve(&self, deadline: Option<u64>) -> Served {
        let served = idl_rt::kernel::deadline(deadline);
        Served {
            before: self.state(|t| std::mem::replace(&mut t.served, served)),
            thread: self.clone(),
        }
    }

    fn copy_out(
        &self,
        copier: &mut Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        let r = self.copy_pieces(copier, from, offset, out, go_on);
        if r.is_err() {
            out.fill(0);
        }
        r
    }

    fn longest(&self, copier: &Copier) -> u64 {
        copier.longest()
    }

    fn write(&self, window: &Window, offset: u64, data: &[u8]) -> bool {
        assert!(window.is_there(), "a write to a mapping that is gone");
        window.each(offset, data.len(), |i, b| *b = data[i])
    }

    fn read(&self, window: &Window, offset: u64, out: &mut [u8]) -> bool {
        assert!(window.is_there(), "a read of a mapping that is gone");
        let end = offset.checked_add(out.len() as u64);
        end.is_some_and(|end| end <= window.size()) && window.read(offset, out)
    }

    fn window_len(&self, window: &Window) -> u64 {
        window.size()
    }
}
