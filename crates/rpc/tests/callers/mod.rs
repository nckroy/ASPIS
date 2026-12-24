// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Nodes whose programs call each other, for the tests of
//! `aspis_rpc::calls`.
//!
//! The network and the engines' connections are [`nodes`]'s. Around the
//! calls of each node are a [`Desk`], which is the kernel's part, and
//! managers. A manager is `aspis_call::server::Core` itself ([`Shop`]), with
//! its reply cache, its limits and its badges, or an [`Echo`], for bodies
//! that are longer than that one's. A [`Hub`] takes sessions and gives them,
//! and counts every badge.
//!
//! **What a client or a manager has are [`Thing`]s,** which a call passes and
//! an answer brings. Whose a session is after a call follows from how that
//! ended, as in a client's runtime: it is its caller's just when nothing ran.
//!
//! **What went wrong is told by the desks:** each panics when a capability
//! is used that is gone, or a caller is answered twice. [`Town::rest`] says
//! that nothing is left over.

// Each test binary uses a part of it.
#![allow(dead_code)]

pub mod hub;
#[path = "../nodes/mod.rs"]
pub mod nodes;
pub mod office;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use aspis_call::extension::Extensions;
use aspis_call::header::{
    Answer, Body as IpcBody, Cancel, Info, Message, RequestHead, RequestId, ResponseHead,
};
use aspis_call::limits::{Bound, Limits, Table, Timing};
use aspis_call::spill::SpillRef;
use aspis_call::testing::fixtures::{COUNTER, Told};
use aspis_call::testing::net::{self, Got};
use aspis_call::testing::port::Cap as NetCap;
use aspis_interfaces::aspis::bind::v1 as bind;
use aspis_rpc::calls::limits::{MARK, WORKERS};
use aspis_rpc::calls::{
    Arrival, Body, Brought, Calls, Done, End, Given, Held, Job, Lent, Local, Served, What,
};
use aspis_rpc::peers::limits::{PEERS, SECOND};
use hub::{HUB, Hub};
use idl_rt::cap::{Indexes, Rights};
use idl_rt::error::{Outcome, RpcError};
use idl_rt::rpc::v1::errors::detail;
use idl_rt::view::Unknown;
use idl_rt::wire::Writer;
use nodes::stand_in::StandIn;
use nodes::{MS, NODE, PEER, Rng, Sort, Who, World};

/// A capability of a node's network server.
pub type Cap = u32;

/// What a capability names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Thing {
    /// The engine's own endpoint, with this badge.
    Proxy(u64),
    /// A manager's: which one, and the capability at its own desk.
    Manager(usize, NetCap),
    Memory(Rc<Vec<u8>>),
}

#[derive(Clone, Debug)]
struct Entry {
    thing: Thing,
    parent: Option<Cap>,
    rights: Rights,
    /// A client's, and not the network server's.
    client: bool,
}

/// What a client got.
#[derive(Clone, Debug)]
pub struct Answered {
    pub at: u64,
    pub got: Got,
    /// The badge of the first proxy that came with it.
    pub session: Option<u64>,
    /// The sessions that came with it, which are the client's.
    pub caps: Vec<Thing>,
}

/// A buffer for local clients: until when it is on loan.
const LOAN: u64 = 300 * MS;

/// The kernel's part of one node.
#[derive(Default)]
pub struct Desk {
    pub now: u64,
    caps: BTreeMap<Cap, Entry>,
    last: u32,
    /// Copies of the network server's that went with their badge. Their slots
    /// are empty, and still to be given back.
    emptied: BTreeSet<Cap>,
    /// Callers that wait, by their number.
    replies: BTreeSet<u32>,
    last_reply: u32,
    /// Callers that wait no more. Their answers reach nobody.
    pub gone: BTreeSet<u32>,
    pub answers: BTreeMap<u32, Answered>,
    /// Cancels for managers.
    cancels: Vec<(usize, NetCap, Vec<u8>)>,
    /// Capabilities of managers that are deleted.
    deleted: Vec<(usize, NetCap)>,
    loans: [u64; 2],
    /// The workers' long answers.
    long: [Vec<u8>; WORKERS],
    /// No more capabilities can be made.
    pub full: bool,
    /// An error may be one that no client can read: a network server reads
    /// no more of it than its outcome.
    pub any_errors: bool,
    /// Clients' memory that is gone.
    pub no_memory: bool,
    /// The longest body that was lent, for a look at what came.
    pub lent: usize,
}

impl Desk {
    fn add(&mut self, thing: Thing, parent: Option<Cap>, rights: Rights, client: bool) -> Cap {
        self.last += 1;
        let e = Entry {
            thing,
            parent,
            rights,
            client,
        };
        self.caps.insert(self.last, e);
        self.last
    }

    fn own(&self, cap: Cap) -> &Entry {
        let e = self.caps.get(&cap);
        let e = e.unwrap_or_else(|| panic!("{cap} is gone"));
        assert!(!e.client, "{cap} is a client's");
        e
    }

    fn remove(&mut self, cap: Cap) {
        let parent = self.caps.remove(&cap).unwrap().parent;
        for e in self.caps.values_mut() {
            if e.parent == Some(cap) {
                e.parent = parent;
            }
        }
    }

    /// The network server's capabilities, less those it began with.
    pub fn kept(&self) -> usize {
        let own = self.caps.values().filter(|e| !e.client);
        own.count() + self.emptied.len()
    }

    /// Whether a client still has this badge.
    pub fn has(&self, badge: u64) -> bool {
        let mut all = self.caps.values().filter(|e| e.client);
        all.any(|e| matches!(e.thing, Thing::Proxy(b) if b == badge))
    }

    /// A capability of the network server's for a session that it gets.
    fn hold(&mut self, thing: &Thing, rights: Rights) -> Cap {
        let parent = self.kept_for(thing);
        if matches!(thing, Thing::Proxy(_)) && parent.is_none() {
            // It is gone already.
            self.last += 1;
            self.emptied.insert(self.last);
            return self.last;
        }
        self.add(thing.clone(), parent, rights, false)
    }

    /// The engine's own copy of a badge.
    fn kept_for(&self, thing: &Thing) -> Option<Cap> {
        let Thing::Proxy(badge) = thing else {
            return None;
        };
        let mut all = self.caps.iter();
        let is = |e: &Entry| matches!(e.thing, Thing::Proxy(b) if b == *badge);
        let kept = all.find(|(_, e)| is(e) && !e.client && e.parent.is_none());
        kept.map(|(c, _)| *c)
    }

    /// What the engine gets for a capability that a message brings.
    fn give(&mut self, thing: &Thing) -> Given<Cap> {
        let rights = match thing {
            Thing::Proxy(badge) => return Given::Own(*badge),
            Thing::Memory(_) => Rights::READ,
            Thing::Manager(..) => SEND,
        };
        Given::Cap(self.add(thing.clone(), None, rights, false))
    }

    /// Whether this badge of the engine's still is one.
    pub fn is_there(&self, badge: u64) -> bool {
        self.kept_for(&Thing::Proxy(badge)).is_some()
    }

    pub fn badge(&self, cap: Cap) -> u64 {
        match self.caps[&cap].thing {
            Thing::Proxy(b) => b,
            _ => panic!("{cap} is no badge"),
        }
    }
}

const SEND: Rights = Rights(14);

/// Whether this isn't an error, or one that a client can read.
fn is_readable(message: &[u8]) -> bool {
    let Ok(Message::Response(r)) = Message::decode(message) else {
        return true;
    };
    r.head.answer != Answer::Error
        || idl_rt::envelope::decode(r.body.inline()).is_ok_and(|e| {
            let mut cx = idl_rt::wire::DecodeCx::new(0, idl_rt::wire::Mode::Tolerant, 0);
            let mut own = || RpcError::decode(e.key.code, e.detail, &mut cx);
            e.key.interface != idl_rt::rpc::v1::ID || own().is_ok_and(|e| e.name().is_some())
        })
}

impl Local for Desk {
    type Cap = Cap;
    type Reply = u32;

    fn count_of(&self, now: u64) -> u64 {
        now
    }
    fn time_of(&self, count: u64) -> u64 {
        count
    }
    fn mint(&mut self, badge: u64) -> Option<Cap> {
        (!self.full).then(|| self.add(Thing::Proxy(badge), None, Rights(15), false))
    }
    fn copy(&mut self, cap: Cap, rights: Rights) -> Option<Cap> {
        let from = self.own(cap).clone();
        // The kernel leaves out the others.
        let rights = Rights(rights.bits() & from.rights.bits());
        (!self.full).then(|| self.add(from.thing, Some(cap), rights, false))
    }
    fn release(&mut self, kept: Cap) {
        assert!(matches!(self.own(kept).thing, Thing::Proxy(_)));
        let child = |d: &Desk| {
            let mut all = d.caps.iter();
            all.find(|(_, e)| e.parent == Some(kept)).map(|(c, _)| *c)
        };
        while let Some(c) = child(self) {
            if !self.caps[&c].client {
                self.emptied.insert(c);
            }
            self.remove(c);
        }
        self.remove(kept);
    }
    fn delete(&mut self, cap: Cap) {
        if self.emptied.remove(&cap) {
            return;
        }
        if let Thing::Manager(m, theirs) = self.own(cap).thing {
            self.deleted.push((m, theirs));
        }
        self.remove(cap);
    }
    fn adopt(&mut self, brought: Cap) -> Option<Cap> {
        if self.emptied.contains(&brought) {
            return None;
        }
        let e = self.own(brought).clone();
        assert!(!matches!(e.thing, Thing::Memory(_)));
        (!self.full).then(|| {
            self.remove(brought);
            self.add(e.thing, e.parent, e.rights, false)
        })
    }
    fn rights(&mut self, cap: Cap) -> Option<Rights> {
        if self.emptied.contains(&cap) {
            return None;
        }
        let e = self.own(cap);
        (!matches!(e.thing, Thing::Memory(_))).then_some(e.rights)
    }
    fn answer(&mut self, to: u32, message: &[u8], given: &[Cap]) -> bool {
        assert!(self.replies.remove(&to), "{to} is answered twice");
        assert!(message.len() <= aspis_call::MAX_INLINE);
        assert!(given.len() <= 3);
        let given: Vec<Entry> = given.iter().map(|c| self.own(*c).clone()).collect();
        if self.gone.remove(&to) {
            return false;
        }
        let (mut session, mut body, mut caps) = (None, None, Vec::new());
        let mut names = Vec::new();
        for e in given {
            names.push(NetCap(names.len() as u32));
            match &e.thing {
                Thing::Memory(octets) => {
                    self.lent = self.lent.max(octets.len());
                    body = Some(octets.to_vec().into());
                }
                thing => {
                    if let Thing::Proxy(badge) = thing {
                        session = session.or(Some(*badge));
                    }
                    if matches!(thing, Thing::Proxy(_)) {
                        let parent = self.kept_for(thing);
                        self.add(thing.clone(), parent, e.rights, true);
                    }
                    caps.push(thing.clone());
                }
            }
        }
        let got = match body {
            None if self.any_errors && !is_readable(message) => Got {
                method: u16::from_be_bytes([message[4], message[5]]),
                answer: Answer::Error,
                replayed: message[2] & 1 != 0,
                octets: message.to_vec(),
                body: Vec::new(),
                caps: Vec::new(),
                object: None,
                error: None,
            },
            body => Got::read(message, names, body),
        };
        let at = self.now;
        self.answers.insert(
            to,
            Answered {
                at,
                got,
                session,
                caps,
            },
        );
        true
    }
    fn forget(&mut self, reply: u32) {
        assert!(self.replies.remove(&reply), "{reply} is given back twice");
        self.gone.remove(&reply);
    }
    fn send(&mut self, on: Cap, message: &[u8]) {
        let Thing::Manager(m, cap) = self.own(on).thing else {
            panic!("a cancel for nobody");
        };
        self.cancels.push((m, cap, message.to_vec()));
    }
    fn fetch(&mut self, from: Cap, offset: u64, out: &mut [u8]) -> bool {
        let Thing::Memory(octets) = &self.own(from).thing else {
            return false;
        };
        let from = usize::try_from(offset).unwrap();
        let part = octets.get(from..from + out.len());
        let part = part.filter(|_| !self.no_memory);
        part.is_some_and(|p| {
            out.copy_from_slice(p);
            true
        })
    }
    fn lend(&mut self, body: &[u8], now: u64) -> Lent<Cap> {
        let first = *self.loans.iter().min().unwrap();
        let Some(free) = self.loans.iter_mut().find(|t| **t <= now) else {
            return Lent::Until(first);
        };
        *free = now + LOAN;
        Lent::Here(self.add(
            Thing::Memory(Rc::new(body.to_vec())),
            None,
            Rights::READ,
            false,
        ))
    }
    fn fill(&mut self, _: usize, body: &[u8]) -> Option<Cap> {
        let body = Rc::new(body.to_vec());
        Some(self.add(Thing::Memory(body), None, Rights::READ, false))
    }
    fn read(&mut self, worker: usize, offset: usize, out: &mut [u8]) -> bool {
        let part = self.long[worker].get(offset..offset + out.len());
        part.is_some_and(|p| {
            out.copy_from_slice(p);
            true
        })
    }
}

// ---- Managers -------------------------------------------------------------------

/// A session that goes to a manager, or comes from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// One of the manager's own.
    Own(NetCap),
    /// Another's.
    Other(Thing),
}

/// What a manager answers: the message, a body that spilled, and sessions.
/// Without octets, the kernel has answered: the session's badge is gone.
#[derive(Default)]
pub struct Reply {
    pub octets: Vec<u8>,
    pub body: Option<Vec<u8>>,
    pub caps: Vec<Arg>,
    /// The place of the first capability that is no session. All of those
    /// are deleted.
    pub extra: Option<usize>,
}

/// A manager of a node's.
pub trait Manager {
    /// Takes a message on one of its capabilities. None: it says nothing, or
    /// nobody waits for so long.
    fn take(
        &mut self,
        now: u64,
        on: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        caps: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply>;
    /// How long a call takes.
    fn takes(&self) -> u64;
    /// The session's capability is deleted.
    fn delete(&mut self, cap: NetCap);
    fn rights(&self, cap: NetCap) -> Option<Rights>;
    /// How often a request ran, and how often any did.
    fn ran(&self, id: [u8; 16]) -> u32;
    fn total(&self) -> u32;
    /// How many sessions it has for others.
    fn sessions(&self) -> usize;
    /// Ends all of them.
    fn end_sessions(&mut self);
    /// What it has closed since the last time.
    fn closes(&mut self) -> Vec<Arg> {
        Vec::new()
    }
}

pub const HZ: Timing = Timing::at(SECOND);

/// What the network server's manager has for its clients: 8 peers, as the
/// plan has it, in smaller numbers.
pub const LIMITS: Limits = Limits {
    slots: 40,
    runtime_slots: 10,
    cells: Table {
        total: 24,
        floor: 4,
        max: 10,
    },
    badges: Bound { floor: 2, max: 8 },
    ..net::LIMITS
};

/// A manager that is the runtime's own core, with the fixtures' counter.
pub struct Shop {
    pub desk: net::Desk,
    peers: u32,
    pub takes: u64,
    /// It says that it doesn't know `session_exported`.
    pub old: bool,
    pub exported: u32,
    closes: Vec<Arg>,
}

impl Shop {
    /// Its grants for this many peers.
    pub fn new(peers: usize) -> (Shop, [Option<NetCap>; PEERS]) {
        let mut desk = net::Desk::timed(LIMITS, HZ);
        let mut grants = [None; PEERS];
        for (i, g) in grants.iter_mut().enumerate().take(peers) {
            *g = Some(desk.remote_grant(i as u32 + 1, None));
        }
        let shop = Shop {
            desk,
            peers: peers as u32,
            takes: MS,
            old: false,
            exported: 0,
            closes: Vec::new(),
        };
        (shop, grants)
    }
}

impl Manager for Shop {
    fn take(
        &mut self,
        now: u64,
        on: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        caps: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply> {
        let method = u16::from_be_bytes([octets[4], octets[5]]);
        let port = self.desk.port.clone();
        port.set_now(now.max(1));
        if method == 0xFF09 {
            self.exported += 1;
            if self.old {
                return Some(Reply {
                    octets: no_such_method(method),
                    ..Reply::default()
                });
            }
        }
        if port.rights(on).is_none() {
            // What a client's kernel says of a badge that was revoked.
            return Some(Reply::default());
        }
        let object = body.map(|b| port.new_body(&b, false));
        let mut net = self.desk.net.borrow_mut();
        let given = caps.clone();
        let theirs = caps.iter().map(|c| match c {
            Arg::Own(cap) => (*cap, false),
            // It looks at it, and that is all.
            Arg::Other(_) => (port.foreign_with(SEND, false), true),
        });
        let theirs: Vec<(NetCap, bool)> = theirs.chain(object.map(|o| (o, true))).collect();
        let caps: Vec<NetCap> = theirs.iter().map(|(c, _)| *c).collect();
        let came = net.deliver(on, octets, &caps);
        for (cap, _) in theirs.iter().filter(|(_, is_copy)| *is_copy) {
            port.client_delete(*cap);
        }
        // What a method that ran doesn't want is closed, and what a refusal
        // that nobody hears had.
        if let net::Came::Answer { octets, .. } = &came
            && (octets[1] == 2 || !waits)
            && octets[2] & 1 == 0
        {
            self.closes.extend(given);
        }
        if !waits {
            net.lose(came);
            return None;
        }
        let net::Came::Answer {
            octets,
            caps,
            confirm,
        } = came
        else {
            return None;
        };
        let caps = net.hand_over(&caps, confirm);
        let mut own = caps;
        let mut body = None;
        let Ok(Message::Response(r)) = Message::decode(&octets) else {
            panic!("no answer");
        };
        if let Some(at) = r.body.spill() {
            let object = own.pop().unwrap();
            let mut b = port.body(object).unwrap().to_vec();
            b.truncate(at.length as usize);
            body = Some(b);
            port.client_delete(object);
        }
        let is_session = |c: &NetCap| port.badge(*c).is_some();
        let extra = own.iter().position(|c| !is_session(c));
        let (sessions, others): (Vec<_>, Vec<_>) = own.into_iter().partition(is_session);
        others.into_iter().for_each(|c| port.client_delete(c));
        Some(Reply {
            octets,
            extra,
            body,
            caps: sessions.into_iter().map(Arg::Own).collect(),
        })
    }
    fn takes(&self) -> u64 {
        self.takes
    }
    fn delete(&mut self, cap: NetCap) {
        self.desk.port.client_delete_any(cap);
    }
    fn rights(&self, cap: NetCap) -> Option<Rights> {
        self.desk.port.rights(cap)
    }
    fn ran(&self, id: [u8; 16]) -> u32 {
        let net = self.desk.net.borrow();
        let of = net.shop.runs.iter().filter(|((_, i), _)| *i == id);
        of.map(|(_, n)| *n).sum()
    }
    fn total(&self) -> u32 {
        self.desk.net.borrow().shop.total
    }
    fn sessions(&self) -> usize {
        // Less the minter, and the grants.
        self.desk.port.sessions().len() - 1 - self.peers as usize
    }
    fn end_sessions(&mut self) {
        for number in 1..=self.peers {
            self.desk.end_sessions(number);
        }
    }
    fn closes(&mut self) -> Vec<Arg> {
        std::mem::take(&mut self.closes)
    }
}

/// A manager that answers with as many octets as it is told, and keeps what
/// came. Its one bind gives a session, and its badges are numbers.
#[derive(Default)]
pub struct Echo {
    pub takes: u64,
    pub ran: BTreeMap<[u8; 16], u32>,
    pub got: Vec<usize>,
    /// Requests that a client gave up.
    pub canceled: Vec<[u8; 16]>,
    /// Until when each request had.
    pub until: BTreeMap<[u8; 16], u64>,
    last: u32,
    live: BTreeSet<u32>,
    /// The sessions of binds: a repeat gets the same.
    binds: BTreeMap<(u32, [u8; 16]), u32>,
    /// It says nothing to calls.
    pub silent: bool,
    closes: Vec<Arg>,
}

pub const ECHO: [u8; 32] = [0xEC; 32];

impl Echo {
    pub fn new(peers: usize) -> (Echo, [Option<NetCap>; PEERS]) {
        let echo = Echo {
            takes: MS,
            last: 100,
            ..Echo::default()
        };
        let grant = |i: usize| (i < peers).then_some(NetCap(i as u32 + 1));
        (echo, std::array::from_fn(grant))
    }
}

/// The octets of a body of this length, which begins with the length of the
/// answer that it asks for.
pub fn body_of(len: usize, asks: usize) -> Vec<u8> {
    let mut b: Vec<u8> = (0..len).map(|i| (i ^ (i >> 8)) as u8).collect();
    b[..4].copy_from_slice(&u32::try_from(asks).unwrap().to_be_bytes());
    b
}

impl Manager for Echo {
    fn take(
        &mut self,
        _: u64,
        on: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        caps: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply> {
        let request = match Message::decode(octets).unwrap() {
            Message::Request(r) => r,
            Message::Cancel(c) => {
                self.canceled.push(c.id.0);
                return None;
            }
            Message::Response(_) => panic!("an answer to a manager"),
        };
        let method = request.head.method;
        let id = request.head.id.0;
        self.until.insert(id, request.head.deadline);
        let mut session = None;
        let mut is_new = false;
        let mut replays = false;
        let mut out = Vec::new();
        if on.0 <= 100 {
            // A bind: the reply is a capability's index, a minor and no more.
            let before = self.binds.get(&(on.0, id)).copied();
            let before = before.filter(|n| self.live.contains(n));
            replays = before.is_some();
            let n = before.unwrap_or_else(|| {
                self.last += 1;
                self.last
            });
            is_new = self.live.insert(n);
            self.binds.insert((on.0, id), n);
            session = Some(NetCap(n));
            out = hub::bind_reply();
        } else {
            // A bind that was sent again may still have brought it after its
            // peer was gone, and then it is closed once more.
            let is_live = self.live.contains(&on.0);
            assert!(is_live || method >= 0xFF00, "a session that is closed");
            if !is_live {
                return Some(Reply::default());
            }
            match method {
                0xFF04 => {
                    self.live.remove(&on.0);
                }
                0xFF09 => {}
                0xFF08 => {
                    self.last += 1;
                    self.live.insert(self.last);
                    session = Some(NetCap(self.last));
                    out = vec![0; 5];
                }
                _ => {
                    let body = match (request.body, body) {
                        (IpcBody::Inline(b), None) => b.to_vec(),
                        (IpcBody::Spilled(s), Some(b)) => {
                            assert_eq!(s.length as usize, b.len());
                            b
                        }
                        _ => panic!("a body that isn't where it says"),
                    };
                    let asks = body.first_chunk().map_or(0, |n| u32::from_be_bytes(*n));
                    if body.len() >= 4 {
                        assert_eq!(body, body_of(body.len(), asks as usize));
                    }
                    // A repeat gets the same answer, as from every manager.
                    replays = self.ran.insert(id, 1).is_some();
                    // It wants none.
                    self.closes.extend(caps);
                    self.got.push(body.len());
                    if self.silent {
                        return None;
                    }
                    out = body_of((asks as usize).max(4), 0);
                }
            }
        }
        if !waits {
            if let Some(NetCap(n)) = session.filter(|_| is_new) {
                self.live.remove(&n);
            }
            return None;
        }
        let long = out.len() + ResponseHead::OCTETS > aspis_call::MAX_INLINE;
        let at = SpillRef {
            offset: 0,
            length: out.len() as u64,
        };
        let mut octets = hub::head_of(method, long.then_some(&at));
        octets[2] |= u8::from(replays);
        if !long {
            octets.extend(&out);
        }
        Some(Reply {
            octets,
            body: long.then_some(out),
            caps: session.map(Arg::Own).into_iter().collect(),
            extra: None,
        })
    }
    fn takes(&self) -> u64 {
        self.takes
    }
    fn delete(&mut self, _: NetCap) {}
    fn rights(&self, _: NetCap) -> Option<Rights> {
        Some(SEND)
    }
    fn ran(&self, id: [u8; 16]) -> u32 {
        self.ran.get(&id).copied().unwrap_or(0)
    }
    fn total(&self) -> u32 {
        self.ran.values().sum()
    }
    fn sessions(&self) -> usize {
        self.live.len()
    }
    fn end_sessions(&mut self) {
        self.live.clear();
    }
    fn closes(&mut self) -> Vec<Arg> {
        std::mem::take(&mut self.closes)
    }
}

fn no_such_method(method: u16) -> Vec<u8> {
    error(
        method,
        Outcome::Refused,
        &RpcError::NoSuchMethod(detail::NoSuchMethod {
            method,
            session_minor: 0,
            since_minor: None,
            unknown_: Unknown::default(),
        }),
    )
}

pub fn error(method: u16, outcome: Outcome, e: &RpcError<'_>) -> Vec<u8> {
    use idl_rt::error::AppError;
    let head = ResponseHead {
        answer: Answer::Error,
        info: Info::NONE,
        method,
    };
    let fields = idl_rt::envelope::Fields {
        outcome,
        disposition: e.disposition(),
        key: e.key(),
        cause: None,
        retry_after: None,
    };
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    head.encode(&mut w, None).unwrap();
    let cx = &idl_rt::wire::EncodeCx::ANY;
    idl_rt::envelope::encode(&mut w, &fields, &mut |w| AppError::encode_detail(e, w, cx)).unwrap();
    w.written().to_vec()
}

fn failed(outcome: Outcome, error: RpcError<'static>, ended: bool, replayed: bool) -> End<Cap> {
    End::Error {
        outcome,
        error,
        ended,
        replayed,
    }
}

fn not_remotable(outcome: Outcome, place: usize, replayed: bool) -> End<Cap> {
    let e = RpcError::CapabilityNotRemotable(detail::CapabilityNotRemotable {
        position: place as u8,
        unknown_: Unknown::default(),
    });
    failed(outcome, e, false, replayed)
}

// ---- A node ----------------------------------------------------------------------

pub type Shared<M> = Rc<RefCell<M>>;

/// The network server of a node, and the node's managers.
pub struct Side {
    pub calls: Calls<Desk>,
    pub desk: Desk,
    pub managers: Vec<Shared<dyn Manager>>,
    served: Vec<Served<Cap>>,
    /// The sessions that each worker brought last, for as long as they are
    /// its own.
    brought: [Vec<Cap>; WORKERS],
    /// Jobs that are done then.
    working: Vec<(u64, u64, Done<Cap>)>,
    /// Sessions that a worker couldn't close, in slots of its own.
    open: Vec<Cap>,
    /// Workers that call the engine itself, for a third node's session.
    chained: Vec<Chained>,
    /// How often a manager was asked something beside a call.
    asks: u64,
    /// How many events were passed on.
    heard: usize,
    /// Capabilities that it began with.
    began: usize,
    /// The next results never come.
    pub hangs: bool,
    /// The session for others' first calls.
    office: Option<Cap>,
}

/// A worker's call on a badge of its own engine's.
struct Chained {
    reply: u32,
    number: u64,
    worker: usize,
    deadline: u64,
    peer: [u8; 32],
    made: Vec<Thing>,
}

pub struct Town<S: Sort = StandIn> {
    pub net: World<S>,
    pub sides: Vec<Side>,
    ids: u64,
}

impl Side {
    /// Has a manager, or the engine for a badge of its own, answer a method
    /// of the protocol's at once. None: the session's badge is gone, or
    /// nobody serves it.
    fn protocol(&mut self, now: u64, on: &Thing, method: u16, body: &[u8]) -> Option<Reply> {
        let reply = self.answer_of(now, on, method, body);
        reply.filter(|r| !r.octets.is_empty())
    }

    /// The same. The answer is empty if the badge is gone, and none if nobody
    /// answers.
    fn answer_of(&mut self, now: u64, on: &Thing, method: u16, body: &[u8]) -> Option<Reply> {
        self.asks += 1;
        let mut id = [9; 16];
        id[8..].copy_from_slice(&self.asks.to_be_bytes());
        let octets = request(method, id, now + MARK, body);
        match on {
            Thing::Manager(m, cap) => {
                let manager = self.managers.get(*m)?.clone();
                manager
                    .borrow_mut()
                    .take(now, *cap, &octets, None, Vec::new(), true)
            }
            Thing::Proxy(badge) => {
                let reply = self.engine(now, *badge, &octets, &[]);
                let answered = self.desk.answers.remove(&reply)?;
                Some(Reply {
                    octets: answered.got.octets,
                    caps: answered.caps.into_iter().map(Arg::Other).collect(),
                    ..Reply::default()
                })
            }
            Thing::Memory(_) => None,
        }
    }

    /// Whether that was answered, and not with an error.
    fn told(&mut self, now: u64, on: &Thing, method: u16, body: &[u8]) -> Option<Reply> {
        let reply = self.protocol(now, on, method, body);
        reply.filter(|r| r.octets[1] == 2)
    }

    /// Closes a session, whosever it is. False: it may still be open.
    fn closes(&mut self, now: u64, thing: &Thing) -> bool {
        let reply = self.answer_of(now, thing, 0xFF04, &[]);
        let is_own = matches!(thing, Thing::Proxy(_));
        reply.is_some_and(|r| is_own || r.octets.is_empty() || r.octets[1] == 2)
    }

    /// Closes one that is a worker's. If it can't, the engine gets it.
    fn close(&mut self, now: u64, thing: &Thing) {
        if !self.closes(now, thing) {
            let cap = self.desk.hold(thing, SEND);
            self.open.push(cap);
        }
    }

    /// A worker is done at this time.
    fn finish(&mut self, worker: usize, at: u64, number: u64, end: End<Cap>) {
        let open = std::mem::take(&mut self.open);
        self.brought[worker].extend(&open);
        self.working.push((at, number, Done { end, open }));
    }

    /// Sends the engine a message on a badge: its reply object.
    fn engine(&mut self, now: u64, badge: u64, octets: &[u8], caps: &[Thing]) -> u32 {
        self.desk.now = now;
        self.desk.last_reply += 1;
        let reply = self.desk.last_reply;
        self.desk.replies.insert(reply);
        // What the kernel does with each.
        let caps: Vec<Given<Cap>> = caps.iter().map(|c| self.desk.give(c)).collect();
        let m = Arrival {
            badge,
            octets,
            caps: &caps,
            reply,
        };
        self.calls.message(now, &mut self.desk, m);
        reply
    }

    /// A new badge of a session.
    fn dup(&mut self, now: u64, thing: &Thing) -> Option<Thing> {
        let reply = self.told(now, thing, 0xFF08, &[])?;
        let Thing::Manager(m, _) = thing else {
            panic!("the engine makes its own");
        };
        match reply.caps[..] {
            [Arg::Own(cap)] => Some(Thing::Manager(*m, cap)),
            _ => panic!("no new badge"),
        }
    }

    /// What a worker does with a job, and how long that takes.
    fn work(&mut self, now: u64, job: Job<Cap>) {
        let (worker, number) = (job.worker, job.number);
        let last = std::mem::take(&mut self.brought[worker]);
        if let What::Close { on } = &job.what {
            let (mut open, mut at) = (Vec::new(), now + MS);
            for cap in on {
                let is_open = !self.desk.emptied.contains(cap) && {
                    let thing = self.desk.own(*cap).thing.clone();
                    !self.closes(now, &thing)
                };
                let is_own = last.contains(cap);
                if is_open {
                    // It is waited for that long.
                    at += SECOND;
                    open.push(*cap);
                    self.brought[worker].extend(is_own.then_some(*cap));
                } else if is_own {
                    self.desk.delete(*cap);
                }
            }
            let end = End::Closed;
            self.working.push((at, number, Done { end, open }));
            return;
        }
        for cap in last {
            // One that the engine has no room for, twice.
            assert!(
                self.desk.full || !self.desk.caps.contains_key(&cap),
                "{cap} is left behind"
            );
        }
        let (on, message, passes, body, deadline, peer) = match job.what {
            What::Mark {
                caps,
                peer,
                deadline,
            } => {
                let mut at = now + MS;
                let mut failed = None;
                for cap in caps {
                    let thing = self.desk.own(cap).thing.clone();
                    if self.told(now, &thing, 0xFF09, &peer).is_none() {
                        failed = Some(cap);
                        // One that says nothing takes all of the time.
                        if !self.answers(&thing) {
                            at = deadline;
                        }
                        break;
                    }
                }
                self.finish(worker, at, number, End::Marked { failed });
                return;
            }
            What::Dup { caps, .. } => {
                let mut all: Vec<Cap> = Vec::new();
                for (cap, rights) in caps {
                    let thing = self.desk.own(cap).thing.clone();
                    let Some(new) = self.dup(now, &thing) else {
                        for c in all {
                            let thing = self.desk.own(c).thing.clone();
                            match self.closes(now, &thing) {
                                true => self.desk.delete(c),
                                false => self.open.push(c),
                            }
                        }
                        self.finish(worker, now + MS, number, End::NoDup(cap));
                        return;
                    };
                    let rights = Rights(rights.bits() & SEND.bits());
                    all.push(self.desk.add(new, None, rights, false));
                }
                self.brought[worker].extend(&all);
                self.finish(worker, now + MS, number, End::Dups(all));
                return;
            }
            What::Call {
                on,
                message,
                caps,
                body,
                deadline,
                peer,
                ..
            } => (on, message, caps, body, deadline, peer),
            What::Close { .. } => unreachable!(),
        };
        assert!(now < deadline, "a call whose time is over");
        let mut made = Vec::new();
        let mut args = Vec::new();
        for (place, pass) in passes.iter().enumerate() {
            let thing = self.desk.own(pass.cap).thing.clone();
            args.push(match pass.dup {
                None => thing,
                Some(_) => {
                    let Some(new) = self.dup(now, &thing) else {
                        made.iter().for_each(|t| self.close(now, t));
                        let end = not_remotable(Outcome::Unreachable, place, false);
                        self.finish(worker, now + MS, number, end);
                        return;
                    };
                    made.push(new.clone());
                    new
                }
            });
        }
        let body = body.map(|b| {
            let Thing::Memory(octets) = self.desk.own(b).thing.clone() else {
                panic!("a body that is no memory");
            };
            octets
        });
        let gone = || {
            let e = RpcError::SessionEnded(detail::SessionEnded {
                reason: Default::default(),
                unknown_: Unknown::default(),
            });
            failed(Outcome::Unreachable, e, true, false)
        };
        if self.desk.emptied.contains(&on) {
            made.iter().for_each(|t| self.close(now, t));
            self.finish(worker, now + MS, number, gone());
            return;
        }
        let (m, cap) = match self.desk.own(on).thing.clone() {
            Thing::Manager(m, cap) => (m, cap),
            Thing::Proxy(badge) => {
                args.extend(body.map(Thing::Memory));
                let reply = self.engine(now, badge, &message, &args);
                self.chained.push(Chained {
                    reply,
                    number,
                    worker,
                    deadline,
                    peer,
                    made,
                });
                return;
            }
            Thing::Memory(_) => panic!("no manager is called"),
        };
        let args = args.into_iter().map(|t| match t {
            Thing::Manager(of, cap) if of == m => Arg::Own(cap),
            t => Arg::Other(t),
        });
        let args: Vec<Arg> = args.collect();
        let manager = self.managers[m].clone();
        let at = now + manager.borrow().takes();
        let body = body.map(|b| b.to_vec());
        let reply = manager
            .borrow_mut()
            .take(now, cap, &message, body, args, at < deadline);
        let closes = manager.borrow_mut().closes();
        for closed in closes {
            let thing = match closed {
                Arg::Own(cap) => Thing::Manager(m, cap),
                Arg::Other(thing) => thing,
            };
            // The manager's own.
            self.closes(now, &thing);
        }
        let Some(reply) = reply else {
            // The manager had it, and says nothing in time.
            self.finish(worker, deadline, number, End::Lost);
            return;
        };
        if reply.octets.is_empty() {
            made.iter().for_each(|t| self.close(now, t));
            self.finish(worker, at, number, gone());
            return;
        }
        let mut no = reply.extra;
        if let Ok(Message::Response(r)) = Message::decode(&reply.octets)
            && r.head.answer == (Answer::Reply { stream: true })
        {
            let close = request(0xFF02, [4; 16], now + SECOND, &r.body.inline()[..4]);
            let mut manager = manager.borrow_mut();
            let closed = manager.take(now, cap, &close, None, Vec::new(), true);
            assert_eq!(closed.unwrap().octets[1], 2, "a stream isn't closed");
            no = Some(0);
        }
        let caps = reply.caps.into_iter().map(|c| match c {
            Arg::Own(cap) => Thing::Manager(m, cap),
            Arg::Other(thing) => thing,
        });
        let answer = (reply.octets, reply.body, caps.collect(), no);
        let end = self.answered(now, (worker, peer), &made, answer);
        self.finish(worker, at, number, end);
    }

    /// What a worker makes of an answer.
    fn answered(
        &mut self,
        now: u64,
        (worker, peer): (usize, [u8; 32]),
        made: &[Thing],
        (octets, body, caps, no): (Vec<u8>, Option<Vec<u8>>, Vec<Thing>, Option<usize>),
    ) -> End<Cap> {
        let Ok(Message::Response(r)) = Message::decode(&octets) else {
            panic!("no answer");
        };
        let replayed = r.head.info.replayed();
        let ran = r.head.answer != Answer::Error || {
            let outcome = Got::read(&octets, Vec::new(), None).error().outcome;
            matches!(outcome, Outcome::Failed | Outcome::Indeterminate)
        };
        if !ran || replayed {
            made.iter().for_each(|t| self.close(now, t));
        }
        let mut no = no;
        for (place, thing) in caps.iter().enumerate() {
            if no.is_none()
                && matches!(thing, Thing::Manager(..))
                && self.told(now, thing, 0xFF09, &peer).is_none()
            {
                no = Some(place);
            }
        }
        if let Some(place) = no {
            caps.iter().for_each(|t| self.close(now, t));
            return not_remotable(Outcome::Failed, place, replayed);
        }
        let sessions = caps.iter().map(|thing| {
            let own = match thing {
                Thing::Proxy(badge) => Some(*badge),
                _ => None,
            };
            let cap = self.desk.hold(thing, SEND);
            Brought { cap, own }
        });
        let sessions: Vec<Brought<Cap>> = sessions.collect();
        self.brought[worker].extend(sessions.iter().map(|s| s.cap));
        let body = match body {
            Some(b) if b.len() > 952 => {
                let n = b.len();
                self.desk.long[worker] = b;
                Body::Long(n)
            }
            Some(b) => Body::Short(b),
            None => Body::Short(r.body.inline().to_vec()),
        };
        End::Answer {
            head: r.head,
            body,
            sessions,
        }
    }

    /// Workers whose call on the engine has an answer, or no more time.
    fn chained(&mut self, now: u64) {
        let of = |c: &mut Chained| {
            let there = self.desk.answers.contains_key(&c.reply);
            there || c.deadline <= now
        };
        let done: Vec<Chained> = self.chained.extract_if(.., of).collect();
        for c in done {
            let end = match self.desk.answers.remove(&c.reply) {
                None => {
                    self.desk.gone.insert(c.reply);
                    End::Lost
                }
                Some(a) => {
                    let body = a.got.octets.len() > 16 && a.got.octets[3] & 1 != 0;
                    let body = body.then_some(a.got.body);
                    let answer = (a.got.octets, body, a.caps, None);
                    self.answered(now, (c.worker, c.peer), &c.made, answer)
                }
            };
            self.finish(c.worker, now, c.number, end);
        }
    }

    /// Whether a session's manager answers this at all.
    fn answers(&self, thing: &Thing) -> bool {
        matches!(thing, Thing::Manager(m, _) if *m < self.managers.len())
    }

    /// The numbers of the jobs that aren't done.
    pub fn working(&self) -> usize {
        self.working.len()
    }
}

/// A request's octets, with its body behind them.
pub fn request(method: u16, id: [u8; 16], deadline: u64, body: &[u8]) -> Vec<u8> {
    net::request(method, RequestId(id), deadline, body)
}

// ---- Nodes and their network --------------------------------------------------------

/// A session or a node that a client calls: its badge, at a side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct On {
    pub side: usize,
    pub badge: u64,
}

/// A call that a client has made: at which side, and its reply object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Call {
    pub side: usize,
    pub reply: u32,
    pub id: [u8; 16],
}

impl Town {
    /// Two nodes that know each other's addresses, each with these managers.
    pub fn pair(seed: u64) -> Town {
        let net = World::pair(seed);
        Town::of(net, 2)
    }
}

impl<S: Sort> Town<S> {
    pub fn of(net: World<S>, sides: usize) -> Self {
        let mut town = Town {
            net,
            sides: Vec::new(),
            ids: 0,
        };
        for _ in 0..sides {
            let host = town.sides.len();
            let calls = town
                .net
                .with(host, |peers, _| Calls::new(peers, Vec::new()));
            town.sides.push(Side {
                calls,
                desk: Desk::default(),
                managers: Vec::new(),
                served: Vec::new(),
                brought: Default::default(),
                working: Vec::new(),
                open: Vec::new(),
                chained: Vec::new(),
                asks: 0,
                heard: 0,
                began: 0,
                hangs: false,
                office: None,
            });
        }
        town
    }

    /// Gives a node one more manager for others, before anything happens.
    pub fn serve(
        &mut self,
        side: usize,
        interface: [u8; 32],
        manager: Shared<dyn Manager>,
        grants: [Option<NetCap>; PEERS],
    ) {
        let s = &mut self.sides[side];
        let m = s.managers.len();
        s.managers.push(manager);
        let desk = &mut s.desk;
        let grants = grants.map(|g| g.map(|g| desk.add(Thing::Manager(m, g), None, SEND, false)));
        s.began = desk.kept();
        s.served.push(Served { interface, grants });
        let served = s.served.clone();
        s.calls = self.net.with(side, |peers, _| Calls::new(peers, served));
    }

    /// The network server of a node ends, and another begins. Its clients'
    /// badges are no more, and nobody answers their calls. The managers are
    /// told that its sessions have ended by whoever starts it.
    pub fn restart(&mut self, side: usize) {
        self.net.restart(side);
        let s = &mut self.sides[side];
        let served = s.served.clone();
        s.calls = self.net.with(side, |peers, _| Calls::new(peers, served));
        s.calls.serve_first_calls(s.office);
        s.working.clear();
        s.brought = Default::default();
        s.chained.clear();
        s.heard = self.net.hosts[side].events.len();
        let first = u32::try_from(s.began).unwrap();
        let desk = &mut s.desk;
        desk.caps.retain(|c, _| *c <= first);
        desk.emptied.clear();
        desk.replies.clear();
        desk.gone.clear();
        for m in &s.managers {
            m.borrow_mut().end_sessions();
        }
        self.settle(side);
    }

    /// Whether the client of a call has given it up, and nothing here knows
    /// that yet.
    pub fn has_left(&self, call: Call) -> bool {
        self.sides[call.side].desk.gone.contains(&call.reply)
    }

    /// Whether the client of a call still waits.
    pub fn waits(&self, call: Call) -> bool {
        self.sides[call.side].desk.replies.contains(&call.reply)
    }

    /// Gives a node a [`Shop`] for this many peers.
    pub fn shop(&mut self, side: usize, peers: usize) -> Shared<Shop> {
        let (shop, grants) = Shop::new(peers);
        let shop = Rc::new(RefCell::new(shop));
        self.serve(side, COUNTER.id, shop.clone(), grants);
        shop
    }

    pub fn echo(&mut self, side: usize, peers: usize) -> Shared<Echo> {
        let (echo, grants) = Echo::new(peers);
        let echo = Rc::new(RefCell::new(echo));
        self.serve(side, ECHO, echo.clone(), grants);
        echo
    }

    /// Gives a node a [`Hub`] for this many peers.
    pub fn hub(&mut self, side: usize, peers: usize) -> Shared<Hub> {
        let (hub, grants) = Hub::new(peers);
        let hub = Rc::new(RefCell::new(hub));
        self.serve(side, HUB, hub.clone(), grants);
        hub
    }

    /// Has the program at a node call a session that it has: the octets of
    /// the answer. One of another node's is a [`Town::call`].
    pub fn at_home(&mut self, side: usize, on: &Thing, method: u16, body: &[u8]) -> Option<Got> {
        let now = self.net.now;
        let reply = self.sides[side].protocol(now, on, method, body);
        self.settle(side);
        reply.map(|r| Got::read(&r.octets, Vec::new(), None))
    }

    /// Whoever has a session closes it.
    pub fn close(&mut self, side: usize, thing: &Thing) {
        let now = self.net.now;
        self.sides[side].close(now, thing);
        self.settle(side);
    }

    pub fn now(&self) -> u64 {
        self.net.now
    }

    fn id(&self, side: usize) -> aspis_object_id::ObjectId {
        self.net.hosts[side].who.id
    }

    /// An ID that no call has had.
    pub fn fresh(&mut self) -> [u8; 16] {
        self.ids += 1;
        let mut id = [7; 16];
        id[8..].copy_from_slice(&self.ids.to_be_bytes());
        id
    }

    /// Gives a client's grant the bind capability for another node.
    pub fn node(&mut self, side: usize, grant: u32, other: usize) -> On {
        self.node_of(side, grant, self.id(other))
    }

    /// The same, for one that may have no engine.
    pub fn node_of(&mut self, side: usize, grant: u32, id: aspis_object_id::ObjectId) -> On {
        let s = &mut self.sides[side];
        let peers = &self.net.hosts[side].peers;
        let cap = s.calls.node(peers, &mut s.desk, grant, id).unwrap();
        let badge = s.desk.badge(cap);
        // It goes to the client.
        s.desk.caps.get_mut(&cap).unwrap().client = true;
        On { side, badge }
    }

    /// A client's message, whatever is in it. A body over what a message
    /// holds is in memory.
    pub fn send(&mut self, on: On, method: u16, id: [u8; 16], deadline: u64, body: &[u8]) -> Call {
        self.pass(on, method, id, deadline, body, &[])
    }

    /// The same, with sessions.
    pub fn pass(
        &mut self,
        on: On,
        method: u16,
        id: [u8; 16],
        deadline: u64,
        body: &[u8],
        passes: &[Thing],
    ) -> Call {
        let s = &mut self.sides[on.side];
        s.desk.now = self.net.now;
        s.desk.last_reply += 1;
        let reply = s.desk.last_reply;
        s.desk.replies.insert(reply);
        let mut caps: Vec<Given<Cap>> = passes.iter().map(|t| s.desk.give(t)).collect();
        let octets = if body.len() + 32 > aspis_call::MAX_INLINE {
            let head = RequestHead {
                info: Info::NONE,
                method,
                deadline,
                id: RequestId(id),
                extensions: Extensions::NONE,
            };
            let at = SpillRef {
                offset: 0,
                length: body.len() as u64,
            };
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            head.encode(&mut w, Some(&at)).unwrap();
            let memory = Thing::Memory(Rc::new(body.to_vec()));
            caps.push(s.desk.give(&memory));
            w.written().to_vec()
        } else {
            request(method, id, deadline, body)
        };
        self.raw(on, &octets, &caps, reply);
        Call {
            side: on.side,
            reply,
            id,
        }
    }

    fn raw(&mut self, on: On, octets: &[u8], caps: &[Given<Cap>], reply: u32) {
        let now = self.net.now;
        let s = &mut self.sides[on.side];
        let badge = on.badge;
        let m = Arrival {
            badge,
            octets,
            caps,
            reply,
        };
        s.calls.message(now, &mut s.desk, m);
        self.settle(on.side);
    }

    /// The same, with a new ID and the time that it may take.
    pub fn call(&mut self, on: On, method: u16, time: Option<u64>, body: &[u8]) -> Call {
        let id = self.fresh();
        let deadline = time.map_or(0, |t| self.net.now + t);
        self.send(on, method, id, deadline, body)
    }

    /// A client passes a memory object beside its body.
    pub fn call_with_cap(&mut self, on: On, method: u16) -> Call {
        let id = self.fresh();
        let s = &mut self.sides[on.side];
        s.desk.last_reply += 1;
        let reply = s.desk.last_reply;
        s.desk.replies.insert(reply);
        let memory = Thing::Memory(Rc::default());
        let cap = s.desk.give(&memory);
        self.raw(on, &request(method, id, 0, &[0; 6]), &[cap], reply);
        Call {
            side: on.side,
            reply,
            id,
        }
    }

    /// The client waits no more, and says so if it can.
    pub fn leave(&mut self, on: On, call: Call, says: bool) {
        let desk = &mut self.sides[call.side].desk;
        if !desk.replies.contains(&call.reply) {
            return;
        }
        desk.gone.insert(call.reply);
        if says {
            desk.last_reply += 1;
            let reply = desk.last_reply;
            desk.replies.insert(reply);
            let cancel = Cancel {
                info: Info::NONE,
                method: 1,
                id: RequestId(call.id),
            };
            let mut buf = [0; Cancel::LEN];
            cancel.encode(&mut Writer::new(&mut buf)).unwrap();
            self.raw(on, &buf, &[], reply);
        }
    }

    /// The bind of an interface on a node, by a client that has its
    /// capability.
    pub fn bind(&mut self, on: On, interface: [u8; 32], time: Option<u64>) -> Call {
        self.call(on, 1, time, &bind_body(interface, 1))
    }

    /// Binds, and waits for it.
    pub fn bound(&mut self, on: On, interface: [u8; 32]) -> On {
        let call = self.bind(on, interface, Some(20 * SECOND));
        let answered = self.wait(call);
        let badge = answered.session;
        let badge = badge.unwrap_or_else(|| panic!("{:?}", answered.got));
        On {
            side: on.side,
            badge,
        }
    }

    pub fn answer(&self, call: Call) -> Option<&Answered> {
        self.sides[call.side].desk.answers.get(&call.reply)
    }

    /// Runs until a call is answered.
    pub fn wait(&mut self, call: Call) -> Answered {
        let there = self.run_until(200 * SECOND, |t| t.answer(call).is_some());
        assert!(there, "{call:?} has no answer: {:?}", self.held());
        self.answer(call).unwrap().clone()
    }

    pub fn held(&self) -> Vec<Held> {
        self.sides.iter().map(|s| s.calls.held()).collect()
    }

    /// Sees to what one node has to do now.
    fn settle(&mut self, side: usize) {
        let now = self.net.now;
        for _ in 0..1000 {
            let s = &mut self.sides[side];
            s.desk.now = now;
            for (_, event) in &self.net.hosts[side].events[s.heard..] {
                s.calls.event(*event);
            }
            s.heard = self.net.hosts[side].events.len();
            s.chained(now);
            let done = s.working.iter().position(|(at, ..)| *at <= now);
            let done = done.map(|i| s.working.swap_remove(i));
            self.net.with(side, |peers, turn| {
                if let Some((_, number, end)) = done {
                    s.calls.done(turn, &mut s.desk, number, end);
                }
                s.calls.run(peers, turn, &mut s.desk);
            });
            while let Some(job) = s.calls.job() {
                if !s.hangs {
                    s.work(now, job);
                }
            }
            for (m, cap) in std::mem::take(&mut s.desk.deleted) {
                // One that nobody serves has none.
                if let Some(manager) = s.managers.get(m) {
                    manager.borrow_mut().delete(cap);
                }
            }
            for (m, cap, octets) in std::mem::take(&mut s.desk.cancels) {
                let manager = &mut *s.managers[m].borrow_mut();
                if manager.rights(cap).is_some() {
                    manager.take(now, cap, &octets, None, Vec::new(), true);
                }
            }
            let more = s.working.iter().any(|(at, ..)| *at <= now)
                || s.chained
                    .iter()
                    .any(|c| s.desk.answers.contains_key(&c.reply))
                || s.heard < self.net.hosts[side].events.len()
                || s.calls.wake(now).is_some_and(|t| t <= now);
            if !more {
                return;
            }
        }
        panic!(
            "node {side} is never content: {:?}",
            self.sides[side].calls.held()
        );
    }

    /// Goes to the next moment, at the latest `end`. False when nothing is
    /// left before it.
    pub fn step(&mut self, end: u64) -> bool {
        let now = self.net.now;
        let wakes = self.sides.iter().filter_map(|s| s.calls.wake(now));
        let work = self.sides.iter().flat_map(|s| s.working.iter());
        let chained = self.sides.iter().flat_map(|s| s.chained.iter());
        let mine = wakes.chain(work.map(|(at, ..)| *at));
        let mine = mine.chain(chained.map(|c| c.deadline)).min();
        let next = mine.map_or(end, |m| m.clamp(now, end));
        let more = self.net.step(next) || next < end;
        for side in 0..self.sides.len() {
            self.settle(side);
        }
        more
    }

    pub fn run_for(&mut self, time: u64) {
        let end = self.net.now + time;
        while self.step(end) {}
    }

    pub fn run_until(&mut self, time: u64, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let end = self.net.now + time;
        loop {
            if done(self) {
                return true;
            }
            if !self.step(end) {
                return done(self);
            }
        }
    }

    /// The client of a grant ends.
    pub fn end_grant(&mut self, side: usize, grant: u32) {
        let now = self.net.now;
        let s = &mut self.sides[side];
        s.calls.end_grant(now, &mut s.desk, grant);
        self.settle(side);
    }

    /// Nothing is left of any call, and each node has what it began with and
    /// this many proxies.
    pub fn rest(&self, proxies: &[usize]) {
        for (i, s) in self.sides.iter().enumerate() {
            let h = s.calls.held();
            let expected = Held {
                proxies: h.proxies,
                binds: h.binds,
                imports: h.imports,
                exports: h.exports,
                ..Held::default()
            };
            assert_eq!(h, expected, "node {i}");
            assert_eq!(h.proxies + h.binds, proxies[i], "node {i}: {h:?}");
            assert_eq!(s.desk.kept(), s.began + proxies[i] + h.exports, "node {i}");
            assert_eq!(s.desk.replies, BTreeSet::new(), "node {i}");
            assert_eq!(s.working.len() + s.chained.len(), 0, "node {i}");
        }
    }
}

/// The body of a bind.
pub fn bind_body(interface: [u8; 32], major: u16) -> Vec<u8> {
    let request = bind::methods::bind::Request {
        object: None,
        interface,
        major,
        minimum_minor: 0,
        groups: None,
        credentials: None,
        label: "far".into(),
        unknown_: Unknown::default(),
    };
    let mut buf = [0; 256];
    let mut w = Writer::new(&mut buf);
    let cx = &idl_rt::wire::EncodeCx::ANY;
    request.encode(&mut w, cx).unwrap();
    w.written().to_vec()
}

pub fn who(i: usize) -> &'static Who {
    [&*NODE, &*PEER, &*nodes::BAD][i]
}

pub fn told(a: &Answered) -> Told {
    a.got.told()
}

pub type Random = Rng;
