// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Nodes whose programs call each other, for the tests of
//! `aspis_rpc::calls`.
//!
//! The network and the engines' connections are [`nodes`]'s. Around the
//! calls of each node are a [`Desk`], which is the kernel's part, and
//! managers. A manager is `aspis_call::server::Core` itself ([`Shop`]), with
//! its reply cache, its limits and its badges, or an [`Echo`], for bodies
//! that are longer than that one's.
//!
//! **What went wrong is told by the desks:** each panics when a capability
//! is used that is gone, or a caller is answered twice. [`Town::rest`] says
//! that nothing is left over.

// Each test binary uses a part of it.
#![allow(dead_code)]

#[path = "../nodes/mod.rs"]
pub mod nodes;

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
use aspis_rpc::calls::{Arrival, Body, Calls, End, Held, Job, Lent, Local, Served, What};
use aspis_rpc::peers::limits::{PEERS, SECOND};
use idl_rt::cap::{Indexes, Rights};
use idl_rt::error::{Outcome, RpcError};
use idl_rt::rpc::v1::errors::detail;
use idl_rt::view::Unknown;
use idl_rt::wire::Writer;
use nodes::stand_in::StandIn;
use nodes::{MS, NODE, PEER, Rng, Who, World};

/// A capability of a node's network server.
pub type Cap = u32;

/// What a capability names.
#[derive(Clone, Debug)]
enum Thing {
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
    /// The badge of the proxy that came with it.
    pub session: Option<u64>,
}

/// A buffer for local clients: until when it is on loan.
const LOAN: u64 = 300 * MS;

/// The kernel's part of one node.
#[derive(Default)]
pub struct Desk {
    pub now: u64,
    caps: BTreeMap<Cap, Entry>,
    last: u32,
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
        own.count()
    }

    /// Whether a client still has this badge.
    pub fn has(&self, badge: u64) -> bool {
        let mut all = self.caps.values().filter(|e| e.client);
        all.any(|e| matches!(e.thing, Thing::Proxy(b) if b == badge))
    }

    fn badge(&self, cap: Cap) -> u64 {
        match self.caps[&cap].thing {
            Thing::Proxy(b) => b,
            _ => panic!("{cap} is no badge"),
        }
    }
}

const SEND: Rights = Rights(14);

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
        assert!(from.rights.contains(rights), "a copy never gains a right");
        (!self.full).then(|| self.add(from.thing, Some(cap), rights, false))
    }
    fn release(&mut self, kept: Cap) {
        assert!(matches!(self.own(kept).thing, Thing::Proxy(_)));
        let child = |d: &Desk| {
            let mut all = d.caps.iter();
            all.find(|(_, e)| e.parent == Some(kept)).map(|(c, _)| *c)
        };
        while let Some(c) = child(self) {
            self.remove(c);
        }
        self.remove(kept);
    }
    fn delete(&mut self, cap: Cap) {
        if let Thing::Manager(m, theirs) = self.own(cap).thing {
            self.deleted.push((m, theirs));
        }
        self.remove(cap);
    }
    fn adopt(&mut self, brought: Cap) -> Option<Cap> {
        let e = self.own(brought).clone();
        assert!(matches!(e.thing, Thing::Manager(..)));
        (!self.full).then(|| {
            self.remove(brought);
            self.add(e.thing, None, e.rights, false)
        })
    }
    fn rights(&mut self, cap: Cap) -> Option<Rights> {
        let e = self.own(cap);
        (!matches!(e.thing, Thing::Memory(_))).then_some(e.rights)
    }
    fn answer(&mut self, to: u32, message: &[u8], cap: Option<Cap>) -> bool {
        assert!(self.replies.remove(&to), "{to} is answered twice");
        assert!(message.len() <= aspis_call::MAX_INLINE);
        let given = cap.map(|c| self.own(c).clone());
        if self.gone.remove(&to) {
            return false;
        }
        let (mut session, mut body, mut caps) = (None, None, Vec::new());
        if let Some(e) = given {
            caps.push(NetCap(0));
            match &e.thing {
                Thing::Proxy(badge) => {
                    session = Some(*badge);
                    self.add(e.thing.clone(), cap, e.rights, true);
                }
                Thing::Memory(octets) => {
                    self.lent = self.lent.max(octets.len());
                    body = Some(octets.to_vec().into());
                }
                Thing::Manager(..) => panic!("a manager's capability goes to a client"),
            }
        }
        let got = Got::read(message, caps, body);
        let at = self.now;
        self.answers.insert(to, Answered { at, got, session });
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

/// What a manager answers: the message, a body that spilled, and a session.
pub struct Reply {
    pub octets: Vec<u8>,
    pub body: Option<Vec<u8>>,
    pub session: Option<NetCap>,
    /// Other capabilities came with it, and are deleted.
    pub extra: bool,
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
        waits: bool,
    ) -> Option<Reply> {
        let method = u16::from_be_bytes([octets[4], octets[5]]);
        let port = self.desk.port.clone();
        port.set_now(now.max(1));
        if method == 0xFF09 {
            self.exported += 1;
            if self.old {
                let no = no_such_method(method);
                return Some(Reply {
                    octets: no,
                    body: None,
                    session: None,
                    extra: false,
                });
            }
        }
        if port.rights(on).is_none() {
            // What a client's kernel says of a badge that was revoked.
            return Some(Reply {
                octets: Vec::new(),
                body: None,
                session: None,
                extra: false,
            });
        }
        let object = body.map(|b| port.new_body(&b, false));
        let mut net = self.desk.net.borrow_mut();
        let caps: Vec<NetCap> = object.into_iter().collect();
        let came = net.deliver(on, octets, &caps);
        if let Some(o) = object {
            port.client_delete(o);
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
        let session = caps.iter().copied().find(|c| port.badge(*c).is_some());
        let mut body = None;
        let own = caps.len() - usize::from(session.is_some());
        for c in caps.iter().filter(|c| Some(**c) != session) {
            body = body.or_else(|| port.body(*c).map(|b| b.to_vec()));
            port.client_delete(*c);
        }
        if let (Some(b), Ok(Message::Response(r))) = (&mut body, Message::decode(&octets)) {
            b.truncate(r.body.spill().map_or(0, |s| s.length as usize));
        }
        Some(Reply {
            octets,
            extra: own > usize::from(body.is_some()),
            body,
            session,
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
    last: u32,
    live: BTreeSet<u32>,
    /// The sessions of binds: a repeat gets the same.
    binds: BTreeMap<[u8; 16], u32>,
    /// It says nothing to calls.
    pub silent: bool,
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
        let mut session = None;
        let mut is_new = false;
        let mut out = Vec::new();
        if on.0 <= 100 {
            // A bind: the reply is a capability's index, a minor and no more.
            let before = self.binds.get(&request.head.id.0).copied();
            let n = before.filter(|n| self.live.contains(n)).unwrap_or_else(|| {
                self.last += 1;
                self.last
            });
            is_new = self.live.insert(n);
            self.binds.insert(request.head.id.0, n);
            session = Some(NetCap(n));
            let reply = bind::methods::bind::Reply {
                session: idl_rt::cap::CapRef(0),
                minor: 0,
                unknown_: Unknown::default(),
            };
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            let cx = &idl_rt::wire::EncodeCx::ANY;
            reply.encode(&mut w, cx, &mut Indexes::default()).unwrap();
            out = w.written().to_vec();
        } else {
            // A bind that was sent again may still have brought it after its
            // peer was gone, and then it is closed once more.
            let is_live = self.live.contains(&on.0);
            assert!(is_live || method == 0xFF04, "a session that is closed");
            match method {
                0xFF04 => {
                    self.live.remove(&on.0);
                }
                0xFF09 => {}
                _ => {
                    let body = match (request.body, body) {
                        (IpcBody::Inline(b), None) => b.to_vec(),
                        (IpcBody::Spilled(s), Some(b)) => {
                            assert_eq!(s.length as usize, b.len());
                            b
                        }
                        _ => panic!("a body that isn't where it says"),
                    };
                    let asks = u32::from_be_bytes(body[..4].try_into().unwrap());
                    assert_eq!(body, body_of(body.len(), asks as usize));
                    // A repeat gets the same answer, as from every manager.
                    let ran = self.ran.entry(request.head.id.0);
                    ran.or_insert(1);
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
        let head = ResponseHead {
            answer: Answer::Reply { stream: false },
            info: Info::NONE,
            method,
        };
        let long = out.len() + ResponseHead::OCTETS > aspis_call::MAX_INLINE;
        let at = SpillRef {
            offset: 0,
            length: out.len() as u64,
        };
        let mut buf = vec![0; 64];
        let mut w = Writer::new(&mut buf);
        head.encode(&mut w, long.then_some(&at)).unwrap();
        let mut octets = w.written().to_vec();
        if !long {
            octets.extend(&out);
        }
        Some(Reply {
            octets,
            body: long.then_some(out),
            session,
            extra: false,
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

fn error(method: u16, outcome: Outcome, e: &RpcError<'_>) -> Vec<u8> {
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

fn internal() -> End<Cap> {
    End::Error {
        outcome: Outcome::Failed,
        error: RpcError::Internal(detail::Internal {
            unknown_: Unknown::default(),
        }),
        ended: false,
    }
}

// ---- A node ----------------------------------------------------------------------

pub type Shared<M> = Rc<RefCell<M>>;

/// The network server of a node, and the node's managers.
pub struct Side {
    pub calls: Calls<Desk>,
    pub desk: Desk,
    pub managers: Vec<Shared<dyn Manager>>,
    served: Vec<Served<Cap>>,
    /// The session that each worker brought last, for as long as it is its
    /// own.
    brought: [Option<Cap>; WORKERS],
    /// Jobs that are done then.
    working: Vec<(u64, u64, End<Cap>)>,
    /// How many events were passed on.
    heard: usize,
    /// Capabilities that it began with.
    began: usize,
    /// The next results never come.
    pub hangs: bool,
}

pub struct Town {
    pub net: World<StandIn>,
    pub sides: Vec<Side>,
    ids: u64,
}

impl Side {
    /// What a worker does with a job, and how long that takes.
    fn work(&mut self, now: u64, job: Job<Cap>) {
        let (on, message, body, deadline, peer) = match job.what {
            What::Close { on } => {
                let Thing::Manager(m, cap) = self.desk.own(on).thing else {
                    panic!("no session is closed");
                };
                let close = request(0xFF04, [1; 16], now + SECOND, &[]);
                let manager = &mut *self.managers[m].borrow_mut();
                manager.take(now, cap, &close, None, true);
                if self.brought[job.worker] == Some(on) {
                    self.desk.delete(on);
                    self.brought[job.worker] = None;
                }
                self.working.push((now + MS, job.number, End::Closed));
                return;
            }
            What::Call {
                on,
                message,
                body,
                deadline,
                bind,
            } => (on, message, body, deadline, bind),
        };
        let Thing::Manager(m, cap) = self.desk.own(on).thing else {
            panic!("no manager is called");
        };
        assert!(now < deadline, "a call whose time is over");
        let body = body.map(|b| {
            let Thing::Memory(octets) = self.desk.own(b).thing.clone() else {
                panic!("a body that is no memory");
            };
            octets.to_vec()
        });
        let manager = &mut *self.managers[m].borrow_mut();
        let at = now + manager.takes();
        let reply = manager.take(now, cap, &message, body, at < deadline);
        let Some(reply) = reply else {
            // The manager had it, and says nothing in time.
            self.working.push((deadline, job.number, End::Lost));
            return;
        };
        if reply.octets.is_empty() {
            let end = End::Error {
                outcome: Outcome::Unreachable,
                error: RpcError::SessionEnded(detail::SessionEnded {
                    reason: Default::default(),
                    unknown_: Unknown::default(),
                }),
                ended: true,
            };
            self.working.push((at, job.number, end));
            return;
        }
        let Ok(Message::Response(r)) = Message::decode(&reply.octets) else {
            panic!("no answer");
        };
        let mut session = None;
        let mut fails = reply.extra;
        if r.head.answer == (Answer::Reply { stream: true }) {
            let stream = &r.body.inline()[..4];
            let close = request(0xFF02, [4; 16], now + SECOND, stream);
            let closed = manager.take(now, cap, &close, None, true).unwrap();
            assert_eq!(closed.octets[1], 2, "a stream isn't closed");
            fails = true;
        }
        if let Some(cap) = reply.session {
            let mark = peer.map(|p| request(0xFF09, [2; 16], now + MARK, &p));
            let marked = mark.and_then(|m| manager.take(now, cap, &m, None, true));
            if marked.is_some_and(|m| m.octets[1] == 2) {
                let rights = manager.rights(cap).unwrap();
                let thing = Thing::Manager(m, cap);
                session = Some(self.desk.add(thing, None, rights, false));
                self.brought[job.worker] = session;
            } else {
                let close = request(0xFF04, [3; 16], now + SECOND, &[]);
                manager.take(now, cap, &close, None, true);
                manager.delete(cap);
                fails = true;
            }
        }
        let body = match reply.body {
            Some(b) if b.len() > 952 => {
                let n = b.len();
                self.desk.long[job.worker] = b;
                Body::Long(n)
            }
            Some(b) => Body::Short(b),
            None => Body::Short(r.body.inline().to_vec()),
        };
        let end = if fails {
            End::Error {
                outcome: Outcome::Failed,
                error: RpcError::CapabilityNotRemotable(detail::CapabilityNotRemotable {
                    position: 0,
                    unknown_: Unknown::default(),
                }),
                ended: false,
            }
        } else {
            End::Answer {
                head: r.head,
                body,
                session,
            }
        };
        self.working.push((at, job.number, end));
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

    pub fn of(net: World<StandIn>, sides: usize) -> Town {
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
                brought: [None; WORKERS],
                working: Vec::new(),
                heard: 0,
                began: 0,
                hangs: false,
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
        s.working.clear();
        s.brought = [None; WORKERS];
        s.heard = self.net.hosts[side].events.len();
        let first = u32::try_from(s.began).unwrap();
        let desk = &mut s.desk;
        desk.caps.retain(|c, _| *c <= first);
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
        let id = self.id(other);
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
        let s = &mut self.sides[on.side];
        s.desk.now = self.net.now;
        s.desk.last_reply += 1;
        let reply = s.desk.last_reply;
        s.desk.replies.insert(reply);
        let mut caps = Vec::new();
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
            caps.push(Some(s.desk.add(memory, None, Rights::READ, false)));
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

    fn raw(&mut self, on: On, octets: &[u8], caps: &[Option<Cap>], reply: u32) {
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

    /// A client passes this many capabilities beside its body.
    pub fn call_with_cap(&mut self, on: On, method: u16) -> Call {
        let id = self.fresh();
        let s = &mut self.sides[on.side];
        s.desk.last_reply += 1;
        let reply = s.desk.last_reply;
        s.desk.replies.insert(reply);
        let memory = Thing::Memory(Rc::default());
        let cap = s.desk.add(memory, None, Rights::READ, false);
        self.raw(on, &request(method, id, 0, &[0; 6]), &[Some(cap)], reply);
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
                s.managers[m].borrow_mut().delete(cap);
            }
            for (m, cap, octets) in std::mem::take(&mut s.desk.cancels) {
                let manager = &mut *s.managers[m].borrow_mut();
                if manager.rights(cap).is_some() {
                    manager.take(now, cap, &octets, None, true);
                }
            }
            let more = s.working.iter().any(|(at, ..)| *at <= now)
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
        let mine = wakes.chain(work.map(|(at, ..)| *at)).min();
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
            assert_eq!(s.working.len(), 0, "node {i}");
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
