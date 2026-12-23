// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server for the client's tests, on the fake kernel, and a client's
//! process. The server is small and strict: it counts what it runs, and
//! keeps the one state of every badge.

#![allow(dead_code)]

use std::{
    cell::{Cell, Ref, RefCell},
    collections::BTreeMap,
    rc::Rc,
};

use aspis_call::{
    header::{Answer, Info, Message, Request, ResponseHead},
    limits::Timing,
    protocol::{ProtocolMethod, ProtocolReply},
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Caller, Kernel, Session, Space,
    testing::{EVENTCOUNT, MEMORY, Node, Op, Sent, Thread},
};
use idl_rt::{
    cap::{CapArg, CapRef, CapSink, Rights},
    channel::{self, CallOptions, Channel, Errors},
    envelope,
    error::{CallError, Disposition, Outcome, RpcError},
    meta::{CapType, InterfaceMeta, MethodInfo},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{DecodeCx, DecodeError, EncodeCx, Reader, Writer},
};

/// Answers with the number of the run.
pub const RUN: u16 = 1;
/// Answers with as many new sessions as asked.
pub const GIVE: u16 = 2;
/// Takes sessions, which are the server's then.
pub const TAKE: u16 = 3;
/// One-way.
pub const NOTE: u16 = 4;
/// Answers with a memory object.
pub const OBJECT: u16 = 5;
/// Takes a memory object to read.
pub const READ: u16 = 6;

pub const NEXT: u16 = 0xFF01;
pub const END: u16 = 0xFF02;
pub const READY: u16 = 0xFF03;
pub const CLOSE: u16 = 0xFF04;
pub const DUP: u16 = 0xFF08;

pub const T: Timing = Timing::at(1_000);
pub const PREFIX: [u8; 8] = *b"client01";

/// A session's rights.
pub const SESSION: Rights = Rights(14);

thread_local! {
    static NAMED: Cell<bool> = const { Cell::new(true) };
}

/// Whether the client's process can make request IDs. Without one, no
/// message leaves, so a close is kept as if there were no time for it.
pub fn can_send(can: bool) {
    NAMED.set(can);
}

pub fn prefix() -> Option<[u8; 8]> {
    NAMED.get().then_some(PREFIX)
}

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

static OBJECT_TYPE: CapType = CapType {
    interface: MEMORY,
    major: 1,
    minor: 0,
    kernel_object: true,
    rights: Rights::READ,
    immutable: false,
};

/// How the server treats a request, each time until told otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Answer,
    /// Runs it, and never answers.
    Silent,
    /// Answers these octets, with nothing run.
    Say(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    Open,
    /// Closed, and whoever closed it wasn't told.
    Closing,
    Closed,
}

pub struct Server {
    pub k: Thread,
    pub endpoint: CSlot,
    reply: CSlot,
    receive: [CSlot; 3],
    space: Space,
    memory: CSlot,
    eventcount: CSlot,
    pub mode: Mode,
    /// How long a request of the interface takes, and a close.
    pub takes: u64,
    pub close_takes: u64,
    /// The badges whose closes it never answers, as the badges of another
    /// server that hangs.
    pub stuck: Vec<u64>,
    pub badges: BTreeMap<u64, Badge>,
    /// The badges closed twice, or never made.
    pub mistakes: Vec<u64>,
    /// Those that this request closes.
    closing: Vec<u64>,
    /// How often each request ran.
    pub runs: BTreeMap<(u64, [u8; 16]), u32>,
    /// The answers that nobody got, for a retry of the same request, but for
    /// those with capabilities.
    answers: BTreeMap<(u64, [u8; 16]), Vec<u8>>,
    pub notes: u32,
    pub cancels: Vec<[u8; 16]>,
    pub ended: Vec<u32>,
    /// How many capabilities came with each request.
    pub came: Vec<u8>,
    /// Methods of the messages that came, in order.
    pub told: Vec<u16>,
}

impl Server {
    fn new(k: Thread) -> Server {
        let at = |i| k.slot(i);
        k.endpoint(at(1));
        k.reply_object(at(2));
        k.object(at(3), MEMORY, Rights::READ.union(Rights::WRITE), true);
        k.eventcount(at(4));
        Server {
            endpoint: at(1),
            reply: at(2),
            receive: [at(5), at(6), at(7)],
            space: Space::new(&mut k.slots()),
            memory: at(3),
            eventcount: at(4),
            k,
            mode: Mode::Answer,
            takes: 0,
            close_takes: 0,
            stuck: Vec::new(),
            badges: BTreeMap::new(),
            mistakes: Vec::new(),
            closing: Vec::new(),
            runs: BTreeMap::new(),
            answers: BTreeMap::new(),
            notes: 0,
            cancels: Vec::new(),
            ended: Vec::new(),
            came: Vec::new(),
            told: Vec::new(),
        }
    }

    /// Whoever had this request close a badge knows of it, if told.
    fn answered(&mut self, told: bool) {
        for b in self.closing.drain(..) {
            if told {
                self.badges.insert(b, Badge::Closed);
            }
        }
    }

    pub fn new_badge(&mut self) -> u64 {
        let b = self.badges.len() as u64 + 1;
        self.badges.insert(b, Badge::Open);
        b
    }

    fn close(&mut self, b: u64) {
        if self.badges.insert(b, Badge::Closing) != Some(Badge::Open) {
            self.mistakes.push(b);
        }
        self.closing.push(b);
    }

    /// A new session, minted and attenuated in the server's own slots, which
    /// `mine` lists for the turn to empty.
    fn session(&mut self, mine: &mut Vec<CSlot>) -> CSlot {
        let b = self.new_badge();
        let (kept, out) = (self.space.alloc().unwrap(), self.space.alloc().unwrap());
        self.k.mint(self.endpoint, kept, b).unwrap();
        self.k.copy(kept, out, SESSION).unwrap();
        mine.extend([kept, out]);
        out
    }

    fn turn(&mut self) {
        let Ok(d) = self.k.recv(self.endpoint, self.reply, &self.receive, None) else {
            return;
        };
        self.came.push(d.transferred);
        let mut mine = Vec::new();
        self.closing.clear();
        match Message::decode(d.data.as_slice()).expect("a message") {
            Message::Cancel(c) => {
                self.told.push(0);
                self.cancels.push(c.id.0);
            }
            Message::Request(r) => {
                self.told.push(r.head.method);
                self.request(d.badge, d.badges.as_slice(), &r, &mut mine);
            }
            m => panic!("{m:?}"),
        }
        // What it took, it closes; what it gave, the client has.
        for s in self.receive {
            assert!(self.k.delete(s));
        }
        for s in mine {
            self.space.discard(&self.k, s);
        }
    }

    fn request(&mut self, badge: u64, badges: &[u64], r: &Request<'_>, mine: &mut Vec<CSlot>) {
        let node = self.k.node().clone();
        let method = r.head.method;
        let mut buf = [0; 960];
        let mut w = Writer::new(&mut buf);
        let head = ResponseHead {
            answer: Answer::Reply { stream: false },
            info: Info::NONE,
            method,
        };
        let closes = matches!(method, CLOSE | END);
        node.pass(if closes { self.close_takes } else { self.takes });
        if closes && self.stuck.contains(&badge) {
            return;
        }
        if let Mode::Say(octets) = &self.mode
            && !closes
        {
            let _ = self.k.reply(self.reply, octets, &[None; 3]);
            return;
        }
        if self.badges.get(&badge) != Some(&Badge::Open) {
            let e = RpcError::SessionEnded(detail::SessionEnded {
                reason: SessionEnd::UNKNOWN,
                unknown_: u(),
            });
            if method == CLOSE && self.badges.get(&badge) != Some(&Badge::Closing) {
                self.mistakes.push(badge);
            }
            let octets = error(method, Outcome::Refused, &e, None);
            let _ = self.k.reply(self.reply, &octets, &[None; 3]);
            return;
        }
        head.encode(&mut w, None).unwrap();
        let mut caps = [None; 3];
        let body = r.body.inline();
        match ProtocolMethod::from_number(method) {
            Some(ProtocolMethod::SessionClose) => self.close(badge),
            Some(ProtocolMethod::StreamClose) => {
                self.ended
                    .push(u32::from_be_bytes(body.try_into().unwrap()));
            }
            Some(m @ (ProtocolMethod::SessionDup | ProtocolMethod::StreamReady)) => {
                caps[0] = Some(if m == ProtocolMethod::SessionDup {
                    self.session(mine)
                } else {
                    let to = self.space.alloc().unwrap();
                    self.k.copy(self.eventcount, to, Rights::READ).unwrap();
                    mine.push(to);
                    to
                });
                let cap = ProtocolReply::Capability { unknown: u() };
                cap.encode(&mut w).unwrap();
            }
            Some(ProtocolMethod::SessionExported) => {}
            Some(ProtocolMethod::StreamNext) => panic!("no streams here"),
            None if self.answers.contains_key(&(badge, r.head.id.0)) => {
                let octets = &self.answers[&(badge, r.head.id.0)];
                let told = self.k.reply(self.reply, octets, &[None; 3]).is_ok();
                return self.answered(told);
            }
            None => {
                let runs = self.runs.entry((badge, r.head.id.0)).or_default();
                *runs += 1;
                let (runs, n) = (*runs, body[0]);
                match method {
                    GIVE => {
                        for c in caps.iter_mut().take(n.into()) {
                            *c = Some(self.session(mine));
                        }
                    }
                    TAKE => {
                        assert_eq!(badges.len(), usize::from(body[1]), "all came");
                        // They are this server's own, so they came unwrapped.
                        for b in badges {
                            self.close(*b);
                        }
                    }
                    READ => {
                        let held = self.k.holds(self.receive[0]).expect("it came");
                        assert_eq!((held.interface, held.rights), (Some(MEMORY), Rights::READ));
                    }
                    OBJECT => {
                        let to = self.space.alloc().unwrap();
                        self.k.copy(self.memory, to, Rights::READ).unwrap();
                        mine.push(to);
                        caps[0] = Some(to);
                    }
                    NOTE => {
                        self.notes += 1;
                        badges.iter().for_each(|b| self.close(*b));
                        return;
                    }
                    _ => {}
                }
                w.u32(runs).unwrap();
                let count = caps.iter().flatten().count() as u8;
                w.u8(count).unwrap();
                (0..count).for_each(|i| w.u8(i).unwrap());
            }
        }
        if self.mode == Mode::Silent && !closes {
            return;
        }
        let n = w.len();
        let told = self.k.reply(self.reply, &buf[..n], &caps).is_ok();
        self.answered(told);
        if !told && caps[0].is_none() {
            self.answers.insert((badge, r.head.id.0), buf[..n].to_vec());
        }
    }
}

/// An error reply.
pub fn error(method: u16, outcome: Outcome, e: &RpcError<'_>, later: Option<u64>) -> Vec<u8> {
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    let head = ResponseHead {
        answer: Answer::Error,
        info: Info::NONE,
        method,
    };
    head.encode(&mut w, None).unwrap();
    let f = envelope::Fields {
        outcome,
        disposition: if later.is_some() {
            Disposition::LATER
        } else {
            Disposition::NONE
        },
        key: e.key(),
        cause: None,
        retry_after: later,
    };
    envelope::encode(&mut w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
    let n = w.len();
    buf[..n].to_vec()
}

/// A server, and a client's process.
pub struct World {
    pub node: Node,
    pub server: Rc<RefCell<Server>>,
    pub client: Thread,
    pub space: Space,
    /// Slots of the client's that are free when it has nothing.
    free: u64,
    /// The full slots of the client that aren't the runtime's.
    fixed: Vec<u64>,
}

impl World {
    pub fn new() -> World {
        let node = Node::new();
        let server = Rc::new(RefCell::new(Server::new(node.process())));
        let client = node.process();
        let mut slots = client.slots();
        let w = World {
            free: slots.available(),
            space: Space::new(&mut slots),
            fixed: Vec::new(),
            node,
            server,
            client,
        };
        w.start();
        w
    }

    pub fn start(&self) {
        let s = self.server.clone();
        let endpoint = s.borrow().endpoint;
        let k = s.borrow().k.clone();
        self.node.serve(&k, endpoint, move || s.borrow_mut().turn());
    }

    /// The server receives nothing from now on.
    pub fn stop(&self) {
        let s = self.server.borrow();
        self.node.stop(&s.k, s.endpoint);
    }

    pub fn look(&self) -> Ref<'_, Server> {
        self.server.borrow()
    }

    pub fn mode(&self, m: Mode) {
        self.server.borrow_mut().mode = m;
    }

    pub fn caller(&self) -> Caller<'_, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: &self.space,
            prefix,
            timing: T,
        }
    }

    /// A session's capability in the client's process, with a badge of its
    /// own.
    pub fn cap(&self) -> CSlot {
        let to = self.space.alloc().unwrap();
        self.give(to);
        to
    }

    fn give(&self, to: CSlot) -> u64 {
        let mut s = self.server.borrow_mut();
        let b = s.new_badge();
        self.node
            .give((&s.k, s.endpoint), (&self.client, to), SESSION, b);
        b
    }

    /// A session that the client keeps in a slot of its own, apart from the
    /// runtime's.
    pub fn fixed(&mut self, index: u64) -> CSlot {
        let to = self.client.slot(index);
        self.give(to);
        self.fixed.push(to.address);
        to
    }

    /// A kernel object of the client's own, in such a slot.
    pub fn memory(&mut self, index: u64) -> CSlot {
        let to = self.client.slot(index);
        let rw = Rights::READ.union(Rights::WRITE);
        self.client.object(to, MEMORY, rw, false);
        self.fixed.push(to.address);
        to
    }

    pub fn session(&self) -> Session<'_, Thread> {
        Session::new(&self.caller(), self.cap(), 0)
    }

    /// The badge in a slot of the client's.
    pub fn badge(&self, cap: CSlot) -> u64 {
        self.client.holds(cap).expect("a session").badge
    }

    pub fn open(&self) -> usize {
        let s = self.look();
        s.badges.values().filter(|b| **b == Badge::Open).count()
    }

    pub fn runs(&self) -> u32 {
        self.look().runs.values().sum()
    }

    /// The messages the client sent since the last time.
    pub fn sent(&self) -> Vec<Sent> {
        let ops = self.client.take_ops().into_iter();
        ops.filter_map(|op| match op {
            Op::Call(s) | Op::Send(s) | Op::NbSend(s) => Some(s),
            _ => None,
        })
        .collect()
    }

    /// Nothing is left: every slot is free, and holds nothing, but for the
    /// sessions that the space keeps since their close failed. No capability
    /// was dropped on its way. No badge was closed twice.
    pub fn check(&self) {
        let kept = self.space.unclosed();
        assert_eq!(self.look().mistakes, [] as [u64; 0]);
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
        let mut full = self.client.full();
        full.retain(|s| !self.fixed.contains(s));
        assert_eq!(full.len(), kept, "{full:?}");
        assert_eq!(self.client.full().len(), self.fixed.len() + kept);
        let mut slots: Slots = self.space.with(|s| s.clone());
        let mut n = kept as u64;
        while slots.alloc().is_some() {
            n += 1;
        }
        // Three may be set aside for the next answer.
        assert!(n == self.free || n + 3 == self.free, "{n} of {}", self.free);
    }

    /// The same, and no slot is set aside.
    pub fn done(self) {
        self.check();
        let kept = self.space.unclosed() as u64;
        assert_eq!(self.space.into_slots().available() + kept, self.free);
    }
}

// ---- The client's stub ------------------------------------------------------

/// What a call gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gave {
    pub runs: u32,
    pub caps: Vec<CSlot>,
}

/// A call that failed, as its caller sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub name: &'static str,
    pub outcome: Outcome,
    pub sent: Option<channel::Sent>,
}

impl Failed {
    fn of(e: &CallError<'_, RpcError<'_>>) -> Failed {
        Failed {
            name: e.rpc().and_then(|e| e.name()).unwrap_or("own"),
            outcome: e.outcome,
            sent: e.sent,
        }
    }

    pub fn is(&self, name: &str, outcome: Outcome) {
        assert_eq!((self.name, self.outcome), (name, outcome));
    }
}

static META: InterfaceMeta = InterfaceMeta {
    name: "org.example.badges",
    id: [0xBA; 32],
    major: 1,
    minor: 0,
    local: true,
    kernel: false,
    kernel_called: false,
    session_rights: SESSION,
    grant_since: None,
    groups: &["all"],
    methods: &[],
};

/// Calls a method, or sends the one-way one, as `idlc`'s stubs do.
pub fn call<'c, C: Channel<Cap = CSlot>>(
    chan: &mut C,
    method: u16,
    opts: &CallOptions,
    n: u8,
    args: &'c [CapArg<'c, CSlot>],
) -> Result<Gave, Failed> {
    let m = MethodInfo {
        number: method,
        since: 0,
        local: false,
    };
    let ty = |object: bool| {
        if object {
            &OBJECT_TYPE
        } else {
            &CapType::SESSION
        }
    };
    let encode =
        |w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'c, CapArg<'c, CSlot>>| {
            w.u8(n)?;
            w.u8(args.len() as u8)?;
            for c in args {
                w.u8(caps.put(c, ty(method == READ))?)?;
            }
            Ok(())
        };
    if method == NOTE {
        return match channel::send::<_, RpcError<'_>>(chan, &m, opts, &encode) {
            Ok(()) => Ok(Gave {
                runs: 0,
                caps: Vec::new(),
            }),
            Err(e) => Err(Failed::of(&e)),
        };
    }
    let errors: Errors<'_, RpcError<'_>> = Errors {
        interface: &META.id,
        major: 1,
        decode: |_, _, _| Err(DecodeError::Malformed),
    };
    let decode = |r: &mut Reader<'_>, cx: &mut DecodeCx| {
        let (runs, count) = (r.u32()?, r.u8()?);
        for _ in 0..count {
            cx.cap(r.u8()?, ty(method == OBJECT))?;
        }
        Ok((runs, count))
    };
    let scan = |r: &mut Reader<'_>, cx: &mut DecodeCx| decode(r, cx).map(|_| ());
    match channel::call_with_caps(chan, &m, opts, &encode, scan, decode, &errors) {
        Err(e) => Err(Failed::of(&e)),
        Ok(got) => {
            let (runs, count) = got.reply;
            let mut caps = got.caps;
            let take = |i| {
                let c = CapRef(i);
                caps.take(c).or_else(|| caps.take_session(c, &META, 0).ok())
            };
            Ok(Gave {
                runs,
                caps: (0..count).filter_map(take).collect(),
            })
        }
    }
}

/// Makes a call and leaves the answer in the channel, with what it brought,
/// as a caller that stops half way does.
pub fn leave<C: Channel<Cap = CSlot>>(chan: &mut C, method: u16, n: u8) {
    let mut body = |w: &mut Writer<'_>| {
        w.u8(n)?;
        w.u8(0)
    };
    chan.call(
        method,
        &CallOptions::default(),
        &mut body,
        channel::CapsOut::default(),
    )
    .unwrap();
}

/// Methods of the messages.
pub fn methods(s: &[Sent]) -> Vec<u16> {
    s.iter().map(Sent::method).collect()
}

/// A fixed-seed generator.
pub struct Lcg(pub u64);

impl Lcg {
    pub fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

pub fn is_eventcount(k: &Thread, at: CSlot) -> bool {
    k.holds(at).is_some_and(|h| h.interface == Some(EVENTCOUNT))
}
