// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A real server on the fake kernel: [`Desk`] is its process, with the
//! crate's own loop and a small service, [`Shop`], that has a method of
//! every kind the runtime treats apart. It counts how often each request
//! ran. Clients are processes of their own ([`Client`]).

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use aspis_call::{
    accounts::Payer,
    authorize::{Bootstrap, Objects},
    grants::Groups,
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Host, Issue, Service},
    session::Object,
    stream::{BatchWriter, StreamOpen},
    streams::{Pulled, Source},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel, NotServing, Parts, Server, Session, Space, Stop, Turn,
    ids::Prefix,
    testing::{EVENTCOUNT, MEMORY, Node, Op, Thread},
};
use idl_rt::{
    cap::{CapArg, CapIn, CapRef, CapSink, Rights},
    channel::{
        self, CallOptions, Channel, Errors, Fail, Request, Responder, Sent, accept, fail, reply,
    },
    error::{AppError, CallError, Disposition, ErrorKey, Outcome},
    meta::{BodyMeta, CapType, InterfaceMeta, MethodInfo, MethodMeta, StreamKind, StreamMeta},
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Reader, Writer},
};

pub mod method {
    /// Changes something, so its answer is kept.
    pub const RUN: u16 = 1;
    /// Read-only.
    pub const PEEK: u16 = 2;
    /// One-way.
    pub const NOTE: u16 = 3;
    /// Takes capabilities.
    pub const TAKE: u16 = 4;
    /// Gives what the bits of its number say: 1 a memory object, and 2 and 4
    /// a session of another server's, each time a new badge.
    pub const GIVE: u16 = 5;
    /// Gives a new session of this server's.
    pub const OPEN: u16 = 6;
    /// Opens a stream.
    pub const WATCH: u16 = 7;
    /// As `GIVE`, and read-only, so its answer isn't kept.
    pub const LEND: u16 = 8;
}
pub use method::*;

/// How a request asks its method to end.
pub mod how {
    pub const REPLY: u8 = 0;
    /// An error that says nothing ran.
    pub const REFUSE: u8 = 1;
    /// An error that says it ran.
    pub const FAIL: u8 = 2;
    /// No answer, as from a method that stops half way.
    pub const ABANDON: u8 = 3;
}

/// The kernel's messages.
pub const FAULT: u16 = 1;
pub const EVENT: u16 = 2;

const BODY: BodyMeta = BodyMeta {
    max: 64,
    caps: 0,
    may_spill: false,
};

pub const fn meta(number: u16, name: &'static str) -> MethodMeta {
    MethodMeta {
        number,
        name,
        since: 0,
        local: false,
        oneway: false,
        idempotent: false,
        readonly: false,
        groups: &["all"],
        requires: Rights::NONE,
        is_static: false,
        request: BODY,
        reply: Some(BODY),
        stream: None,
    }
}

const fn takes(caps: u8) -> BodyMeta {
    BodyMeta { caps, ..BODY }
}

pub const COUNTER: InterfaceMeta = InterfaceMeta {
    name: "org.example.desk",
    id: [0xDE; 32],
    major: 1,
    minor: 0,
    local: true,
    kernel: false,
    kernel_called: false,
    session_rights: Rights(14),
    grant_since: None,
    groups: &["all"],
    methods: &[
        meta(RUN, "run"),
        MethodMeta {
            readonly: true,
            ..meta(PEEK, "peek")
        },
        MethodMeta {
            oneway: true,
            request: takes(3),
            reply: None,
            ..meta(NOTE, "note")
        },
        MethodMeta {
            request: takes(3),
            ..meta(TAKE, "take")
        },
        MethodMeta {
            reply: Some(takes(3)),
            ..meta(GIVE, "give")
        },
        MethodMeta {
            reply: Some(takes(1)),
            ..meta(OPEN, "open")
        },
        MethodMeta {
            readonly: true,
            stream: Some(StreamMeta {
                kind: StreamKind::Lossless,
                item_max: 64,
                entry_max: 77,
            }),
            ..meta(WATCH, "watch")
        },
        MethodMeta {
            readonly: true,
            reply: Some(takes(3)),
            ..meta(LEND, "lend")
        },
    ],
};
static META: InterfaceMeta = COUNTER;

static KERNEL: InterfaceMeta = InterfaceMeta {
    name: "org.example.kernel",
    id: [0xFA; 32],
    kernel_called: true,
    groups: &[],
    methods: &[
        meta(FAULT, "fault"),
        MethodMeta {
            oneway: true,
            reply: None,
            ..meta(EVENT, "event")
        },
    ],
    ..COUNTER
};

pub static SERVED: [Served; 1] = [Served {
    meta: &META,
    highest_minor: 0,
}];

/// Few of everything, for three clients whose sessions no bind makes.
pub const LIMITS: Limits = Limits {
    slots: 70,
    runtime_slots: 16,
    grants: 1,
    issued: 3,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 6 },
    streams: Bound { floor: 1, max: 4 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 20,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 3,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// 1,000 counts a second.
pub const T: Timing = Timing::at(1_000);

/// A server with the tables that [`LIMITS`] needs.
pub type Small = Server<'static, Thread, Bootstrap, 1, 5, 40, 20, 24, 20>;

static OBJECT: CapType = CapType {
    interface: MEMORY,
    major: 1,
    minor: 0,
    kernel_object: true,
    rights: Rights::READ,
    immutable: false,
};
static SELF: CapType = CapType {
    interface: "org.example.desk",
    major: 1,
    minor: 0,
    kernel_object: false,
    rights: Rights::NONE,
    immutable: false,
};

/// What a capability in a body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    Object,
    /// A session of this interface.
    Own,
    /// Any session.
    Session,
}

impl Is {
    fn ty(self) -> &'static CapType {
        match self {
            Is::Object => &OBJECT,
            Is::Own => &SELF,
            Is::Session => &CapType::SESSION,
        }
    }

    fn of(n: u8) -> Result<Is, DecodeError> {
        [Is::Object, Is::Own, Is::Session]
            .get(usize::from(n))
            .copied()
            .ok_or(DecodeError::Malformed)
    }
}

/// A count, then a kind and an index for each.
fn read_caps(r: &mut Reader<'_>, cx: &mut DecodeCx) -> Result<u8, DecodeError> {
    let n = r.u8()?;
    for _ in 0..n {
        let is = Is::of(r.u8()?)?;
        cx.cap(r.u8()?, is.ty())?;
    }
    Ok(n)
}

type Args<'c> = [(Is, CapArg<'c, CSlot>)];

fn write_caps<'q>(
    w: &mut Writer<'_>,
    caps: &mut dyn CapSink<'q, CapArg<'q, CSlot>>,
    args: &'q Args<'q>,
) -> Result<(), EncodeError> {
    w.u8(args.len() as u8)?;
    for (is, c) in args {
        w.u8(*is as u8)?;
        w.u8(caps.put(c, is.ty())?)?;
    }
    Ok(())
}

/// The interface's own errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    Refused,
    Failed,
}

impl AppError for Own {
    fn key(&self) -> ErrorKey {
        ErrorKey {
            interface: COUNTER.id,
            major: 1,
            code: 1 + *self as u16,
        }
    }
    fn outcome(&self) -> Outcome {
        match self {
            Own::Refused => Outcome::Refused,
            Own::Failed => Outcome::Failed,
        }
    }
    fn disposition(&self) -> Disposition {
        Disposition::NONE
    }
    fn encode_detail(&self, _: &mut Writer<'_>, _: &EncodeCx) -> Result<(), EncodeError> {
        Ok(())
    }
}

/// The server has one object, itself.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// An open stream of the server's: its eventcount, and the last position.
#[derive(Debug)]
pub struct Feed {
    pub eventcount: CSlot,
    pub last: u64,
}

pub struct Shop {
    k: Thread,
    space: &'static Space,
    /// How often each request ran, by badge and request ID.
    pub runs: BTreeMap<(u64, [u8; 16]), u32>,
    pub total: u32,
    /// The capabilities of each request, and the deadline that the thread
    /// served meanwhile.
    pub came: Vec<(Vec<CapIn<CSlot>>, Option<u64>)>,
    /// The deadline that the thread served as each stream ended.
    pub ends: Vec<Option<u64>>,
    pub feeds: BTreeMap<u64, Feed>,
    /// What a pull that has given every item says instead of nothing.
    pub over: Option<Pulled>,
    /// It gives the first item over and over, which breaks a stream's rules.
    pub repeats: bool,
    cookie: u64,
    memory: CSlot,
    /// A session of another server's.
    pub elsewhere: Option<CSlot>,
    /// Whether it keeps what it takes, and what it kept.
    pub keeps: bool,
    pub kept: Vec<CSlot>,
    /// How long each run takes.
    pub takes: u64,
    /// It calls the other server, which answers with this many objects.
    pub nested: Option<u32>,
    /// What the nested calls came to.
    pub nested_ends: Vec<Result<Gave, Failed>>,
    /// An eventcount that each run advances.
    pub rings: Option<CSlot>,
    /// The kernel's messages, by value and method.
    pub told: Vec<(u64, u16)>,
}

impl Shop {
    /// The most often that a request ran.
    pub fn most(&self) -> u32 {
        self.runs.values().copied().max().unwrap_or(0)
    }

    pub fn push(&mut self, cookie: u64) {
        let f = self.feeds.get_mut(&cookie).unwrap();
        f.last += 1;
        assert!(self.k.advance(f.eventcount));
    }

    fn nested(&mut self, n: u32) {
        let caller = caller(&self.k, self.space, || Some(*b"nested!!"));
        let on = self.elsewhere.unwrap();
        let mut s: Session<'_, Thread> = Session::borrowed(&caller, on, 0);
        let got = call(&mut s, GIVE, &CallOptions::default(), ask(n), &[]);
        if let Ok(g) = &got {
            g.caps.iter().for_each(|c| self.space.discard(&self.k, *c));
        }
        self.nested_ends.push(got);
    }
}

impl Source for Shop {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        let last = self.feeds[&cookie].last;
        if after >= last
            && let Some(over) = &self.over
        {
            return over.clone();
        }
        let from = if self.repeats { 1 } else { after + 1 };
        for p in from..=last {
            if out.item(p, &mut |w| w.u64(p)).is_err() {
                break;
            }
        }
        Pulled::Batch
    }

    fn ended(&mut self, cookie: u64) {
        assert!(self.feeds.remove(&cookie).is_some(), "each ends once");
        self.ends.push(self.k.served_deadline());
        if let Some(n) = self.nested {
            self.nested(n);
        }
    }
}

fn info(m: &MethodMeta) -> MethodInfo {
    MethodInfo {
        number: m.number,
        since: m.since,
        local: m.local,
    }
}

impl Service<CSlot> for Shop {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let m = META.method(req.method).expect("the core looked it up");
        let decode = |r: &mut Reader<'_>, cx: &mut DecodeCx| {
            let (how, n) = (r.u8()?, r.u32()?);
            read_caps(r, cx).map(|_| (how, n))
        };
        let (end, n) = match accept(&req, resp, &info(m), false, decode) {
            Ok(a) => a,
            Err(refusal) => return resp.refuse(&refusal),
        };
        if end == how::REFUSE {
            return fail(resp, Fail::app(Own::Refused));
        }
        // It runs from here on.
        let runs = self.runs.entry((req.badge, req.request_id)).or_default();
        *runs += 1;
        assert!(*runs == 1 || m.readonly, "a request ran twice");
        self.total += 1;
        self.came
            .push((req.caps.to_vec(), self.k.served_deadline()));
        self.k.node().pass(self.takes);
        if let Some(ec) = self.rings {
            assert!(self.k.advance(ec));
        }
        if let Some(n) = self.nested {
            let before: Vec<_> = req.caps.iter().filter_map(CapIn::slot).collect();
            let hold = |k: &Thread| before.iter().map(|c| k.holds(**c)).collect::<Vec<_>>();
            let had = hold(&self.k);
            self.nested(n);
            assert_eq!(hold(&self.k), had, "a nested call touched the request's");
        }
        if self.keeps {
            for c in req.caps.iter().filter_map(CapIn::slot) {
                self.kept.push(self.space.keep(&self.k, *c).unwrap());
            }
        }
        match end {
            how::FAIL => return fail(resp, Fail::app(Own::Failed)),
            how::ABANDON => return,
            _ => {}
        }
        let mut opened = None;
        let mut gives: Vec<(Is, CapArg<'_, CSlot>)> = Vec::new();
        match m.number {
            GIVE | LEND => {
                if n & 1 != 0 {
                    gives.push((Is::Object, CapArg::Share(&self.memory)));
                }
                for bit in [2, 4] {
                    if let Some(c) = &self.elsewhere
                        && n & bit != 0
                    {
                        gives.push((Is::Session, CapArg::Share(c)));
                    }
                }
            }
            OPEN => match host.issue(session("given")) {
                Ok(c) => gives.push((Is::Own, CapArg::Move(c))),
                Err(_) => return fail(resp, Fail::app(Own::Failed)),
            },
            WATCH => {
                let eventcount = self.space.alloc().unwrap();
                self.k.eventcount(eventcount);
                match host.open_stream(self.cookie + 1, eventcount) {
                    Ok(stream) => {
                        self.cookie += 1;
                        let last = 0;
                        self.feeds.insert(self.cookie, Feed { eventcount, last });
                        opened = Some(StreamOpen { stream, start: 0 });
                    }
                    Err(_) => {
                        self.space.discard(&self.k, eventcount);
                        return fail(resp, Fail::app(Own::Failed));
                    }
                }
            }
            _ => {}
        }
        if m.oneway {
            return;
        }
        let (run, gives) = (self.total, &gives);
        reply(
            resp,
            &|w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'_, CapArg<'_, CSlot>>| {
                if let Some(o) = &opened {
                    o.encode(w)?;
                }
                w.u32(run)?;
                write_caps(w, caps, gives)
            },
        );
    }

    fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
        (value < 100).then_some(&KERNEL)
    }

    fn kernel(&mut self, value: u64, req: Request<'_, CSlot>, _: &mut dyn Responder<Cap = CSlot>) {
        self.told.push((value, req.method));
    }
}

fn session(label: &str) -> Issue<'_> {
    Issue {
        served: 0,
        groups: Groups::All,
        object: Object::Unnamed,
        label,
    }
}

pub fn caller(k: &Thread, space: &'static Space, prefix: Prefix) -> Caller<'static, Thread> {
    Caller {
        kernel: k.clone(),
        space,
        prefix,
        timing: T,
    }
}

/// How the server's loop runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loop {
    Run,
    Turn,
}

/// A process's thread, its space, and its slots that the test filled.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    fixed: Vec<u64>,
    all: u64,
}

impl Process {
    pub fn new(node: &Node) -> Process {
        let k = node.process();
        // A server's turn is the node's as long as it lasts.
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Process {
            all: space.available(),
            k,
            space,
            fixed: Vec::new(),
        }
    }

    /// One of the slots where a spawner puts what it gives.
    pub fn fix(&mut self, index: u64) -> CSlot {
        let s = self.k.slot(index);
        self.fixed.push(s.address);
        s
    }

    /// Nothing is left but what the test put there. `inside` slots are
    /// allocated, and empty.
    pub fn check(&self, inside: u64) {
        let mut fixed = self.fixed.clone();
        fixed.sort_unstable();
        assert_eq!(self.k.full(), fixed);
        assert_eq!(self.space.available() + inside, self.all, "a slot is lost");
    }

    /// The same, but for this many capabilities in slots of their own, which
    /// `inside` counts too.
    pub fn check_but(&self, more: usize, inside: u64) {
        assert_eq!(self.k.full().len(), self.fixed.len() + more);
        assert_eq!(self.space.available() + inside, self.all, "a slot is lost");
    }
}

pub struct Desk {
    pub node: Node,
    pub process: Process,
    pub k: Thread,
    pub endpoint: CSlot,
    pub reply: CSlot,
    pub server: Rc<RefCell<Small>>,
    pub shop: Rc<RefCell<Shop>>,
    pub accounts: Vec<Payer>,
    /// What stopped the loop each time but a cancel, and the advances.
    pub seen: Rc<RefCell<Vec<Turn>>>,
}

pub fn parts(endpoint: CSlot, reply: CSlot) -> Parts {
    Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 0,
        served: &SERVED,
    }
}

pub fn start(p: Parts, process: &Process) -> Result<Small, NotServing> {
    let caller = caller(&process.k, process.space, || Some(*b"server01"));
    Small::start(p, &caller, Bootstrap)
}

impl Desk {
    pub fn new(node: &Node, how: Loop) -> Desk {
        let mut process = Process::new(node);
        let [endpoint, reply, memory] = [1, 2, 3].map(|i| process.fix(i));
        let k = process.k.clone();
        k.endpoint(endpoint);
        k.reply_object(reply);
        k.object(memory, MEMORY, Rights::READ.union(Rights::WRITE), true);
        let mut server = start(parts(endpoint, reply), &process).unwrap();
        let accounts = (0..3).map(|_| server.split().0.open_account().unwrap());
        let accounts = accounts.collect();
        let shop = Shop {
            k: k.clone(),
            space: process.space,
            runs: BTreeMap::new(),
            total: 0,
            came: Vec::new(),
            ends: Vec::new(),
            feeds: BTreeMap::new(),
            over: None,
            repeats: false,
            cookie: 0,
            memory,
            elsewhere: None,
            keeps: false,
            kept: Vec::new(),
            takes: 0,
            nested: None,
            nested_ends: Vec::new(),
            rings: None,
            told: Vec::new(),
        };
        let d = Desk {
            node: node.clone(),
            process,
            k,
            endpoint,
            reply,
            server: Rc::new(RefCell::new(server)),
            shop: Rc::new(RefCell::new(shop)),
            accounts,
            seen: Rc::default(),
        };
        d.serve(how);
        d
    }

    /// The server serves from now on, in this way.
    pub fn serve(&self, how: Loop) {
        let (server, shop, seen) = (self.server.clone(), self.shop.clone(), self.seen.clone());
        let mut buf = [0; 960];
        self.node.serve(&self.k, self.endpoint, move || {
            let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
            loop {
                let t = match how {
                    Loop::Run => Turn::Stop(server.run(&mut *shop, &mut buf)),
                    Loop::Turn => server.turn(&mut *shop, &mut buf),
                };
                match t {
                    // The fake's way to say that nothing waits.
                    Turn::Stop(Stop::Canceled) => return,
                    Turn::Message => {}
                    t => seen.borrow_mut().push(t),
                }
                if matches!(t, Turn::Stop(_)) {
                    return;
                }
            }
        });
    }

    /// The server receives nothing from now on.
    pub fn stop(&self) {
        self.node.stop(&self.k, self.endpoint);
    }

    /// Gives a session that an account pays for to a slot of a process's, and
    /// returns its badge.
    pub fn give(&self, account: usize, to: (&Thread, CSlot)) -> u64 {
        let mut server = self.server.borrow_mut();
        let (core, port) = server.split();
        let i = session("client");
        let s = core.issue(self.accounts[account], i, port).unwrap();
        self.node.give((&self.k, s.cap), to, Rights(15), 0);
        self.process.space.discard(&self.k, s.cap);
        s.badge.0
    }

    /// Gives the service a session of another server's.
    pub fn shares(&mut self, other: &Desk) {
        let to = self.process.fix(4);
        other.give(2, (&self.k, to));
        self.shop.borrow_mut().elsewhere = Some(to);
    }

    /// Ends every session that an account pays for.
    pub fn end(&self, account: usize) -> u16 {
        let mut server = self.server.borrow_mut();
        let (core, port) = server.split();
        let mut shop = self.shop.borrow_mut();
        core.end_sessions_of(self.accounts[account], &mut *shop, port)
    }

    /// An eventcount bound to the server's thread.
    pub fn bound(&mut self) -> CSlot {
        let ec = self.process.fix(5);
        self.k.eventcount(ec);
        self.node.bind(&self.k, self.endpoint, ec);
        ec
    }

    /// How many streams are open.
    pub fn streams(&self) -> usize {
        self.server.borrow_mut().split().0.streams().len()
    }

    /// How many answers and one-way requests the server remembers.
    pub fn remembers(&self) -> (usize, usize) {
        self.server.borrow_mut().split().0.cache().len()
    }

    /// The server holds nothing for anybody: its slots are all free, but for
    /// the three it receives in, and those are empty.
    pub fn check(&self) {
        self.process.check(3);
    }

    /// The same, but for one session's badge.
    pub fn check_with_a_session(&self) {
        self.process.check_but(1, 3 + 1);
    }

    /// The kernel operations of the server's since the last time, by name.
    pub fn did(&self) -> Vec<&'static str> {
        let of = |op| match op {
            Op::Recv => Some("recv"),
            Op::Reply { .. } => Some("reply"),
            Op::ReplyRecv { .. } => Some("reply_recv"),
            Op::Delete(_) => Some("delete"),
            Op::Revoke(_) => Some("revoke"),
            Op::CancelSends(_) => Some("cancel_sends"),
            Op::Call(_) => Some("call"),
            _ => None,
        };
        self.k.take_ops().into_iter().filter_map(of).collect()
    }
}

/// A client's process, which has a memory object of its own.
pub struct Client {
    pub process: Process,
    pub k: Thread,
    pub memory: CSlot,
    prefix: Prefix,
}

/// The prefixes of the processes that clients have.
pub const PREFIXES: [Prefix; 3] = [
    || Some(*b"client00"),
    || Some(*b"client01"),
    || Some(*b"client02"),
];

impl Client {
    pub fn new(node: &Node, number: usize) -> Client {
        let mut process = Process::new(node);
        let memory = process.fix(1);
        let k = process.k.clone();
        k.object(memory, MEMORY, Rights::READ.union(Rights::WRITE), false);
        Client {
            process,
            k,
            memory,
            prefix: PREFIXES[number],
        }
    }

    /// A session's capability, in a slot of the runtime's.
    pub fn cap(&self, desk: &Desk, account: usize) -> CSlot {
        let to = self.process.space.alloc().unwrap();
        desk.give(account, (&self.k, to));
        to
    }

    pub fn session(&self, desk: &Desk, account: usize) -> Session<'static, Thread> {
        self.open(self.cap(desk, account))
    }

    pub fn open(&self, cap: CSlot) -> Session<'static, Thread> {
        let caller = caller(&self.k, self.process.space, self.prefix);
        Session::new(&caller, cap, 0)
    }

    pub fn badge(&self, cap: CSlot) -> u64 {
        self.k.holds(cap).expect("a session").badge
    }

    pub fn is_session(&self, cap: CSlot) -> bool {
        self.k.holds(cap).is_some_and(|h| h.interface.is_none())
    }

    pub fn delete(&self, cap: CSlot) {
        self.process.space.discard(&self.k, cap);
    }

    pub fn check(&self) {
        self.process.check(0);
    }
}

// ---- The client's stub ------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask {
    pub how: u8,
    pub n: u32,
}

pub fn ask(n: u32) -> Ask {
    Ask { how: how::REPLY, n }
}

/// What a call gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gave {
    /// The number of the run, of all the server's.
    pub run: u32,
    pub caps: Vec<CSlot>,
    pub stream: Option<StreamOpen>,
}

/// A call that failed, as its caller sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    pub name: &'static str,
    pub outcome: Outcome,
    pub sent: Option<Sent>,
}

impl Failed {
    fn of(e: &CallError<'_, Own>) -> Failed {
        Failed {
            name: match e.app() {
                Some(_) => "own",
                None => e.rpc().and_then(|e| e.name()).unwrap_or("foreign"),
            },
            outcome: e.outcome,
            sent: e.sent,
        }
    }

    pub fn is(&self, name: &str, outcome: Outcome) {
        assert_eq!((self.name, self.outcome), (name, outcome));
    }
}

fn own_error(code: u16, _: &[u8], _: &mut DecodeCx) -> Result<Own, DecodeError> {
    match code {
        1 => Ok(Own::Refused),
        2 => Ok(Own::Failed),
        _ => Err(DecodeError::Malformed),
    }
}

/// Calls a method, or sends the one-way one, as `idlc`'s stubs do.
pub fn call<'c, C: Channel<Cap = CSlot>>(
    chan: &mut C,
    method: u16,
    opts: &CallOptions,
    ask: Ask,
    args: &'c Args<'c>,
) -> Result<Gave, Failed> {
    let m = META.method(method).unwrap();
    let encode =
        |w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'c, CapArg<'c, CSlot>>| {
            w.u8(ask.how)?;
            w.u32(ask.n)?;
            write_caps(w, caps, args)
        };
    if m.oneway {
        return match channel::send::<_, Own>(chan, &info(m), opts, &encode) {
            Ok(()) => Ok(Gave {
                run: 0,
                caps: Vec::new(),
                stream: None,
            }),
            Err(e) => Err(Failed::of(&e)),
        };
    }
    let errors = Errors {
        interface: &COUNTER.id,
        major: 1,
        decode: own_error,
    };
    let opens = m.stream.is_some();
    let decode = |r: &mut Reader<'_>, cx: &mut DecodeCx| {
        let stream = if opens {
            let (stream, start) = (r.u32()?, r.u64()?);
            Some(StreamOpen { stream, start })
        } else {
            None
        };
        Ok((stream, r.u32()?, read_caps(r, cx)?))
    };
    let scan = |r: &mut Reader<'_>, cx: &mut DecodeCx| decode(r, cx).map(|_| ());
    match channel::call_with_caps(chan, &info(m), opts, &encode, scan, decode, &errors) {
        Err(e) => Err(Failed::of(&e)),
        Ok(got) => {
            let (stream, run, count) = got.reply;
            let mut caps = got.caps;
            let take = |i| {
                let c = CapRef(i);
                caps.take(c).or_else(|| caps.take_session(c, &META, 0).ok())
            };
            let caps = (0..count).filter_map(take).collect();
            Ok(Gave { run, caps, stream })
        }
    }
}

/// A request's body, for one written by hand.
pub fn body(ask: Ask, caps: &[Is]) -> Vec<u8> {
    let mut v = vec![ask.how];
    v.extend(ask.n.to_be_bytes());
    v.push(caps.len() as u8);
    for (i, is) in caps.iter().enumerate() {
        v.extend([*is as u8, i as u8]);
    }
    v
}

pub fn is_eventcount(k: &Thread, at: CSlot) -> bool {
    k.holds(at).is_some_and(|h| h.interface == Some(EVENTCOUNT))
}
