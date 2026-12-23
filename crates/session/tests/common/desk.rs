// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A real server on the fake kernel: [`Desk`] is its process, with the
//! crate's own loop and a small service, [`Shop`], that has a method of
//! every kind the runtime treats apart. It counts how often each request
//! ran. Clients are processes of their own ([`Client`]).
//!
//! A wide one ([`Desk::wide`]) has methods with long messages too, and what
//! it needs for them. A passive one ([`Loop::Passive`]) has no one-way method,
//! and a guardian that the fake kernel plays.

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::atomic::AtomicU64,
};

use aspis_call::{
    accounts::{Kind, Payer},
    authorize::{Bootstrap, Objects},
    grants::Groups,
    limits::{Bound, Limits, Served, Table, Timing},
    loans::Loan,
    server::{Core, Host, Issue, Service},
    session::Object,
    stream::{BatchWriter, StreamOpen},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Bounds, Buffer, Caller, Kernel, Long, LongParts, NotServing, Parts, Passive, Releases, Server,
    ServerPort, Session, Space, Stop, Turn,
    guardian::STARTED,
    ids::Prefix,
    port::Copies,
    testing::{EVENTCOUNT, MEMORY, Node, Op, Thread},
};
use idl_rt::{
    cap::{CapArg, CapIn, CapRef, CapSink, Rights},
    channel::{
        self, CallOptions, Channel, Errors, Fail, Refusal, Request, Responder, Sent, accept, fail,
        reply,
    },
    error::{AppError, CallError, Disposition, ErrorKey, Outcome},
    meta::{BodyMeta, CapType, InterfaceMeta, MethodInfo, MethodMeta, StreamKind, StreamMeta},
    view::{Seq, Str, Unknown},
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

    // Those of a wide desk. Their bodies are octets and nothing else.

    /// Takes a long body, and its answer is kept: the number of the run, and
    /// the body's sum.
    pub const PUT: u16 = 9;
    /// Read-only. Answers what it took, each octet mixed with [`MIX`](super::MIX).
    pub const VIEW: u16 = 10;
    /// Read-only. Answers as many octets as its number says.
    pub const SHOW: u16 = 11;
    /// One-way, and takes a long body.
    pub const POUR: u16 = 12;
    /// Opens a stream whose items fit no message.
    pub const SCAN: u16 = 13;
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

/// The longest body, either way.
pub const LONG_MAX: usize = 10_000;
pub const MIX: u8 = 0x5A;
/// The octets of a long stream's item.
pub const ITEM: usize = 1_000;
const LONG: BodyMeta = BodyMeta {
    max: LONG_MAX as u64,
    caps: 0,
    may_spill: true,
};

/// The same interface, with long messages.
static WIDE: InterfaceMeta = InterfaceMeta {
    methods: &[
        COUNTER.methods[0],
        COUNTER.methods[1],
        COUNTER.methods[2],
        COUNTER.methods[3],
        COUNTER.methods[4],
        COUNTER.methods[5],
        COUNTER.methods[6],
        COUNTER.methods[7],
        MethodMeta {
            request: LONG,
            ..meta(PUT, "put")
        },
        MethodMeta {
            readonly: true,
            request: LONG,
            reply: Some(LONG),
            ..meta(VIEW, "view")
        },
        MethodMeta {
            readonly: true,
            reply: Some(LONG),
            ..meta(SHOW, "show")
        },
        MethodMeta {
            oneway: true,
            request: LONG,
            reply: None,
            ..meta(POUR, "pour")
        },
        MethodMeta {
            readonly: true,
            stream: Some(StreamMeta {
                kind: StreamKind::Lossless,
                item_max: ITEM as u64,
                entry_max: ITEM as u64 + 13,
            }),
            ..meta(SCAN, "scan")
        },
    ],
    ..COUNTER
};

/// The same interface, without the one-way method.
static CALLS: InterfaceMeta = InterfaceMeta {
    methods: &[
        COUNTER.methods[0],
        COUNTER.methods[1],
        COUNTER.methods[3],
        COUNTER.methods[4],
        COUNTER.methods[5],
        COUNTER.methods[6],
        COUNTER.methods[7],
    ],
    ..COUNTER
};

/// The same, for other nodes too.
static FAR: InterfaceMeta = InterfaceMeta {
    local: false,
    ..WIDE
};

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

pub static SERVED_WIDE: [Served; 1] = [Served {
    meta: &WIDE,
    highest_minor: 0,
}];

pub static SERVED_CALLS: [Served; 1] = [Served {
    meta: &CALLS,
    highest_minor: 0,
}];

static SERVED_FAR: [Served; 1] = [Served {
    meta: &FAR,
    highest_minor: 0,
}];

/// The pages of a buffer: more than the longest body needs.
pub const PAGES: usize = 3;
/// One buffer for each of the four accounts, and three to share.
pub const SHARES: Table = Table {
    total: 7,
    floor: 1,
    max: 3,
};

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

/// A passive one.
pub type SmallPassive = Passive<'static, Thread, Bootstrap, 1, 5, 40, 20, 24, 20>;

/// A desk's server.
#[allow(clippy::large_enum_variant)]
pub enum Either {
    Active(Small),
    Passive(SmallPassive),
}

type Inside<'a> = (
    &'a mut Core<CSlot, Bootstrap, 1, 5, 40, 20, 24, 20>,
    &'a ServerPort<'static, Thread>,
);

impl Either {
    pub fn split(&mut self) -> Inside<'_> {
        match self {
            Either::Active(s) => s.split(),
            Either::Passive(s) => s.split(),
        }
    }

    pub fn run(&mut self, shop: &mut Shop, buf: &mut [u8]) -> Stop {
        match self {
            Either::Active(s) => s.run(shop, buf),
            Either::Passive(s) => s.run(shop, buf),
        }
    }

    pub fn turn(&mut self, shop: &mut Shop, buf: &mut [u8]) -> Turn {
        match self {
            Either::Active(s) => s.turn(shop, buf),
            Either::Passive(_) => panic!("a passive server has no turns"),
        }
    }

    pub fn turn_until(&mut self, shop: &mut Shop, buf: &mut [u8], deadline: Option<u64>) -> Turn {
        match self {
            Either::Active(s) => s.turn_until(shop, buf, deadline),
            Either::Passive(_) => panic!("a passive server has no turns"),
        }
    }

    pub fn last_payer(&self) -> Option<Payer> {
        match self {
            Either::Active(s) => s.last_payer(),
            Either::Passive(_) => panic!("a passive server has no turns"),
        }
    }

    pub fn hand_releases(
        &mut self,
        r: Releases<'static>,
        bounds: Bounds,
    ) -> Result<(), NotServing> {
        match self {
            Either::Active(s) => s.hand_releases(r, bounds),
            Either::Passive(_) => panic!("a passive server releases its own badges"),
        }
    }
}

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
    /// Its items are long.
    pub wide: bool,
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
    /// The bodies that the long methods took.
    pub bodies: Vec<Vec<u8>>,
}

/// An item of a long stream.
pub fn item(position: u64) -> Vec<u8> {
    let mut v = position.to_be_bytes().to_vec();
    v.resize(ITEM, position as u8 | 0x80);
    v
}

/// A body of this length, unlike that of another `seed`, with no octet 0.
pub fn octets(seed: u32, len: usize) -> Vec<u8> {
    let at = |i: usize| (i as u32).wrapping_mul(31).wrapping_add(seed * 57) as u8;
    (0..len).map(|i| at(i) | 1).collect()
}

pub fn sum(body: &[u8]) -> u32 {
    let mix = |s: u32, b: &u8| s.rotate_left(5) ^ u32::from(*b);
    body.iter().fold(body.len() as u32, mix)
}

pub fn mixed(body: &[u8]) -> Vec<u8> {
    body.iter().map(|b| b ^ MIX).collect()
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

    /// A request runs from here on.
    fn runs(&mut self, m: &MethodMeta, req: &Request<'_, CSlot>) {
        let runs = self.runs.entry((req.badge, req.request_id)).or_default();
        *runs += 1;
        assert!(*runs == 1 || m.readonly, "a request ran twice");
        self.total += 1;
        self.came
            .push((req.caps.to_vec(), self.k.served_deadline()));
        self.k.node().pass(self.takes);
    }

    fn opens(&mut self, host: &mut dyn Host<CSlot>, wide: bool) -> Option<StreamOpen> {
        let eventcount = self.space.alloc().unwrap();
        self.k.eventcount(eventcount);
        let Ok(stream) = host.open_stream(self.cookie + 1, eventcount) else {
            self.space.discard(&self.k, eventcount);
            return None;
        };
        self.cookie += 1;
        let feed = Feed {
            eventcount,
            last: 0,
            wide,
        };
        self.feeds.insert(self.cookie, feed);
        Some(StreamOpen { stream, start: 0 })
    }

    /// The methods with long messages.
    fn long(
        &mut self,
        host: &mut dyn Host<CSlot>,
        m: &'static MethodMeta,
        req: &Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let all = |r: &mut Reader<'_>, _: &mut DecodeCx| r.take(req.body.len()).map(|_| ());
        if let Err(refusal) = accept(req, resp, &info(m), false, all) {
            return resp.refuse(&refusal);
        }
        let number = req.body.try_into().map(u32::from_be_bytes);
        if m.number == SHOW && number.is_err() {
            return resp.refuse(&Refusal::Malformed);
        }
        self.runs(m, req);
        self.bodies.push(req.body.to_vec());
        let mut out = Vec::new();
        match m.number {
            PUT => {
                out.extend(self.total.to_be_bytes());
                out.extend(sum(req.body).to_be_bytes());
            }
            VIEW => out = mixed(req.body),
            SHOW => out = octets(self.total, number.unwrap_or(0) as usize),
            SCAN => match self.opens(host, true) {
                Some(o) => {
                    out.extend(o.stream.to_be_bytes());
                    out.extend(o.start.to_be_bytes());
                }
                None => return fail(resp, Fail::app(Own::Failed)),
            },
            _ => return,
        }
        let out = &out;
        reply(
            resp,
            &|w: &mut Writer<'_>, _: &EncodeCx, _: &mut dyn CapSink<'_, CapArg<'_, CSlot>>| {
                w.put(out)
            },
        );
    }
}

impl Source for Shop {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        let Feed { last, wide, .. } = self.feeds[&cookie];
        if after >= last
            && let Some(over) = &self.over
        {
            return over.clone();
        }
        let from = if self.repeats { 1 } else { after + 1 };
        for p in from..=last {
            let long = if wide { item(p) } else { Vec::new() };
            let put = &mut |w: &mut Writer<'_>| if wide { w.put(&long) } else { w.u64(p) };
            if out.item(p, put).is_err() {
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
        let m = WIDE.method(req.method).expect("the core looked it up");
        if m.number >= PUT {
            return self.long(host, m, &req, resp);
        }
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
        self.runs(m, &req);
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
            WATCH => match self.opens(host, false) {
                Some(o) => opened = Some(o),
                None => return fail(resp, Fail::app(Own::Failed)),
            },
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

pub fn session(label: &str) -> Issue<'_> {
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
    /// A passive server's.
    Passive,
}

/// A process's thread, its space, and its slots that the test filled.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    fixed: Vec<u64>,
    all: u64,
    /// The windows of its buffers.
    windows: Cell<usize>,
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
            windows: Cell::new(0),
        }
    }

    /// A buffer in an object of its own, whose capability is in such a slot.
    pub fn buffer(&mut self, index: u64) -> Buffer<'static, Thread> {
        let at = self.fix(index);
        self.k.memory(at, PAGES);
        self.window(at)
    }

    /// The same, in an object that is there.
    pub fn window(&self, at: CSlot) -> Buffer<'static, Thread> {
        let w = self.k.map(at, 0, PAGES as u64, true).unwrap();
        self.windows.set(self.windows.get() + 1);
        Buffer::new(&self.k, self.space, at, w).unwrap()
    }

    /// Whatever it has now is there for good.
    fn settle(&mut self) {
        self.fixed = self.k.full();
        self.all = self.space.available();
    }

    /// One of the slots where a spawner puts what it gives.
    pub fn fix(&mut self, index: u64) -> CSlot {
        let s = self.k.slot(index);
        self.fixed.push(s.address);
        s
    }

    /// Nothing is left but what the test put there, and the sessions that the
    /// space keeps since their close failed. `inside` slots are allocated, and
    /// empty.
    pub fn check(&self, inside: u64) {
        self.check_unmapped(inside, 0);
    }

    /// The same, after so many unmaps that failed. A revoke may have ended
    /// their mappings since.
    pub fn check_unmapped(&self, inside: u64, failed: usize) {
        let mut fixed = self.fixed.clone();
        fixed.sort_unstable();
        let mut full = self.k.full();
        let all = full.len();
        full.retain(|s| fixed.binary_search(s).is_ok());
        let kept = self.space.unclosed();
        assert_eq!(full, fixed);
        // The server may have ended one of those since.
        assert!(all <= fixed.len() + kept, "{all} slots hold something");
        let free = self.space.available() + inside + kept as u64;
        assert_eq!(free, self.all, "a slot is lost");
        let left = self.k.mappings() - self.windows.get();
        assert!(left <= failed, "{left} mappings are left");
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
    pub server: Rc<RefCell<Either>>,
    pub shop: Rc<RefCell<Shop>>,
    /// The count of a passive server's guardian, and the badges that the
    /// server's plain sends came on.
    pub rescues: &'static AtomicU64,
    pub starts: Rc<RefCell<Vec<u64>>>,
    pub accounts: Vec<Payer>,
    /// What stopped the loop each time but a cancel, and the advances.
    pub seen: Rc<RefCell<Vec<Turn>>>,
}

pub fn parts(endpoint: CSlot, reply: CSlot) -> Parts<'static, 'static, Thread> {
    Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 0,
        served: &SERVED,
        long: None,
    }
}

pub fn start(p: Parts<'static, '_, Thread>, process: &Process) -> Result<Small, NotServing> {
    let caller = caller(&process.k, process.space, || Some(*b"server01"));
    Small::start(p, &caller, Bootstrap)
}

/// The same, a passive one, whose guardian hears on `started`.
pub fn start_passive(
    p: Parts<'static, '_, Thread>,
    process: &Process,
    started: CSlot,
) -> Result<SmallPassive, NotServing> {
    let caller = caller(&process.k, process.space, || Some(*b"server01"));
    Small::start_passive(p, &caller, Bootstrap, started)
}

/// What long messages need, in slots from 30 on. A server that serves is its
/// node's as long as it lasts, so all of it is there for good.
pub fn long_parts(process: &mut Process, shares: Table) -> LongParts<'static, 'static, Thread> {
    let all = 0..u64::from(shares.total);
    let buffers: Vec<_> = all.map(|i| process.buffer(30 + i)).collect();
    // What an earlier server may have left. This one starts with all free.
    let loans = vec![Loan::Lost; buffers.len()];
    process.settle();
    LongParts {
        copier: process.k.copier(PAGES as u64 + 1),
        room: Vec::leak(vec![0; LONG_MAX]),
        buffers: Vec::leak(buffers),
        loans: Vec::leak(loans),
        shares,
    }
}

/// A process that receives on a timeout endpoint, and keeps the badges. The
/// server's copy is for its plain send.
fn guardian(node: &Node, to: (&Thread, CSlot), starts: Rc<RefCell<Vec<u64>>>) {
    let k = node.process();
    let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
    k.endpoint(endpoint);
    k.reply_object(reply);
    node.give((&k, endpoint), to, Rights::WRITE, STARTED);
    let (by, receive) = (k.clone(), [101, 102, 103].map(|i| k.slot(i)));
    node.serve(&by, endpoint, move || {
        while let Ok(d) = k.recv(endpoint, reply, &receive, None) {
            starts.borrow_mut().push(d.badge);
        }
    });
}

impl Desk {
    pub fn new(node: &Node, how: Loop) -> Desk {
        Desk::make(node, how, &SERVED, None)
    }

    /// One with long messages, and as many buffers as this says.
    pub fn wide(node: &Node, how: Loop, shares: Table) -> Desk {
        Desk::make(node, how, &SERVED_WIDE, Some(shares))
    }

    /// A wide one that takes grants for other nodes.
    pub fn far(node: &Node) -> Desk {
        let d = Desk::make(node, Loop::Turn, &SERVED_FAR, Some(SHARES));
        d.server.borrow_mut().split().0.take_remote();
        d
    }

    fn make(node: &Node, how: Loop, served: &'static [Served], wide: Option<Table>) -> Desk {
        let mut process = Process::new(node);
        let [endpoint, reply, memory] = [1, 2, 3].map(|i| process.fix(i));
        let k = process.k.clone();
        k.endpoint(endpoint);
        k.reply_object(reply);
        k.object(memory, MEMORY, Rights::READ.union(Rights::WRITE), true);
        let mut p = parts(endpoint, reply);
        p.served = served;
        if let Some(shares) = wide {
            p.long = Some(long_parts(&mut process, shares));
        }
        let rescues: &'static AtomicU64 = Box::leak(Box::default());
        let starts: Rc<RefCell<Vec<u64>>> = Rc::default();
        let mut server = if how == Loop::Passive {
            p.served = &SERVED_CALLS;
            k.mark(endpoint, rescues);
            let started = process.fix(6);
            guardian(node, (&k, started), starts.clone());
            Either::Passive(start_passive(p, &process, started).unwrap())
        } else {
            Either::Active(start(p, &process).unwrap())
        };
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
            bodies: Vec::new(),
        };
        let d = Desk {
            node: node.clone(),
            process,
            k,
            endpoint,
            reply,
            server: Rc::new(RefCell::new(server)),
            shop: Rc::new(RefCell::new(shop)),
            rescues,
            starts,
            accounts,
            seen: Rc::default(),
        };
        d.serve(how);
        d
    }

    /// The server serves from now on, in this way.
    pub fn serve(&self, how: Loop) {
        let (server, shop, seen) = (self.server.clone(), self.shop.clone(), self.seen.clone());
        // More than the longest answer needs, and than a buffer has.
        let mut buf = vec![0; PAGES * 4_096 + 2_000];
        self.node.serve(&self.k, self.endpoint, move || {
            let (mut server, mut shop) = (server.borrow_mut(), shop.borrow_mut());
            loop {
                let t = match how {
                    Loop::Run | Loop::Passive => Turn::Stop(server.run(&mut shop, &mut buf)),
                    Loop::Turn => server.turn(&mut shop, &mut buf),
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

    /// What came of the copies of long requests.
    pub fn copies(&self) -> Copies {
        self.server.borrow_mut().split().1.copies()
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
            Op::Send(_) => Some("send"),
            Op::Map { .. } => Some("map"),
            Op::ReadMemory(_) => Some("read"),
            Op::Unmap => Some("unmap"),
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
        self.open_with(cap)
    }

    pub fn open_with<const BUF: usize>(&self, cap: CSlot) -> Session<'static, Thread, BUF> {
        let caller = caller(&self.k, self.process.space, self.prefix);
        Session::new(&caller, cap, 0)
    }

    /// What long messages need, with a buffer in the slot with this index.
    pub fn long(&mut self, index: u64) -> Long<'static, Thread> {
        Long {
            copier: self.k.copier(PAGES as u64 + 1),
            answer: Vec::leak(vec![0; LONG_MAX]),
            out: Some(self.process.buffer(index)),
        }
    }

    /// A session for messages of every length.
    pub fn wide(&mut self, desk: &Desk, account: usize, index: u64) -> Wide {
        let mut s = self.open_with(self.cap(desk, account));
        assert!(s.set_long(Some(self.long(index))).is_none());
        s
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

pub type Wide = Session<'static, Thread, LONG_MAX>;

/// A grant of the desk's, minted as a spawner does, that allows all of the
/// counter or only these groups. It is in this slot of the client's.
pub fn grant_in(desk: &Desk, client: &mut Client, groups: Option<&[Str<'_>]>, index: u64) -> CSlot {
    let k = client.k.clone();
    let minter = client.process.space.alloc().unwrap();
    {
        let mut server = desk.server.borrow_mut();
        let (core, port) = server.split();
        let made = core.issue_minter(port).unwrap();
        let from = (&desk.k, made.cap);
        desk.node.give(from, (&k, minter), Rights(15), 0);
        desk.process.space.discard(&desk.k, made.cap);
    }
    let mut to = grants::Client {
        channel: client.open(minter),
    };
    let req = minting::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "client".into(),
        remote: false,
        unknown_: Unknown::default(),
    };
    let mut got = to.mint(&CallOptions::default(), req).unwrap();
    let cap = got.caps.take(got.reply.grant).unwrap();
    let req = minting::allow::Request {
        number: 1,
        allows: grants::types::Allowed {
            interface: COUNTER.id,
            major: 1,
            groups: groups.map(Seq::Slice),
            unknown_: Unknown::default(),
        },
        unknown_: Unknown::default(),
    };
    to.allow(&CallOptions::default(), req).unwrap();
    let kept = client.process.fix(index);
    k.move_to(cap, kept).unwrap();
    client.process.space.free(cap);
    kept
}

/// The badges that the desk's one grant pays for.
pub fn badges(desk: &Desk) -> u8 {
    let mut server = desk.server.borrow_mut();
    let r = server.split().0.registry();
    let payer = r.payer_of(r.grant_of(1).unwrap());
    r.accounts.held(payer, Kind::Badge)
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
    let m = WIDE.method(method).unwrap();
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

/// Calls a method of long messages, or sends the one-way one, as `idlc`'s
/// stubs do. Returns the answer's octets.
pub fn long<C: Channel<Cap = CSlot>>(
    chan: &mut C,
    method: u16,
    opts: &CallOptions,
    body: &[u8],
) -> Result<Vec<u8>, Failed> {
    let m = WIDE.method(method).unwrap();
    let encode =
        |w: &mut Writer<'_>, _: &EncodeCx, _: &mut dyn CapSink<'_, CapArg<'_, CSlot>>| w.put(body);
    if m.oneway {
        let r = channel::send::<_, Own>(chan, &info(m), opts, &encode);
        return r.map(|()| Vec::new()).map_err(|e| Failed::of(&e));
    }
    let errors = Errors {
        interface: &COUNTER.id,
        major: 1,
        decode: own_error,
    };
    let decode = |r: &mut Reader<'_>, _: &mut DecodeCx| {
        let mut all = Vec::new();
        while !r.is_empty() {
            all.push(r.u8()?);
        }
        Ok(all)
    };
    let scan = |r: &mut Reader<'_>, cx: &mut DecodeCx| decode(r, cx).map(|_| ());
    match channel::call_with_caps(chan, &info(m), opts, &encode, scan, decode, &errors) {
        Err(e) => Err(Failed::of(&e)),
        Ok(got) => Ok(got.reply),
    }
}

/// Opens a stream of long items, and gives its ID.
pub fn scan<C: Channel<Cap = CSlot>>(chan: &mut C, opts: &CallOptions) -> Result<u32, Failed> {
    let got = long(chan, SCAN, opts, &[])?;
    assert_eq!(got.len(), 12);
    Ok(u32::from_be_bytes(got[..4].try_into().unwrap()))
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
