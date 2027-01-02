// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server for tests: an interface with one method of every kind the
//! runtime treats apart, whose requests say how the method is to end. It
//! counts how often each request ran.
//!
//! Its dispatcher is written as `idlc` generates one.

use std::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use idl_rt::{
    cap::{CapArg, CapIn, CapRef, CapSink, Rights},
    channel::{
        self, CallOptions, Channel, Errors, Fail, Request, Responder, Sent, accept, fail, reply,
        resume,
    },
    error::{AppError, CallError, Disposition, ErrorKey, Outcome, RpcError},
    meta::{BodyMeta, CapType, InterfaceMeta, MethodInfo, MethodMeta, StreamKind, StreamMeta},
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Reader, Writer},
};

use super::port::{Cap, EVENTCOUNT, Ledger, MEMORY};
use crate::{
    authorize::Objects,
    grants::Groups,
    limits::Served,
    port::Port,
    server::{Host, Issue, Service},
    session::Object,
    stream::{BatchWriter, StreamOpen},
    streams::{Pulled, Source},
};

/// The interface's methods.
pub mod method {
    /// Changes something, so its answer is cached.
    pub const RUN: u16 = 1;
    /// Read-only.
    pub const PEEK: u16 = 2;
    /// One-way.
    pub const NOTE: u16 = 3;
    /// Takes a session of this interface, a memory object and any session,
    /// or the first of them.
    pub const TAKE: u16 = 4;
    /// Gives as many capabilities as it is asked for: a memory object, a
    /// session of another server's, and an eventcount.
    pub const GIVE: u16 = 5;
    /// Gives a new session of this server's.
    pub const OPEN: u16 = 6;
    /// Opens a stream.
    pub const WATCH: u16 = 7;
    /// Changes something, and may answer more than a message holds.
    pub const BIG: u16 = 8;
    /// Idempotent.
    pub const SET: u16 = 9;
    /// Newer than the interface's first minor.
    pub const LATER: u16 = 10;
    /// Of a group that no other is in.
    pub const RARE: u16 = 11;
    // 12 is none, and `call-server` counts on it.
    /// Changes something, and takes more than a message holds.
    pub const STORE: u16 = 13;
    /// Read-only. It takes and gives more than a message holds.
    pub const VIEW: u16 = 14;
    /// Opens a stream, each of whose items is longer than a message.
    pub const SCAN: u16 = 15;
    /// Changes something, and is never called from another node.
    pub const HERE: u16 = 16;
}
use method::*;

/// How a request asks its method to end.
pub mod how {
    pub const REPLY: u8 = 0;
    /// The interface's own error, declared refused.
    pub const REFUSE: u8 = 1;
    /// Its own error, declared failed.
    pub const FAIL: u8 = 2;
    /// With no answer, as a method that stops half way.
    pub const ABANDON: u8 = 3;
    /// Does what it is asked for, then fails.
    pub const LATE_FAIL: u8 = 4;
}

const BODY: BodyMeta = BodyMeta {
    max: 64,
    caps: 0,
    may_spill: false,
};

const fn meta(number: u16, name: &'static str) -> MethodMeta {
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

/// The most octets that `big` and `view` answer, and that `store` and
/// `view` take.
pub const BIG_MAX: usize = 4096;
const LONG: BodyMeta = BodyMeta {
    max: BIG_MAX as u64,
    caps: 0,
    may_spill: true,
};

/// The octets of each of `scan`'s items.
pub const LONG_ITEM: usize = 1000;

pub static COUNTER: InterfaceMeta = InterfaceMeta {
    name: "org.example.counter",
    id: [0xC0; 32],
    major: 1,
    minor: 1,
    local: false,
    kernel: false,
    kernel_called: false,
    session_rights: Rights(14),
    grant_since: None,
    groups: &["all", "rare"],
    methods: &[
        meta(RUN, "run"),
        MethodMeta {
            readonly: true,
            ..meta(PEEK, "peek")
        },
        MethodMeta {
            oneway: true,
            reply: None,
            ..meta(NOTE, "note")
        },
        MethodMeta {
            request: BodyMeta { caps: 3, ..BODY },
            ..meta(TAKE, "take")
        },
        MethodMeta {
            reply: Some(BodyMeta { caps: 3, ..BODY }),
            ..meta(GIVE, "give")
        },
        MethodMeta {
            reply: Some(BodyMeta { caps: 1, ..BODY }),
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
            reply: Some(LONG),
            ..meta(BIG, "big")
        },
        MethodMeta {
            idempotent: true,
            ..meta(SET, "set")
        },
        MethodMeta {
            since: 1,
            ..meta(LATER, "later")
        },
        MethodMeta {
            groups: &["rare"],
            ..meta(RARE, "rare")
        },
        MethodMeta {
            request: LONG,
            ..meta(STORE, "store")
        },
        MethodMeta {
            readonly: true,
            request: LONG,
            reply: Some(LONG),
            ..meta(VIEW, "view")
        },
        MethodMeta {
            readonly: true,
            stream: Some(StreamMeta {
                kind: StreamKind::Lossless,
                item_max: LONG_ITEM as u64,
                entry_max: LONG_ITEM as u64 + 13,
            }),
            ..meta(SCAN, "scan")
        },
        MethodMeta {
            local: true,
            ..meta(HERE, "here")
        },
    ],
};

/// What the kernel sends about an object: a fault, which waits for an
/// answer, and an event, which doesn't.
pub static KERNEL: InterfaceMeta = InterfaceMeta {
    name: "org.example.fault",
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
pub const FAULT: u16 = 1;
pub const EVENT: u16 = 2;

/// The counter at its last minor, and at its first under another major, so
/// that two rows differ. No other node reaches the second.
pub static SERVED: [Served; 2] = [
    Served {
        meta: &COUNTER,
        highest_minor: 1,
    },
    Served {
        meta: &OLDER,
        highest_minor: 0,
    },
];
pub static OLDER: InterfaceMeta = InterfaceMeta {
    major: 2,
    local: true,
    ..COUNTER
};

const SELF: CapType = CapType {
    interface: "org.example.counter",
    major: 1,
    minor: 0,
    kernel_object: false,
    rights: Rights::NONE,
    immutable: false,
};
const OBJECT: CapType = CapType {
    interface: MEMORY,
    major: 1,
    minor: 0,
    kernel_object: true,
    rights: Rights::READ,
    immutable: false,
};
const COUNT: CapType = CapType {
    interface: EVENTCOUNT,
    ..OBJECT
};
static TAKES: [CapType; 3] = [SELF, OBJECT, CapType::SESSION];
static GIVES: [CapType; 3] = [OBJECT, SELF, COUNT];
static OPENS: [CapType; 1] = [CapType::SESSION];

/// The filling of a request to `store`, by its length: octets that differ,
/// so that a part of another body isn't taken for it.
pub fn filling(n: u32) -> impl Iterator<Item = u8> {
    (0..n).map(move |i| (i ^ n) as u8 | 1)
}

/// The whole body of a request: what it asks, and for `store` as many
/// octets of [`filling`] as it says.
pub fn body(method: u16, ask: &Ask) -> Vec<u8> {
    let mut b = ask.octets();
    if method == STORE {
        b.extend(filling(ask.n));
    }
    b
}

/// A request's body: how to end, a number whose meaning is the method's,
/// and how many capabilities it names, each by its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask {
    pub how: u8,
    pub n: u32,
    pub caps: u8,
}

pub fn ask(how: u8, n: u32) -> Ask {
    Ask { how, n, caps: 0 }
}

impl Ask {
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(self.how)?;
        w.u32(self.n)?;
        w.u8(self.caps)?;
        (0..self.caps).try_for_each(|i| w.u8(i))
    }

    pub fn octets(&self) -> Vec<u8> {
        let mut v = std::vec![self.how];
        v.extend(self.n.to_be_bytes());
        v.push(self.caps);
        v.extend(0..self.caps);
        v
    }

    fn decode(
        r: &mut Reader<'_>,
        cx: &mut DecodeCx,
        types: &'static [CapType],
    ) -> Result<Ask, DecodeError> {
        let (how, n, caps) = (r.u8()?, r.u32()?, r.u8()?);
        for i in 0..caps {
            let ty = types.get(usize::from(i)).ok_or(DecodeError::Malformed)?;
            cx.cap(r.u8()?, ty)?;
        }
        Ok(Ask { how, n, caps })
    }
}

/// A reply's body: which run of all the server's this was, then the
/// capabilities, then filling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Told {
    pub run: u32,
    pub caps: u8,
    pub filling: usize,
}

impl Told {
    /// Reads a reply's body at the client, with the types that this method
    /// gives.
    pub fn decode(method: u16, r: &mut Reader<'_>, cx: &mut DecodeCx) -> Result<Told, DecodeError> {
        let (run, caps) = (r.u32()?, r.u8()?);
        let types: &'static [CapType] = match method {
            GIVE => &GIVES,
            OPEN => &OPENS,
            _ => &[],
        };
        for i in 0..caps {
            let ty = types.get(usize::from(i)).ok_or(DecodeError::Malformed)?;
            cx.cap(r.u8()?, ty)?;
        }
        let filling = r.octets()?.len();
        Ok(Told { run, caps, filling })
    }
}

/// The interface's own errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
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

/// A stream's items: a position each.
#[derive(Debug, Clone)]
pub struct Feed {
    pub eventcount: Cap,
    pub items: Vec<u64>,
    /// How the stream ends once all are delivered: with a reason, or with
    /// an error.
    pub end: Option<Pulled>,
    /// The octets of each item.
    pub size: usize,
    pub repeats: bool,
}

/// The server's state.
#[derive(Debug)]
pub struct Shop {
    port: Ledger,
    /// How often each request ran, by badge and request ID.
    pub runs: BTreeMap<(u64, [u8; 16]), u32>,
    /// All runs, which numbers the replies.
    pub total: u32,
    /// Its open streams.
    pub feeds: BTreeMap<u64, Feed>,
    pub ended: Vec<u64>,
    cookie: u64,
    /// What it moved out of its receive slots, when told to keep it.
    pub kept: Vec<Cap>,
    pub keeps: bool,
    /// The capabilities it gives copies of.
    memory: Cap,
    eventcount: Cap,
    pub elsewhere: Cap,
    /// Whether it answers the next faults, or leaves them.
    pub thaws: bool,
    /// The kernel's messages, by value and method.
    pub told: VecDeque<(u64, u16)>,
    /// How long each run takes.
    pub takes: u64,
    /// How often a stream was asked for its entries.
    pub pulls: u32,
    /// How many sessions `open` makes before the one it gives.
    pub wastes: u32,
    /// Whether the sessions of `open` end with the badge that it came on.
    pub ties: bool,
    /// How many octets `store` got last.
    pub stored: usize,
}

/// The capabilities the shop itself holds.
pub const OWN_SLOTS: usize = 3;

impl Shop {
    pub fn new(port: &Ledger) -> Shop {
        let rw = Rights::READ.union(Rights::WRITE);
        Shop {
            memory: port.object(MEMORY, rw, true),
            eventcount: port.object(EVENTCOUNT, rw, true),
            elsewhere: port.foreign(true),
            port: port.clone(),
            runs: BTreeMap::new(),
            total: 0,
            feeds: BTreeMap::new(),
            ended: Vec::new(),
            cookie: 0,
            kept: Vec::new(),
            keeps: false,
            thaws: false,
            told: VecDeque::new(),
            takes: 0,
            pulls: 0,
            wastes: 0,
            ties: false,
            stored: 0,
        }
    }

    pub fn ran(&self, badge: u64, id: [u8; 16]) -> u32 {
        self.runs.get(&(badge, id)).copied().unwrap_or(0)
    }

    /// The method found that it can't do what it was asked, so it didn't
    /// run.
    fn unrun(&mut self, request: (u64, [u8; 16])) {
        let n = self.runs.remove(&request).unwrap() - 1;
        if n > 0 {
            self.runs.insert(request, n);
        }
        self.total -= 1;
    }

    /// Adds an item to a stream, and says so.
    pub fn push(&mut self, cookie: u64) {
        let f = self.feeds.get_mut(&cookie).unwrap();
        // Positions rise, but not by one.
        let next = f.items.last().map_or(10, |p| p + 3);
        f.items.push(next);
        self.port.advance(&f.eventcount);
    }

    /// The newest stream's cookie.
    pub fn newest(&self) -> u64 {
        self.cookie
    }
}

impl Objects for Ledger {
    /// The objects that a test named, or else the server itself, which has
    /// no ID.
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        match self.objects() {
            None => object.is_none().then_some(Object::Unnamed),
            Some(all) => object
                .filter(|id| all.contains(id))
                .map(|id| Object::Id(*id)),
        }
    }
}

impl Source for Shop {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        self.pulls += 1;
        let f = &self.feeds[&cookie];
        let mut all = true;
        // Positions that were asked for already, if a test wants a server
        // that breaks the rules.
        let after = if f.repeats { 0 } else { after };
        for &p in f.items.iter().filter(|p| **p > after) {
            let item = |w: &mut Writer<'_>| w.put(&std::vec![0x17; f.size]);
            if out.item(p, &mut { item }).is_err() {
                all = false;
                break;
            }
        }
        match &f.end {
            Some(e) if all && out.is_empty() => e.clone(),
            _ => Pulled::Batch,
        }
    }

    fn ended(&mut self, cookie: u64) {
        assert!(self.feeds.remove(&cookie).is_some(), "each ends once");
        self.ended.push(cookie);
    }
}

fn info(m: &MethodMeta) -> MethodInfo {
    MethodInfo {
        number: m.number,
        since: m.since,
        local: m.local,
    }
}

impl Service<Cap> for Shop {
    fn copies_are_loans(&self) -> bool {
        self.ties
    }

    fn objects(&self) -> &dyn Objects {
        &self.port
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<Cap>,
        served: u8,
        req: Request<'_, Cap>,
        resp: &mut dyn Responder<Cap = Cap>,
    ) {
        assert_eq!(COUNTER.id, SERVED[usize::from(served)].meta.id);
        let m = COUNTER.method(req.method).expect("the core looked it up");
        let takes: &'static [CapType] = if m.number == TAKE { &TAKES } else { &[] };
        let decode = |r: &mut Reader<'_>, cx: &mut DecodeCx| {
            let a = Ask::decode(r, cx, takes)?;
            if m.number == STORE {
                let n = usize::try_from(a.n).map_err(|_| DecodeError::Malformed)?;
                let right = r.take(n)?.iter().copied().eq(filling(a.n));
                right.then_some(()).ok_or(DecodeError::Malformed)?;
            }
            Ok(a)
        };
        let a = match accept(&req, resp, &info(m), false, decode) {
            Ok(a) => a,
            Err(refusal) => return resp.refuse(&refusal),
        };
        if a.how == how::REFUSE {
            return fail(resp, Fail::app(Own::Refused));
        }
        // It runs from here on.
        *self.runs.entry((req.badge, req.request_id)).or_default() += 1;
        self.total += 1;
        self.port.pass(self.takes);
        if self.keeps {
            for c in req.caps.iter().filter_map(CapIn::slot) {
                self.port.keep(*c);
                self.kept.push(*c);
            }
        }
        match a.how {
            how::FAIL => return fail(resp, Fail::app(Own::Failed)),
            how::ABANDON => return,
            _ => {}
        }
        let mut opened = None;
        let mut gives: Vec<(CapArg<'_, Cap>, &'static CapType)> = Vec::new();
        match m.number {
            GIVE => {
                let all = [
                    CapArg::Share(&self.memory),
                    CapArg::Share(&self.elsewhere),
                    CapArg::Share(&self.eventcount),
                ];
                gives.extend(all.into_iter().zip(&GIVES).take(a.n as usize));
            }
            OPEN => {
                let session = Issue {
                    served: 0,
                    groups: Groups::All,
                    object: Object::Unnamed,
                    label: "given",
                };
                for _ in 0..self.wastes {
                    let _ = host.issue(session);
                }
                let made = match self.ties {
                    true => host.issue_within(session),
                    false => host.issue(session),
                };
                match made {
                    Ok(c) => gives.push((CapArg::Move(c), &OPENS[0])),
                    Err(e) => {
                        let e = match e {
                            crate::session::NotMade::Limit(l) => l.error(),
                            crate::session::NotMade::Port(e) => e.error,
                            // One that it wasted takes this one's place.
                            crate::session::NotMade::TooMany => {
                                return fail(resp, Fail::app(Own::Failed));
                            }
                            e => panic!("{e:?}"),
                        };
                        self.unrun((req.badge, req.request_id));
                        return fail::<_, RpcError<'_>>(resp, Fail::rpc(e));
                    }
                }
            }
            STORE => self.stored = a.n as usize,
            WATCH | SCAN => {
                let ec = self.port.other(Rights::READ.union(Rights::WRITE));
                let cookie = self.cookie + 1;
                match host.open_stream(cookie, ec) {
                    Ok(id) => {
                        self.cookie = cookie;
                        let feed = Feed {
                            eventcount: ec,
                            items: Vec::new(),
                            end: None,
                            size: if m.number == SCAN { LONG_ITEM } else { 8 },
                            repeats: false,
                        };
                        self.feeds.insert(cookie, feed);
                        opened = Some(StreamOpen {
                            stream: id,
                            start: a.n.into(),
                        });
                    }
                    Err(l) => {
                        self.port.delete(ec);
                        self.unrun((req.badge, req.request_id));
                        return fail::<_, RpcError<'_>>(resp, Fail::rpc(l.error()));
                    }
                }
            }
            _ => {}
        }
        if a.how == how::LATE_FAIL {
            // The stream is the method's to close. The session that it
            // doesn't give is the runtime's.
            if let Some(o) = opened {
                host.close_stream(o.stream);
            }
            return fail(resp, Fail::app(Own::Failed));
        }
        if m.oneway {
            return;
        }
        let long = matches!(m.number, BIG | VIEW);
        let filling = std::vec![0x5A; if long { a.n as usize } else { 0 }];
        let (run, gives) = (self.total, &gives);
        reply(
            resp,
            &|w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'_, CapArg<'_, Cap>>| {
                if let Some(o) = &opened {
                    o.encode(w)?;
                }
                w.u32(run)?;
                w.u8(gives.len() as u8)?;
                for (c, ty) in gives {
                    w.u8(caps.put(c, ty)?)?;
                }
                w.octets(&filling)
            },
        );
    }

    fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
        (value < 100).then_some(&KERNEL)
    }

    fn kernel(&mut self, value: u64, req: Request<'_, Cap>, resp: &mut dyn Responder<Cap = Cap>) {
        self.told.push_back((value, req.method));
        let known = KERNEL.method(req.method);
        let decode = |r: &mut Reader<'_>, _: &mut DecodeCx| r.u64();
        match known.map(|m| accept(&req, resp, &info(m), true, decode)) {
            Some(Ok(_)) if req.method == FAULT && self.thaws => {
                resume(resp, &|w, _, _| w.u8(1));
            }
            // A mistake that no generated dispatcher makes: the runtime
            // mustn't send it.
            Some(Err(refusal)) => resp.refuse(&refusal),
            _ => {}
        }
    }
}

// ---- The client's stub ------------------------------------------------------

/// What a call of the counter's gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gave {
    pub told: Told,
    pub caps: Vec<Cap>,
    pub stream: Option<StreamOpen>,
}

/// A call that failed, as its caller sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// `aspis.rpc`'s name for the error, or "own".
    pub name: &'static str,
    pub outcome: Outcome,
    pub disposition: Disposition,
    /// What a retry needs. None when the call can't be sent again.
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
            disposition: e.disposition,
            sent: e.sent,
        }
    }
}

fn own_error(code: u16, _: &[u8], _: &mut DecodeCx) -> Result<Own, DecodeError> {
    match code {
        1 => Ok(Own::Refused),
        2 => Ok(Own::Failed),
        _ => Err(DecodeError::Malformed),
    }
}

/// Calls a method of the counter's, or sends a one-way one, as `idlc`'s
/// stubs do.
pub fn call<'c, C: Channel<Cap = Cap>>(
    chan: &mut C,
    method: u16,
    opts: &CallOptions,
    ask: Ask,
    args: &'c [CapArg<'c, Cap>],
) -> Result<Gave, Failed> {
    let more = if method == STORE { ask.n } else { 0 };
    call_filled(chan, method, opts, ask, more, args)
}

/// The same, with this many octets of [`filling`] after what it asks. Only
/// `store` takes any.
pub fn call_filled<'c, C: Channel<Cap = Cap>>(
    chan: &mut C,
    method: u16,
    opts: &CallOptions,
    ask: Ask,
    more: u32,
    args: &'c [CapArg<'c, Cap>],
) -> Result<Gave, Failed> {
    let m = COUNTER.method(method).unwrap();
    let encode = |w: &mut Writer<'_>, _: &EncodeCx, caps: &mut dyn CapSink<'c, CapArg<'c, Cap>>| {
        w.u8(ask.how)?;
        w.u32(ask.n)?;
        w.u8(args.len() as u8)?;
        for (c, ty) in args.iter().zip(&TAKES) {
            w.u8(caps.put(c, ty)?)?;
        }
        filling(more).try_for_each(|b| w.u8(b))
    };
    if m.oneway {
        let told = Told {
            run: 0,
            caps: 0,
            filling: 0,
        };
        return match channel::send::<_, Own>(chan, &info(m), opts, &encode) {
            Ok(()) => Ok(Gave {
                told,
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
            Some(StreamOpen {
                stream: r.u32()?,
                start: r.u64()?,
            })
        } else {
            None
        };
        Ok((stream, Told::decode(method, r, cx)?))
    };
    let scan = |r: &mut Reader<'_>, cx: &mut DecodeCx| decode(r, cx).map(|_| ());
    match channel::call_with_caps(chan, &info(m), opts, &encode, scan, decode, &errors) {
        Err(e) => Err(Failed::of(&e)),
        Ok(got) => {
            let (stream, told) = got.reply;
            let mut caps = got.caps;
            let take = |i| {
                let c = CapRef(i);
                caps.take(c)
                    .or_else(|| caps.take_session(c, &COUNTER, 1).ok())
            };
            Ok(Gave {
                told,
                caps: (0..told.caps).filter_map(take).collect(),
                stream,
            })
        }
    }
}
