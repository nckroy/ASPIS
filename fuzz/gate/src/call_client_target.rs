// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `call-client` target: a client's runtime,
//! [`aspis_call::client::ClientChannel`], and the stubs that call through
//! it, against a kernel and a server that may answer anything (ADR 0071;
//! ADR 0064, rule 6; ADR 0068, rules 4 and 5; C18).
//!
//! ```text
//! input = stub options *result
//! result = kind caps length(u16) octets        ; at most 16 of them
//! ```
//!
//! Octet 0, modulo the number of [`STUBS`], picks what the client calls.
//! Divided by it, bits 0 to 2 pick how long the request of a stub that takes
//! any filling is ([`FILLINGS`]), and bit 3 says that the kernel has no memory
//! for a long one. Octet 1 picks the call's deadline, how often it tries again
//! by hand, and what happens meanwhile. Each
//! result is what the next message gets ([`results`]). Once the script is
//! used up, every message is canceled before it leaves.
//!
//! The script's [`Transport`] writes down each message, what it got, and
//! when. After each call:
//!
//! 1. what the caller gets is what the last answer says, read here apart
//!    from the runtime ([`expect`]): the reply's values and its capabilities
//!    in their places, a stream's entries, or the very error;
//! 2. the outcome is what the sends allow, worked out here from what each
//!    of them got: "refused" and "unreachable" only when no send of the ID
//!    may have run, "indeterminate" for an answer that nobody can use, and
//!    a way to retry (`sent`) exactly when no answer came or the answer
//!    says that nothing ran;
//! 3. the message is the one that was asked for: on the right session, with
//!    the caller's arguments, and the earlier of the caller's deadline and
//!    that of the request it serves. Arguments that are too long for a
//!    message are in a memory object, whole, which the server can only read.
//!    Every send of an ID, one by hand included, has the same octets and the
//!    same capabilities, and that object as it was; and one by hand leaves whenever its time
//!    isn't up; a request that is longer than the runtime's own room, or than
//!    a message if it is one-way, is refused with nothing sent; the kernel's deadline is the header's, or for a resend
//!    without one 55 seconds after the first send; and none leaves after its
//!    deadline;
//! 4. the runtime sent again by itself only after an error that says
//!    "nothing ran, retry later" or after the server exited, never after a
//!    cancel or a passed deadline, never a dup or a close, not before
//!    `retry_after`, at most 3 times, and always when it could;
//! 5. the closes of one operation share one second from its start, equally,
//!    and each is tried once more, in a later operation, exactly when it
//!    failed and there is one; and a cancel follows a call that was stopped
//!    after delivery, and nothing else;
//! 6. a session that came in a reply nobody could use is closed, and so is
//!    an argument's dup whose call never ran; no other session is;
//! 7. once the channel is gone and the caller has deleted what it was
//!    given, no capability is left.
//!
//! The ledger of capabilities stops at a use after a delete, or a second
//! delete.

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use aspis_call::{
    client::{ClientChannel, Pull, Slots, Stopped, Transport},
    extension::Extensions,
    header::{Answer, Cancel, Info, Message, REQUEST_WORDS, RequestHead, RequestId, ResponseHead},
    ids::{CANCELED, DEADLINE_PASSED, MAX_AUTO_RETRIES},
    port::Port,
    protocol::ProtocolMethod,
    spill::SpillRef,
    stream::StreamEntry,
    testing::{
        fixtures::{self, COUNTER, ask, call_filled, method},
        net::{T, request},
        port::{Cap, EVENTCOUNT, Ledger, MEMORY},
    },
};
use aspis_interfaces::aspis::bind::v1::{self as bind, methods::bind::Request as BindRequest};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, CapOps, Deadline, Sent},
    envelope,
    error::{Disposition, ErrorKey, LocalError, Outcome, RpcError},
    meta::{Identity, Kind},
    rpc::v1::{self as rpc, errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{DecodeCx, EncodeCx, Mode, Writer},
};

/// The longest script.
pub const CLIENT_MAX: usize = 16 << 10;
/// The most results a script gives.
pub const RESULTS: usize = 16;

/// What a client calls, by octet 0 modulo their number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stub {
    /// `aspis.bind`'s generated stub.
    Bind,
    /// Methods of the fixture's: a plain one, one that takes three
    /// capabilities, one that gives three, a one-way one and one whose
    /// reply may spill.
    Run,
    Take,
    Give,
    Note,
    Big,
    /// The protocol's own.
    Dup,
    Close,
    SessionClose,
    StreamNext,
    StreamReady,
    StreamClose,
    /// The fixture's method whose request is too long for a message here.
    Store,
    Exported,
}

/// Append new stubs, so that the corpus keeps its meaning.
pub const STUBS: [Stub; 14] = [
    Stub::Bind,
    Stub::Run,
    Stub::Take,
    Stub::Give,
    Stub::Note,
    Stub::Big,
    Stub::Dup,
    Stub::Close,
    Stub::SessionClose,
    Stub::StreamNext,
    Stub::StreamReady,
    Stub::StreamClose,
    Stub::Store,
    Stub::Exported,
];

/// How many octets follow what `store` and `note` ask, which is 6 octets: a
/// long request, none, the most that a message takes and one more, the most
/// that the runtime has room for and one more, and two between. `note` has
/// none for the first, too.
pub const FILLINGS: [u32; 8] = [3_000, 0, 922, 923, 8_186, 8_187, 100, 6_000];
/// The octets of a message, and of the runtime's own room for a body.
const INLINE: usize = 960;
const ROOM: usize = 8_192;

/// What octet 0 says beside the stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    filling: u32,
    no_memory: bool,
}

impl Request {
    fn of(stub: Stub, which: u8) -> Request {
        let n = usize::from(which) / STUBS.len();
        Request {
            filling: match stub {
                Stub::Note if n & 7 == 0 => 0,
                Stub::Note | Stub::Store => FILLINGS[n & 7],
                _ => 0,
            },
            no_memory: n & 8 != 0,
        }
    }

    /// Whether a body of the stub's goes in memory, and the error that keeps
    /// it from being sent.
    fn long(self, stub: Stub, body: &[u8]) -> Result<bool, &'static str> {
        let long = usize::from(REQUEST_WORDS) * 8 + body.len() > INLINE;
        match long {
            true if stub == Stub::Note || body.len() > ROOM => Err("too_large"),
            true if self.no_memory => Err("no_memory"),
            _ => Ok(long),
        }
    }
}

/// The node that a badge is exported to.
const PEER: [u8; 32] = [0xA1; 32];

/// What a message gets, by a result's low four bits. The next three say how
/// long it takes, and the last whether the sessions that come with an answer
/// lack the right to grant.
pub mod results {
    /// The octets, as an answer.
    pub const RAW: u8 = 0;
    /// The octets, as the body of a reply, an item or an end to the method
    /// that was called, or of a reply to another.
    pub const REPLY: u8 = 1;
    pub const OPENING: u8 = 2;
    pub const ITEM: u8 = 3;
    pub const END: u8 = 4;
    pub const CROSSED: u8 = 5;
    /// The octets, as an error's envelope, and one to method 0.
    pub const ERROR: u8 = 6;
    pub const METHOD_0: u8 = 7;
    /// An envelope of the outcome, the disposition and the code in the
    /// octets, then `retry_after` in milliseconds, if there are more.
    pub const SAYS: u8 = 8;
    /// The octets in a memory object.
    pub const SPILLED: u8 = 9;
    /// The kernel gives the message back.
    pub const TIMED_OUT_BEFORE: u8 = 10;
    pub const TIMED_OUT_AFTER: u8 = 11;
    pub const CANCELED_BEFORE: u8 = 12;
    pub const CANCELED_AFTER: u8 = 13;
    pub const EXITED: u8 = 14;
    /// It refuses the send, for the reason in the first octet.
    pub const FAILED: u8 = 15;
}

/// The kinds of `call-client`.
pub const CLIENT_KINDS: &[&str] = &[
    "ok",
    "app-error",
    "rpc-refused",
    "rpc-failed",
    "unreachable-before",
    "indeterminate-after",
    "crossed",
    "method-0",
    "not-a-response",
    "bad-envelope",
    "reply-undecodable",
    "caps-wrong",
    "caps-taken",
    "spilled",
    "stream-batch",
    "stream-end",
    "auto-retry-later",
    "auto-retry-unreachable",
    "auto-retry-destroyed",
    "retry-after",
    "retries-exhausted",
    "retried-by-hand",
    "past-deadline",
    "kernel-window",
    "canceled",
    "close-retried",
    "close-shared",
    "never-sent",
    "short-session",
    "long-request",
    "long-again",
    "long-refused",
    "long-no-memory",
    "one-way-long",
];

/// What an answer says, read here apart from the runtime.
#[derive(Debug, Clone, PartialEq)]
enum Class {
    /// A reply, an item or an end, as the method asks for, with its body.
    Good {
        body: Vec<u8>,
        ends: bool,
    },
    Error {
        outcome: Outcome,
        disposition: Disposition,
        key: ErrorKey,
        /// `aspis.rpc`'s name for it, if it is one of its errors, whole.
        name: Option<&'static str>,
        /// In counts.
        after: Option<u64>,
    },
    Unusable(&'static str),
}

/// What a capability that came with an answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    Memory,
    Session,
    Count,
    /// Memory that can't be read.
    Blind,
}

/// What a call gave its caller.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Nothing,
    /// A reply of the counter's: its run, its capabilities, and how many
    /// octets of filling.
    Told(u32, Vec<Cap>, usize),
    /// A bind's session, and its minor.
    Bound(Cap, u16),
    Cap(Cap),
    /// A stream's entries: the kind, the position, and an item's octets or
    /// how many were lost.
    Batch(Vec<(u8, u64, Vec<u8>)>),
    /// The reason, and an error's envelope.
    End(u8, Vec<u8>),
}

/// The next octets of a body.
struct Octets<'a>(&'a [u8]);

impl<'a> Octets<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    fn number(&mut self, octets: usize) -> Option<u64> {
        let all = self.take(octets)?.iter();
        Some(all.fold(0, |n, o| n << 8 | u64::from(*o)))
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.number(4)?;
        self.take(n as usize)
    }

    /// The end of an open struct whose fields up to this tag are required:
    /// fields of later minors, in the order of their tags.
    fn tail(&mut self, known: u64) -> Option<()> {
        let mut last = known;
        for _ in 0..self.number(4)? {
            let tag = self.number(2)?;
            if tag <= last {
                return None;
            }
            last = tag;
            self.sized()?;
        }
        Some(())
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// What the caller must get of an answer that is none of an error's, or the
/// error that says that it can't be used.
fn expect(
    stub: Stub,
    body: &[u8],
    ends: bool,
    came: &[(Cap, Sort)],
) -> Result<Value, &'static str> {
    let types: &[Sort] = match stub {
        Stub::Give => &[Sort::Memory, Sort::Session, Sort::Count],
        Stub::Bind | Stub::Dup | Stub::Close | Stub::SessionClose => &[Sort::Session],
        Stub::StreamReady => &[Sort::Count],
        _ => &[],
    };
    let mut o = Octets(body);
    let read = |o: &mut Octets<'_>| {
        let v = match stub {
            Stub::StreamNext if ends => {
                let reason = o.number(1)? as u8;
                let error = o.take(if reason == 4 { o.0.len() } else { 0 })?;
                if reason == 4 {
                    envelope::decode(error).ok()?;
                }
                Value::End(reason, error.to_vec())
            }
            Stub::StreamNext => {
                let (mut all, mut last) = (Vec::new(), None);
                for _ in 0..o.number(4)? {
                    let (kind, position) = (o.number(1)? as u8, o.number(8)?);
                    if last.is_some_and(|l| position <= l) {
                        return None;
                    }
                    last = Some(position);
                    let rest = match kind {
                        1 => o.sized()?,
                        2 => &[],
                        3 => o.take(8)?,
                        _ => return None,
                    };
                    all.push((kind, position, rest.to_vec()));
                }
                Value::Batch(all)
            }
            Stub::Bind | Stub::Dup | Stub::StreamReady => {
                let index = o.number(1)?;
                let minor = if stub == Stub::Bind { o.number(2)? } else { 0 };
                o.tail(if stub == Stub::Bind { 2 } else { 1 })?;
                if index != 0 || came.len() != 1 {
                    return None;
                }
                match stub {
                    Stub::Bind => Value::Bound(came[0].0, minor as u16),
                    _ => Value::Cap(came[0].0),
                }
            }
            Stub::Close | Stub::SessionClose | Stub::StreamClose | Stub::Exported => {
                came.is_empty().then_some(Value::Nothing)?
            }
            _ => {
                let (run, caps) = (o.number(4)? as u32, o.number(1)?);
                for i in 0..caps {
                    if i >= types.len() as u64 || o.number(1)? != i {
                        return None;
                    }
                }
                if caps != came.len() as u64 {
                    return None;
                }
                let filling = o.sized()?.len();
                Value::Told(run, came.iter().map(|c| c.0).collect(), filling)
            }
        };
        o.end().map(|()| v)
    };
    let v = read(&mut o).ok_or("malformed")?;
    if came.iter().zip(types).any(|(c, t)| c.1 != *t) {
        // The protocol's own replies are read by no stub.
        return Err(match stub {
            Stub::Dup | Stub::StreamReady => "malformed",
            _ => "capability_rights",
        });
    }
    Ok(v)
}

/// The name of an error reply, as the caller of this stub sees it.
fn error_name(stub: Stub, key: &ErrorKey, name: Option<&'static str>) -> Option<&'static str> {
    // What a protocol method answers with. Any other error is the server's
    // mistake.
    const OURS: [&str; 9] = [
        "session_ended",
        "resource_limit",
        "stream_expired",
        "no_such_method",
        "no_such_stream",
        "overloaded",
        "no_memory",
        "malformed",
        "local_only",
    ];
    let counter = (key.interface, key.major) == (COUNTER.id, 1);
    match stub {
        Stub::Run | Stub::Take | Stub::Give | Stub::Note | Stub::Big | Stub::Store
            if counter && (1..=2).contains(&key.code) =>
        {
            Some("own")
        }
        Stub::Bind | Stub::Run | Stub::Take | Stub::Give => name,
        Stub::Note | Stub::Big | Stub::Store => name,
        _ => name.filter(|n| OURS.contains(n)).or(Some("internal")),
    }
}

/// What a message got.
#[derive(Debug, Clone, PartialEq)]
enum End {
    Answer(Class),
    /// A one-way message was received.
    Received,
    Stopped(Stopped),
}

/// A message that the runtime sent.
#[derive(Debug, Clone)]
pub struct Send {
    pub on: Cap,
    pub method: u16,
    id: [u8; 16],
    pub deadline: u64,
    pub limit: Option<u64>,
    /// The capabilities it brings, and their rights.
    pub caps: Vec<(Cap, Rights)>,
    pub octets: Vec<u8>,
    /// What is in the memory object that has its body, if one has: the last
    /// of its capabilities.
    pub long: Option<Vec<u8>>,
    pub at: u64,
    end: End,
    ended: u64,
    /// The capabilities that its reply names.
    came: Vec<(Cap, Sort)>,
    /// Its answer's body came in memory.
    pub spilled: bool,
}

#[derive(Debug, Clone)]
struct Scripted {
    kind: u8,
    caps: u8,
    octets: Vec<u8>,
}

/// What the script's kernel wrote down.
#[derive(Debug, Default)]
struct Log {
    sends: Vec<Send>,
    /// How many sends came before each operation of the client's program,
    /// and the count when it began.
    starts: Vec<(usize, u64)>,
    cancels: Vec<Vec<u8>>,
}

/// The kernel and the server, by the script.
#[derive(Debug)]
struct Wire {
    port: Ledger,
    script: VecDeque<Scripted>,
    log: Rc<RefCell<Log>>,
    ids: u64,
    serving: Option<u64>,
    waits: bool,
    /// The kernel makes no object for a long request.
    no_memory: bool,
    answer: Vec<u8>,
    slots: Slots<Cap>,
    body: Option<Rc<[u8]>>,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// How the kernel refuses a send: nothing left.
fn failed(n: u8) -> LocalError {
    let overloaded = || RpcError::Overloaded(detail::Overloaded { unknown_: u() });
    let (outcome, error) = match n % 4 {
        0 => (
            Outcome::Unreachable,
            RpcError::SessionEnded(detail::SessionEnded {
                reason: SessionEnd::REVOKED,
                unknown_: u(),
            }),
        ),
        1 => (Outcome::Unreachable, overloaded()),
        2 => (Outcome::Refused, overloaded()),
        _ => (
            Outcome::Refused,
            RpcError::NoMemory(detail::NoMemory { unknown_: u() }),
        ),
    };
    LocalError { outcome, error }
}

/// The error a stopped message is, by the table in "Kernel results".
fn stopped(s: &Stopped) -> (Outcome, Disposition, Option<u16>) {
    let later = Disposition::LATER;
    match s {
        Stopped::TimedOutBefore => (Outcome::Unreachable, later, Some(DEADLINE_PASSED)),
        Stopped::TimedOutAfter => (Outcome::Indeterminate, later, Some(DEADLINE_PASSED)),
        Stopped::CanceledBefore => (Outcome::Unreachable, Disposition::NONE, Some(CANCELED)),
        Stopped::CanceledAfter => (Outcome::Indeterminate, Disposition::NONE, Some(CANCELED)),
        Stopped::ServerExited => (Outcome::Indeterminate, later, None),
        Stopped::Other(e) => (e.outcome, e.error.disposition(), None),
    }
}

fn frame(answer: Answer, method: u16, body: &[u8]) -> Vec<u8> {
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method: method.max(1),
    };
    let mut buf = vec![0; 8 + body.len()];
    let mut w = Writer::new(&mut buf);
    head.encode(&mut w, None).expect("8 octets");
    w.put(body).expect("room");
    if method == 0 {
        buf[4..6].fill(0);
    }
    buf
}

/// An envelope of `aspis.rpc`'s, whose detail is an open struct with no
/// field.
fn says(o: &[u8]) -> Vec<u8> {
    let at = |i: usize| o.get(i).copied().unwrap_or(0);
    let outcome = [
        Outcome::Refused,
        Outcome::Unreachable,
        Outcome::Failed,
        Outcome::Indeterminate,
    ][usize::from(at(0) % 4)];
    let own = at(2) >= 0x80;
    let f = envelope::Fields {
        outcome,
        disposition: Disposition(at(1)),
        key: ErrorKey {
            interface: if own { COUNTER.id } else { rpc::ID },
            major: 1,
            code: u16::from(at(2) & 0x7F).max(1),
        },
        cause: None,
        retry_after: (o.len() > 3)
            .then(|| u64::from(u16::from_be_bytes([at(3), at(4)])) * 1_000_000),
    };
    let mut buf = [0; 128];
    let mut w = Writer::new(&mut buf);
    envelope::encode(&mut w, &f, &mut |w| w.u32(0)).expect("it fits");
    let n = w.len();
    buf[..n].to_vec()
}

impl Wire {
    fn next(&mut self) -> Scripted {
        self.script.pop_front().unwrap_or(Scripted {
            kind: results::CANCELED_BEFORE,
            caps: 0,
            octets: Vec::new(),
        })
    }

    /// Time goes on, but not past the deadline that the kernel was given.
    /// False when it reached it.
    fn pass(&self, kind: u8, limit: Option<u64>) -> bool {
        let by = [0, 1, 40, 900, 2_000, 20_000, 54_999, 60_001][usize::from(kind >> 4) % 8];
        let to = self.port.now() + by;
        match limit {
            Some(l) if to >= l => {
                self.port.set_now(l);
                false
            }
            _ => {
                self.port.set_now(to);
                true
            }
        }
    }

    /// The capabilities that come with an answer.
    fn deliver(&mut self, caps: u8, less: bool, body: Option<&[u8]>) -> u8 {
        let session = Rights::WRITE.union(Rights::GRANT_REPLY);
        let session = if less {
            session
        } else {
            session.union(Rights::GRANT)
        };
        let mut n = usize::from(caps & 3);
        for i in 0..n {
            let c = match caps >> (2 + 2 * i) & 3 {
                0 => self.port.object(MEMORY, Rights::READ, false),
                1 => self.port.foreign_with(session, false),
                2 => self.port.object(EVENTCOUNT, Rights::READ, false),
                _ => self.port.object(MEMORY, Rights::WRITE, false),
            };
            self.slots[i] = Some(c);
        }
        if let Some(b) = body
            && n < 3
        {
            self.slots[n] = Some(self.port.new_body(b, false));
            n += 1;
        }
        n as u8
    }

    /// What the last answer says, read by hand.
    fn class(&self, method: u16, came: u8) -> Class {
        let r = match Message::decode(&self.answer) {
            Ok(Message::Response(r)) => r,
            _ => return Class::Unusable("not-a-response"),
        };
        if r.head.method == 0 {
            return Class::Unusable("method-0");
        }
        if r.head.method != method {
            return Class::Unusable("crossed");
        }
        let pull = method == ProtocolMethod::StreamNext.number();
        let wanted = match r.head.answer {
            Answer::Error => true,
            Answer::Item | Answer::End => pull,
            Answer::Reply { .. } => !pull,
        };
        if !wanted {
            return Class::Unusable("crossed");
        }
        // A spilled body is in the last capability, whole.
        let object = came
            .checked_sub(1)
            .and_then(|i| self.slots[usize::from(i)])
            .and_then(|c| self.port.body(c));
        let body = match r.body.spill() {
            None => r.body.inline().to_vec(),
            Some(s) => match object {
                Some(b) if s.offset == 0 && s.length <= b.len() as u64 => {
                    b[..s.length as usize].to_vec()
                }
                _ => return Class::Unusable("caps-wrong"),
            },
        };
        let own = came - u8::from(r.body.is_spilled());
        // Only a reply names any.
        if own != 0 && !matches!(r.head.answer, Answer::Reply { .. }) {
            return Class::Unusable("caps-wrong");
        }
        if r.head.answer != Answer::Error {
            let ends = r.head.answer == Answer::End;
            return Class::Good { body, ends };
        }
        match envelope::decode(&body) {
            Err(_) => Class::Unusable("bad-envelope"),
            Ok(e) => Class::Error {
                outcome: e.outcome,
                disposition: e.disposition,
                key: e.key,
                name: (e.key.interface == rpc::ID && e.key.major == 1)
                    .then(|| DecodeCx::new(rpc::MINOR, Mode::Tolerant, 0))
                    .and_then(|mut cx| RpcError::decode(e.key.code, e.detail, &mut cx).ok())
                    .and_then(|e| e.name()),
                after: e.retry_after.map(|ns| T.counts(ns)),
            },
        }
    }

    fn ship(
        &mut self,
        on: Cap,
        octets: &[u8],
        caps: &Slots<Cap>,
        limit: Option<u64>,
        call: bool,
    ) -> Result<u8, Stopped> {
        let at = self.port.now();
        assert!(limit.is_none_or(|l| at < l), "a send after its deadline");
        assert_eq!(self.slots, [None; 3], "a receive slot is left full");
        let Ok(Message::Request(r)) = Message::decode(octets) else {
            panic!("the runtime sent {octets:02x?}");
        };
        let there = |c: &Cap| {
            let rights = self.port.rights(*c);
            (
                *c,
                rights.unwrap_or_else(|| panic!("{c:?} is gone, and sent")),
            )
        };
        let caps: Vec<_> = caps.iter().flatten().map(there).collect();
        let long = r.body.is_spilled().then(|| {
            let object = caps.last().and_then(|c| self.port.body(c.0));
            object.expect("a long body's memory")[..].to_vec()
        });
        let method = r.head.method;
        let mut send = Send {
            on,
            method,
            id: r.head.id.0,
            deadline: r.head.deadline,
            limit,
            caps,
            octets: octets.to_vec(),
            long,
            at,
            end: End::Received,
            ended: at,
            came: Vec::new(),
            spilled: false,
        };
        let s = self.next();
        let kind = s.kind & 0xF;
        let done = |port: &Ledger, log: &Rc<RefCell<Log>>, mut send: Send, end: End| {
            send.ended = port.now();
            send.end = end;
            log.borrow_mut().sends.push(send);
        };
        let gone = match kind {
            results::TIMED_OUT_BEFORE => {
                self.port.set_now(limit.unwrap_or(at + 10).max(at));
                Some(Stopped::TimedOutBefore)
            }
            results::TIMED_OUT_AFTER => {
                self.port.set_now(limit.unwrap_or(at + 10).max(at));
                Some(Stopped::TimedOutAfter)
            }
            results::CANCELED_BEFORE => Some(Stopped::CanceledBefore),
            results::CANCELED_AFTER => Some(Stopped::CanceledAfter),
            results::EXITED => Some(Stopped::ServerExited),
            results::FAILED => Some(Stopped::Other(failed(
                s.octets.first().copied().unwrap_or(0),
            ))),
            _ => None,
        };
        // A one-way message has no reply object to be destroyed, and once
        // it is received nothing stops it.
        let gone = gone.filter(|g| {
            let after = [
                Stopped::TimedOutAfter,
                Stopped::CanceledAfter,
                Stopped::ServerExited,
            ];
            call || !after.contains(g)
        });
        if let Some(g) = gone {
            done(&self.port, &self.log, send, End::Stopped(g.clone()));
            return Err(g);
        }
        if !self.pass(s.kind, limit) {
            let g = Stopped::TimedOutAfter;
            if call {
                done(&self.port, &self.log, send, End::Stopped(g.clone()));
                return Err(g);
            }
        }
        if !call {
            done(&self.port, &self.log, send, End::Received);
            return Ok(0);
        }
        let o = &s.octets[..];
        let mut long = None;
        self.answer = match kind {
            results::REPLY => frame(Answer::Reply { stream: false }, method, o),
            results::OPENING => frame(Answer::Reply { stream: true }, method, o),
            results::ITEM => frame(Answer::Item, method, o),
            results::END => frame(Answer::End, method, o),
            results::CROSSED => frame(Answer::Reply { stream: false }, method ^ 0x100, o),
            results::ERROR => frame(Answer::Error, method, o),
            results::METHOD_0 => frame(Answer::Error, 0, o),
            results::SAYS => frame(Answer::Error, method, &says(o)),
            results::SPILLED => {
                long = Some(o);
                let at = SpillRef {
                    offset: 0,
                    length: o.len() as u64,
                };
                let head = ResponseHead {
                    answer: Answer::Reply { stream: false },
                    info: Info::NONE,
                    method,
                };
                let mut buf = vec![0; 64];
                let mut w = Writer::new(&mut buf);
                head.encode(&mut w, Some(&at))
                    .expect("a head and its spill");
                let n = w.len();
                buf.truncate(n);
                buf
            }
            _ => o.to_vec(),
        };
        let came = self.deliver(s.caps, s.kind & 0x80 != 0, long);
        send.end = End::Answer(self.class(method, came));
        send.spilled = self.answer.get(3).is_some_and(|f| f & 1 != 0);
        let own = came.saturating_sub(send.spilled.into());
        let own = self.slots[..usize::from(own)].iter().flatten();
        send.came = own
            .map(|c| {
                let id = self.port.identity(*c).expect("just given");
                let sort = match id.kind {
                    Kind::Endpoint => Sort::Session,
                    Kind::Object(EVENTCOUNT) => Sort::Count,
                    _ if id.rights.contains(Rights::READ) => Sort::Memory,
                    _ => Sort::Blind,
                };
                (*c, sort)
            })
            .collect();
        let end = send.end.clone();
        done(&self.port, &self.log, send, end);
        Ok(came)
    }
}

impl Transport for Wire {
    type Cap = Cap;

    fn now(&self) -> u64 {
        self.port.now()
    }

    fn wait_until(&mut self, count: u64) -> bool {
        assert!(count > self.port.now(), "a wait for what has passed");
        if self.waits {
            self.port.set_now(count);
        }
        self.waits
    }

    fn request_id(&mut self) -> Option<RequestId> {
        self.ids += 1;
        let mut id = [0x77; 16];
        id[8..].copy_from_slice(&self.ids.to_be_bytes());
        Some(RequestId(id))
    }

    fn served_deadline(&self) -> Option<u64> {
        self.serving
    }

    fn call(
        &mut self,
        on: &Cap,
        message: &[u8],
        caps: &Slots<Cap>,
        limit: Option<u64>,
    ) -> Result<u8, Stopped> {
        self.ship(*on, message, caps, limit, true)
    }

    fn send(
        &mut self,
        on: &Cap,
        message: &[u8],
        caps: &Slots<Cap>,
        limit: Option<u64>,
    ) -> Result<(), Stopped> {
        self.ship(*on, message, caps, limit, false).map(drop)
    }

    fn send_now(&mut self, _: &Cap, message: &[u8]) {
        self.log.borrow_mut().cancels.push(message.to_vec());
    }

    fn answer(&self) -> &[u8] {
        &self.answer
    }

    fn map_spilled(&mut self, index: u8, at: &SpillRef) -> bool {
        let object = self.slots[usize::from(index)].and_then(|c| self.port.body(c));
        self.body = object
            .filter(|b| at.fits(b.len() as u64) && at.offset == 0)
            .map(|b| b[..at.length as usize].into());
        self.body.is_some()
    }

    fn spilled(&self) -> &[u8] {
        self.body.as_deref().unwrap_or(&[])
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        self.port.identity(self.slots[usize::from(index)]?)
    }

    fn take(&mut self, index: u8) -> Option<Cap> {
        self.slots[usize::from(index)].take()
    }

    fn delete_received(&mut self) {
        for c in std::mem::take(&mut self.slots).into_iter().flatten() {
            self.port.client_delete(c);
        }
        self.body = None;
    }

    fn clear_messages(&mut self) {
        self.answer.fill(0);
        self.body = None;
    }

    fn attenuate(&mut self, cap: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        Ok(self.port.client_copy(*cap, rights))
    }

    fn spill(&mut self, body: &[u8]) -> Result<Cap, LocalError> {
        if self.no_memory {
            return Err(LocalError {
                outcome: Outcome::Refused,
                error: RpcError::NoMemory(detail::NoMemory { unknown_: u() }),
            });
        }
        Ok(self.port.new_body(body, false))
    }

    fn delete(&mut self, cap: Cap) {
        self.port.client_delete(cap);
    }
}

type Chan = ClientChannel<Wire, 8192>;

/// How a call ended, as its caller sees it.
#[derive(Debug)]
pub struct Seen {
    pub ok: bool,
    /// What it gave.
    pub value: Value,
    pub outcome: Outcome,
    /// None for an error of another interface's, and "own" for the
    /// fixture's.
    pub name: Option<&'static str>,
    pub sent: Option<Sent>,
    /// The method's stub knows whether there is a retry. The protocol's
    /// calls have none.
    stub: bool,
}

impl Seen {
    fn ok(value: Value, stub: bool) -> Seen {
        Seen {
            ok: true,
            value,
            outcome: Outcome::Failed,
            name: None,
            sent: None,
            stub,
        }
    }

    fn no(outcome: Outcome, name: Option<&'static str>, sent: Option<Sent>, stub: bool) -> Seen {
        Seen {
            ok: false,
            value: Value::Nothing,
            outcome,
            name,
            sent,
            stub,
        }
    }

    /// Of a protocol method, which has no retry by hand.
    fn local(r: Result<Value, LocalError>) -> Seen {
        match r {
            Ok(v) => Seen::ok(v, false),
            Err(e) => Seen::no(e.outcome, e.error.name(), None, false),
        }
    }
}

/// The method a stub calls.
fn number(s: Stub) -> u16 {
    match s {
        Stub::Bind => bind::methods::bind::NUMBER,
        Stub::Run => method::RUN,
        Stub::Take => method::TAKE,
        Stub::Give => method::GIVE,
        Stub::Note => method::NOTE,
        Stub::Big => method::BIG,
        Stub::Store => method::STORE,
        Stub::Dup => ProtocolMethod::SessionDup.number(),
        Stub::Close | Stub::SessionClose => ProtocolMethod::SessionClose.number(),
        Stub::StreamNext => ProtocolMethod::StreamNext.number(),
        Stub::StreamReady => ProtocolMethod::StreamReady.number(),
        Stub::StreamClose => ProtocolMethod::StreamClose.number(),
        Stub::Exported => ProtocolMethod::SessionExported.number(),
    }
}

/// Whether the runtime may send a call again by itself, and when at the
/// soonest, after a send that ended so.
fn may_resend(s: &Send) -> Option<(u64, &'static str)> {
    let once = [
        ProtocolMethod::SessionDup.number(),
        ProtocolMethod::SessionClose.number(),
        ProtocolMethod::StreamClose.number(),
    ];
    // Nor is a one-way message, which its caller sends again.
    if once.contains(&s.method) || s.method == method::NOTE {
        return None;
    }
    let (outcome, disposition, stop, after) = match &s.end {
        End::Received => return None,
        End::Stopped(Stopped::ServerExited) => return Some((s.ended, "auto-retry-destroyed")),
        End::Stopped(g) => {
            let (o, d, code) = stopped(g);
            (o, d, code.is_some(), None)
        }
        End::Answer(Class::Error {
            outcome,
            disposition,
            key,
            after,
            ..
        }) => {
            let stop = key.interface == rpc::ID
                && key.major == 1
                && [DEADLINE_PASSED, CANCELED].contains(&key.code);
            (*outcome, *disposition, stop, *after)
        }
        End::Answer(_) => return None,
    };
    let why = match outcome {
        Outcome::Refused => "auto-retry-later",
        Outcome::Unreachable => "auto-retry-unreachable",
        _ => return None,
    };
    let when = s.ended.checked_add(after.unwrap_or(0))?;
    (disposition == Disposition::LATER && !stop).then_some((when, why))
}

/// What one call was asked for.
struct Asked {
    stub: Stub,
    /// The session it is for.
    on: Cap,
    /// Its arguments, and which of its capabilities the dup made.
    body: Vec<u8>,
    /// Whether they go in memory, or why they can't be sent.
    long: Result<bool, &'static str>,
    dup: Option<Cap>,
    moved: Cap,
    /// The earlier of the caller's deadline and that of what it serves.
    deadline: Option<u64>,
    /// What an earlier try by hand left, and the first message of the call.
    prior: Option<Sent>,
    sent: Option<Send>,
    waits: bool,
    /// The count when the call was over.
    over: u64,
}

/// Checks the first message of a call that nobody sent before.
fn check_first(a: &Asked, first: &Send) {
    assert_eq!(first.on, a.on, "on another session");
    let deadline = a.deadline.unwrap_or(0);
    assert_eq!(first.deadline, deadline, "with another deadline");
    let long = a.long.expect("it can't be sent");
    let (want, long) = match a.stub {
        _ if long => {
            let head = RequestHead {
                info: Info::NONE,
                method: number(a.stub),
                deadline,
                id: RequestId(first.id),
                extensions: Extensions::NONE,
            };
            let at = SpillRef {
                offset: 0,
                length: a.body.len() as u64,
            };
            let mut buf = vec![0; 64];
            let mut w = Writer::new(&mut buf);
            head.encode(&mut w, Some(&at))
                .expect("a head and its spill");
            let n = w.len();
            buf.truncate(n);
            (buf, Some(&a.body))
        }
        s => {
            let id = RequestId(first.id);
            (request(number(s), id, deadline, &a.body), None)
        }
    };
    assert_eq!(first.octets, want, "it asks for something else");
    assert_eq!(
        first.long.as_ref(),
        long,
        "it puts something else in memory"
    );
    match a.stub {
        _ if long.is_some() => {
            let rights: Vec<_> = first.caps.iter().map(|c| c.1).collect();
            assert_eq!(rights, [Rights::READ], "the body's object");
        }
        Stub::Take => {
            let [d, memory, session] = first.caps[..] else {
                panic!("the arguments: {:?}", first.caps);
            };
            assert_eq!(Some(d.0), a.dup, "it gives away another session");
            assert_eq!(memory.1, Rights::READ, "more than it asks for");
            assert_eq!(session.0, a.moved);
        }
        _ => assert!(first.caps.is_empty(), "it gives something away"),
    }
}

/// Checks the end of a call of which nothing left the client this time.
/// `dup` is the message that was to dup its first argument, if one was sent.
fn check_unsent(a: &Asked, dup: Option<&Send>, seen: &Seen, kinds: &mut Kinds) {
    kinds.push("never-sent");
    assert!(!seen.ok, "an answer to nothing");
    let refused = dup.and_then(|d| end_of(Stub::Dup, d).err());
    if a.prior.is_none()
        && let Err(why) = a.long
        && a.deadline.is_none_or(|u| a.over < u)
    {
        kinds.push(match (a.stub, why) {
            (Stub::Note, _) => "one-way-long",
            (_, "too_large") => "long-refused",
            _ => "long-no-memory",
        });
        assert_eq!((seen.outcome, seen.name), (Outcome::Refused, Some(why)));
        // It left nothing to try again.
        assert_eq!(seen.sent, None);
        return;
    }
    let (outcome, name) = match (a.prior, refused) {
        (None, Some((outcome, name))) => {
            // The dup may have run, and the call hasn't.
            let outcome = match outcome {
                Outcome::Refused => Outcome::Refused,
                _ => Outcome::Unreachable,
            };
            (outcome, name)
        }
        (prior, _) => {
            let until = match prior {
                Some(p) => p.deadline.or(Some(p.first_sent + T.kernel_window)),
                None => a.deadline,
            };
            assert!(
                until.is_some_and(|u| a.over >= u),
                "it wasn't sent, and has time: {seen:?}"
            );
            kinds.push("past-deadline");
            let ran = prior.is_some_and(|p| p.may_have_run);
            let outcome = if ran {
                Outcome::Indeterminate
            } else {
                Outcome::Unreachable
            };
            (outcome, Some("deadline_passed"))
        }
    };
    assert_eq!((seen.outcome, seen.name), (outcome, name));
    let id = |s: Option<Sent>| s.map(|s| s.request_id);
    assert_eq!(id(seen.sent), id(a.prior));
}

/// What a message's end gives its caller, or the outcome and the name of the
/// error, if no other send of the call matters.
fn end_of(stub: Stub, s: &Send) -> Result<Value, (Outcome, Option<&'static str>)> {
    match &s.end {
        End::Received => Ok(Value::Nothing),
        End::Answer(Class::Good { body, ends }) => {
            expect(stub, body, *ends, &s.came).map_err(|e| (Outcome::Indeterminate, Some(e)))
        }
        End::Answer(Class::Unusable(_)) => Err((Outcome::Indeterminate, Some("malformed"))),
        End::Answer(Class::Error {
            outcome, key, name, ..
        }) => Err((*outcome, error_name(stub, key, *name))),
        End::Stopped(g) => {
            let name = match g {
                Stopped::TimedOutBefore | Stopped::TimedOutAfter => "deadline_passed",
                Stopped::CanceledBefore | Stopped::CanceledAfter => "canceled",
                Stopped::ServerExited => "indeterminate",
                Stopped::Other(e) => e.error.name().expect("the kernel's own"),
            };
            Err((stopped(g).0, Some(name)))
        }
    }
}

/// Whether what a message asked for may have happened.
fn may_have_run(s: &Send) -> bool {
    match &s.end {
        End::Answer(Class::Error { outcome, .. }) => {
            !matches!(outcome, Outcome::Refused | Outcome::Unreachable)
        }
        End::Answer(_) | End::Received => true,
        End::Stopped(g) => stopped(g).0 == Outcome::Indeterminate,
    }
}

/// What every send of a call has in common.
fn same(s: &Send) -> impl PartialEq + std::fmt::Debug + '_ {
    (s.on, &s.octets, &s.caps, &s.long)
}

/// Checks a call's sends against what was asked for and each other, and its
/// end against them.
fn check(a: &Asked, sends: &[Send], dup: Option<&Send>, seen: &Seen, kinds: &mut Kinds) {
    let (prior, waits) = (a.prior, a.waits);
    let Some(first) = sends.first() else {
        return check_unsent(a, dup, seen, kinds);
    };
    if prior.is_none() {
        check_first(a, first);
    }
    if let Some(p) = prior {
        kinds.push("retried-by-hand");
        assert_eq!(p.request_id, first.id, "a retry with another ID");
        assert_eq!(p.deadline.unwrap_or(0), first.deadline);
        // Nothing of an earlier call may have left the client.
        if let Some(s) = &a.sent {
            assert_eq!(same(first), same(s), "a retry with something else");
        }
    }
    if first.long.is_some() {
        kinds.push("long-request");
        if prior.is_some() || sends.len() > 1 {
            kinds.push("long-again");
        }
    }
    let first_sent = prior.map_or(first.at, |p| p.first_sent);
    let mut ran = prior.is_some_and(|p| p.may_have_run);
    for (i, s) in sends.iter().enumerate() {
        assert_eq!(same(s), same(first), "it changed");
        let again = i > 0 || prior.is_some();
        let limit = match s.deadline {
            0 if again => {
                kinds.push("kernel-window");
                Some(first_sent + T.kernel_window)
            }
            0 => None,
            d => Some(d),
        };
        assert_eq!(s.limit, limit, "the kernel's deadline");
        let resend = match s.deadline {
            0 => first_sent + T.kernel_window,
            d => d,
        };
        let may = may_resend(s).filter(|(when, _)| s.ended < resend && *when < resend);
        match (sends.get(i + 1), may) {
            (Some(next), Some((when, why))) => {
                assert!(i < usize::from(MAX_AUTO_RETRIES), "sent {} times", i + 2);
                assert_eq!(next.at, when, "it came again too soon or late");
                kinds.push(why);
                if when > s.ended {
                    kinds.push("retry-after");
                }
            }
            (Some(_), None) => panic!("sent again after {:?}", s.end),
            (None, Some((when, _))) => {
                let last = i == usize::from(MAX_AUTO_RETRIES);
                assert!(last || (when > s.ended && !waits), "it gave up early");
                if last {
                    kinds.push("retries-exhausted");
                }
            }
            (None, None) => {}
        }
        if i + 1 < sends.len() {
            ran |= s.end == End::Stopped(Stopped::ServerExited);
        }
    }
    let last = sends.last().expect("one at least");
    let nothing = |o: Outcome| match o {
        Outcome::Refused | Outcome::Unreachable if ran => Outcome::Indeterminate,
        o => o,
    };
    let retry = |yes: bool| {
        if seen.stub {
            assert_eq!(seen.sent.map(|s| s.request_id), yes.then_some(last.id));
            if let Some(s) = seen.sent {
                let may = ran || seen.outcome == Outcome::Indeterminate;
                assert_eq!(s.may_have_run, may, "what a retry must know");
                assert_eq!(
                    (s.first_sent, s.deadline.unwrap_or(0)),
                    (first_sent, last.deadline)
                );
            }
        }
    };
    match end_of(a.stub, last) {
        Ok(v) => {
            assert!(seen.ok, "a right answer to {:?}: {seen:?}", a.stub);
            assert_eq!(seen.value, v, "it gave something else");
        }
        Err((outcome, name)) => {
            assert!(!seen.ok, "{:?}, and an answer: {seen:?}", last.end);
            let outcome = if seen.stub { nothing(outcome) } else { outcome };
            assert_eq!((seen.outcome, seen.name), (outcome, name));
        }
    }
    match &last.end {
        End::Received => {}
        End::Answer(Class::Good { .. }) => {
            kinds.push(match seen.name {
                _ if seen.ok => "ok",
                Some("capability_rights") => "caps-wrong",
                _ => "reply-undecodable",
            });
            retry(false);
        }
        End::Answer(Class::Unusable(why)) => {
            kinds.push(why);
            retry(false);
        }
        End::Answer(Class::Error { outcome, .. }) => {
            let safe = matches!(outcome, Outcome::Refused | Outcome::Unreachable);
            kinds.push(match (seen.name, outcome) {
                (Some("own"), _) => "app-error",
                (_, Outcome::Refused | Outcome::Unreachable) => "rpc-refused",
                _ => "rpc-failed",
            });
            retry(safe);
        }
        End::Stopped(g) => {
            kinds.push(match stopped(g).0 {
                Outcome::Indeterminate => "indeterminate-after",
                _ => "unreachable-before",
            });
            retry(true);
        }
    }
}

/// Checks the deadlines of the closes. Those between two other messages, or
/// from the start of an operation on, are one operation's, and have a second
/// in all: each has an equal part of what is left with those after it.
fn check_closes(sends: &[Send], starts: &[(usize, u64)], kinds: &mut Kinds) {
    let is_close = |s: &Send| {
        [Stub::SessionClose, Stub::StreamClose]
            .iter()
            .any(|c| number(*c) == s.method)
    };
    let mut from = 0;
    while let Some(first) = sends.get(from) {
        if !is_close(first) {
            from += 1;
            continue;
        }
        let next = starts.iter().map(|s| s.0).find(|s| *s > from);
        let end = next.unwrap_or(sends.len()).min(sends.len());
        let all: Vec<_> = sends[from..end]
            .iter()
            .take_while(|s| is_close(s))
            .collect();
        // A stub makes a second operation after the dup of an argument.
        let began = starts.iter().rfind(|s| s.0 <= from).map(|s| s.1);
        let before = from.checked_sub(1).map(|i| sends[i].ended);
        let by = began.max(before).expect("an operation began") + T.close;
        for (i, s) in all.iter().enumerate() {
            let share = by.saturating_sub(s.at) / (all.len() - i) as u64;
            assert_eq!(s.deadline, s.at + share, "a close's share of the time");
            assert_eq!(s.limit, Some(s.deadline), "a close's own deadline");
        }
        if all.len() > 1 {
            kinds.push("close-shared");
        }
        from += all.len();
    }
}

type Kinds = Vec<&'static str>;

/// A wrong runtime, for the tests of this target's checks: it may change
/// what was sent, and what the caller saw, before they are checked. At the
/// end it may change all that was sent, with nothing seen.
pub type Wrong<'w> = &'w dyn Fn(&mut Vec<Send>, Option<&mut Seen>);

fn bind_request() -> BindRequest<'static> {
    BindRequest {
        object: None,
        interface: COUNTER.id,
        major: 1,
        minimum_minor: 1,
        groups: None,
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    }
}

/// The arguments that each stub is called with.
fn body(s: Stub, r: Request) -> Vec<u8> {
    match s {
        Stub::Bind => {
            let mut buf = vec![0; 900];
            let mut w = Writer::new(&mut buf);
            let req = bind_request();
            req.encode(&mut w, &EncodeCx::ANY).expect("it fits");
            let n = w.len();
            buf.truncate(n);
            buf
        }
        Stub::Take => vec![0, 0, 0, 0, 3, 3, 0, 1, 2],
        Stub::Store => fixtures::body(method::STORE, &ask(0, r.filling)),
        Stub::Note => {
            let more = fixtures::filling(r.filling);
            [0, 0, 0, 0, 3, 0].into_iter().chain(more).collect()
        }
        Stub::Run | Stub::Give | Stub::Big => vec![0, 0, 0, 0, 3, 0],
        Stub::Dup | Stub::Close | Stub::SessionClose => vec![],
        // Stream 3, after position 9, at most 5 entries.
        Stub::StreamNext => [&[0, 0, 0, 3][..], &[0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 5]].concat(),
        Stub::StreamReady | Stub::StreamClose => vec![0, 0, 0, 3],
        Stub::Exported => PEER.to_vec(),
    }
}

fn entry(e: StreamEntry<'_>) -> (u8, u64, Vec<u8>) {
    match e {
        StreamEntry::Item { position, item } => (1, position, item.to_vec()),
        StreamEntry::Progress { position } => (2, position, vec![]),
        StreamEntry::Lost { position, count } => (3, position, count.to_be_bytes().to_vec()),
    }
}

/// The results of a script.
fn script(mut s: &[u8]) -> VecDeque<Scripted> {
    let mut out = VecDeque::new();
    while let Some((&[kind, caps, a, b], rest)) = s.split_first_chunk::<4>()
        && out.len() < RESULTS
    {
        let n = usize::from(u16::from_be_bytes([a, b])).min(rest.len());
        let (octets, rest) = rest.split_at(n);
        s = rest;
        out.push_back(Scripted {
            kind,
            caps,
            octets: octets.to_vec(),
        });
    }
    out
}

fn run_client(data: &[u8], wrong: Wrong<'_>) -> Kinds {
    let Some((&[which, options], rest)) = data.split_first_chunk::<2>() else {
        return vec![];
    };
    let stub = STUBS[usize::from(which) % STUBS.len()];
    let request = Request::of(stub, which);
    let mut kinds = Kinds::new();
    let port = Ledger::new();
    port.set_now(1_000);
    let log = Rc::new(RefCell::new(Log::default()));
    let now = port.now();
    let served = options & 0x10 != 0;
    let wire = Wire {
        port: port.clone(),
        script: script(rest),
        log: log.clone(),
        ids: 0,
        serving: served.then_some(now + 30_000),
        waits: options & 0x20 == 0,
        no_memory: request.no_memory,
        answer: Vec::new(),
        slots: [None; 3],
        body: None,
    };
    let own = port.foreign(false);
    let memory = port.object(MEMORY, Rights::READ.union(Rights::WRITE), false);
    let shared = port.foreign(false);
    let moved = port.foreign(false);
    let own_deadline = match options & 3 {
        0 => None,
        1 => Some(now + 3_000),
        2 => Some(now + 100_000),
        _ => Some(now),
    };
    let deadline = own_deadline.map_or(Deadline::Inherit, Deadline::At);
    let serves = served.then_some(now + 30_000);
    let asked = [own_deadline, serves].into_iter().flatten().min();
    // The sessions that somebody must close, and those that nobody may.
    let (mut lost, mut kept) = (Vec::new(), vec![moved]);
    let mut dupd = None;
    let mut ran = false;
    let (mut ch, mut given) = (Chan::new(wire, own, 1, T), Vec::new());
    let mut opts = CallOptions::new(deadline);
    let (mut prior, mut sent) = (None, None);
    let args = [
        CapArg::Share(&shared),
        CapArg::Share(&memory),
        CapArg::Move(moved),
    ];
    let mut calls = 0;
    let starts = || {
        let mut log = log.borrow_mut();
        let at = (log.sends.len(), port.now());
        log.starts.push(at);
    };
    for _ in 0..=options >> 2 & 3 {
        calls += 1;
        let before = log.borrow().sends.len();
        starts();
        let counter = |ch: &mut Chan, given: &mut Vec<Cap>, m: u16, args: &[CapArg<'_, Cap>]| {
            match call_filled(
                ch,
                m,
                &opts,
                ask(
                    0,
                    if m == method::STORE {
                        request.filling
                    } else {
                        3
                    },
                ),
                request.filling,
                args,
            ) {
                Ok(g) if m == method::NOTE => {
                    assert!(g.caps.is_empty());
                    Seen::ok(Value::Nothing, true)
                }
                Ok(g) => {
                    given.extend(&g.caps);
                    Seen::ok(Value::Told(g.told.run, g.caps, g.told.filling), true)
                }
                Err(e) => {
                    let name = Some(e.name).filter(|n| *n != "foreign");
                    Seen::no(e.outcome, name, e.sent, true)
                }
            }
        };
        let mut seen = match stub {
            Stub::Run => counter(&mut ch, &mut given, method::RUN, &[]),
            Stub::Give => counter(&mut ch, &mut given, method::GIVE, &[]),
            Stub::Note => counter(&mut ch, &mut given, method::NOTE, &[]),
            Stub::Big => counter(&mut ch, &mut given, method::BIG, &[]),
            Stub::Take => counter(&mut ch, &mut given, method::TAKE, &args),
            Stub::Store => counter(&mut ch, &mut given, method::STORE, &[]),
            Stub::Bind => {
                let mut c = bind::Client { channel: ch };
                let seen = match c.bind(&opts, bind_request()) {
                    Ok(mut got) => {
                        let (r, minor) = (got.reply.session, got.reply.minor);
                        let c = match got.caps.take_bound(r, &COUNTER, 1, minor) {
                            Ok((c, spoken)) => {
                                assert!(minor >= 1 && spoken == 1, "minor {minor}: {spoken}");
                                let rights = port.rights(c).expect("just given");
                                assert!(rights.contains(Rights::GRANT), "it can't be used");
                                c
                            }
                            Err(short) => {
                                kinds.push("short-session");
                                let c = short.cap.expect("it came");
                                let rights = port.rights(c).expect("just given");
                                assert_eq!(short.below_minimum, (minor < 1).then_some(minor));
                                assert!(minor < 1 || !rights.contains(Rights::GRANT));
                                c
                            }
                        };
                        given.push(c);
                        Seen::ok(Value::Bound(c, minor), true)
                    }
                    Err(e) => {
                        let name = e.rpc().and_then(|e| e.name());
                        Seen::no(e.outcome, name, e.sent, true)
                    }
                };
                ch = c.channel;
                seen
            }
            Stub::Dup => {
                let c = ch.dup(&shared, deadline);
                given.extend(c.as_ref().ok());
                Seen::local(c.map(Value::Cap))
            }
            Stub::StreamReady => {
                let c = ch.stream_ready(3, deadline);
                given.extend(c.as_ref().ok());
                Seen::local(c.map(Value::Cap))
            }
            Stub::StreamNext => {
                let r = ch.stream_next(3, 9, 5, deadline).map(|p| match p {
                    Pull::Batch(b) => {
                        kinds.push("stream-batch");
                        let all: Vec<_> = b.iter().map(entry).collect();
                        assert_eq!(all.len(), b.len() as usize);
                        Value::Batch(all)
                    }
                    Pull::End(e) => {
                        kinds.push("stream-end");
                        let error = e.error.map_or(vec![], |e| e.octets.to_vec());
                        Value::End(e.reason.0, error)
                    }
                });
                Seen::local(r)
            }
            Stub::Exported => {
                let r = ch.session_exported(PEER, deadline);
                Seen::local(r.map(|()| Value::Nothing))
            }
            // The closes say nothing to their caller.
            Stub::Close => {
                ch.close(shared);
                break;
            }
            Stub::SessionClose => {
                ch.session_close();
                starts();
                ch.session_close();
                break;
            }
            Stub::StreamClose => {
                ch.stream_close(3);
                break;
            }
        };
        let of = |method: u16| -> Vec<Send> {
            let log = log.borrow();
            let all = log.sends[before..].iter();
            all.filter(|s| s.method == method).cloned().collect()
        };
        let mut sends = of(number(stub));
        let dup = (stub == Stub::Take)
            .then(|| of(number(Stub::Dup)))
            .and_then(|mut all| {
                assert!(all.len() <= 1 && (all.is_empty() || prior.is_none()));
                all.pop()
            });
        wrong(&mut sends, Some(&mut seen));
        let mut a = Asked {
            stub,
            on: if stub == Stub::Dup { shared } else { own },
            long: request.long(stub, &body(stub, request)),
            body: body(stub, request),
            dup: None,
            moved,
            deadline: asked,
            prior,
            sent: sent.take(),
            waits: options & 0x20 == 0,
            over: port.now(),
        };
        if let Some(d) = &dup {
            let first = Asked {
                stub: Stub::Dup,
                on: shared,
                body: vec![],
                long: Ok(false),
                sent: None,
                ..a
            };
            check_first(&first, d);
            if let Ok(Value::Cap(c)) = end_of(Stub::Dup, d) {
                dupd = Some(c);
            }
        }
        a.dup = dupd;
        check(&a, &sends, dup.as_ref(), &seen, &mut kinds);
        sent = a.sent.or_else(|| sends.first().cloned());
        ran |= sends.iter().any(may_have_run);
        for s in &sends {
            // A stub's reply that it couldn't use.
            let whole = matches!(s.end, End::Answer(Class::Good { .. }));
            if seen.stub && whole && !seen.ok {
                let sessions = s.came.iter().filter(|c| c.1 == Sort::Session);
                lost.extend(sessions.map(|c| c.0));
            }
        }
        let Some(s) = seen.sent else {
            break;
        };
        prior = Some(s);
        opts = CallOptions::again(s);
        if options & 0x40 != 0 {
            port.pass(56_000);
        }
    }
    if calls > 1 && options & 0x80 != 0 {
        // Another operation, whose own close comes after what it finds.
        starts();
        ch.stream_close(4);
    }
    // What failed to close is tried again before the next call.
    starts();
    let ready = ch.stream_ready(7, Deadline::Inherit);
    let mark = log.borrow().sends.len();
    given.extend(ready.ok());
    // The last operation. What fails in it isn't tried again.
    starts();
    drop(ch);
    if let Some(d) = dupd {
        // Nobody else has it, unless the call may have run.
        if ran { &mut kept } else { &mut lost }.push(d);
    }
    kept.extend(&given);
    match stub {
        Stub::Close => lost.push(shared),
        Stub::SessionClose => lost.push(own),
        _ => kept.extend([shared, own]),
    }
    for c in given {
        kinds.push("caps-taken");
        port.client_delete(c);
    }
    // It is its owner's still, unless the call may have run.
    assert_eq!(port.rights(moved).is_none(), ran && stub == Stub::Take);
    for c in [own, memory, shared, moved] {
        port.client_delete_any(c);
    }
    assert_eq!(port.client_slots(), 0, "a capability is left");

    let mut log = log.borrow_mut();
    wrong(&mut log.sends, None);
    let closed: Vec<Cap> = (log.sends.iter())
        .filter(|s| s.method == ProtocolMethod::SessionClose.number())
        .map(|s| s.on)
        .collect();
    for c in &lost {
        assert!(closed.contains(c), "{c:?} is nobody's, and wasn't closed");
    }
    for c in &closed {
        assert!(!kept.contains(c), "{c:?} is somebody's, and was closed");
    }
    check_closes(&log.sends, &log.starts, &mut kinds);
    let closes = [Stub::SessionClose, Stub::StreamClose];
    for (i, s) in log.sends.iter().enumerate() {
        if let Some(stub) = closes.into_iter().find(|c| number(*c) == s.method) {
            // By what it closes: a badge, or a stream of the session's.
            let same = |x: &&Send| {
                x.method == s.method && (x.on, &x.octets[32..]) == (s.on, &s.octets[32..])
            };
            let first = log.sends.iter().position(|x| same(&x)) == Some(i);
            let tries = log.sends.iter().filter(same).count();
            if tries == 2 {
                kinds.push("close-retried");
            }
            // One of a session that has ended is done. The channel doesn't
            // remember its own session's, which its owner closes twice here,
            // nor one that was first tried when the channel was dropped.
            let done = match end_of(stub, s) {
                Ok(_) => true,
                Err((_, name)) => name == Some("session_ended"),
            };
            let again = s.on == own && stub == Stub::SessionClose || (!done && i < mark);
            if first {
                assert_eq!(tries, 1 + usize::from(again), "{:?} closes", s.end);
            }
        }
        if s.spilled && matches!(s.end, End::Answer(Class::Good { .. })) {
            kinds.push("spilled");
        }
    }
    let after = [Stopped::TimedOutAfter, Stopped::CanceledAfter];
    let stopped: Vec<_> = log
        .sends
        .iter()
        .filter(|s| after.iter().any(|a| s.end == End::Stopped(a.clone())))
        .collect();
    assert_eq!(log.cancels.len(), stopped.len(), "a cancel for each");
    for (c, s) in log.cancels.iter().zip(stopped) {
        kinds.push("canceled");
        let mut want = [0; Cancel::LEN];
        let cancel = Cancel {
            info: Info::NONE,
            method: s.method,
            id: RequestId(s.id),
        };
        cancel.encode(&mut Writer::new(&mut want)).expect("24");
        assert_eq!(c[..], want, "a cancel of another call");
    }
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// `call-client`: a script against a client's runtime (module docs).
pub fn client(data: &[u8]) {
    run_client(data, &|_, _| {});
}

/// [`client`], against a wrong runtime (`tests/oracles.rs`).
pub fn client_with(data: &[u8], wrong: Wrong<'_>) {
    run_client(data, wrong);
}

/// The kinds an input reaches in `call-client`.
pub fn client_kinds(data: &[u8]) -> Vec<&'static str> {
    run_client(data, &|_, _| {})
}

/// A result: its kind, its capabilities and its octets.
type Item<'a> = (u8, u8, &'a [u8]);

fn after<'a>(lead: &[Item<'a>], rest: &[Item<'a>]) -> Vec<Item<'a>> {
    [lead, rest].concat()
}

/// A script: a stub's place, its options, and the results.
fn input(stub: Stub, options: u8, all: &[Item<'_>]) -> Vec<u8> {
    let at = STUBS.iter().position(|s| *s == stub).expect("listed");
    let mut out = vec![at as u8, options];
    for (kind, caps, octets) in all {
        out.extend([*kind, *caps]);
        out.extend((octets.len() as u16).to_be_bytes());
        out.extend_from_slice(octets);
    }
    out
}

/// The same, with one of the [`FILLINGS`], and no memory for a long one if the
/// place is 8 more.
fn filled(stub: Stub, filling: u8, options: u8, all: &[Item<'_>]) -> Vec<u8> {
    let mut out = input(stub, options, all);
    out[0] += filling * STUBS.len() as u8;
    out
}

/// `call-client`'s generated seeds: for each stub, its right answer and
/// each result; each reason to send again, up to the last time; retries by
/// hand, past the window and after another call; closes that fail; every
/// message of `grammars/call-header.vectors` as an answer; and the longest.
pub fn client_seeds() -> Vec<(String, Vec<u8>)> {
    use results::*;
    // `Told`: the run, the capabilities and the filling.
    let told = |caps: u8| {
        let mut b = vec![0, 0, 0, 1, caps];
        b.extend(0..caps);
        b.extend([0; 4]);
        b
    };
    let one = [0u8, 0, 0, 0, 0];
    let bound = [0u8, 0, 1, 0, 0, 0, 0];
    let batch = [0u8, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 10];
    // Memory, a session and an eventcount, in the places of `give`'s.
    let gives = 3 | 1 << 4 | 2 << 6;
    let right = |s: Stub| -> (u8, u8, Vec<u8>) {
        match s {
            Stub::Bind => (REPLY, 1 | 1 << 2, bound.to_vec()),
            Stub::Give => (REPLY, gives, told(3)),
            Stub::Run | Stub::Take | Stub::Note | Stub::Big | Stub::Store => (REPLY, 0, told(0)),
            Stub::Dup => (REPLY, 1 | 1 << 2, one.to_vec()),
            Stub::StreamReady => (REPLY, 1 | 2 << 2, one.to_vec()),
            Stub::StreamNext => (ITEM, 0, batch.to_vec()),
            Stub::Close | Stub::SessionClose | Stub::StreamClose | Stub::Exported => {
                (REPLY, 0, Vec::new())
            }
        }
    };
    let dup = (REPLY, 1u8 | 1 << 2, &one[..]);
    let mut out = Vec::new();
    let mut add = |name: String, octets| out.push((name, octets));
    for s in STUBS {
        let stem = format!("{s:?}").to_lowercase();
        let (kind, caps, body) = right(s);
        let ok = (kind, caps, &body[..]);
        // `take` dups its first argument before it calls.
        let lead: Vec<_> = (s == Stub::Take).then_some(dup).into_iter().collect();
        add(format!("{stem}-right"), input(s, 0, &after(&lead, &[ok])));
        for kind in 0..=FAILED {
            // Then the right answer, if it comes again.
            let r = (kind, caps, &body[..]);
            add(
                format!("{stem}-{kind}"),
                input(s, 4, &after(&lead, &[r, ok])),
            );
        }
        let later: &[u8] = &[0, 1, 18];
        for (name, r) in [
            ("later", (SAYS, 0, later)),
            ("exited", (EXITED, 0, &[][..])),
            ("unreachable", (FAILED, 0, &[1][..])),
            ("no-disposition", (SAYS, 0, &[0, 0, 18][..])),
            ("stopped", (SAYS, 0, &[0, 1, 15][..])),
            ("failed", (SAYS, 0, &[2, 1, 27][..])),
            ("own", (SAYS, 0, &[0, 0, 0x81][..])),
            ("after", (SAYS, 0, &[0, 1, 18, 1, 0][..])),
        ] {
            for n in [1, 3, 5] {
                let many = [vec![r; n], vec![ok]].concat();
                add(
                    format!("{stem}-{name}-{n}"),
                    input(s, 0, &after(&lead, &many)),
                );
            }
        }
        for options in [1, 2, 3, 0x10, 0x20, 0x4C, 0x8C] {
            let r = [
                (TIMED_OUT_AFTER, 0, &[][..]),
                (SAYS, 0, &[0, 1, 18, 0, 9][..]),
                (EXITED, 0, &[][..]),
                (CANCELED_AFTER, 0, &[][..]),
                ok,
            ];
            add(
                format!("{stem}-options-{options}"),
                input(s, options, &after(&lead, &r)),
            );
        }
    }
    // Every length, with and without memory for it, and then once more by hand.
    let retried = [(TIMED_OUT_AFTER, 0, &[][..]), (REPLY, 0, &told(0))];
    for s in [Stub::Store, Stub::Note] {
        let stem = format!("{s:?}").to_lowercase();
        for n in 0..16 {
            add(format!("{stem}-length-{n}"), filled(s, n, 4, &retried));
        }
        // One that is too long has no time left either.
        add(format!("{stem}-length-late"), filled(s, 5, 3, &retried));
    }
    let long = [&[0, 0, 0, 1, 0, 0, 0, 0x10, 0][..], &vec![0x5A; 4096]].concat();
    add(
        "spilled".into(),
        input(Stub::Big, 0, &[(SPILLED, 0, &long)]),
    );
    add("spilled-raw".into(), {
        let mut m = frame(Answer::Reply { stream: false }, method::BIG, &[0; 16]);
        m[3] = 1;
        m[23] = 9;
        input(Stub::Big, 0, &[(RAW, 1, &m), (RAW, 1 | 3 << 2, &m)])
    });
    add("end".into(), input(Stub::StreamNext, 0, &[(END, 0, &[0])]));
    // The right answer without its capabilities, and with others.
    for caps in [0, 1, 1 | 2 << 2, 3, 3 | 1 << 2] {
        let r = [(REPLY, caps, &told(3)[..])];
        add(format!("give-caps-{caps}"), input(Stub::Give, 0, &r));
        let r = [(REPLY, caps, &bound[..])];
        add(format!("bind-caps-{caps}"), input(Stub::Bind, 0, &r));
    }
    // The session of a reply that nobody can use, and a stream's close after
    // it: two that share a second, and hang. Then both are tried again, and
    // only the first hangs.
    let hangs = (TIMED_OUT_AFTER, 0, &[][..]);
    let r = [
        (CANCELED_AFTER, 0, &[][..]),
        (REPLY, gives, &[][..]),
        hangs,
        hangs,
        hangs,
        (REPLY, 0, &[][..]),
    ];
    add("closes-share".into(), input(Stub::Give, 0x84, &r));
    let less = [(REPLY | 0x80, 1 | 1 << 2, &bound[..])];
    add("bind-less".into(), input(Stub::Bind, 0, &less));
    // A minor below the one asked for, and a later one.
    for minor in [0, 9] {
        let r = [(REPLY, 1 | 1 << 2, &[0, 0, minor, 0, 0, 0, 0][..])];
        add(format!("bind-minor-{minor}"), input(Stub::Bind, 0, &r));
    }
    for (name, rule, caps, octets) in crate::call_targets::vectors() {
        if rule == "ipc-message" {
            // As the answer to the method it names, where a stub has one.
            let m = octets.get(4..6).map(|m| u16::from_be_bytes([m[0], m[1]]));
            let stub = STUBS.into_iter().find(|s| Some(number(*s)) == m);
            let r = [(RAW, caps & 3, &octets[..])];
            add(name, input(stub.unwrap_or(Stub::Run), 0, &r));
        }
    }
    let mut max = input(Stub::Run, 0, &vec![(SAYS, 0, &[0u8, 1, 18][..]); 20]);
    max.resize(CLIENT_MAX, 0);
    add("max-len".into(), max);
    out
}

/// A request's head, for the dictionary's use: a client's own message as an
/// answer.
pub fn own_request() -> Vec<u8> {
    let head = RequestHead {
        info: Info::NONE,
        method: method::RUN,
        deadline: 0,
        id: RequestId([0x77; 16]),
        extensions: Extensions::NONE,
    };
    let mut buf = [0; 32];
    head.encode(&mut Writer::new(&mut buf), None)
        .expect("32 octets");
    buf.to_vec()
}
