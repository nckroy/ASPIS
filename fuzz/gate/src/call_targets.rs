// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The call protocol's framing targets (ADR 0064; ADR 0066, rules 7 and 8;
//! ADR 0068, rules 4 and 5; C18). Every server and client decodes these
//! octets, and its peer chose them.
//!
//! - **`call-header`** reads a whole message on kernel IPC, the grammar's
//!   `ipc-message`: [`Message::decode`], with its extensions and its spill
//!   descriptor, and the capability counts the message may come with.
//! - **`call-protocol`** reads the body of a protocol method's request or
//!   reply, [`ProtocolRequest::decode`] and [`ProtocolReply::decode`].
//!   Octet 0 picks the body ([`BODIES`]) and octet 1 the capability count.
//! - **`call-stream`** reads the bodies of stream messages: octet 0 picks
//!   [`StreamOpen::decode`], [`StreamBatch::decode`] or
//!   [`StreamEnd::decode`], whose error is an envelope.
//!
//! Each decoder agrees with its rule in `grammars/call-header.abnf`, and
//! gives a refusal the grammar doesn't share only for its own reason
//! ([`oracle`]); an accepted input writes back as it was; and every
//! refusal is one of the kinds the target's list names. The error
//! envelope has a target of its own with C18's later part, as have the
//! frames between network servers ([`crate::rpc_targets`], C29).

use aspis_call::{
    Error, MAX_CAPS, MAX_HEADER_WORDS, MAX_INLINE, VERSION,
    extension::{Extension, TRACE_CONTEXT, TraceContext},
    header::{
        Answer, Body, CANCEL_WORDS, Message, REQUEST_WORDS, RequestId, ResponseHead, kind, peek,
    },
    protocol::{self, ProtocolMethod, ProtocolReply, ProtocolRequest},
    spill::SpillRef,
    stream::{BatchWriter, EndReason, StreamBatch, StreamEnd, StreamEntry, StreamOpen},
};
use idl_rt::{
    envelope::{Fields, MAX_ENVELOPE},
    wire::{EncodeError, Writer},
};

use crate::{oracle, repo::GRAMMARS, seeds};

/// `call-header`'s longest input: one IPC message, and 1 KiB past it.
pub const HEADER_MAX: usize = MAX_INLINE + 1024;
/// The longest body beside word 0 on kernel IPC.
const BODY_MAX: usize = MAX_INLINE - ResponseHead::OCTETS;
/// `call-protocol`'s longest input: the two selectors, a body, and 1 KiB.
pub const PROTOCOL_MAX: usize = 2 + BODY_MAX + 1024;
/// `call-stream`'s longest input: the selector, a body, and 1 KiB.
pub const STREAM_MAX: usize = 1 + BODY_MAX + 1024;

/// What `f` writes into a buffer of `room` octets.
fn written(
    room: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Result<Vec<u8>, EncodeError> {
    let mut buf = vec![0xA5; room];
    let mut w = Writer::new(&mut buf);
    f(&mut w)?;
    let n = w.len();
    buf.truncate(n);
    Ok(buf)
}

/// An encoder gives exactly `want`, and refuses a buffer one octet short.
fn writes_back(want: &[u8], f: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) {
    assert_eq!(written(want.len(), &f).as_deref(), Ok(want));
    if let Some(short) = want.len().checked_sub(1) {
        assert_eq!(written(short, &f), Err(EncodeError::Overflow));
    }
}

/// A refusal's kind, which must be one the target documents.
fn refusal(e: Error, documented: &[Error]) -> &'static str {
    assert!(documented.contains(&e), "{e:?} isn't documented here");
    e.name()
}

/// The vectors of `grammars/call-header.vectors`: name, rule, capability
/// count and octets.
pub fn vectors() -> Vec<(String, String, u8, Vec<u8>)> {
    let g = GRAMMARS
        .iter()
        .find(|g| g.name == "call-header")
        .expect("call-header.abnf is embedded");
    seeds::vector_lines(g)
        .into_iter()
        .map(|v| (seeds::name(g, v.line), v.rule, v.caps, v.octets))
        .collect()
}

// ---- call-header -------------------------------------------------------

/// The refusals `call-header` reaches.
pub const HEADER_ERRORS: [Error; 14] = [
    Error::Truncated,
    Error::Trailing,
    Error::Version,
    Error::Type,
    Error::Flags,
    Error::Method,
    Error::HeaderWords,
    Error::Reserved,
    Error::Extension,
    Error::TraceContext,
    Error::CriticalExtension,
    Error::SpillDescriptor,
    Error::TooLarge,
    Error::Capabilities,
];

/// The accepted kinds of `call-header`: each message type, and what a
/// message may carry.
pub const HEADER_ACCEPTED: &[&str] = &[
    "request",
    "cancel",
    "reply",
    "opening-reply",
    "error-reply",
    "error-reply-method-0",
    "item",
    "end",
    "spilled",
    "trace",
    "unknown-extension",
];

/// `call-header`'s kinds: [`HEADER_ACCEPTED`], then [`HEADER_ERRORS`]'
/// names (`tests/kinds.rs`).
pub const HEADER_KINDS: &[&str] = &[
    "request",
    "cancel",
    "reply",
    "opening-reply",
    "error-reply",
    "error-reply-method-0",
    "item",
    "end",
    "spilled",
    "trace",
    "unknown-extension",
    "truncated",
    "trailing",
    "version",
    "type",
    "flags",
    "method",
    "header-words",
    "reserved",
    "extension",
    "trace-context",
    "critical-extension",
    "spill-descriptor",
    "too-large",
    "capabilities",
];

/// A message as its encoder writes it.
pub fn encode_message(m: &Message<'_>) -> Vec<u8> {
    written(HEADER_MAX, |w| m.encode(w)).expect("an accepted message encodes")
}

/// An accepted message's body: the octets after its header, or the
/// descriptor there.
fn check_body(body: &Body<'_>, octets: &[u8], spilled: bool) {
    assert_eq!(body.is_spilled(), spilled);
    match body {
        Body::Inline(b) => assert_eq!(*b, octets),
        Body::Spilled(s) => {
            assert_eq!(SpillRef::decode(octets), Ok(*s));
            writes_back(octets, |w| s.encode(w));
            // Its range against an object: it fits one that ends with it,
            // and none that ends before. A range past 2^64 fits none.
            let end = u128::from(s.offset) + u128::from(s.length);
            assert_eq!(s.fits(u64::MAX), end <= u128::from(u64::MAX));
            if let Ok(end) = u64::try_from(end) {
                assert!(s.fits(end));
                assert!(end == 0 || !s.fits(end - 1));
            }
        }
    }
}

/// Runs `call-header`'s checks and returns its kinds.
fn run_header(data: &[u8]) -> Vec<&'static str> {
    let decoded = Message::decode(data);
    assert_eq!(decoded, Message::decode(data), "deterministic");
    // What a server reads to answer a message it refuses.
    let peeked = peek(data).map(|p| (p.code, p.method.to_be_bytes()));
    let there = data.get(..6).map(|d| (d[1], [d[4], d[5]]));
    assert_eq!(peeked, there);
    oracle::check_error_head(data, |d| {
        written(ResponseHead::OCTETS, |w| {
            ResponseHead::error_to(d).encode(w, None)
        })
    });
    oracle::check_message_agreement(data, |d| Message::decode(d).map(drop));
    let m = match decoded {
        Ok(m) => m,
        Err(e) => return vec![refusal(e, &HEADER_ERRORS)],
    };
    oracle::check_message_round_trip(data, encode_message);
    writes_back(data, |w| m.encode(w));

    // Every field, against the octets where the layout puts it.
    let method = u16::from_be_bytes([data[4], data[5]]);
    let header = usize::from(data[6]) * 8;
    let spilled = data[3] & 1 != 0;
    // What the head's encoder writes: a descriptor too, when it spilled.
    let head = if spilled { data } else { &data[..header] };
    let mut kinds = Vec::new();
    match &m {
        Message::Request(r) => {
            kinds.push("request");
            assert_eq!((r.head.info.0, r.head.method), (data[2], method));
            assert_eq!(r.head.deadline.to_be_bytes(), data[8..16]);
            assert_eq!(r.head.id.0, data[16..32]);
            assert_eq!(r.head.id == RequestId::KERNEL, data[16..32] == [0; 16]);
            assert_eq!(r.head.octets(), header);
            writes_back(head, |w| r.head.encode(w, r.body.spill()));
            check_body(&r.body, &data[header..], spilled);

            let e = &r.head.extensions;
            assert_eq!(e.octets(), &data[32..header]);
            assert_eq!(e.words(), header / 8 - 4);
            let mut at = 32;
            let mut first = None;
            for x in e.iter() {
                let n = 8 + usize::from(data[at + 1]) * 8;
                let octets = &data[at..at + n];
                match x {
                    Extension::Trace(t) => {
                        kinds.push("trace");
                        first = first.or(Some(t));
                        assert_eq!(octets[0], TRACE_CONTEXT);
                        assert_eq!(t.flags(), octets[3]);
                        assert_eq!(t.trace_id(), &octets[8..24]);
                        assert_eq!(t.parent_id(), &octets[24..32]);
                        let again = TraceContext::new(t.flags(), *t.trace_id(), *t.parent_id());
                        assert_eq!(again, Some(t));
                        writes_back(octets, |w| t.encode(w));
                    }
                    Extension::Unknown { kind, block } => {
                        kinds.push("unknown-extension");
                        assert_eq!((kind, block), (octets[0], octets));
                    }
                }
                at += n;
            }
            assert_eq!(at, header, "the extensions fill the header");
            assert_eq!(e.trace(), first);
        }
        Message::Response(r) => {
            kinds.push(match r.head.answer {
                Answer::Reply { stream: false } => "reply",
                Answer::Reply { stream: true } => "opening-reply",
                Answer::Error if method == 0 => "error-reply-method-0",
                Answer::Error => "error-reply",
                Answer::Item => "item",
                Answer::End => "end",
            });
            assert_eq!((r.head.info.0, r.head.method), (data[2], method));
            assert_eq!(r.head.info.replayed(), data[2] & 1 != 0);
            assert_eq!(header, ResponseHead::OCTETS);
            writes_back(head, |w| r.head.encode(w, r.body.spill()));
            check_body(&r.body, &data[header..], spilled);
        }
        Message::Cancel(c) => {
            kinds.push("cancel");
            assert_eq!((c.info.0, c.method), (data[2], method));
            assert_eq!(c.id.0, data[8..24]);
        }
    }
    if spilled {
        kinds.push("spilled");
    }
    oracle::check_own_caps(data, |n| m.own_caps(n));
    // Some count is always refused: more than a message can carry.
    kinds.push(refusal(Error::Capabilities, &HEADER_ERRORS));
    kinds
}

/// `call-header`: a whole message on kernel IPC (module docs).
pub fn header(data: &[u8]) {
    run_header(data);
}

/// The kinds an input reaches in `call-header`.
pub fn header_kinds(data: &[u8]) -> Vec<&'static str> {
    run_header(data)
}

/// Word 0, for the seeds.
fn word0(code: u8, flags: u8, method: u16, words: u8) -> Vec<u8> {
    let [a, b] = method.to_be_bytes();
    vec![VERSION, code, 0, flags, a, b, words, 0]
}

/// A request with the given extensions and body, for the seeds. The
/// header words are what the extensions take, right or wrong.
fn request(flags: u8, extensions: &[u8], body: &[u8]) -> Vec<u8> {
    let words = usize::from(REQUEST_WORDS) + extensions.len().div_ceil(8);
    let mut m = word0(kind::REQUEST, flags, 0x0102, words as u8);
    m.extend(5_000_000_000u64.to_be_bytes());
    m.extend(0x10..0x20u8);
    m.extend_from_slice(extensions);
    m.extend_from_slice(body);
    m
}

/// `call-header`'s generated seeds: every `ipc-message` line of
/// `grammars/call-header.vectors`, and each extension and spill descriptor
/// line inside a message; the longest inline message, the longest input,
/// and the most extensions a header holds, with one too many.
pub fn header_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, rule, _, octets) in vectors() {
        match rule.as_str() {
            "ipc-message" => out.push((name, octets)),
            "extension" | "trace-ext" => out.push((name, request(0, &octets, b"body"))),
            "spill-ref" => {
                let mut m = word0(kind::REPLY, 1, 0x0102, 1);
                m.extend(octets);
                out.push((name, m));
            }
            _ => {}
        }
    }
    let mut add = |name: &str, octets: Vec<u8>| out.push((name.into(), octets));
    let long = |n: usize| {
        let head = request(0, &[], &[]);
        let body = vec![0x5A; n - head.len()];
        request(0, &[], &body)
    };
    add("longest-inline", long(MAX_INLINE));
    add("max-len", long(HEADER_MAX));
    let blocks = |n: u8| -> Vec<u8> { (0..n).flat_map(|i| [2 + i, 0, 0, 0, 0, 0, 0, i]).collect() };
    let most = MAX_HEADER_WORDS - REQUEST_WORDS;
    add("most-extensions", request(0, &blocks(most), b"body"));
    add(
        "too-many-extensions",
        request(0, &blocks(most + 1), b"body"),
    );
    let mut cancel = word0(kind::CANCEL, 0, 0x0102, CANCEL_WORDS);
    cancel.extend([0; 17]);
    add("cancel-trailing", cancel);
    out
}

// ---- call-protocol -----------------------------------------------------

/// The bodies `call-protocol`'s octet 0 picks from, modulo their number:
/// each method's request, then each method's reply, and last those of the
/// method that came later, so that an older input is what it was.
pub const BODIES: [(ProtocolMethod, bool); 12] = {
    let m = ProtocolMethod::ALL;
    [
        (m[0], false),
        (m[1], false),
        (m[2], false),
        (m[3], false),
        (m[4], false),
        (m[0], true),
        (m[1], true),
        (m[2], true),
        (m[3], true),
        (m[4], true),
        (m[5], false),
        (m[5], true),
    ]
};

/// The refusals `call-protocol` reaches.
pub const PROTOCOL_ERRORS: [Error; 7] = [
    Error::Truncated,
    Error::Trailing,
    Error::Type,
    Error::Capabilities,
    Error::StreamId,
    Error::MaxItems,
    Error::Tail,
];

/// The accepted kinds of `call-protocol`: each body, and a tail field of a
/// later minor.
pub const PROTOCOL_ACCEPTED: &[&str] = &[
    "stream-next",
    "stream-close",
    "stream-ready",
    "session-close",
    "session-dup",
    "session-exported",
    "stream-close-reply",
    "stream-ready-reply",
    "session-close-reply",
    "session-dup-reply",
    "session-exported-reply",
    "later-field",
];

/// `call-protocol`'s kinds: [`PROTOCOL_ACCEPTED`], then
/// [`PROTOCOL_ERRORS`]' names (`tests/kinds.rs`).
pub const PROTOCOL_KINDS: &[&str] = &[
    "stream-next",
    "stream-close",
    "stream-ready",
    "session-close",
    "session-dup",
    "session-exported",
    "stream-close-reply",
    "stream-ready-reply",
    "session-close-reply",
    "session-dup-reply",
    "session-exported-reply",
    "later-field",
    "truncated",
    "trailing",
    "type",
    "capabilities",
    "stream-id",
    "max-items",
    "tail",
];

/// `call-protocol`'s input for a body: its selector, its capability count,
/// then its octets.
pub fn protocol_input(method: ProtocolMethod, reply: bool, caps: u8, body: &[u8]) -> Vec<u8> {
    let at = BODIES
        .iter()
        .position(|&b| b == (method, reply))
        .expect("every body is listed");
    [&[at as u8, caps][..], body].concat()
}

/// Method numbers: the ones this crate knows, and their names.
fn check_numbers(n: u16) {
    let known = ProtocolMethod::from_number(n);
    assert_eq!(
        known.is_some(),
        matches!(n, 0xFF01..=0xFF04 | 0xFF08..=0xFF09)
    );
    assert_eq!(protocol::is_protocol(n), n >= 0xFF00);
    if let Some(m) = known {
        assert_eq!(m.number(), n);
        assert!(!m.name().is_empty());
    }
}

/// A request made from any octets encodes, and reads back, exactly when
/// its fields are ones the rule allows.
fn check_request_fields(body: &[u8]) {
    let mut o = [0u8; 16];
    for (o, b) in o.iter_mut().zip(body) {
        *o = *b;
    }
    let u32_at = |at: usize| u32::from_be_bytes(o[at..at + 4].try_into().expect("4 octets"));
    let (stream, max_items) = (u32_at(0), u32_at(12));
    let after = u64::from_be_bytes(o[4..12].try_into().expect("8 octets"));
    for request in [
        ProtocolRequest::StreamNext {
            stream,
            after,
            max_items,
        },
        ProtocolRequest::StreamClose { stream },
        ProtocolRequest::StreamReady { stream },
    ] {
        let pull = matches!(request, ProtocolRequest::StreamNext { .. });
        let got = written(16, |w| request.encode(w));
        if stream == 0 || (pull && max_items == 0) {
            assert_eq!(got, Err(EncodeError::Bounds), "{request:?}");
        } else {
            let b = got.expect("in bounds");
            assert_eq!(b, o[..b.len()]);
            assert_eq!(
                ProtocolRequest::decode(request.method(), &b, 0),
                Ok(request)
            );
        }
    }
}

/// Runs `call-protocol`'s checks and returns its kinds.
fn run_protocol(data: &[u8]) -> Vec<&'static str> {
    let Some((&[which, caps], body)) = data.split_first_chunk::<2>() else {
        return vec![];
    };
    let (method, reply) = BODIES[usize::from(which) % BODIES.len()];
    // 0 to 3, which a message carries, and 4, which none does.
    let caps = caps % (MAX_CAPS + 2);
    if let Some(&n) = body.first_chunk::<2>() {
        check_numbers(u16::from_be_bytes(n));
    }
    check_numbers(method.number());
    check_request_fields(body);
    if reply {
        let got = ProtocolReply::decode(method, body, caps);
        assert_eq!(got, ProtocolReply::decode(method, body, caps));
        let verdict = got.as_ref().map(drop).map_err(|e| *e);
        oracle::check_protocol_agreement(method, reply, body, caps, verdict);
        let r = match got {
            Ok(r) => r,
            Err(e) => return vec![refusal(e, &PROTOCOL_ERRORS)],
        };
        writes_back(body, |w| r.encode(w));
        let mut kinds = vec![match method {
            ProtocolMethod::StreamClose => "stream-close-reply",
            ProtocolMethod::StreamReady => "stream-ready-reply",
            ProtocolMethod::SessionClose => "session-close-reply",
            ProtocolMethod::SessionDup => "session-dup-reply",
            ProtocolMethod::SessionExported => "session-exported-reply",
            ProtocolMethod::StreamNext => unreachable!("stream_next has no reply"),
        }];
        if let ProtocolReply::Capability { unknown } = &r {
            // The fields that a later minor adds are kept, in order.
            assert_eq!(unknown.raw(), &body[5..]);
            let tags: Vec<u16> = unknown.iter().map(|(t, _)| t).collect();
            assert_eq!(tags.len() as u32, unknown.count());
            assert!(tags.iter().all(|&t| t >= 2));
            assert!(tags.windows(2).all(|w| w[0] < w[1]));
            if !tags.is_empty() {
                kinds.push("later-field");
            }
        }
        kinds
    } else {
        let got = ProtocolRequest::decode(method, body, caps);
        assert_eq!(got, ProtocolRequest::decode(method, body, caps));
        oracle::check_protocol_agreement(method, reply, body, caps, got.map(drop));
        match got {
            Ok(r) => {
                assert_eq!(r.method(), method);
                writes_back(body, |w| r.encode(w));
                vec![match method {
                    ProtocolMethod::StreamNext => "stream-next",
                    ProtocolMethod::StreamClose => "stream-close",
                    ProtocolMethod::StreamReady => "stream-ready",
                    ProtocolMethod::SessionClose => "session-close",
                    ProtocolMethod::SessionDup => "session-dup",
                    ProtocolMethod::SessionExported => "session-exported",
                }]
            }
            Err(e) => vec![refusal(e, &PROTOCOL_ERRORS)],
        }
    }
}

/// `call-protocol`: a protocol method's body (module docs).
pub fn protocol(data: &[u8]) {
    run_protocol(data);
}

/// The kinds an input reaches in `call-protocol`.
pub fn protocol_kinds(data: &[u8]) -> Vec<&'static str> {
    run_protocol(data)
}

/// `call-protocol`'s generated seeds: every line of
/// `grammars/call-header.vectors` for a body it decodes; each body, empty
/// and with one octet, with every capability count; a tail of as many
/// empty fields as a message holds; and the longest input.
pub fn protocol_seeds() -> Vec<(String, Vec<u8>)> {
    use ProtocolMethod as M;
    let mut out = Vec::new();
    for (name, rule, caps, octets) in vectors() {
        let (method, reply) = match rule.as_str() {
            "stream-next" => (M::StreamNext, false),
            "stream-close" => (M::StreamClose, false),
            "stream-ready" => (M::StreamReady, false),
            "session-close" => (M::SessionClose, false),
            "session-dup" => (M::SessionDup, false),
            "session-exported" => (M::SessionExported, false),
            "session-exported-rep" => (M::SessionExported, true),
            "stream-close-rep" => (M::StreamClose, true),
            "session-close-rep" => (M::SessionClose, true),
            "stream-ready-rep" => (M::StreamReady, true),
            "session-dup-rep" => (M::SessionDup, true),
            _ => continue,
        };
        out.push((name, protocol_input(method, reply, caps, &octets)));
    }
    for (i, (method, reply)) in BODIES.into_iter().enumerate() {
        for caps in 0..=MAX_CAPS + 1 {
            for body in [&[][..], &[0]] {
                let name = format!("body-{i}-caps-{caps}-len-{}", body.len());
                out.push((name, protocol_input(method, reply, caps, body)));
            }
        }
    }
    let tail = |n: usize| {
        let mut b = vec![0];
        b.extend((n as u32).to_be_bytes());
        for tag in 0..n {
            b.extend((tag as u16 + 2).to_be_bytes());
            b.extend([0; 4]);
        }
        protocol_input(M::SessionDup, true, 1, &b)
    };
    out.push(("most-fields".into(), tail((BODY_MAX - 5) / 6)));
    let mut long = tail((PROTOCOL_MAX - 7) / 6);
    long.resize(PROTOCOL_MAX, 0);
    out.push(("max-len".into(), long));
    out
}

// ---- call-stream -------------------------------------------------------

/// `call-stream`'s octet 0, modulo 3: an opening reply's body, a stream
/// item's and a stream end's.
pub const OPEN: u8 = 0;
pub const BATCH: u8 = 1;
pub const END: u8 = 2;

/// The refusals `call-stream` reaches.
pub const STREAM_ERRORS: [Error; 6] = [
    Error::Truncated,
    Error::Trailing,
    Error::StreamId,
    Error::EntryKind,
    Error::Position,
    Error::Envelope,
];

/// The accepted kinds of `call-stream`: the prefix, batches with each kind
/// of entry, and ends.
pub const STREAM_ACCEPTED: &[&str] = &[
    "open",
    "empty-batch",
    "item",
    "progress",
    "lost",
    "end",
    "unknown-reason",
    "end-error",
];

/// `call-stream`'s kinds: [`STREAM_ACCEPTED`], then [`STREAM_ERRORS`]'
/// names (`tests/kinds.rs`).
pub const STREAM_KINDS: &[&str] = &[
    "open",
    "empty-batch",
    "item",
    "progress",
    "lost",
    "end",
    "unknown-reason",
    "end-error",
    "truncated",
    "trailing",
    "stream-id",
    "entry-kind",
    "position",
    "envelope",
];

/// The entries, through [`BatchWriter`], into a buffer of `room` octets: as
/// many as fit, as a server sends them.
pub fn write_batch(entries: &[StreamEntry<'_>], room: usize) -> Vec<u8> {
    let mut buf = vec![0xA5; room];
    let mut w = BatchWriter::new(&mut buf).expect("room for the count");
    assert!(w.is_empty());
    let mut last = None;
    for e in entries {
        let r = match *e {
            StreamEntry::Item { position, item } => w.item(position, &mut |w| w.put(item)),
            StreamEntry::Progress { position } => w.progress(position),
            StreamEntry::Lost { position, count } => w.lost(position, count),
        };
        if let Err(e) = r {
            assert_eq!(e, EncodeError::Overflow, "the positions rise");
            break;
        }
        last = Some(e.position());
    }
    // A position that doesn't rise is refused, and changes nothing.
    let count = w.len();
    if let Some(p) = last {
        assert_eq!(w.progress(p), Err(EncodeError::Bounds));
    }
    assert_eq!(w.len(), count);
    let n = w.finish().expect("the count fits");
    buf.truncate(n);
    buf
}

fn run_open(body: &[u8]) -> Vec<&'static str> {
    let got = StreamOpen::decode(body);
    assert_eq!(got, StreamOpen::decode(body));
    oracle::check_open_agreement(body, got.map(drop));
    match got {
        Ok((open, results)) => {
            let (prefix, rest) = body.split_at(StreamOpen::LEN);
            assert_eq!(results, rest, "the method's results follow");
            assert_eq!(open.stream.to_be_bytes(), prefix[..4]);
            assert_eq!(open.start.to_be_bytes(), prefix[4..]);
            writes_back(prefix, |w| open.encode(w));
            vec!["open"]
        }
        Err(e) => vec![refusal(e, &STREAM_ERRORS)],
    }
}

fn run_batch(body: &[u8]) -> Vec<&'static str> {
    let got = StreamBatch::decode(body);
    assert_eq!(got, StreamBatch::decode(body));
    oracle::check_batch_agreement(body, got.map(drop));
    let b = match got {
        Ok(b) => b,
        Err(e) => return vec![refusal(e, &STREAM_ERRORS)],
    };
    writes_back(body, |w| b.encode(w));
    let entries: Vec<_> = b.iter().collect();
    assert_eq!(entries.len() as u32, b.len());
    assert_eq!(b.is_empty(), entries.is_empty());
    assert_eq!(b.last_position(), entries.last().map(StreamEntry::position));
    assert!(
        entries
            .windows(2)
            .all(|w| w[0].position() < w[1].position())
    );
    oracle::check_batch_writer(body, &entries, write_batch);
    let mut kinds: Vec<_> = entries
        .iter()
        .map(|e| match e {
            StreamEntry::Item { .. } => "item",
            StreamEntry::Progress { .. } => "progress",
            StreamEntry::Lost { .. } => "lost",
        })
        .collect();
    if kinds.is_empty() {
        kinds.push("empty-batch");
    }
    kinds
}

fn run_end(body: &[u8]) -> Vec<&'static str> {
    let got = StreamEnd::decode(body);
    assert_eq!(got, StreamEnd::decode(body));
    let verdict = got.as_ref().map(drop).map_err(|e| *e);
    oracle::check_end_agreement(body, verdict);
    let end = match got {
        Ok(end) => end,
        Err(e) => return vec![refusal(e, &STREAM_ERRORS)],
    };
    writes_back(body, |w| end.encode(w));
    assert_eq!(end.reason.0, body[0]);
    let known = body[0] <= 5;
    let read = end.reason.read();
    assert_eq!(read, if known { end.reason } else { EndReason::CLOSED });
    let Some(e) = &end.error else {
        assert_eq!(end, StreamEnd::new(end.reason));
        return vec![if known { "end" } else { "unknown-reason" }];
    };
    assert_eq!(end.reason, EndReason::ERROR);
    assert_eq!(e.octets, &body[1..]);
    assert!(e.octets.len() <= MAX_ENVELOPE);
    // A server's own error, with these fields, is the same octets, unless
    // a later minor's fields are in it, which no server of this one sends.
    if e.unknown.is_empty() {
        let fields = Fields {
            outcome: e.outcome,
            disposition: e.disposition,
            key: e.key,
            cause: e.cause,
            retry_after: e.retry_after,
        };
        writes_back(body, |w| {
            StreamEnd::encode_error(w, &fields, &mut |w| w.put(e.detail))
        });
    }
    vec!["end-error"]
}

/// Runs `call-stream`'s checks and returns its kinds.
fn run_stream(data: &[u8]) -> Vec<&'static str> {
    let Some((&which, body)) = data.split_first() else {
        return vec![];
    };
    match which % 3 {
        OPEN => run_open(body),
        BATCH => run_batch(body),
        _ => run_end(body),
    }
}

/// `call-stream`: a stream message's body (module docs).
pub fn stream(data: &[u8]) {
    run_stream(data);
}

/// The kinds an input reaches in `call-stream`.
pub fn stream_kinds(data: &[u8]) -> Vec<&'static str> {
    run_stream(data)
}

/// An error envelope for the seeds: its detail, and its cause if any.
fn envelope(detail: &[u8], cause: Option<&[u8]>) -> Vec<u8> {
    let octets = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
    let mut e = vec![2, 0];
    e.extend([7; 32]);
    e.extend([0, 1, 0, 3]);
    e.extend(octets(detail));
    match cause {
        None => e.extend([0; 4]),
        Some(c) => {
            e.extend([0, 0, 0, 1, 0, 7]);
            e.extend(octets(c));
        }
    }
    e
}

/// `call-stream`'s generated seeds: every stream line of
/// `grammars/call-header.vectors`, and each `error` line as a stream end's;
/// an opening prefix with results after it; the most entries of 9 octets
/// that a message holds, and that the longest input does; an envelope at
/// its limit and one octet past it; causes nested 3 and 4 deep; and a
/// chain as long as it is deep.
pub fn stream_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, rule, _, octets) in vectors() {
        let head: &[u8] = match rule.as_str() {
            "stream-open" => &[OPEN],
            "stream-batch" => &[BATCH],
            "stream-end" => &[END],
            "error" => &[END, 4],
            _ => continue,
        };
        out.push((name, [head, &octets].concat()));
    }
    let mut add = |name: &str, octets: Vec<u8>| out.push((name.into(), octets));
    add("open-with-results", {
        [&[OPEN, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 9][..], b"results"].concat()
    });
    let batch = |n: usize| {
        let mut b = vec![BATCH];
        b.extend((n as u32).to_be_bytes());
        for p in 0..n as u64 {
            b.push(2);
            b.extend(p.to_be_bytes());
        }
        b
    };
    add("most-entries", batch((BODY_MAX - 4) / 9));
    let mut long = batch((STREAM_MAX - 5) / 9);
    add("max-len", {
        long.resize(STREAM_MAX, 0);
        long
    });
    let end = |e: &[u8]| [&[END, 4][..], e].concat();
    let empty = envelope(&[], None).len();
    let sized = |n: usize| envelope(&vec![b'a'; n - empty], None);
    add("envelope-768", end(&sized(MAX_ENVELOPE)));
    add("envelope-769", end(&sized(MAX_ENVELOPE + 1)));
    let nested = |n: usize, pad: usize| {
        (0..n).fold(envelope(&[0; 4], None), |e, i| {
            // The outermost takes what is left of the limit.
            let detail = vec![0; if i + 1 == n { pad } else { 4 }];
            envelope(&detail, Some(&e))
        })
    };
    add("nested-3", end(&nested(3, 4)));
    add("nested-4", end(&nested(4, 4)));
    let pad = MAX_ENVELOPE - nested(3, 0).len();
    add("nested-3-768", end(&nested(3, pad)));
    add("false-count", {
        // A count far past the entries, which ends the parse at once.
        [&[BATCH][..], &u32::MAX.to_be_bytes()].concat()
    });
    out
}
