// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The wire format between nodes (ADR 0064, rules 12 and 13; ADR 0066, rule
//! 4; ADR 0068, rules 4 to 6; C29). Another node chose these octets, and it
//! may be a bad one.
//!
//! - **`rpc-frame`**: octet 0 picks a decoder ([`PICKS`]): a whole frame, a
//!   capability descriptor, or the body of a method between network servers.
//!   For a frame, octet 1 picks the longest body that is admitted
//!   ([`LIMITS`]) and the pieces in which its head comes. For a body, it is
//!   the number of capabilities.
//! - **`rpc-translate`**: octet 0's bit 0 picks the direction. An IPC message
//!   goes to RPC and back, or a frame to IPC and back. In front of it stand
//!   its capabilities, the session, the time left and the round trip.
//!
//! The decoders agree with the grammar's RPC rules, and refuse beyond them
//! only for a reason that is read from the octets here, apart from the
//! decoder. An accepted frame writes back as it was. What comes back from
//! another node is what went there, but for the words that a network server
//! writes.

use std::num::NonZeroU64;

use aspis_call::{
    MAX_INLINE, MAX_MESSAGE,
    header::{Answer, Body, Message as Ipc, ResponseHead, kind},
    spill::SpillRef,
};
use aspis_rpc::{
    BODY_LIMIT, Error,
    cap::{CapDesc, Caps},
    deadline,
    frame::{Frame, FrameHead, Front, HeadReader},
    message::{Head, MAX_EXTENSIONS},
    peer::{ExportReadReply, PeerMethod, PeerRequest},
    translate::{AnswerError, Incoming, Place, answer_in, answer_out, request_in, request_out},
};
use idl_rt::{
    cap::Rights,
    error::Outcome,
    wire::{EncodeError, Writer},
};

use crate::{call_targets::vectors, oracle};

/// The longest body beside word 0 on kernel IPC.
const IPC_BODY: usize = MAX_INLINE - ResponseHead::OCTETS;
/// `rpc-frame`'s longest input: the two selectors, a frame that would fit
/// one IPC message, and 1 KiB. A longer frame is refused by its head, which
/// a short input has too.
pub const FRAME_MAX: usize = 2 + Front::MAX_LEN + IPC_BODY + 1024;
/// What stands in front of a message in `rpc-translate`.
pub const PREFIX: usize = 26;
/// `rpc-translate`'s longest input.
pub const TRANSLATE_MAX: usize = PREFIX + Front::MAX_LEN + IPC_BODY + 1024;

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

/// The name of a message's type.
fn type_name(code: u8, stream: bool) -> &'static str {
    match code {
        kind::REQUEST => "request",
        kind::REPLY if stream => "opening-reply",
        kind::REPLY => "reply",
        kind::ERROR => "error-reply",
        kind::ITEM => "item",
        _ => "end",
    }
}

fn accepts(rule: &str, b: &[u8]) -> bool {
    oracle::grammar_accepts("call-header", rule, b)
}

// ---- rpc-frame ---------------------------------------------------------

/// A decoder that `rpc-frame`'s octet 0 picks, modulo their number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    Frame,
    Descriptor,
    Request(PeerMethod),
    ReadReply,
}

/// The decoders. A frame has two of the eight numbers.
pub const PICKS: [Pick; 8] = [
    Pick::Frame,
    Pick::Descriptor,
    Pick::Request(PeerMethod::ExportRelease),
    Pick::Request(PeerMethod::ExportRead),
    Pick::Request(PeerMethod::ExportEnded),
    Pick::Request(PeerMethod::PeerHello),
    Pick::ReadReply,
    Pick::Frame,
];

/// The longest bodies that octet 1 picks from: the network server's limit,
/// the protocol's, and two that a short input passes.
pub const LIMITS: [u32; 4] = [BODY_LIMIT, MAX_MESSAGE, 4, 0];

/// The refusals `rpc-frame` reaches: all but the translation's two.
pub const FRAME_ERRORS: [Error; 24] = [
    Error::Truncated,
    Error::Trailing,
    Error::TooLarge,
    Error::FrameReserved,
    Error::CapCount,
    Error::CapKind,
    Error::CapRights,
    Error::CapReserved,
    Error::CapSize,
    Error::Version,
    Error::Type,
    Error::Flags,
    Error::Method,
    Error::HeaderWords,
    Error::Reserved,
    Error::Remaining,
    Error::RequestId,
    Error::Extension,
    Error::TraceContext,
    Error::CriticalExtension,
    Error::Capabilities,
    Error::Delta,
    Error::ReadLength,
    Error::Tail,
];

/// The accepted kinds of `rpc-frame`.
pub const FRAME_ACCEPTED: &[&str] = &[
    "request",
    "reply",
    "opening-reply",
    "error-reply",
    "item",
    "end",
    "with-capabilities",
    "sender",
    "receiver",
    "memory",
    "export-release",
    "export-read",
    "export-ended",
    "peer-hello",
    "export-read-reply",
    "later-field",
];

/// `rpc-frame`'s kinds: [`FRAME_ACCEPTED`], then [`FRAME_ERRORS`]' names
/// (`tests/kinds.rs`).
pub const FRAME_KINDS: &[&str] = &[
    "request",
    "reply",
    "opening-reply",
    "error-reply",
    "item",
    "end",
    "with-capabilities",
    "sender",
    "receiver",
    "memory",
    "export-release",
    "export-read",
    "export-ended",
    "peer-hello",
    "export-read-reply",
    "later-field",
    "truncated",
    "trailing",
    "too-large",
    "frame-reserved",
    "cap-count",
    "cap-kind",
    "cap-rights",
    "cap-reserved",
    "cap-size",
    "version",
    "type",
    "flags",
    "method",
    "header-words",
    "reserved",
    "remaining",
    "request-id",
    "extension",
    "trace-context",
    "critical-extension",
    "capabilities",
    "delta",
    "read-length",
    "tail",
];

/// Why a receiver refuses a descriptor that the grammar takes, read from its
/// octets.
fn descriptor_reasons(d: &[u8], reasons: &mut Vec<Error>) {
    let (kind, rights) = (d[0], d[1]);
    if (kind == 1 && rights & 1 != 0) || (kind == 3 && rights != 1) {
        reasons.push(Error::CapRights);
    }
    if kind != 3 && d[16..24] != [0; 8] {
        reasons.push(Error::CapSize);
    }
}

/// Why a receiver that admits bodies of `limit` octets refuses a frame that
/// the grammar takes, read from its octets.
fn frame_reasons(f: &[u8], limit: u32) -> Vec<Error> {
    let mut reasons = Vec::new();
    let table = 24 * usize::from(f[4]);
    for d in f[8..8 + table].chunks(24) {
        descriptor_reasons(d, &mut reasons);
    }
    let m = &f[8 + table..];
    let header = 8 * usize::from(m[6]);
    if m.len() - header > limit as usize {
        reasons.push(Error::TooLarge);
    }
    if table > 0 && matches!(m[1], kind::ERROR | kind::ITEM | kind::END) {
        reasons.push(Error::Capabilities);
    }
    if m[1] == kind::REQUEST {
        if m[16..32] == [0; 16] {
            reasons.push(Error::RequestId);
        }
        let mut at = 40;
        while at < header {
            if m[at] & 0x80 != 0 {
                reasons.push(Error::CriticalExtension);
            }
            at += 8 + 8 * usize::from(m[at + 1]);
        }
    }
    reasons
}

/// `got` is a decoder's verdict on octets that the grammar takes or not, and
/// that a receiver has these reasons to refuse.
fn check_verdict<T: std::fmt::Debug>(got: &Result<T, Error>, grammar: bool, reasons: &[Error]) {
    match got {
        Ok(_) => assert!(grammar && reasons.is_empty(), "{grammar}, {reasons:?}"),
        Err(e) if grammar => assert!(reasons.contains(e), "{e:?} isn't in {reasons:?}"),
        Err(_) => {}
    }
}

/// The head of a frame that comes in pieces of `size` octets.
fn head_in_pieces(f: &[u8], size: usize, limit: u32) -> Result<Option<FrameHead>, Error> {
    let mut r = HeadReader::new(limit);
    let mut taken = 0;
    for piece in f.chunks(size) {
        let (n, head) = r.read(piece)?;
        taken += n;
        assert!(taken <= FrameHead::MAX_LEN, "a head is short");
        if head.is_some() {
            return Ok(head);
        }
        assert_eq!(n, piece.len());
    }
    Ok(None)
}

fn run_whole_frame(f: &[u8], how: u8) -> Vec<&'static str> {
    let limit = LIMITS[usize::from(how % 4)];
    let decoded = Frame::decode(f, limit);
    assert_eq!(decoded, Frame::decode(f, limit), "deterministic");
    let grammar = accepts("rpc-frame", f);
    let reasons = if grammar {
        frame_reasons(f, limit)
    } else {
        Vec::new()
    };
    check_verdict(&decoded, grammar, &reasons);

    // The head says the same in pieces, and before the rest is there.
    let whole = head_in_pieces(f, FRAME_MAX, limit);
    assert_eq!(head_in_pieces(f, 1 + usize::from(how / 4), limit), whole);
    match whole {
        Err(e) => assert_eq!(decoded, Err(e)),
        Ok(None) => assert_eq!(decoded, Err(Error::Truncated)),
        Ok(Some(head)) => {
            let start = 8 + head.caps().octets();
            assert_eq!(head.first_octets()[..], f[start..start + 8]);
            let length = u32::from_be_bytes([f[0], f[1], f[2], f[3]]) as usize;
            assert_eq!(4 + length, start + head.message_len());
            assert_eq!(head.rest() + 8, head.message_len());
            assert!(head.body_len() <= limit as usize);
        }
    }

    let frame = match decoded {
        Ok(f) => f,
        Err(e) => return vec![refusal(e, &FRAME_ERRORS)],
    };
    writes_back(f, |w| frame.encode(w));
    let m = &f[8 + frame.caps.octets()..];
    let header = 8 * usize::from(m[6]);
    assert_eq!(frame.message.body, &m[header..]);
    assert_eq!(frame.message.head.octets(), header);
    assert_eq!(
        frame.message.head.method(),
        u16::from_be_bytes([m[4], m[5]])
    );
    let mut kinds = vec![type_name(m[1], m[3] & 2 != 0)];
    match &frame.message.head {
        Head::Request(h) => {
            assert_eq!(h.info.0, m[2]);
            assert_eq!(h.remaining.get().to_be_bytes(), m[8..16]);
            assert_eq!(h.id.0, m[16..32]);
            assert_eq!(h.session.to_be_bytes(), m[32..40]);
            assert_eq!(h.extensions.octets(), &m[40..header]);
        }
        Head::Answer(h) => assert_eq!(h.info.0, m[2]),
    }
    if !frame.caps.is_empty() {
        kinds.push("with-capabilities");
    }
    kinds
}

fn run_descriptor(d: &[u8]) -> Vec<&'static str> {
    let decoded = CapDesc::decode(d);
    let grammar = accepts("cap-desc", d);
    let mut reasons = Vec::new();
    if grammar {
        descriptor_reasons(d, &mut reasons);
    }
    check_verdict(&decoded, grammar, &reasons);
    let desc = match decoded {
        Ok(desc) => desc,
        Err(e) => return vec![refusal(e, &FRAME_ERRORS)],
    };
    writes_back(d, |w| desc.encode(w));
    assert_eq!(desc.rights().bits(), d[1]);
    assert_eq!(desc.export().to_be_bytes(), d[8..16]);
    vec![match desc {
        CapDesc::Sender { .. } => "sender",
        CapDesc::Receiver { .. } => "receiver",
        CapDesc::Memory { .. } => "memory",
    }]
}

fn run_request(method: PeerMethod, body: &[u8], caps: u8) -> Vec<&'static str> {
    let (rule, kind) = match method {
        PeerMethod::ExportRelease => ("export-release", "export-release"),
        PeerMethod::ExportRead => ("export-read", "export-read"),
        PeerMethod::ExportEnded => ("export-ended", "export-ended"),
        PeerMethod::PeerHello => ("peer-hello", "peer-hello"),
    };
    let decoded = PeerRequest::decode(method, body, caps);
    let reasons: &[Error] = if caps > 0 {
        &[Error::Capabilities]
    } else {
        &[]
    };
    check_verdict(&decoded, accepts(rule, body), reasons);
    match decoded {
        Ok(r) => {
            assert_eq!(r.method(), method);
            writes_back(body, |w| r.encode(w));
            vec![kind]
        }
        Err(e) => vec![refusal(e, &FRAME_ERRORS)],
    }
}

fn run_read_reply(body: &[u8], caps: u8) -> Vec<&'static str> {
    let decoded = ExportReadReply::decode(body, caps);
    let reasons: &[Error] = if caps > 0 {
        &[Error::Capabilities]
    } else {
        &[]
    };
    check_verdict(&decoded, accepts("export-read-rep", body), reasons);
    match decoded {
        Ok(r) => {
            writes_back(body, |w| r.encode(w));
            let mut kinds = vec!["export-read-reply"];
            if r.unknown.first_tag().is_some() {
                kinds.push("later-field");
            }
            kinds
        }
        Err(e) => vec![refusal(e, &FRAME_ERRORS)],
    }
}

/// `rpc-frame` (module docs).
pub fn frame(data: &[u8]) {
    frame_kinds(data);
}

/// The kinds an input reaches in `rpc-frame`: none if it is too short to
/// pick a decoder.
pub fn frame_kinds(data: &[u8]) -> Vec<&'static str> {
    let [pick, how, rest @ ..] = data else {
        return Vec::new();
    };
    match PICKS[usize::from(*pick) % PICKS.len()] {
        Pick::Frame => run_whole_frame(rest, *how),
        Pick::Descriptor => run_descriptor(rest),
        Pick::Request(m) => run_request(m, rest, how % 5),
        Pick::ReadReply => run_read_reply(rest, how % 5),
    }
}

/// The input that gives `octets` to the decoder of the grammar's `rule`, or
/// None for a rule that isn't one of these.
fn frame_input(rule: &str, how: u8, octets: &[u8]) -> Option<Vec<u8>> {
    let pick = match rule {
        "rpc-frame" => Pick::Frame,
        "cap-desc" => Pick::Descriptor,
        "export-release" => Pick::Request(PeerMethod::ExportRelease),
        "export-read" => Pick::Request(PeerMethod::ExportRead),
        "export-ended" => Pick::Request(PeerMethod::ExportEnded),
        "peer-hello" => Pick::Request(PeerMethod::PeerHello),
        "export-read-rep" => Pick::ReadReply,
        _ => return None,
    };
    let at = PICKS.iter().position(|p| *p == pick)?;
    Some([&[at as u8, how], octets].concat())
}

/// `rpc-frame`'s generated seeds: every line of the RPC rules in
/// `grammars/call-header.vectors`; a frame over each limit; the longest
/// header; the longest input; a receiver's descriptor; and bodies with a
/// capability, which take none.
pub fn frame_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut first = None;
    for (name, rule, _, octets) in vectors() {
        let Some(input) = frame_input(&rule, 0, &octets) else {
            continue;
        };
        if rule == "rpc-frame" {
            first = first.or(Some(octets));
        }
        out.push((name, input));
    }
    let first = first.expect("the vectors have a frame");
    let mut add = |name: &str, rule: &str, how: u8, octets: &[u8]| {
        let input = frame_input(rule, how, octets).expect("a rule of these");
        out.push((name.into(), input));
    };
    let long = |n: usize| {
        let mut f = first.clone();
        f.resize(n, 0x5A);
        let length = f.len() as u32 - 4;
        f[..4].copy_from_slice(&length.to_be_bytes());
        f
    };
    // Octet 1 picks a limit, and the size of the pieces.
    add(
        "body-at-a-small-limit",
        "rpc-frame",
        2 + 4 * 6,
        &long(first.len() + 4),
    );
    add(
        "body-over-a-small-limit",
        "rpc-frame",
        2,
        &long(first.len() + 5),
    );
    add("body-over-none", "rpc-frame", 3, &long(first.len() + 1));
    for (name, limit) in [
        ("over-ours", BODY_LIMIT),
        ("over-the-protocols", MAX_MESSAGE),
    ] {
        let mut f = first.clone();
        f[..4].copy_from_slice(&(limit + 400).to_be_bytes());
        add(name, "rpc-frame", u8::from(limit == MAX_MESSAGE), &f);
    }
    let blocks = [2, 0, 0, 0, 0, 0, 0, 0].repeat(MAX_EXTENSIONS / 8);
    let mut most = [&first[..], &blocks, b"body"].concat();
    most[8 + 6] = 32;
    let length = most.len() as u32 - 4;
    most[..4].copy_from_slice(&length.to_be_bytes());
    add("most-extensions", "rpc-frame", 4, &most);
    add("max-len", "rpc-frame", 0, &long(FRAME_MAX - 2));
    let receiver = [&[2, 5, 0, 0, 0, 0, 0, 0][..], &[9; 8], &[0; 8]].concat();
    add("receiver", "cap-desc", 0, &receiver);
    add("hello-with-a-capability", "peer-hello", 1, &[7; 16]);
    add("page-with-a-capability", "export-read-rep", 1, &[0; 8]);
    out
}

// ---- rpc-translate -----------------------------------------------------

/// The refusals `rpc-translate` reaches.
pub const TRANSLATE_ERRORS: [Error; 5] = [
    Error::RequestId,
    Error::Capabilities,
    Error::TooLarge,
    Error::HeaderFull,
    Error::NoSpill,
];

/// What `rpc-translate` does with an input: which message it was, how its
/// body went and arrived, and which it can't take.
pub const TRANSLATE_DONE: &[&str] = &[
    "request",
    "reply",
    "opening-reply",
    "error-reply",
    "item",
    "end",
    "was-spilled",
    "arrives-spilled",
    "from-a-frame",
    "cancel",
    "late",
    "not-ipc",
    "not-a-frame",
];

/// `rpc-translate`'s kinds: [`TRANSLATE_DONE`], then [`TRANSLATE_ERRORS`]'
/// names (`tests/kinds.rs`).
pub const TRANSLATE_KINDS: &[&str] = &[
    "request",
    "reply",
    "opening-reply",
    "error-reply",
    "item",
    "end",
    "was-spilled",
    "arrives-spilled",
    "from-a-frame",
    "cancel",
    "late",
    "not-ipc",
    "not-a-frame",
    "request-id",
    "capabilities",
    "too-large",
    "header-full",
    "no-spill",
];

/// The time that A sends: what is left without the round trip, or the call
/// isn't sent. B runs it for 60 s at most.
fn check_deadline(left: u64, round_trip: u64) -> Option<NonZeroU64> {
    let sent = deadline::to_send(left, round_trip);
    let want = (i128::from(left) - i128::from(round_trip)).max(0);
    assert_eq!(sent.map_or(0, |n| i128::from(n.get())), want);
    if let Some(sent) = sent {
        assert_eq!(deadline::to_run(sent), sent.get().min(60_000_000_000));
    }
    sent
}

/// Where a body of `body` octets goes behind an IPC header of type `code`.
fn place(code: u8, header: usize, body: usize, caps: u8) -> Result<Place, Error> {
    if header + body <= MAX_INLINE {
        Ok(Place::Inline)
    } else if caps < 3 && !matches!(code, kind::ERROR | kind::END) {
        Ok(Place::Spilled)
    } else {
        Err(Error::NoSpill)
    }
}

/// The error of an answer that can't go on: whoever waits for it must not
/// hear that nothing ran.
fn answer_error(e: AnswerError) -> Error {
    let (outcome, _) = e.report();
    assert!(matches!(outcome, Outcome::Failed | Outcome::Indeterminate));
    e.into()
}

/// Turns a frame into an IPC message: its octets, the body behind an inline
/// header or the descriptor of one that spilled.
fn arrive(f: &Frame<'_>, deadline: NonZeroU64) -> Result<(Vec<u8>, Place), Error> {
    let body = f.message.body;
    let caps = f.caps.count();
    let incoming: Incoming<'_> = match &f.message.head {
        Head::Request(h) => request_in(h, body.len(), caps, deadline)?,
        Head::Answer(h) => answer_in(h, body.len(), caps).map_err(answer_error)?,
    };
    let at = SpillRef {
        offset: 4096,
        length: body.len() as u64,
    };
    let spill = (incoming.place == Place::Spilled).then_some(&at);
    let mut octets = written(512, |w| incoming.encode(w, spill)).expect("a header fits");
    // The other form is refused.
    let other = if spill.is_some() { None } else { Some(&at) };
    let refused = written(512, |w| incoming.encode(w, other));
    assert_eq!(refused, Err(EncodeError::Bounds));
    if spill.is_none() {
        octets.extend(body);
    }
    Ok((octets, incoming.place))
}

/// Turns an IPC message, whose body is `body`, into a frame.
fn leave(
    m: &Ipc<'_>,
    body: impl FnOnce(usize) -> Vec<u8>,
    received: u8,
    caps: Caps,
    session: u64,
    remaining: NonZeroU64,
) -> Option<Result<Vec<u8>, Error>> {
    let out = match m {
        Ipc::Request(r) => request_out(r, received, caps, session, remaining, BODY_LIMIT),
        Ipc::Response(r) => answer_out(r, received, caps, BODY_LIMIT).map_err(answer_error),
        Ipc::Cancel(_) => return None,
    };
    Some(out.map(|out| {
        let front = written(Front::MAX_LEN, |w| out.front.encode(w)).expect("a front fits");
        assert_eq!(front.len(), out.front.octets());
        let body = match out.body {
            Body::Inline(b) => b.to_vec(),
            Body::Spilled(s) => {
                assert_eq!(s.length, out.front.body as u64);
                body(out.front.body)
            }
        };
        assert_eq!(body.len(), out.front.body);
        [front, body].concat()
    }))
}

/// An IPC message to RPC, and back.
fn there(
    octets: &[u8],
    (own, extra): (u8, bool),
    caps: Caps,
    session: u64,
    remaining: NonZeroU64,
) -> Vec<&'static str> {
    let Ok(m) = Ipc::decode(octets) else {
        return vec!["not-ipc"];
    };
    let (code, header) = (octets[1], 8 * usize::from(octets[6]));
    let spilled = octets[3] & 1 != 0;
    let length = if spilled {
        u64::from_be_bytes(
            octets[header + 8..header + 16]
                .try_into()
                .expect("8 octets"),
        )
    } else {
        (octets.len() - header) as u64
    };
    let received = own + u8::from(spilled) + u8::from(extra);

    // Why it can't go, read from the octets.
    let mut reasons = Vec::new();
    if code == kind::REQUEST && octets[16..32] == [0; 16] {
        reasons.push(Error::RequestId);
    }
    if code == kind::REQUEST && header == 256 {
        reasons.push(Error::HeaderFull);
    }
    let takes = matches!(code, kind::REQUEST | kind::REPLY);
    if extra || received > 3 || (own > 0 && !takes) {
        reasons.push(Error::Capabilities);
    }
    if length > u64::from(BODY_LIMIT) {
        reasons.push(Error::TooLarge);
    }

    let fill = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
    let Some(sent) = leave(&m, fill, received, caps, session, remaining) else {
        return vec!["cancel"];
    };
    check_verdict(&sent, true, &reasons);
    let sent = match sent {
        Ok(sent) => sent,
        Err(e) => return vec![refusal(e, &TRANSLATE_ERRORS)],
    };
    let frame = Frame::decode(&sent, BODY_LIMIT).expect("what a node sends, a node reads");
    if sent.len() <= FRAME_MAX {
        assert!(accepts("rpc-frame", &sent));
    }
    assert_eq!(frame.caps, caps);
    let mut kinds = vec![type_name(code, octets[3] & 2 != 0)];
    if spilled {
        kinds.push("was-spilled");
    } else {
        assert_eq!(
            frame.message.body,
            &octets[header..],
            "nobody touches a body"
        );
    }

    let deadline = NonZeroU64::new(deadline::to_run(remaining)).expect("never 0");
    let arrived = arrive(&frame, deadline);
    let want = place(code, header, length as usize, own);
    assert_eq!(arrived.as_ref().map(|a| a.1).map_err(|e| *e), want);
    match arrived {
        Err(e) => kinds.push(refusal(e, &TRANSLATE_ERRORS)),
        Ok((back, place)) => {
            // All of the header is as it was, but for the deadline and
            // whether this body spilled.
            let mut head = octets[..header].to_vec();
            head[3] = head[3] & !1 | u8::from(place == Place::Spilled);
            if code == kind::REQUEST {
                head[8..16].copy_from_slice(&deadline.get().to_be_bytes());
            }
            assert_eq!(back[..header], head);
            if place == Place::Spilled {
                kinds.push("arrives-spilled");
            } else {
                assert_eq!(&back[header..], frame.message.body);
            }
            assert!(Ipc::decode(&back).is_ok(), "a local receiver reads it");
        }
    }
    kinds
}

/// A frame to IPC, and back: the same octets, all of them.
fn and_back(octets: &[u8]) -> Vec<&'static str> {
    let Ok(f) = Frame::decode(octets, BODY_LIMIT) else {
        return vec!["not-a-frame"];
    };
    let (session, remaining) = match &f.message.head {
        Head::Request(h) => (h.session, h.remaining),
        Head::Answer(_) => (0, NonZeroU64::MIN),
    };
    let (ipc, place) = match arrive(&f, NonZeroU64::MAX) {
        Ok(arrived) => arrived,
        Err(e) => return vec![refusal(e, &TRANSLATE_ERRORS)],
    };
    let m = Ipc::decode(&ipc).expect("a local receiver reads it");
    let received = f.caps.count() + u8::from(place == Place::Spilled);
    assert_eq!(m.own_caps(received), Ok(f.caps.count()));
    let body = |_| f.message.body.to_vec();
    let again = leave(&m, body, received, f.caps, session, remaining);
    assert_eq!(again, Some(Ok(octets.to_vec())));
    vec!["from-a-frame"]
}

/// `rpc-translate` (module docs).
pub fn translate(data: &[u8]) {
    translate_kinds(data);
}

/// The kinds an input reaches in `rpc-translate`: none if it is too short.
pub fn translate_kinds(data: &[u8]) -> Vec<&'static str> {
    let Some((prefix, message)) = data.split_at_checked(PREFIX) else {
        return Vec::new();
    };
    let word = |at: usize| u64::from_be_bytes(prefix[at..at + 8].try_into().expect("8 octets"));
    let (session, left, round_trip) = (word(2), word(10), word(18));
    let Some(remaining) = check_deadline(left, round_trip) else {
        return vec!["late"];
    };
    if prefix[0] & 1 != 0 {
        return and_back(message);
    }
    // Bits 1 and 2 say how many capabilities, bit 3 that one came that has
    // no descriptor, and octet 1 which kinds they are.
    let own = prefix[0] >> 1 & 3;
    let extra = prefix[0] >> 3 & 1 != 0;
    let mut caps = Caps::NONE;
    for i in 0..own {
        let export = session.wrapping_add(u64::from(i));
        let rights = Rights(prefix[1] >> 6 << 2 | 2);
        let d = match prefix[1] >> (2 * i) & 3 {
            0 => CapDesc::Memory {
                export,
                size: round_trip,
            },
            1 => CapDesc::Receiver { export, rights },
            _ => CapDesc::Sender { export, rights },
        };
        caps.push(d).expect("at most three");
    }
    there(message, (own, extra), caps, session, remaining)
}

/// An input of `rpc-translate`.
fn translate_input(mode: u8, left: u64, message: &[u8]) -> Vec<u8> {
    let mut b = vec![mode, 0b1100_0110];
    for n in [0x5152_5354_5556_5758, left, 20_000_000] {
        b.extend(n.to_be_bytes());
    }
    b.extend(message);
    b
}

/// `rpc-translate`'s generated seeds: every message on kernel IPC and every
/// frame in `grammars/call-header.vectors`; capabilities, with one that has
/// no descriptor; bodies at the length that spills, and at the limit; the
/// longest headers; and a deadline that has passed.
pub fn translate_seeds() -> Vec<(String, Vec<u8>)> {
    const LEFT: u64 = 5_000_000_000;
    let mut out = Vec::new();
    for (name, rule, _, octets) in vectors() {
        match rule.as_str() {
            "ipc-message" => out.push((name, translate_input(0, LEFT, &octets))),
            "rpc-frame" => out.push((name, translate_input(1, LEFT, &octets))),
            _ => {}
        }
    }
    let request = |flags: u8, blocks: usize, body: &[u8]| {
        let mut m = vec![1, kind::REQUEST, 0, flags, 1, 2, 4 + blocks as u8, 0];
        m.extend(LEFT.to_be_bytes());
        m.extend(0x10..0x20u8);
        m.extend([2, 0, 0, 0, 0, 0, 0, 0].repeat(blocks));
        m.extend(body);
        m
    };
    let answer = |answer: Answer, n: usize| {
        let (code, flags) = match answer {
            Answer::Reply { stream } => (kind::REPLY, 2 * u8::from(stream)),
            Answer::Error => (kind::ERROR, 0),
            Answer::Item => (kind::ITEM, 0),
            Answer::End => (kind::END, 0),
        };
        let mut m = vec![1, code, 0, flags, 1, 2, 1, 0];
        m.resize(8 + n, 1);
        m
    };
    let spill = |n: u32| [4096u64.to_be_bytes(), u64::from(n).to_be_bytes()].concat();
    let mut add = |name: &str, mode: u8, left: u64, message: &[u8]| {
        out.push((name.into(), translate_input(mode, left, message)));
    };
    add("late", 0, 0, &request(0, 0, b"body"));
    // The seeds' round trip is 20 ms.
    add("as-late-as-the-way", 0, 20_000_000, &request(0, 0, b"body"));
    add("little-time", 0, 20_000_001, &request(0, 0, b"body"));
    add("all-the-time", 0, u64::MAX, &request(0, 0, b"body"));
    for own in 0..=3 {
        add(
            &format!("{own}-capabilities"),
            own << 1,
            LEFT,
            &request(0, 0, b"body"),
        );
    }
    add(
        "a-capability-too-many",
        1 << 3,
        LEFT,
        &request(0, 0, b"body"),
    );
    add("full-header", 0, LEFT, &request(0, 28, b""));
    add(
        "fullest-header-that-goes",
        0,
        LEFT,
        &request(0, 27, b"body"),
    );
    add("spilled-for-nothing", 0, LEFT, &request(1, 0, &spill(40)));
    add(
        "spilled-at-the-limit",
        0,
        LEFT,
        &request(1, 0, &spill(BODY_LIMIT)),
    );
    add(
        "spilled-over-the-limit",
        0,
        LEFT,
        &request(1, 0, &spill(BODY_LIMIT + 1)),
    );
    let reply = Answer::Reply { stream: false };
    add("reply-that-fits", 3 << 1, LEFT, &answer(reply, IPC_BODY));
    add(
        "reply-that-has-no-place",
        3 << 1,
        LEFT,
        &answer(reply, IPC_BODY + 1),
    );
    for a in [Answer::Error, Answer::Item, Answer::End] {
        let m = answer(a, IPC_BODY + 1);
        add(&format!("long-{}", type_name(m[1], false)), 0, LEFT, &m);
        let mode = 1 << 1;
        add(
            &format!("{}-with-capability", type_name(m[1], false)),
            mode,
            LEFT,
            &m,
        );
    }
    let opening = answer(Answer::Reply { stream: true }, 12);
    add("opening-reply", 1 << 1, LEFT, &opening);
    // A bad node's frames: a long error reply, and three capabilities with a
    // body that doesn't fit.
    let framed = |caps: usize, m: &[u8]| {
        let mut f = ((4 + 24 * caps + m.len()) as u32).to_be_bytes().to_vec();
        f.extend([caps as u8, 0, 0, 0]);
        for i in 0..caps as u8 {
            f.extend([2, 15, 0, 0, 0, 0, 0, 0]);
            f.extend([0, 0, 0, 0, 0, 0, 0, i]);
            f.extend([0; 8]);
        }
        f.extend(m);
        f
    };
    add(
        "long-error-frame",
        1,
        LEFT,
        &framed(0, &answer(Answer::Error, IPC_BODY + 1)),
    );
    add(
        "no-place-frame",
        1,
        LEFT,
        &framed(3, &answer(reply, IPC_BODY + 1)),
    );
    add(
        "spilling-frame",
        1,
        LEFT,
        &framed(2, &answer(reply, IPC_BODY + 1)),
    );
    let most = TRANSLATE_MAX - PREFIX;
    add("max-len", 0, LEFT, &request(0, 0, &vec![0x5A; most - 32]));
    out
}
