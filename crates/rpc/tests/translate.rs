// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! From kernel IPC to RPC and back (ADR 0064, rule 13; ADR 0068, rule 6):
//! the method, the request ID, the flags, the extensions, the body and the
//! capabilities stay, the header's length is what it was, and nothing says
//! "spilled" between the nodes.

mod common;

use core::num::NonZeroU64;

use aspis_call::{
    MAX_INLINE, MAX_MESSAGE,
    extension::Extensions,
    header::{
        Answer, Body, Info, Message as Ipc, Request, RequestHead, RequestId, Response, ResponseHead,
    },
    spill::SpillRef,
};
use aspis_rpc::{
    BODY_LIMIT, Error,
    cap::{CapDesc, Caps},
    frame::{Frame, Front},
    message::Head,
    translate::{AnswerError, Incoming, Place, answer_in, answer_out, request_in, request_out},
};
use common::{Rng, encoded};
use idl_rt::{
    cap::Rights,
    error::{Outcome, RpcError},
    wire::EncodeError,
};

const SESSION: u64 = 0x5152_5354_5556_5758;
const REPLY: Answer = Answer::Reply { stream: false };

fn remaining() -> NonZeroU64 {
    NonZeroU64::new(1_000_000_000).unwrap()
}

fn deadline() -> NonZeroU64 {
    NonZeroU64::new(0x3132_3334_3536_3738).unwrap()
}

/// A message on kernel IPC as a receiver has it: its octets, how many
/// capabilities came with it, and the memory object of a body that spilled.
struct Sent {
    octets: Vec<u8>,
    received: u8,
    object: Vec<u8>,
}

impl Sent {
    fn message(&self) -> Ipc<'_> {
        Ipc::decode(&self.octets).unwrap()
    }

    /// The body, wherever it is.
    fn body(&self) -> &[u8] {
        let m = self.message();
        let body = match &m {
            Ipc::Request(r) => r.body,
            Ipc::Response(r) => r.body,
            Ipc::Cancel(_) => panic!("a cancel has no body"),
        };
        match body {
            Body::Inline(b) => b,
            Body::Spilled(s) => &self.object[s.offset as usize..][..s.length as usize],
        }
    }

    fn spilled(&self) -> bool {
        self.octets[3] & 1 != 0
    }
}

/// `body` at `offset` of a memory object, and where it is.
fn object(body: &[u8], offset: usize) -> (Vec<u8>, SpillRef) {
    let mut o = vec![0xEE; offset];
    o.extend(body);
    o.extend([0xEE; 5]);
    let at = SpillRef {
        offset: offset as u64,
        length: body.len() as u64,
    };
    (o, at)
}

/// A message with `caps` capabilities of its own, spilled or not.
fn send(head: Result<&RequestHead<'_>, &ResponseHead>, body: &[u8], caps: u8, spill: bool) -> Sent {
    let (object, at) = object(body, 24);
    let at = spill.then_some(at);
    let mut octets = encoded(512, |w| match head {
        Ok(h) => h.encode(w, at.as_ref()),
        Err(h) => h.encode(w, at.as_ref()),
    })
    .unwrap();
    if !spill {
        octets.extend(body);
    }
    Sent {
        octets,
        received: caps + u8::from(spill),
        object,
    }
}

/// The frame that goes to the other node.
fn to_frame(sent: &Sent, caps: Caps) -> Result<Vec<u8>, Error> {
    let out = match &sent.message() {
        Ipc::Request(r) => request_out(r, sent.received, caps, SESSION, remaining(), BODY_LIMIT)?,
        Ipc::Response(r) => answer_out(r, sent.received, caps, BODY_LIMIT)?,
        Ipc::Cancel(_) => panic!("a cancel is a reset"),
    };
    let mut frame = encoded(Front::MAX_LEN, |w| out.front.encode(w)).unwrap();
    assert_eq!(frame.len(), out.front.octets());
    frame.extend(sent.body());
    Ok(frame)
}

/// What the other node gives its manager or client.
fn from_frame(octets: &[u8]) -> (Sent, Caps) {
    let frame = Frame::decode(octets, BODY_LIMIT).unwrap();
    let body = frame.message.body;
    let count = frame.caps.count();
    let incoming = match &frame.message.head {
        Head::Request(h) => request_in(h, body.len(), count, deadline()).unwrap(),
        Head::Answer(h) => answer_in(h, body.len(), count).unwrap(),
    };
    let (object, at) = object(body, 4096);
    let spilled = incoming.place == Place::Spilled;
    let at = spilled.then_some(at);
    let mut octets = encoded(512, |w| incoming.encode(w, at.as_ref())).unwrap();
    if !spilled {
        octets.extend(body);
    }
    let sent = Sent {
        octets,
        received: count + u8::from(spilled),
        object,
    };
    (sent, frame.caps)
}

/// Extensions of just `words` words, which nobody knows, in blocks of any
/// length.
fn blocks(rng: &mut Rng, mut words: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while words > 0 {
        let n = 1 + rng.below(words);
        out.extend([2 + rng.below(0x7E) as u8, n as u8 - 1]);
        out.extend(rng.octets(n * 8 - 2));
        words -= n;
    }
    out
}

fn descriptors(rng: &mut Rng, n: u8) -> Caps {
    let all: Vec<_> = (0..n)
        .map(|_| {
            let export = rng.next();
            let rights = Rights(rng.below(8) as u8 * 2);
            match rng.below(3) {
                0 => CapDesc::Sender { export, rights },
                1 => CapDesc::Receiver { export, rights },
                _ => CapDesc::Memory {
                    export,
                    size: rng.next(),
                },
            }
        })
        .collect();
    Caps::new(&all).unwrap()
}

/// 20,000 seeded messages there and back, with each header length and 0 to 3
/// capabilities.
#[test]
fn there_and_back() {
    let mut rng = Rng(0x00C2_9717);
    let mut seen = [[0usize; 4]; 28];
    let (mut answers, mut inlined, mut spilled) = (0, 0, 0);
    let mut done = 0;
    while done < 20_000 {
        let words = done % 28;
        let caps = (done / 28 % 4) as u8;
        let answer = match rng.below(12) {
            0 => Some(REPLY),
            1 => Some(Answer::Reply { stream: true }),
            2 if caps == 0 => Some(Answer::Item),
            3 if caps == 0 => Some(Answer::Error),
            4 if caps == 0 => Some(Answer::End),
            _ => None,
        };
        let ext = blocks(&mut rng, if answer.is_some() { 0 } else { words });
        let header = if answer.is_some() { 8 } else { 32 + ext.len() };
        let room = MAX_INLINE - header;
        let may_spill = caps < 3 && !matches!(answer, Some(Answer::Error | Answer::End));
        let len = match rng.below(4) {
            0 => rng.below(room + 1),
            1 => room - rng.below(17).min(room),
            2 if may_spill => room + 1 + rng.below(16),
            3 if may_spill => rng.below(6_000),
            _ => rng.below(40),
        };
        // A sender may spill a body that would have fit.
        let spill = len > room || (may_spill && rng.below(4) == 0);
        let body = rng.octets(len);
        // Any informational flags, known or not.
        let info = Info(rng.next() as u8);
        let method = 1 + rng.below(0xFFFF) as u16;
        let mut id = [0; 16];
        id.copy_from_slice(&rng.octets(16));
        let request = RequestHead {
            info,
            method,
            deadline: rng.next(),
            id: RequestId(id),
            extensions: Extensions::decode(&ext).unwrap(),
        };
        let response = answer.map(|answer| ResponseHead {
            answer,
            info,
            method,
        });
        let head = response.as_ref().map_or(Ok(&request), Err);
        let sent = send(head, &body, caps, spill);
        let descs = descriptors(&mut rng, caps);

        let frame = to_frame(&sent, descs).unwrap();
        let (got, got_caps) = from_frame(&frame);

        assert_eq!(got_caps, descs);
        assert_eq!(got.body(), body);
        assert_eq!(got.spilled(), len > room, "it spills only what doesn't fit");
        assert_eq!(got.received, caps + u8::from(len > room));
        let mut want = sent.octets[..header].to_vec();
        want[3] = want[3] & !1 | u8::from(len > room);
        if answer.is_none() {
            want[8..16].copy_from_slice(&deadline().get().to_be_bytes());
            seen[words][usize::from(caps)] += 1;
        } else {
            answers += 1;
        }
        assert_eq!(got.octets[..header], want, "all of the header but word 1");
        inlined += usize::from(sent.spilled() && !got.spilled());
        spilled += usize::from(got.spilled());
        done += 1;
    }
    assert!(seen.iter().flatten().all(|&n| n > 50), "{seen:?}");
    assert!(answers > 1_000 && inlined > 500 && spilled > 500);
}

/// The octets of a request between the nodes: word 0's length has the
/// session's word, word 1 the time left, word 4 the session, and the rest is
/// as it was.
#[test]
fn the_octets_between_the_nodes() {
    let ext = [0x7F, 0, 1, 2, 3, 4, 5, 6];
    let head = RequestHead {
        info: Info(0xC1),
        method: 0x0102,
        deadline: 77,
        id: RequestId([7; 16]),
        extensions: Extensions::decode(&ext).unwrap(),
    };
    let sent = send(Ok(&head), b"body", 0, false);
    let frame = to_frame(&sent, Caps::NONE).unwrap();
    let mut want = vec![0, 0, 0, 4 + 48 + 4, 0, 0, 0, 0];
    want.extend([1, 1, 0xC1, 0, 1, 2, 6, 0]);
    want.extend(1_000_000_000u64.to_be_bytes());
    want.extend([7; 16]);
    want.extend(SESSION.to_be_bytes());
    want.extend(ext);
    want.extend(b"body");
    assert_eq!(frame, want);
}

#[test]
fn the_spilled_bit_never_leaves_the_node() {
    let request = RequestHead {
        info: Info(0xFF),
        method: 0x0102,
        deadline: 0,
        id: RequestId([7; 16]),
        extensions: Extensions::NONE,
    };
    let reply = |stream| ResponseHead {
        answer: Answer::Reply { stream },
        info: Info(0xFF),
        method: 0x0102,
    };
    let body = [0x5A; 2_000];
    for (head, flags) in [
        (Ok(&request), 0),
        (Err(&reply(false)), 0),
        (Err(&reply(true)), 2),
    ] {
        let sent = send(head, &body, 0, true);
        assert_eq!(sent.octets[3], flags | 1);
        let frame = to_frame(&sent, Caps::NONE).unwrap();
        assert_eq!(frame[8 + 3], flags, "word 0's must-understand flags");
        assert_eq!(frame[frame.len() - body.len()..], body);
    }
}

#[test]
fn the_headers_length_is_restored() {
    let mut rng = Rng(0x00C2_9718);
    for words in 0..=27 {
        let ext = blocks(&mut rng, words);
        let head = RequestHead {
            info: Info::NONE,
            method: 0x0102,
            deadline: 0,
            id: RequestId([7; 16]),
            extensions: Extensions::decode(&ext).unwrap(),
        };
        let sent = send(Ok(&head), b"body", 0, false);
        assert_eq!(usize::from(sent.octets[6]), 4 + words);
        let frame = to_frame(&sent, Caps::NONE).unwrap();
        assert_eq!(usize::from(frame[8 + 6]), 5 + words);
        // The octet itself, before anything decodes it.
        let f = Frame::decode(&frame, BODY_LIMIT).unwrap();
        let Head::Request(h) = &f.message.head else {
            panic!()
        };
        let back = request_in(h, 4, 0, deadline()).unwrap();
        let octets = encoded(512, |w| back.encode(w, None)).unwrap();
        assert_eq!(usize::from(octets[6]), 4 + words);
        assert_eq!(octets.len(), 32 + ext.len());
    }
}

fn request<'a>(id: [u8; 16], extensions: Extensions<'a>, body: Body<'a>) -> Request<'a> {
    Request {
        head: RequestHead {
            info: Info::NONE,
            method: 0x0102,
            deadline: 0,
            id: RequestId(id),
            extensions,
        },
        body,
    }
}

/// What can't go out, each before anything is sent.
#[test]
fn what_cannot_leave_the_node() {
    let one = CapDesc::Sender {
        export: 1,
        rights: Rights::WRITE,
    };
    let caps = |n: usize| Caps::new(&vec![one; n]).unwrap();
    let out = |r: &Request<'_>, received, n, limit| {
        request_out(r, received, caps(n), SESSION, remaining(), limit).map(drop)
    };
    let inline = |b| request([7; 16], Extensions::NONE, Body::Inline(b));
    let spilled = |length| {
        let at = SpillRef { offset: 0, length };
        request([7; 16], Extensions::NONE, Body::Spilled(at))
    };

    // The kernel's own requests, and a header with no room for the session.
    let kernel = request([0; 16], Extensions::NONE, Body::Inline(b""));
    assert_eq!(out(&kernel, 0, 0, BODY_LIMIT), Err(Error::RequestId));
    for (words, want) in [(27, Ok(())), (28, Err(Error::HeaderFull))] {
        let ext = [2, 0, 0, 0, 0, 0, 0, 0].repeat(words);
        let r = request(
            [7; 16],
            Extensions::decode(&ext).unwrap(),
            Body::Inline(b""),
        );
        assert_eq!(out(&r, 0, 0, BODY_LIMIT), want);
    }

    // As many descriptors as capabilities, less a spilled body's object.
    for received in 0..=4u8 {
        for n in 0..=3 {
            let fits = usize::from(received) == n && received < 4;
            assert_eq!(out(&inline(b""), received, n, BODY_LIMIT).is_ok(), fits);
            let fits = usize::from(received) == n + 1 && received < 4;
            assert_eq!(out(&spilled(1_000), received, n, BODY_LIMIT).is_ok(), fits);
        }
    }

    // Bodies at each limit and one past it. The session's word counts.
    let limit = u64::from(BODY_LIMIT);
    assert_eq!(out(&spilled(limit), 1, 0, BODY_LIMIT), Ok(()));
    let over = out(&spilled(limit + 1), 1, 0, BODY_LIMIT);
    assert_eq!(over, Err(Error::TooLarge));
    let most = u64::from(MAX_MESSAGE) - 40;
    assert_eq!(out(&spilled(most), 1, 0, MAX_MESSAGE), Ok(()));
    let over = out(&spilled(most + 1), 1, 0, MAX_MESSAGE);
    assert_eq!(over, Err(Error::TooLarge));

    // An answer that carries no capability of its own.
    for answer in [Answer::Error, Answer::Item, Answer::End] {
        let r = Response {
            head: ResponseHead {
                answer,
                info: Info::NONE,
                method: 0x0102,
            },
            body: Body::Inline(b""),
        };
        assert!(answer_out(&r, 0, Caps::NONE, BODY_LIMIT).is_ok());
        let with = answer_out(&r, 1, caps(1), BODY_LIMIT);
        assert_eq!(with, Err(AnswerError::NotSent(Error::Capabilities)));
    }
}

/// A method that ran is never reported as refused, and never as one that
/// didn't reach its manager: the caller would send the call again. Here its
/// reply is too large for the network, or for a client.
#[test]
fn an_answer_that_is_lost_is_not_a_refusal() {
    let head = ResponseHead {
        answer: REPLY,
        info: Info::NONE,
        method: 0x0102,
    };
    let reply = |length| Response {
        head,
        body: Body::Spilled(SpillRef { offset: 0, length }),
    };
    let limit = u64::from(BODY_LIMIT);
    assert!(answer_out(&reply(limit), 1, Caps::NONE, BODY_LIMIT).is_ok());
    let sent = answer_out(&reply(300 * 1024), 1, Caps::NONE, BODY_LIMIT).unwrap_err();
    assert_eq!(sent, AnswerError::NotSent(Error::TooLarge));
    let taken = answer_in(&head, MAX_MESSAGE as usize, 0).unwrap_err();
    assert_eq!(taken, AnswerError::NotTaken(Error::TooLarge));

    for e in Error::ALL {
        let (outcome, error) = AnswerError::NotSent(e).report();
        assert_eq!((outcome, error.outcome()), (Outcome::Failed, outcome));
        assert!(matches!(error, RpcError::Internal(_)));
        let (outcome, error) = AnswerError::NotTaken(e).report();
        assert_eq!(outcome, Outcome::Indeterminate);
        assert!(matches!(error, RpcError::Malformed(_)));
        assert_eq!(Error::from(AnswerError::NotSent(e)), e);
        assert_eq!(Error::from(AnswerError::NotTaken(e)), e);
        // The same error in a request does say that nothing ran.
        assert_eq!(e.rpc(BODY_LIMIT).outcome(), Outcome::Refused);
    }
}

/// What a bad peer sends that kernel IPC has no room for.
#[test]
fn what_cannot_come_in() {
    let head = |answer| ResponseHead {
        answer,
        info: Info::NONE,
        method: 0x0102,
    };
    let place = |r: Result<Incoming<'static>, AnswerError>| match r {
        Ok(i) => Ok(i.place),
        Err(AnswerError::NotTaken(e)) => Err(e),
        Err(e) => panic!("{e:?}"),
    };
    for answer in [Answer::Error, Answer::End] {
        let at = place(answer_in(&head(answer), 952, 0));
        assert_eq!(at, Ok(Place::Inline));
        let over = place(answer_in(&head(answer), 953, 0));
        assert_eq!(over, Err(Error::NoSpill));
    }
    for (caps, want) in [
        (0, Ok(Place::Spilled)),
        (2, Ok(Place::Spilled)),
        (3, Err(Error::NoSpill)),
        (4, Err(Error::Capabilities)),
    ] {
        assert_eq!(place(answer_in(&head(REPLY), 953, caps)), want, "{caps}");
    }
    assert_eq!(place(answer_in(&head(REPLY), 952, 3)), Ok(Place::Inline));
    let item = place(answer_in(&head(Answer::Item), 0, 1));
    assert_eq!(item, Err(Error::Capabilities));
    let most = MAX_MESSAGE as usize - 8;
    assert_eq!(place(answer_in(&head(REPLY), most, 0)), Ok(Place::Spilled));
    let over = place(answer_in(&head(REPLY), most + 1, 0));
    assert_eq!(over, Err(Error::TooLarge));

    // The descriptor that is written has to be the body's.
    let write = |body, spill: Option<SpillRef>| {
        let i = answer_in(&head(REPLY), body, 0).unwrap();
        encoded(64, |w| i.encode(w, spill.as_ref())).map(drop)
    };
    let at = |length| Some(SpillRef { offset: 0, length });
    assert_eq!(write(952, None), Ok(()));
    assert_eq!(write(952, at(952)), Err(EncodeError::Bounds));
    assert_eq!(write(953, None), Err(EncodeError::Bounds));
    assert_eq!(write(953, at(952)), Err(EncodeError::Bounds));
    assert_eq!(write(953, at(953)), Ok(()));
}
