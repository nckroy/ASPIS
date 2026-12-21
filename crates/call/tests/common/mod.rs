// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the framing tests share: encoding into a vector, messages of every
//! shape, and a small seeded generator.

// Each test binary uses a part of it.
#![allow(dead_code)]

use aspis_call::{
    extension::{Extensions, TraceContext},
    header::{
        Answer, Body, Cancel, Info, Message, Request, RequestHead, RequestId, Response,
        ResponseHead,
    },
    spill::SpillRef,
};
use idl_rt::wire::{EncodeError, Writer};

/// What `f` writes.
pub fn encoded(
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Result<Vec<u8>, EncodeError> {
    let mut buf = vec![0xAA; 4096];
    let mut w = Writer::new(&mut buf);
    f(&mut w)?;
    let n = w.len();
    buf.truncate(n);
    Ok(buf)
}

pub const ID: RequestId = RequestId([
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
]);

pub const SPILL: SpillRef = SpillRef {
    offset: 0x1000,
    length: 0x2345,
};

/// A trace context, sampled and random.
pub fn trace() -> TraceContext {
    TraceContext::new(0x03, [0xAB; 16], [0xCD; 8]).unwrap()
}

/// A trace context, then an unknown non-critical block of two words.
pub fn blocks() -> Vec<u8> {
    let mut b = encoded(|w| trace().encode(w)).unwrap();
    b.extend([0x7F, 1]);
    b.extend([0xEE; 14]);
    b
}

pub fn request<'a>(extensions: Extensions<'a>, body: Body<'a>) -> Request<'a> {
    Request {
        head: RequestHead {
            info: Info::NONE,
            method: 0x0102,
            deadline: 0x2122_2324_2526_2728,
            id: ID,
            extensions,
        },
        body,
    }
}

pub fn response<'a>(answer: Answer, body: Body<'a>) -> Response<'a> {
    Response {
        head: ResponseHead {
            answer,
            info: Info::NONE,
            method: 0x0102,
        },
        body,
    }
}

/// A message of every shape, by name.
pub fn messages(blocks: &[u8]) -> Vec<(&'static str, Message<'_>)> {
    let ext = Extensions::decode(blocks).unwrap();
    let body = Body::Inline(b"body");
    let spilled = Body::Spilled(SPILL);
    let reply = Answer::Reply { stream: false };
    let open = Answer::Reply { stream: true };
    let req = |e, b| Message::Request(request(e, b));
    let res = |a, b| Message::Response(response(a, b));
    let mut out = vec![
        ("request", req(Extensions::NONE, body)),
        ("empty request", req(Extensions::NONE, Body::Inline(&[]))),
        ("request with extensions", req(ext, body)),
        ("spilled request", req(Extensions::NONE, spilled)),
        ("spilled request with extensions", req(ext, spilled)),
        ("reply", res(reply, body)),
        ("empty reply", res(reply, Body::Inline(&[]))),
        ("spilled reply", res(reply, spilled)),
        ("opening reply", res(open, body)),
        ("spilled opening reply", res(open, spilled)),
        ("error reply", res(Answer::Error, body)),
        ("stream item", res(Answer::Item, body)),
        ("spilled stream item", res(Answer::Item, spilled)),
        ("stream end", res(Answer::End, body)),
        (
            "cancel",
            Message::Cancel(Cancel {
                info: Info::NONE,
                method: 0x0102,
                id: ID,
            }),
        ),
    ];
    let mut replayed = response(Answer::Error, body);
    replayed.head.info = Info::REPLAYED;
    out.push(("replayed error", Message::Response(replayed)));
    // The answer to a request whose method is 0 or missing.
    let mut unnamed = response(Answer::Error, body);
    unnamed.head.method = 0;
    out.push(("error reply with method 0", Message::Response(unnamed)));
    // Informational flags that nobody defines yet.
    let mut later = request(ext, body);
    later.head.info = Info(0xFE);
    out.push(("request with later flags", Message::Request(later)));
    let cancel = Cancel {
        info: Info(0x80),
        method: 0x0102,
        id: ID,
    };
    out.push(("cancel with a later flag", Message::Cancel(cancel)));
    out
}

/// A small seeded generator (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Changes `data` in a few places: an octet set to a small or a random
/// value, an octet removed or repeated, or the end cut off.
pub fn mutate(rng: &mut Rng, data: &mut Vec<u8>) {
    for _ in 0..=rng.below(3) {
        if data.is_empty() {
            data.push(rng.next() as u8);
            continue;
        }
        let at = rng.below(data.len());
        match rng.below(5) {
            0 => data[at] = rng.next() as u8,
            1 | 2 => data[at] = rng.below(9) as u8,
            3 if rng.below(2) == 0 => data.truncate(at),
            3 => {
                data.remove(at);
            }
            _ => data.insert(at, data[at]),
        }
    }
}

/// Runs `check` on every seed, and on 20,000 mutants of them. It returns
/// whether the decoder accepted its input; both must happen often, or the
/// mutants test one path only.
pub fn mutants(seeds: &[Vec<u8>], mut check: impl FnMut(&[u8]) -> bool) {
    for s in seeds {
        assert!(check(s), "a seed is refused: {s:02x?}");
    }
    let mut rng = Rng(0x00C1_8A11);
    let mut accepted = 0;
    for _ in 0..20_000 {
        let mut d = seeds[rng.below(seeds.len())].clone();
        mutate(&mut rng, &mut d);
        accepted += usize::from(check(&d));
    }
    assert!(
        (1_000..19_000).contains(&accepted),
        "{accepted} of 20,000 mutants were accepted"
    );
}
