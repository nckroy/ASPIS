// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every refusal is reached, by one input each, and has its own name and
//! the system error that the specification gives it. Every refused request
//! can be answered with that error.

mod common;

use aspis_call::{
    Error, MAX_MESSAGE, VERSION,
    header::{Message, ResponseHead, kind},
    protocol::{ProtocolMethod, ProtocolReply, ProtocolRequest},
    stream::{StreamBatch, StreamEnd},
};
use common::{Rng, blocks, encoded, messages, mutate};
use idl_rt::{
    envelope::{self, Fields},
    error::{Outcome, RpcError},
    wire::EncodeCx,
};

/// A message of [`messages`], by name, with one octet changed.
fn message(name: &str, at: usize, v: u8) -> Option<Error> {
    let blocks = blocks();
    let all = messages(&blocks);
    let (_, m) = all.iter().find(|(n, _)| *n == name).unwrap();
    let mut octets = encoded(|w| m.encode(w)).unwrap();
    octets[at] = v;
    Message::decode(&octets).err()
}

fn next(body: &[u8]) -> Option<Error> {
    ProtocolRequest::decode(ProtocolMethod::StreamNext, body, 0).err()
}

fn dup(body: &[u8], caps: u8) -> Option<Error> {
    ProtocolReply::decode(ProtocolMethod::SessionDup, body, caps).err()
}

fn batch(body: &[u8]) -> Option<Error> {
    StreamBatch::decode(body).err()
}

#[test]
fn every_kind_is_reached() {
    let twice = [
        &[0, 0, 0, 2][..],
        &[2, 0, 0, 0, 0, 0, 0, 0, 1],
        &[2, 0, 0, 0, 0, 0, 0, 0, 1],
    ]
    .concat();
    let reached = [
        Message::decode(&[VERSION]).err(),
        next(&[1; 17]),
        message("reply", 0, 2),
        message("reply", 1, 7),
        message("error reply", 3, 1),
        Message::decode(&[VERSION, 2, 0, 0, 0, 0, 1, 0]).err(),
        message("reply", 6, 2),
        message("reply", 7, 1),
        message("request with extensions", 32, 0),
        message("request with extensions", 34, 1),
        message("request with extensions", 64, 0xFF),
        message("request", 3, 1),
        message("spilled reply", 20, 1),
        dup(&[0; 5], 2),
        next(&[0; 16]),
        next(&[vec![1; 12], vec![0; 4]].concat()),
        dup(&[0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0], 1),
        batch(&[0, 0, 0, 1, 4]),
        batch(&twice),
        StreamEnd::decode(&[4]).err(),
    ];
    assert_eq!(reached, Error::ALL.map(Some));
}

#[test]
fn names_differ() {
    let mut names = Error::ALL.map(Error::name);
    names.sort_unstable();
    assert!(names.windows(2).all(|w| w[0] != w[1]));
}

#[test]
fn system_errors() {
    for e in Error::ALL {
        let rpc = e.rpc();
        assert_eq!(
            idl_rt::error::AppError::outcome(&rpc),
            Outcome::Refused,
            "{e:?}"
        );
        match (e, rpc) {
            (Error::Version, RpcError::ProtocolUnsupported(d)) => assert_eq!(d.highest, VERSION),
            (Error::TooLarge, RpcError::TooLarge(d)) => assert_eq!(d.limit, MAX_MESSAGE),
            (_, RpcError::Malformed(_)) => {}
            (e, rpc) => panic!("{e:?} is {rpc:?}"),
        }
    }
}

/// The error reply to a refused request: the head that
/// [`ResponseHead::error_to`] makes, and the refusal's system error.
fn error_reply(request: &[u8], why: Error) -> Vec<u8> {
    let rpc = why.rpc();
    let fields = Fields {
        outcome: rpc.outcome(),
        disposition: rpc.disposition(),
        key: rpc.key(),
        cause: None,
        retry_after: None,
    };
    encoded(|w| {
        ResponseHead::error_to(request).encode(w, None)?;
        envelope::encode(w, &fields, &mut |w| rpc.encode_detail(w, &EncodeCx::ANY))
    })
    .unwrap()
}

/// Answers `request`, refused for `why`, and reads the answer as its client
/// does: an error reply of version 1, with a valid envelope, that echoes
/// the method the request has at octets 4 and 5, or 0 if it ends before.
fn answer(request: &[u8], why: Error) {
    let reply = error_reply(request, why);
    let Ok(Message::Response(r)) = Message::decode(&reply) else {
        panic!("{why:?}: the reply isn't one: {reply:02x?}");
    };
    assert_eq!(reply[..2], [VERSION, kind::ERROR]);
    let echo = request.get(4..6).unwrap_or(&[0, 0]);
    assert_eq!(reply[4..6], *echo, "{why:?}: {request:02x?}");
    let e = envelope::decode(r.body.inline()).unwrap();
    assert_eq!((e.outcome, e.key), (Outcome::Refused, why.rpc().key()));
}

/// Every request in [`messages`].
fn requests() -> Vec<Vec<u8>> {
    let blocks = blocks();
    messages(&blocks)
        .iter()
        .filter(|(_, m)| matches!(m, Message::Request(_)))
        .map(|(_, m)| encoded(|w| m.encode(w)).unwrap())
        .collect()
}

/// A server can answer every request it refuses, whichever refusal it is
/// and whatever the request's octets: every request cut at each length of
/// its header, each octet of word 0 set to every value, with the request's
/// own method and with method 0, and mutants. Between them they reach every
/// refusal a request's decoder has.
#[test]
fn every_refused_request_can_be_answered() {
    let mut answered = Vec::new();
    let mut check = |d: &[u8]| {
        if let Err(why) = Message::decode(d) {
            answer(d, why);
            if !answered.contains(&why) {
                answered.push(why);
            }
        }
    };
    let seeds = requests();
    for good in &seeds {
        let mut unnamed = good.clone();
        unnamed[4..6].fill(0);
        for d in [good, &unnamed] {
            for n in 0..usize::from(d[6]) * 8 {
                check(&d[..n]);
            }
            for at in 0..8 {
                for v in 0..=255 {
                    let mut d = d.clone();
                    d[at] = v;
                    check(&d);
                }
            }
        }
    }
    let mut rng = Rng(0x00C1_8E44);
    for _ in 0..50_000 {
        let mut d = seeds[rng.below(seeds.len())].clone();
        mutate(&mut rng, &mut d);
        check(&d);
    }
    for why in [
        Error::Truncated,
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
    ] {
        assert!(answered.contains(&why), "{why:?} is never answered");
    }
}

/// So can a request whose header is good and whose body, or capability
/// count, is refused later: every kind of refusal, under the least, the
/// largest and no method.
#[test]
fn every_kind_has_an_answer() {
    for why in Error::ALL {
        for method in [0, 1, ProtocolMethod::StreamNext.number(), u16::MAX] {
            let [a, b] = method.to_be_bytes();
            answer(&[VERSION, kind::REQUEST, 0, 0, a, b, 4, 0], why);
        }
        answer(&[], why);
    }
}

/// A request of a version this crate doesn't know is answered in version 1:
/// `protocol_unsupported`, with the method that word 0 has in every
/// version.
#[test]
fn an_unknown_version_is_answered() {
    for mut d in requests() {
        for version in [0, 2, 0xFF] {
            d[0] = version;
            assert_eq!(Message::decode(&d), Err(Error::Version));
            answer(&d, Error::Version);
            assert_eq!(ResponseHead::error_to(&d).method, 0x0102);
        }
    }
}
