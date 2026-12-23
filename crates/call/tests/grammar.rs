// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The decoders against `grammars/call-header.abnf` (ADR 0013, rule 6; ADR
//! 0068, rule 5): they agree with every vector of a rule they decode, and
//! with the grammar on changed vectors. The few messages that a receiver
//! refuses beyond the grammar are listed. The rules for traffic between
//! network servers are held to it in crates/rpc/tests/grammar.rs (C29).

mod common;

use std::{collections::BTreeMap, fs, path::PathBuf};

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_call::{
    Error,
    extension::{Extension, Extensions},
    header::Message,
    protocol::{ProtocolMethod, ProtocolReply, ProtocolRequest},
    spill::SpillRef,
    stream::{StreamBatch, StreamEnd, StreamOpen},
};
use common::{Rng, encoded, mutate};
use idl_rt::{
    envelope::{self, Fields, MAX_ENVELOPE},
    error::{Disposition, ErrorKey, Outcome},
};

fn read(name: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../grammars");
    fs::read(dir.join(name)).unwrap()
}

fn load() -> Grammar {
    let mut resolve = |n: &str| Some(read(&format!("{n}.abnf")));
    let text = read("call-header.abnf");
    Grammar::load("call-header", &text, &mut resolve, &LoadOptions::default()).unwrap()
}

fn load_vectors() -> Vec<vectors::Vector> {
    vectors::parse(&read("call-header.vectors"))
        .unwrap()
        .vectors
}

/// What the decoder of `rule` says about `b`, sent with `caps`
/// capabilities. None for the rules that no decoder here reads alone.
fn ours(rule: &str, b: &[u8], caps: u8) -> Option<Result<(), Error>> {
    let request = |m| ProtocolRequest::decode(m, b, caps).map(drop);
    let reply = |m| ProtocolReply::decode(m, b, caps).map(drop);
    // One block, where the decoder reads any number of them.
    let block = |trace: bool| {
        let e = Extensions::decode(b)?;
        let all: Vec<_> = e.iter().collect();
        match all[..] {
            [Extension::Trace(_)] => Ok(()),
            [_] if !trace => Ok(()),
            _ => Err(Error::Extension),
        }
    };
    Some(match rule {
        "ipc-message" => Message::decode(b).map(drop),
        "spill-ref" => SpillRef::decode(b).map(drop),
        "extension" => block(false),
        "trace-ext" => block(true),
        "stream-next" => request(ProtocolMethod::StreamNext),
        "stream-close" => request(ProtocolMethod::StreamClose),
        "stream-ready" => request(ProtocolMethod::StreamReady),
        "session-close" => request(ProtocolMethod::SessionClose),
        "session-dup" => request(ProtocolMethod::SessionDup),
        "session-exported" => request(ProtocolMethod::SessionExported),
        "stream-close-rep" => reply(ProtocolMethod::StreamClose),
        "session-close-rep" => reply(ProtocolMethod::SessionClose),
        "session-exported-rep" => reply(ProtocolMethod::SessionExported),
        "stream-ready-rep" => reply(ProtocolMethod::StreamReady),
        "session-dup-rep" => reply(ProtocolMethod::SessionDup),
        "stream-open" => match StreamOpen::decode(b) {
            // The method's results, which the prefix's rule doesn't have.
            Ok((_, rest)) if !rest.is_empty() => Err(Error::Trailing),
            r => r.map(drop),
        },
        "stream-batch" => StreamBatch::decode(b).map(drop),
        "stream-end" => StreamEnd::decode(b).map(drop),
        "error" => envelope::decode(b).map(drop).map_err(|_| Error::Envelope),
        _ => return None,
    })
}

/// The refusals that the grammar doesn't share: what a receiver can't act
/// on, and a cause that isn't an envelope or is nested too deep, which the
/// grammar leaves to prose.
fn beyond(e: Error) -> bool {
    matches!(
        e,
        Error::CriticalExtension | Error::SpillDescriptor | Error::TooLarge | Error::Envelope
    )
}

#[test]
fn decoders_agree_with_the_vectors() {
    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    let mut refused = Vec::new();
    for v in load_vectors() {
        let Some(got) = ours(&v.rule, &v.octets, v.caps) else {
            continue;
        };
        *checked.entry(v.rule.clone()).or_default() += 1;
        match got {
            Err(e) if v.tag == vectors::Tag::Ok && beyond(e) => refused.push((v.rule, e)),
            _ => assert_eq!(
                got.is_ok(),
                v.tag == vectors::Tag::Ok,
                "line {}: {}: {got:?}",
                v.line,
                v.rule
            ),
        }
    }
    let refused: Vec<_> = refused.iter().map(|(r, e)| (r.as_str(), *e)).collect();
    // The vectors that say "Refused by the decoder", in the file's order,
    // and the critical extension block alone.
    assert_eq!(
        refused,
        [
            ("ipc-message", Error::CriticalExtension),
            ("ipc-message", Error::CriticalExtension),
            ("extension", Error::CriticalExtension),
            ("ipc-message", Error::TooLarge),
            ("ipc-message", Error::TooLarge),
            ("ipc-message", Error::TooLarge),
            ("ipc-message", Error::SpillDescriptor),
            ("ipc-message", Error::SpillDescriptor),
            ("ipc-message", Error::SpillDescriptor),
            ("error", Error::Envelope),
            ("error", Error::Envelope),
            ("stream-end", Error::Envelope),
        ]
    );
    assert_eq!(checked.len(), 19, "{checked:?}");
    assert!(checked.values().all(|&n| n >= 2), "{checked:?}");
}

/// Every vector cut short at each length, and 300 mutants of it, against
/// the grammar's own verdict.
#[test]
fn decoders_agree_on_near_misses() {
    let g = load();
    let mut rng = Rng(0x00C1_8ABF);
    let (mut accepted, mut rejected) = (0, 0);
    for v in load_vectors() {
        if ours(&v.rule, &v.octets, v.caps).is_none() {
            continue;
        }
        let rule = g.rule(&v.rule).unwrap();
        let cx = Context {
            caps: v.caps,
            unwrapped: v.unwrapped,
        };
        let mut check = |b: &[u8]| {
            let want = g.matches_constrained(rule, b, &cx).unwrap();
            let got = ours(&v.rule, b, v.caps).unwrap();
            assert!(
                got.is_ok() == want || (want && got.is_err_and(beyond)),
                "{}: the grammar says {want}, the decoder {got:?}: {b:02x?}",
                v.rule
            );
            *(if want { &mut accepted } else { &mut rejected }) += 1;
        };
        for n in 0..v.octets.len() {
            check(&v.octets[..n]);
        }
        for _ in 0..300 {
            let mut b = v.octets.clone();
            mutate(&mut rng, &mut b);
            check(&b);
        }
    }
    assert!(
        accepted > 5_000 && rejected > 20_000,
        "{accepted}, {rejected}"
    );
}

/// An envelope may be 768 octets and no longer. The vector file can't
/// show it, since the Python checker can't judge an envelope that long.
#[test]
fn the_longest_envelope() {
    let g = load();
    let fields = Fields {
        outcome: Outcome::Failed,
        disposition: Disposition::NONE,
        key: ErrorKey {
            interface: [7; 32],
            major: 1,
            code: 3,
        },
        cause: None,
        retry_after: None,
    };
    let detail = |n: usize| vec![b'a'; n];
    let empty = encoded(|w| envelope::encode(w, &fields, &mut |_| Ok(()))).unwrap();
    let most = detail(MAX_ENVELOPE - empty.len());
    let at = encoded(|w| envelope::encode(w, &fields, &mut |w| w.put(&most))).unwrap();
    assert_eq!(at.len(), MAX_ENVELOPE);
    // One octet more of detail, which the encoder refuses to write.
    let mut over = at.clone();
    over[38..42].copy_from_slice(&(most.len() as u32 + 1).to_be_bytes());
    over.insert(42, b'a');
    for (envelope, ok) in [(at, true), (over, false)] {
        let end = [&[4][..], &envelope].concat();
        for (rule, b) in [("error", &envelope), ("stream-end", &end)] {
            let r = g.rule(rule).unwrap();
            assert_eq!(g.matches(r, b), Ok(true), "{rule}");
            let cx = Context::default();
            assert_eq!(g.matches_constrained(r, b, &cx), Ok(ok), "{rule}");
            assert_eq!(ours(rule, b, 0).unwrap().is_ok(), ok, "{rule}");
        }
    }
}
