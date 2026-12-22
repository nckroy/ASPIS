// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The decoders against the RPC rules of `grammars/call-header.abnf` (ADR
//! 0013, rule 6; ADR 0068, rule 5): they agree with every vector, and with
//! the reference matcher on changed vectors. The few refusals that the
//! grammar doesn't share are listed.

mod common;

use std::{collections::BTreeMap, fs, path::PathBuf};

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_call::MAX_MESSAGE;
use aspis_rpc::{
    Error,
    cap::CapDesc,
    frame::Frame,
    peer::{ExportReadReply, PeerMethod, PeerRequest},
};
use common::{Rng, encoded, mutate};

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

/// What the decoder of `rule` says about `b`. An accepted input writes back
/// as the same octets. None for the rules that this crate doesn't decode.
fn ours(rule: &str, b: &[u8]) -> Option<Result<(), Error>> {
    let request = |m| {
        PeerRequest::decode(m, b, 0)
            .map(|r| assert_eq!(encoded(b.len(), |w| r.encode(w)).as_deref(), Ok(b)))
    };
    Some(match rule {
        "rpc-frame" => Frame::decode(b, MAX_MESSAGE)
            .map(|f| assert_eq!(encoded(b.len(), |w| f.encode(w)).as_deref(), Ok(b))),
        "cap-desc" => CapDesc::decode(b)
            .map(|d| assert_eq!(encoded(b.len(), |w| d.encode(w)).as_deref(), Ok(b))),
        "export-release" => request(PeerMethod::ExportRelease),
        "export-read" => request(PeerMethod::ExportRead),
        "export-ended" => request(PeerMethod::ExportEnded),
        "peer-hello" => request(PeerMethod::PeerHello),
        "export-read-rep" => ExportReadReply::decode(b, 0)
            .map(|r| assert_eq!(encoded(b.len(), |w| r.encode(w)).as_deref(), Ok(b))),
        _ => return None,
    })
}

#[test]
fn decoders_agree_with_the_vectors() {
    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    let mut refused = Vec::new();
    for v in load_vectors() {
        let Some(got) = ours(&v.rule, &v.octets) else {
            continue;
        };
        *checked.entry(v.rule.clone()).or_default() += 1;
        match got {
            Err(e) if v.tag == vectors::Tag::Ok && e.beyond_the_grammar() => {
                refused.push((v.rule, e));
            }
            _ => assert_eq!(
                got.is_ok(),
                v.tag == vectors::Tag::Ok,
                "line {}: {}: {got:?}",
                v.line,
                v.rule
            ),
        }
    }
    // The vectors that say "Refused by C29's decoder", in the file's order.
    let refused: Vec<_> = refused.iter().map(|(r, e)| (r.as_str(), *e)).collect();
    assert_eq!(
        refused,
        [
            ("rpc-frame", Error::RequestId),
            ("rpc-frame", Error::CriticalExtension),
            ("rpc-frame", Error::Capabilities),
            ("rpc-frame", Error::Capabilities),
            ("rpc-frame", Error::Capabilities),
            ("cap-desc", Error::CapSize),
            ("cap-desc", Error::CapRights),
            ("cap-desc", Error::CapRights),
            ("cap-desc", Error::CapRights),
            ("cap-desc", Error::CapSize),
            ("cap-desc", Error::CapRights),
        ]
    );
    assert_eq!(checked.len(), 7, "{checked:?}");
    assert!(checked.values().all(|&n| n >= 3), "{checked:?}");
}

/// Every refusal that a decoder can give has a vector.
#[test]
fn each_error_has_a_vector() {
    let given: Vec<Error> = load_vectors()
        .iter()
        .filter_map(|v| ours(&v.rule, &v.octets)?.err())
        .collect();
    for e in Error::ALL {
        // These two are the translation's.
        let translation = matches!(e, Error::HeaderFull | Error::NoSpill);
        assert_eq!(given.contains(&e), !translation, "{e:?}");
    }
}

/// Every vector cut short at each length, and 300 mutants of it, against the
/// grammar's own verdict. Half of a frame's mutants get a length that is
/// right again, so that what is behind it is reached.
#[test]
fn decoders_agree_on_near_misses() {
    let g = load();
    let mut rng = Rng(0x00C2_9ABF);
    let (mut accepted, mut rejected) = (0, 0);
    for v in load_vectors() {
        if ours(&v.rule, &v.octets).is_none() {
            continue;
        }
        let rule = g.rule(&v.rule).unwrap();
        let cx = Context::default();
        let mut check = |b: &[u8]| {
            let want = g.matches_constrained(rule, b, &cx).unwrap();
            let got = ours(&v.rule, b).unwrap();
            assert!(
                got.is_ok() == want || (want && got.is_err_and(Error::beyond_the_grammar)),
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
            if v.rule == "rpc-frame" && b.len() >= 4 && rng.below(2) == 0 {
                let n = b.len() as u32 - 4;
                b[..4].copy_from_slice(&n.to_be_bytes());
            }
            check(&b);
        }
    }
    println!("{accepted} accepted, {rejected} rejected");
    assert!(
        accepted > 1_000 && rejected > 10_000,
        "{accepted}, {rejected}"
    );
}
