// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C37a's target `token-read` (ADR 0099, proposed, rules 1 to 5; ADR 0068,
//! rules 1, 4 and 5): the reader of the realm's three tokens. Nothing that a
//! token says is judged here, only whether it is in the one form.
//!
//! The first octet, modulo 11, says what the rest is. **Change no number's
//! meaning, or the corpus loses its own.**
//!
//! - 0 to 2: a whole token's text, as an access token, a WIT or a proof.
//! - 3 to 5: a header, a line end, and claims, in plain JSON. The target puts
//!   them into base64url and adds a signature, so that a change of one octet
//!   changes one octet of the claims.
//! - 6 to 10: one value, by its rule of the grammar ([`RULES`]).
//!
//! **There are two oracles.** `grammars/token.abnf` takes what the reader
//! takes, and nothing else. The second reader, [`token_model`], says the same
//! and finds the same values, or the same reason. The steps of the library are
//! counted too, against the bound of ADR 0099, rule 9.

use std::sync::{Mutex, MutexGuard, PoisonError};

use abnf::{Context, Exhausted};
use aspis_token::{Kind, Reason, testing};

use crate::{
    KIB, oracle, repo, seeds,
    token_model::{self, What, base64url},
};

/// The longest input: the octet, the longest token, and 1 KiB.
pub const READ_MAX: usize = 1 + 11_770 + KIB;

/// A longer run of name octets than any name, label or ID has.
const LONG_RUN: usize = 256;

/// The kinds that a first octet picks from.
const KINDS: [Kind; 3] = [Kind::Access, Kind::Workload, Kind::Proof];

/// The rules that a first octet of 6 and more picks from, and what the
/// kinds call a text that is one and a text that isn't.
const RULES: [(&str, &str, &str); 5] = [
    ("token-scope", "scope", "no-scope"),
    ("token-jwk", "jwk", "no-jwk"),
    ("proof-audience", "audience", "no-audience"),
    ("token-hash", "hash", "no-hash"),
    ("token-id", "id", "no-id"),
];

/// What `token-read` reaches: each kind of token, a proof of a program alone,
/// each reason of the reader's, and each rule, right and wrong.
pub const READ_KINDS: &[&str] = &[
    "access",
    "workload",
    "proof",
    "alone",
    "too-long",
    "form",
    "algorithm",
    "type",
    "scope",
    "no-scope",
    "jwk",
    "no-jwk",
    "audience",
    "no-audience",
    "hash",
    "no-hash",
    "id",
    "no-id",
];

/// The library's counts are the whole process's, and the gate's tests run
/// several targets at a time. So whoever calls the library holds this.
pub(crate) fn counted() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The most steps for a text (`crates/token/tests/bounds.rs`).
pub(crate) fn most_steps(len: usize) -> u64 {
    5 * len as u64 + 200
}

/// What a reader makes of a token.
pub type Got = Result<Vec<(&'static str, String)>, Reason>;

/// The text that an input stands for, and as which kind it is read. None for
/// a single value.
fn token(data: &[u8]) -> Option<(Kind, Vec<u8>)> {
    let (first, rest) = data.split_first().unwrap_or((&0, &[]));
    let how = usize::from(first % 11);
    if how < 3 {
        return Some((KINDS[how], rest.to_vec()));
    }
    let of = *KINDS.get(how - 3)?;
    let mut parts = rest.splitn(2, |&b| b == b'\n');
    let mut part = || base64url(parts.next().unwrap_or_default());
    let signed = format!("{}.{}", part(), part());
    let signature = base64url(&[0; token_model::SIGNATURE_LEN]);
    Some((of, format!("{signed}.{signature}").into_bytes()))
}

/// The grammar's verdict. None if the reference matcher ran out of steps on a
/// text with a long run of the octets that names and labels are made of: it
/// tries every end of one, so its work grows with the square of the run
/// ([`oracle::names_grammar_accepts`]). Any other text gets a verdict, or that
/// is a finding.
fn matched(rule: &str, text: &[u8]) -> Option<bool> {
    let name = |b: &u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    let run = text.split(|b| !name(b)).map(<[u8]>::len).max();
    let g = repo::oracle("token").expect("token.abnf is embedded");
    let rule = g.rule(rule).expect("a rule of token.abnf");
    match g.matches_constrained(rule, text, &Context::default()) {
        Ok(verdict) => Some(verdict),
        Err(Exhausted::Steps) if run > Some(LONG_RUN) => None,
        Err(e) => panic!("the matcher ran out ({e:?}) on {} octets", text.len()),
    }
}

/// Holds what a reader made of a text to the two oracles.
fn judge(of: Kind, text: &[u8], got: &Got) {
    let want = token_model::read(of, text);
    let same = match (got, &want) {
        (Ok(got), Ok(want)) => got
            .iter()
            .map(|(path, value)| (*path, &**value))
            .eq(want.iter().map(|(path, value)| (&**path, &**value))),
        (Err(got), Err(want)) => got == want,
        _ => false,
    };
    assert!(same, "{of:?}: the reader: {got:?}, the model: {want:?}");

    let (_, max, header, claims) = token_model::kind(of);
    if text.len() > max {
        return;
    }
    // Only a text within a token's length: the grammar has no such limit.
    let parts = token_model::split(text);
    let whole = oracle::grammar_accepts("token", "token", text);
    assert_eq!(whole, parts.is_some(), "the compact form");
    let Some(parts) = parts else { return };
    let verdict = match (
        matched(header, &parts.header),
        matched(claims, &parts.claims),
    ) {
        (Some(false), _) | (_, Some(false)) => false,
        (Some(true), Some(true)) => true,
        _ => return,
    };
    assert_eq!(got.is_ok(), verdict, "{of:?}: the grammar says {verdict}");
}

/// Reads one value by its rule, and returns whether it is one.
fn value(rule: &str, text: &[u8]) -> bool {
    let got = {
        let _alone = counted();
        testing::reads(rule, text).expect("the library has a parser of it")
    };
    let fits = |what| core::str::from_utf8(text).is_ok_and(|s| token_model::fits(s, what));
    let want = match rule {
        "token-scope" => fits(What::Scope),
        "token-jwk" => token_model::is_jwk(text),
        "proof-audience" => fits(What::Bind),
        "token-hash" => fits(What::Hash),
        _ => fits(What::Name),
    };
    assert_eq!(got, want, "{rule}: the reader, then the model");
    if let Some(verdict) = matched(rule, text) {
        assert_eq!(got, verdict, "{rule}: the reader, then the grammar");
    }
    got
}

/// Runs the checks, and returns the kinds reached.
fn run(data: &[u8]) -> Vec<&'static str> {
    let Some((of, text)) = token(data) else {
        let (rule, yes, no) = RULES[usize::from(data[0] % 11) - 6];
        return vec![if value(rule, &data[1..]) { yes } else { no }];
    };
    let (got, steps) = {
        let _alone = counted();
        let before = testing::steps();
        let got = testing::said(of, &text);
        (got, testing::steps() - before)
    };
    let most = if text.len() > of.max_len() {
        0
    } else {
        most_steps(text.len())
    };
    assert!(steps <= most, "{steps} steps for {} octets", text.len());
    judge(of, &text, &got);
    vec![match (&got, of) {
        (Ok(_), Kind::Access) => "access",
        (Ok(_), Kind::Workload) => "workload",
        (Ok(said), Kind::Proof) if said.iter().any(|(path, _)| path.starts_with("oth")) => "proof",
        (Ok(_), Kind::Proof) => "alone",
        (Err(Reason::TooLong), _) => "too-long",
        (Err(Reason::Form), _) => "form",
        (Err(Reason::Algorithm), _) => "algorithm",
        (Err(Reason::Type), _) => "type",
        (Err(reason), _) => panic!("a reader doesn't know {reason:?}"),
    }]
}

/// `token-read`: an octet that says how, and a token or a value.
pub fn read(data: &[u8]) {
    run(data);
}

/// The kinds an input reaches in `token-read`.
pub fn read_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data)
}

/// Hands the oracles what a reader would have made of a token, after `alter`
/// changed it, so `tests/oracles.rs` can show that they catch a broken one.
pub fn judge_broken(data: &[u8], alter: impl FnOnce(Got) -> Got) {
    let (of, text) = token(data).expect("a token");
    let got = {
        let _alone = counted();
        testing::said(of, &text)
    };
    judge(of, &text, &alter(got));
}

/// The tokens of `crates/token/tests/data`: those that a program outside the
/// repository's code wrote, good and bad, and those that the library wrote.
/// Each has a name that a file may have, a kind and a text.
pub(crate) fn committed() -> Vec<(String, Kind, String)> {
    let parse = |text: &str| -> serde_json::Value { serde_json::from_str(text).expect("JSON") };
    let others = parse(include_str!("../../../crates/token/tests/data/others.json"));
    let ours = parse(include_str!("../../../crates/token/tests/data/ours.json"));
    let of = |kind: &str| match kind {
        "access" => Kind::Access,
        "workload" => Kind::Workload,
        _ => Kind::Proof,
    };
    let text = |v: &serde_json::Value| v.as_str().expect("a string").to_string();
    let named = |name: String| -> String {
        let plain = |c: char| c.is_ascii_alphanumeric().then(|| c.to_ascii_lowercase());
        name.chars().map(|c| plain(c).unwrap_or('-')).collect()
    };
    let mut out = Vec::new();
    for t in others["tokens"].as_array().expect("tokens") {
        let kind = of(t["kind"].as_str().expect("a kind"));
        out.push((named(text(&t["name"])), kind, text(&t["token"])));
    }
    for (name, token) in ours.as_object().expect("tokens") {
        out.push((format!("ours-{name}"), of(name), text(token)));
    }
    out
}

fn at(of: Kind) -> u8 {
    KINDS.iter().position(|k| *k == of).expect("a kind") as u8
}

/// `token-read`'s generated seeds: every token of the crate's vectors whole,
/// and its header and claims in plain; every line of `grammars/token.vectors`
/// that a rule here reads, a header or claims beside a good other half; and
/// texts at and past the most octets.
pub fn read_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let framed = |first: u8, text: &[u8]| [&[first], text].concat();
    let plain =
        |of, header: &[u8], claims: &[u8]| framed(3 + at(of), &[header, b"\n", claims].concat());
    // One good token of each kind, for its other half.
    let mut good = Vec::new();
    for (name, of, text) in committed() {
        if let Some(parts) = token_model::split(text.as_bytes()) {
            let input = plain(of, &parts.header, &parts.claims);
            if name.starts_with("ours") {
                good.push((of, parts));
            }
            out.push((format!("plain-{name}"), input));
        }
        out.push((format!("whole-{name}"), framed(at(of), text.as_bytes())));
    }
    let half = |of| good.iter().find(|(k, _)| *k == of).map(|(_, p)| p);
    let g = repo::GRAMMARS
        .iter()
        .find(|g| g.name == "token")
        .expect("token.abnf is embedded");
    for v in seeds::vector_lines(g) {
        let name = seeds::name(g, v.line);
        if let Some(at) = RULES.iter().position(|(rule, ..)| *rule == v.rule) {
            out.push((name, framed(6 + at as u8, &v.octets)));
            continue;
        }
        for of in KINDS {
            let half = half(of).expect("the library wrote one");
            let (_, _, header, claims) = token_model::kind(of);
            if v.rule == header {
                out.push((name.clone(), plain(of, &v.octets, &half.claims)));
            } else if v.rule == claims {
                out.push((name.clone(), plain(of, &half.header, &v.octets)));
            }
        }
    }
    // The texts that cost the reference matcher most: long runs where a realm,
    // a scope and an object ID stand. A proof has no room for one.
    for of in [Kind::Access, Kind::Workload] {
        let (_, max, ..) = token_model::kind(of);
        let half = half(of).expect("the library wrote one");
        let claims = String::from_utf8_lossy(&half.claims).into_owned();
        let room = (max - 5_100) * 3 / 4 - claims.len();
        for (at, before) in ["https://", "spiffe://", "\"scope\":\"", "\"sub\":\""]
            .into_iter()
            .enumerate()
        {
            let Some((start, end)) = claims.split_once(before) else {
                continue;
            };
            for (how, piece) in ["a", "a.", "a-", "0", "a.b/1/c ", "\""]
                .into_iter()
                .enumerate()
            {
                let run = piece.repeat(room / piece.len());
                let text = format!("{start}{before}{run}{end}");
                let name = format!("long-{}-{at}-{how}", self::at(of));
                out.push((name, plain(of, &half.header, text.as_bytes())));
            }
        }
    }
    for of in KINDS {
        let max = of.max_len();
        let (typ, ..) = token_model::kind(of);
        for (name, len) in [("at", max), ("past", max + 1)] {
            let name = format!("{}-{name}", typ.replace('+', "-"));
            out.push((name, framed(at(of), "A".repeat(len).as_bytes())));
        }
    }
    out
}
