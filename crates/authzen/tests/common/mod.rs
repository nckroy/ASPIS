// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: IDs, tree paths, answers built as text, the
//! grammar and its vectors.

#![allow(dead_code)]

use std::{fs, path::Path, sync::LazyLock};

use abnf::{Context, Grammar, Limits, LoadOptions, vectors};
use aspis_authzen::{Entity, MAX_TEXT, Principal, Resource, TreeKey};
use aspis_object_id::ObjectId;

/// An ID made up for the tests, by its last octet. Its text has letters, so
/// its uppercase form is another text.
pub fn id(n: u8) -> ObjectId {
    let mut o = [0xab; 32];
    o[31] = n;
    ObjectId::from_octets(o)
}

pub fn id_text(n: u8) -> String {
    String::from_utf8(id(n).to_text().to_vec()).unwrap()
}

pub const ANN: u8 = 1;
pub const FILE: u8 = 2;
pub const DIRECTORY: u8 = 3;
pub const NODE: u8 = 4;

pub fn ann() -> Principal {
    Principal(id(ANN))
}

/// A resource with no attributes and these parents.
pub struct Bare<'a>(pub &'a str, pub Vec<Entity<'a>>);

impl Resource for Bare<'_> {
    fn kind(&self) -> &str {
        self.0
    }

    fn id(&self) -> ObjectId {
        id(FILE)
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.1
    }
}

pub static PLAIN: Bare<'static> = Bare("aspis.file", Vec::new());

/// A path, and its text in quotes.
pub fn key(tree: u8, fill: u8) -> TreeKey {
    let mut k = [fill; TreeKey::LEN];
    k[0] = tree;
    TreeKey(k)
}

pub fn key_text(tree: u8, fill: u8) -> String {
    let hex: String = key(tree, fill)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("\"{hex}\"")
}

/// `n` paths, joined.
pub fn keys(n: usize) -> String {
    vec![key_text(3, 0xab); n].join(",")
}

/// An answer whose `context.aspis` holds `body`.
pub fn answer(decision: bool, body: &str) -> String {
    format!(r#"{{"decision":{decision},"context":{{"aspis":{{{body}}}}}}}"#)
}

/// A good permit, at epoch 4127.
pub fn permit() -> String {
    answer(
        true,
        &format!(
            r#""policies":[{}],"depends":[{}],"epoch":"4127""#,
            key_text(3, 0xab),
            key_text(1, 0xcd)
        ),
    )
}

pub const DENY: &str = r#"{"decision":false}"#;

pub fn batch(of: &[&str]) -> String {
    format!(r#"{{"evaluations":[{}]}}"#, of.join(","))
}

/// Puts an array of `n` spaces after an answer, to reach a length exactly.
pub fn padded(text: &str, len: usize) -> String {
    format!("{text}{}", " ".repeat(len - text.len()))
}

fn grammars() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../grammars")
}

/// `grammars/authzen.abnf`, with room for a text of the longest length.
static GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let read = |n: &str| fs::read(grammars().join(format!("{n}.abnf")));
    let options = LoadOptions {
        limits: Limits {
            input_octets: MAX_TEXT,
            steps_base: 1_000_000,
            steps_per_octet: 2_000,
            steps_max: u64::MAX,
            memory: 256 << 20,
            ..Limits::default()
        },
        ..LoadOptions::default()
    };
    Grammar::load(
        "authzen",
        &read("authzen").unwrap(),
        &mut |n| read(n).ok(),
        &options,
    )
    .unwrap()
});

/// Whether a rule matches the whole text, with its constraints.
#[track_caller]
pub fn matches(rule: &str, text: &str) -> bool {
    let r = GRAMMAR
        .rule(rule)
        .unwrap_or_else(|| panic!("no rule {rule}"));
    GRAMMAR
        .matches_constrained(r, text.as_bytes(), &Context::default())
        .unwrap_or_else(|e| panic!("{rule}: {e:?} on {} octets", text.len()))
}

/// The vectors: each one's line, rule, text, and whether it matches.
pub fn vectors() -> Vec<(usize, String, String, bool)> {
    let file = fs::read(grammars().join("authzen.vectors")).unwrap();
    vectors::parse(&file)
        .unwrap()
        .vectors
        .into_iter()
        .map(|v| {
            let text = String::from_utf8(v.octets).unwrap();
            (v.line, v.rule, text, v.tag == vectors::Tag::Ok)
        })
        .collect()
}
