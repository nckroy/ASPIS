// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of the reader of a policy decision point's answers,
//! `authzen-answer` (ADR 0085, rules 6 to 8; ADR 0068, rule 4; C31).
//!
//! An answer decides whether someone gets in, and over HTTPS it comes from
//! another node. The first octet of an input says how to read the rest: its
//! remainder by six picks the function, and a batch's semantic; its quotient
//! is a decision's `min_epoch`, where 0 is none, or a batch's number of
//! questions.
//!
//! - **The model.** `serde_json` parses the same text, and [`model`] applies
//!   the record's rules to its tree, with none of the reader's code. The two
//!   agree on what is refused and why, and on everything a decision holds.
//!   `serde_json` keeps the last of two members with one name, which the
//!   reader refuses, so a text refused as [`Refused::Json`] must show a
//!   reason ([`not_i_json`]).
//! - **The grammar, one way.** An answer of at most [`GRAMMAR_MAX`] octets
//!   that `grammars/authzen.abnf` matches is refused only for what the
//!   request asked. The reader takes more than the grammar does.

use std::num::NonZeroU64;

use aspis_authzen::{
    Asked, Decision, MAX_DEPENDS, MAX_EVALUATIONS, MAX_PAGE_TOKEN, MAX_POLICIES, MAX_RESULTS,
    MAX_TEXT, Refused, Semantic, TREE_TOO_STALE, Text, actions, decision, decisions, subjects,
};
use aspis_object_id::ObjectId;
use idl_rt::{
    names::{ActionTarget, parse_action_ref},
    wire::{is_noncharacter, is_text},
};
use serde_json::{Map, Value};

use crate::{oracle, repo, seeds};

kinds! {
    /// The kinds `authzen-answer` reaches: what an accepted answer holds,
    /// an input that isn't UTF-8, and so no text at all, and each
    /// [`Refused`].
    pub const ANSWER_KINDS = [
        "permit", "expires", "deny", "step-up", "stale", "batch", "ended-early", "subjects", "actions",
        "next-page", "not-utf8",
    ];
    /// A refusal's kind.
    pub fn refused_kind(r: Refused) {
        Refused::Size => "size",
        Refused::Json => "json",
        Refused::Shape => "shape",
        Refused::Limit => "limit",
        Refused::Unknown => "unknown",
        Refused::Epoch => "epoch",
        Refused::Count => "count",
    }
}

/// The longest text matched against the grammar, so a long input costs its
/// parse and the model, not a match.
pub const GRAMMAR_MAX: usize = 4 << 10;

/// How to read an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    Decision(Option<NonZeroU64>),
    Batch(Semantic, usize),
    Subjects,
    Actions,
}

impl How {
    fn of(octet: u8) -> How {
        let n = octet / 6;
        match octet % 6 {
            0 => How::Decision(NonZeroU64::new(n.into())),
            1 => How::Batch(Semantic::ExecuteAll, n.into()),
            2 => How::Batch(Semantic::DenyOnFirstDeny, n.into()),
            3 => How::Batch(Semantic::PermitOnFirstPermit, n.into()),
            4 => How::Subjects,
            _ => How::Actions,
        }
    }

    fn rule(self) -> &'static str {
        match self {
            How::Decision(_) => "authzen-decision",
            How::Batch(..) => "authzen-decisions",
            How::Subjects => "authzen-subjects",
            How::Actions => "authzen-actions",
        }
    }
}

/// A decision, as values that both sides give.
#[derive(Debug, Clone, PartialEq, Eq)]
enum One {
    Permit {
        policies: Vec<[u8; 33]>,
        depends: Vec<[u8; 33]>,
        epoch: u64,
        expires: Option<u64>,
    },
    Deny {
        epoch: Option<u64>,
        step_up: Option<(Option<String>, Option<u64>)>,
        stale: bool,
    },
}

/// An accepted answer, as values that both sides give.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Taken {
    Decision(One),
    Batch(Vec<One>),
    /// The principals' IDs, or the actions' names, and the next page's
    /// token.
    Page(Vec<String>, Option<String>),
}

fn owned(t: &Text<'_>) -> String {
    let s = t.to_string();
    assert_eq!(t.octets(), s.len());
    assert_eq!(t.is_empty(), s.is_empty());
    assert!(t.is(&s));
    let mut buf = vec![0; s.len()];
    assert_eq!(t.copy_to(&mut buf), Some(s.as_str()));
    assert!(s.is_empty() || t.copy_to(&mut buf[1..]).is_none());
    s
}

fn one(d: Decision<'_>) -> One {
    match d {
        Decision::Permit(p) => {
            assert_eq!(p.policies.len(), p.policies.clone().count());
            assert_eq!(p.depends.len(), p.depends.clone().count());
            One::Permit {
                policies: p.policies.map(|k| k.0).collect(),
                depends: p.depends.map(|k| k.0).collect(),
                epoch: p.epoch.get(),
                expires: p.expires,
            }
        }
        Decision::Deny(d) => One::Deny {
            epoch: d.epoch.map(NonZeroU64::get),
            step_up: d
                .step_up
                .map(|s| (s.acr_values.as_ref().map(owned), s.max_age)),
            stale: d.stale,
        },
    }
}

/// What the library makes of a text.
fn library(how: How, text: &str) -> Result<Taken, Refused> {
    match how {
        How::Decision(min_epoch) => {
            decision(text, &Asked { min_epoch }).map(|d| Taken::Decision(one(d)))
        }
        How::Batch(semantic, n) => {
            let asked = Asked { min_epoch: None };
            decisions(text, &asked, n, semantic).map(|d| {
                let len = d.len();
                let all: Vec<One> = d.map(one).collect();
                assert_eq!(all.len(), len, "a batch gives every decision it counted");
                Taken::Batch(all)
            })
        }
        How::Subjects => subjects(text).map(|p| {
            let len = p.results.len();
            let all: Vec<String> = p.results.map(|p| p.0.to_string()).collect();
            assert_eq!(all.len(), len);
            Taken::Page(all, p.next.as_ref().map(owned))
        }),
        How::Actions => actions(text).map(|p| {
            let len = p.results.len();
            let all: Vec<String> = p.results.map(|t| owned(&t)).collect();
            assert_eq!(all.len(), len);
            Taken::Page(all, p.next.as_ref().map(owned))
        }),
    }
}

// ---- The model ----------------------------------------------------------

/// The problems found in an answer. The first in [`Refused`]'s order is the
/// one reported.
type Problems = Vec<Refused>;

/// What a member holds when `f` takes it. One that `f` doesn't take is a
/// problem of shape, and so is an absent one that is `needed`.
fn member<T>(
    o: &Map<String, Value>,
    name: &str,
    needed: bool,
    p: &mut Problems,
    f: impl FnOnce(&Value) -> Option<T>,
) -> Option<T> {
    let found = o.get(name).map(f);
    if matches!(found, Some(None)) || (found.is_none() && needed) {
        p.push(Refused::Shape);
    }
    found.flatten()
}

fn number(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    let n: u64 = s.parse().ok()?;
    // `parse` takes "+1" and "01" too.
    (n.to_string() == s).then_some(n)
}

fn text(v: &Value) -> Option<String> {
    v.as_str().filter(|s| is_text(s)).map(str::to_string)
}

fn path(v: &Value) -> Option<[u8; 33]> {
    let s = v.as_str()?;
    if s.len() != 66 || !s.starts_with('0') {
        return None;
    }
    let mut key = [0; 33];
    for (i, o) in key.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    // `from_str_radix` takes a sign and capitals too.
    let back: String = key.iter().map(|b| format!("{b:02x}")).collect();
    (back == s).then_some(key)
}

fn paths(v: &Value) -> Option<Vec<[u8; 33]>> {
    v.as_array()?.iter().map(path).collect()
}

fn model_one(v: &Value, min_epoch: Option<NonZeroU64>, p: &mut Problems) -> Option<One> {
    let Some(o) = v.as_object() else {
        p.push(Refused::Shape);
        return None;
    };
    let permit = member(o, "decision", true, p, Value::as_bool)?;
    let empty = Map::new();
    let object = |v: &Value| v.as_object().cloned();
    let context = member(o, "context", permit, p, object).unwrap_or(empty.clone());
    let aspis = member(&context, "aspis", permit, p, object).unwrap_or(empty);

    let policies = member(&aspis, "policies", permit, p, paths);
    let depends = member(&aspis, "depends", permit, p, paths);
    let epoch = member(&aspis, "epoch", permit, p, |v| number(v).filter(|&n| n > 0));
    let expires = member(&aspis, "expires", false, p, number);
    let step_up = member(&aspis, "step_up", false, p, |v| {
        let o = v.as_object()?;
        let acr = o.get("acr_values").map(text);
        let age = o.get("max_age").map(number);
        match (acr, age) {
            (Some(None), _) | (_, Some(None)) | (None, None) => None,
            (a, b) => Some((a.flatten(), b.flatten())),
        }
    });
    let reason = member(&aspis, "reason", false, p, text);
    if policies.as_ref().is_some_and(|k| k.len() > MAX_POLICIES)
        || depends.as_ref().is_some_and(|k| k.len() > MAX_DEPENDS)
    {
        p.push(Refused::Limit);
    }
    if !permit {
        return Some(One::Deny {
            epoch,
            step_up,
            stale: reason.as_deref() == Some(TREE_TOO_STALE),
        });
    }
    let known = ["policies", "depends", "epoch", "expires"];
    let hints = ["step_up", "reason"];
    if aspis.keys().any(|k| hints.contains(&k.as_str()))
        || policies.as_ref().is_some_and(Vec::is_empty)
    {
        p.push(Refused::Shape);
    }
    if context.keys().any(|k| k != "aspis")
        || aspis
            .keys()
            .any(|k| !known.contains(&k.as_str()) && !hints.contains(&k.as_str()))
    {
        p.push(Refused::Unknown);
    }
    if epoch.unwrap_or(0) < min_epoch.map_or(0, NonZeroU64::get) {
        p.push(Refused::Epoch);
    }
    Some(One::Permit {
        policies: policies?,
        depends: depends?,
        epoch: epoch?,
        expires,
    })
}

fn model_batch(v: &Value, semantic: Semantic, n: usize, p: &mut Problems) -> Option<Vec<One>> {
    let of = member(v.as_object()?, "evaluations", true, p, |v| {
        v.as_array().cloned()
    })?;
    let all: Vec<Option<One>> = of.iter().map(|v| model_one(v, None, p)).collect();
    if !p.is_empty() {
        return None;
    }
    let all: Vec<One> = all.into_iter().flatten().collect();
    let stops = |o: &One| match semantic {
        Semantic::ExecuteAll => false,
        Semantic::DenyOnFirstDeny => matches!(o, One::Deny { .. }),
        Semantic::PermitOnFirstPermit => matches!(o, One::Permit { .. }),
    };
    // The answers a PDP gives: up to the first that ends the batch, or one
    // for each question.
    let ends = all.iter().position(stops).map_or(n, |at| at + 1);
    if !(1..=MAX_EVALUATIONS).contains(&n) || ends > n || all.len() != ends {
        p.push(Refused::Count);
    }
    Some(all)
}

fn model_page(v: &Value, named: bool, p: &mut Problems) -> Option<(Vec<String>, Option<String>)> {
    let o = v.as_object()?;
    let all = member(o, "results", true, p, |v| {
        let result = |v: &Value| {
            let o = v.as_object()?;
            if named {
                let name = o.get("name")?.as_str()?;
                let action = parse_action_ref(name.as_bytes()).ok()?;
                return matches!(action.target, ActionTarget::Method(_)).then(|| name.into());
            }
            let id = o.get("id")?.as_str()?;
            let good =
                o.get("type")?.as_str()? == "aspis.principal" && id.parse::<ObjectId>().is_ok();
            good.then(|| id.into())
        };
        v.as_array()?
            .iter()
            .map(result)
            .collect::<Option<Vec<String>>>()
    });
    let next = member(o, "page", false, p, |v| {
        text(v.as_object()?.get("next_token")?)
    });
    if all.as_ref().is_some_and(|a| a.len() > MAX_RESULTS)
        || next.as_ref().is_some_and(|t| t.len() > MAX_PAGE_TOKEN)
    {
        p.push(Refused::Limit);
    }
    Some((all?, next.filter(|t| !t.is_empty())))
}

/// What the record's rules make of `serde_json`'s tree.
fn model(how: How, v: &Value) -> Result<Taken, Refused> {
    let mut p = Problems::new();
    let taken = match how {
        How::Decision(min) => model_one(v, min, &mut p).map(Taken::Decision),
        How::Batch(semantic, n) => model_batch(v, semantic, n, &mut p).map(Taken::Batch),
        How::Subjects | How::Actions => {
            model_page(v, how == How::Actions, &mut p).map(|(a, n)| Taken::Page(a, n))
        }
    };
    match (p.iter().min(), taken) {
        (Some(&r), _) => Err(r),
        (None, Some(t)) => Ok(t),
        // The answer isn't an object.
        (None, None) => Err(Refused::Shape),
    }
}

/// Why a text that `serde_json` parses isn't I-JSON within the library's
/// limits: a name twice in one object, over 64 members, over 32 levels, or
/// a noncharacter.
pub(crate) fn not_i_json(text: &str, v: &Value) -> bool {
    /// The members in a tree, its levels, its widest object, and whether it
    /// holds a noncharacter.
    fn walk(v: &Value, level: usize, seen: &mut (usize, usize, usize, bool)) {
        match v {
            Value::String(s) => seen.3 |= s.chars().any(is_noncharacter),
            Value::Array(a) => {
                seen.1 = seen.1.max(level + 1);
                a.iter().for_each(|v| walk(v, level + 1, seen));
            }
            Value::Object(o) => {
                seen.0 += o.len();
                seen.1 = seen.1.max(level + 1);
                seen.2 = seen.2.max(o.len());
                for (k, v) in o {
                    seen.3 |= k.chars().any(is_noncharacter);
                    walk(v, level + 1, seen);
                }
            }
            _ => {}
        }
    }
    let mut seen = (0, 0, 0, false);
    walk(v, 0, &mut seen);
    // Each member has one colon outside a string. The tree has fewer
    // members than that only if a name came twice.
    let (mut colons, mut inside, mut escaped) = (0, false, false);
    for b in text.bytes() {
        match b {
            _ if escaped => escaped = false,
            b'\\' if inside => escaped = true,
            b'"' => inside = !inside,
            b':' if !inside => colons += 1,
            _ => {}
        }
    }
    colons > seen.0 || seen.1 > 32 || seen.2 > 64 || seen.3
}

// ---- The entry ----------------------------------------------------------

/// Runs the checks, and returns the kinds reached.
fn run(data: &[u8]) -> Vec<&'static str> {
    let (&octet, rest) = data.split_first().unwrap_or((&0, &[]));
    let how = How::of(octet);
    let Ok(text) = core::str::from_utf8(rest) else {
        return vec!["not-utf8"];
    };
    let got = library(how, text);
    assert_eq!(got, library(how, text), "reading is deterministic");
    if text.len() > MAX_TEXT {
        assert_eq!(got, Err(Refused::Size));
        return vec!["size"];
    }
    assert_ne!(got, Err(Refused::Size));
    judge(how, text, &got);

    if text.len() <= GRAMMAR_MAX
        && oracle::names_grammar_accepts("authzen", how.rule(), text.as_bytes()) == Some(true)
    {
        assert!(
            matches!(got, Ok(_) | Err(Refused::Epoch | Refused::Count)),
            "the grammar takes an answer that the reader refuses: {got:?}"
        );
    }
    kinds_of(how, &got)
}

/// Holds what the library made of a text to `serde_json` and the model.
fn judge(how: How, text: &str, got: &Result<Taken, Refused>) {
    match serde_json::from_str::<Value>(text) {
        // It has no number past an f64's range, which JSON allows, and
        // which this library never reads.
        Err(e) if e.to_string().starts_with("number out of range") => {}
        Err(e) => assert_eq!(*got, Err(Refused::Json), "serde_json: {e}"),
        Ok(v) if *got == Err(Refused::Json) => {
            assert!(not_i_json(text, &v), "good I-JSON is refused");
        }
        Ok(v) => {
            assert!(!not_i_json(text, &v), "what isn't I-JSON is taken");
            assert_eq!(*got, model(how, &v), "the library, then the model");
        }
    }
}

/// Hands [`judge`] a verdict that isn't the library's, so `tests/oracles.rs`
/// can show that the oracle catches a broken reader: a permit read as a
/// denial, or `refused` in place of the library's own.
pub fn judge_broken(data: &[u8], refused: Option<Refused>) {
    let how = How::of(data[0]);
    let text = core::str::from_utf8(&data[1..]).expect("a text");
    let broken = match refused {
        Some(r) => Err(r),
        None => Ok(Taken::Decision(One::Deny {
            epoch: None,
            step_up: None,
            stale: false,
        })),
    };
    judge(how, text, &broken);
}

fn kinds_of(how: How, got: &Result<Taken, Refused>) -> Vec<&'static str> {
    let of_one = |o: &One| match o {
        One::Permit { expires, .. } => {
            let mut k = vec!["permit"];
            k.extend(expires.is_some().then_some("expires"));
            k
        }
        One::Deny { step_up, stale, .. } => {
            let mut k = vec!["deny"];
            k.extend(step_up.is_some().then_some("step-up"));
            k.extend(stale.then_some("stale"));
            k
        }
    };
    match got {
        Err(r) => vec![refused_kind(*r)],
        Ok(Taken::Decision(o)) => of_one(o),
        Ok(Taken::Batch(all)) => {
            let mut k = vec!["batch"];
            let asked = match how {
                How::Batch(_, n) => n,
                _ => unreachable!("only a batch gives a batch"),
            };
            k.extend((all.len() < asked).then_some("ended-early"));
            k
        }
        Ok(Taken::Page(_, next)) => {
            let mut k = vec![if how == How::Subjects {
                "subjects"
            } else {
                "actions"
            }];
            k.extend(next.is_some().then_some("next-page"));
            k
        }
    }
}

/// `authzen-answer`: an octet that says how to read, then an answer.
pub fn answer(data: &[u8]) {
    let _ = run(data);
}

/// The kinds an input reaches in `authzen-answer`.
pub fn answer_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data)
}

/// An input: how to read, by its place in [`How::of`] and its number, then
/// the answer.
pub fn frame(function: u8, n: u8, text: &str) -> Vec<u8> {
    let mut out = vec![6 * n + function];
    out.extend_from_slice(text.as_bytes());
    out
}

/// `authzen-answer`'s generated seeds: every answer among
/// `grammars/authzen.vectors`' lines, read as its rule says, a batch under
/// each semantic; one input for each [`Refused`]; answers with members
/// reversed, spaced and escaped; and the longest ones.
pub fn answer_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let g = repo::GRAMMARS
        .iter()
        .find(|g| g.name == "authzen")
        .expect("authzen.abnf is embedded");
    for v in seeds::vector_lines(g) {
        let text = String::from_utf8(v.octets).expect("the vectors are text");
        let name = seeds::name(g, v.line);
        match v.rule.as_str() {
            "authzen-decision" => out.push((name, frame(0, 0, &text))),
            "authzen-decisions" => {
                for f in 1..=3 {
                    out.push((format!("{name}-{f}"), frame(f, 3, &text)));
                }
            }
            "authzen-subjects" => out.push((name, frame(4, 0, &text))),
            "authzen-actions" => out.push((name, frame(5, 0, &text))),
            _ => {}
        }
    }

    let mut add = |name: &str, f: u8, n: u8, text: &str| out.push((name.into(), frame(f, n, text)));
    let path = |tree: u8| format!("\"{tree:02x}{}\"", "5a".repeat(32));
    let permit = |inside: &str| {
        format!(
            r#"{{"decision":true,"context":{{"aspis":{{"policies":[{}],"depends":[{}],"epoch":"9"{inside}}}}}}}"#,
            path(3),
            path(1)
        )
    };
    let (good, deny) = (permit(""), r#"{"decision":false}"#);
    let batch = |of: &[&str]| format!(r#"{{"evaluations":[{}]}}"#, of.join(","));

    // One for each refusal.
    add(
        "refused-json",
        0,
        0,
        r#"{"decision":false,"decision":true}"#,
    );
    add(
        "refused-json-escaped",
        0,
        0,
        r#"{"decision":false,"\u0064ecision":true}"#,
    );
    add("refused-shape", 0, 0, r#"{"decision":true}"#);
    let many = vec![path(3); MAX_POLICIES + 1].join(",");
    let over = format!(r#"{{"decision":false,"context":{{"aspis":{{"policies":[{many}]}}}}}}"#);
    add("refused-limit", 0, 0, &over);
    add("refused-unknown", 0, 0, &permit(r#","new":1"#));
    add("refused-epoch", 0, 10, &good);
    add("refused-expires", 0, 0, &permit(r#","expires":"01""#));
    add("refused-count", 1, 3, &batch(&[&good, deny]));
    add(
        "refused-size",
        0,
        0,
        &format!("{good}{}", " ".repeat(MAX_TEXT + 1 - good.len())),
    );

    // What the grammar doesn't take, and the reader does.
    add("same-epoch", 0, 9, &good);
    add("ended-early", 2, 3, &batch(&[&good, deny]));
    add("ended-by-a-permit", 3, 3, &batch(&[deny, &good]));
    add(
        "reversed",
        0,
        0,
        &format!(
            r#"{{"context":{{"aspis":{{"epoch":"9","depends":[],"policies":[{}]}}}},"decision":true}}"#,
            path(3)
        ),
    );
    add(
        "spaced",
        0,
        0,
        &good.replace(':', " :\t").replace(',', "\n, "),
    );
    add(
        "escaped",
        0,
        0,
        &good
            .replace("decision", "\\u0064ecision")
            .replace("5a", "\\u0035a"),
    );
    add(
        "ignored-outside",
        0,
        0,
        &good.replacen('{', r#"{"x":[1e999,{"y":null}],"#, 1),
    );
    add(
        "ignored-in-a-denial",
        0,
        0,
        r#"{"decision":false,"context":{"new":1,"aspis":{"new":[]}}}"#,
    );
    add("big-number", 0, 0, r#"{"decision":false,"x":-1.25e-300}"#);

    // Brackets and an answer in a string that is passed over.
    let hidden = good.replace('"', "\\\"");
    let inside = format!(r#"{{"x":[{{"a":"]}}{hidden}"}}],"decision":false}}"#);
    add("hidden-answer", 0, 0, &inside);

    // The longest: as many paths as an answer holds, and answers.
    let most = |n: usize| vec![path(1); n].join(",");
    let longest = format!(
        r#"{{"decision":true,"context":{{"aspis":{{"policies":[{}],"depends":[{}],"epoch":"9"}}}}}}"#,
        most(MAX_POLICIES),
        most(MAX_DEPENDS)
    );
    add("most-paths", 0, 0, &longest);
    add("most-answers", 1, 42, &batch(&vec![good.as_str(); 42]));
    let named = vec![r#"{"name":"aspis.file/1/read"}"#; MAX_RESULTS].join(",");
    add("most-results", 5, 0, &format!(r#"{{"results":[{named}]}}"#));
    // The dearest I-JSON check: 64 names that differ in their last octet.
    let name = "n".repeat(1000);
    let wide: Vec<String> = (10..73).map(|i| format!("\"{name}{i}\":0")).collect();
    add(
        "long-names",
        0,
        0,
        &format!("{{\"decision\":false,{}}}", wide.join(",")),
    );

    out.push((
        "not-utf8".into(),
        b"\0{\"decision\":false,\"\xff\":1}".to_vec(),
    ));
    out
}
