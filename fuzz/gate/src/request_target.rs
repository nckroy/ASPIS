// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of the reader of what managers ask the policy decision point,
//! `authzen-request` (ADR 0085, rules 6 and 7; ADR 0068, rule 4; C32).
//!
//! The first octet of an input, by its remainder by eight, picks one of
//! `aspis_policy::request`'s four readers, and whether the rest is a request's
//! text or says what request to write.
//!
//! - **A text.** `serde_json` parses it too, and [`model`] applies the
//!   records' rules to its tree, with none of the reader's code but the
//!   parsers of names and IDs, which are targets of their own. The two agree
//!   on what is taken and on everything it holds, down to each value of an
//!   attribute. The model finds everything that is wrong with a request, and
//!   the reader gives one of those as its reason. A text refused as
//!   [`Fault::Syntax`] must show a reason ([`not_i_json`]).
//! - **Within the limits.** What is taken is held to every limit
//!   ([`within`]), also when `serde_json` can't read the text.
//! - **A written request.** `aspis-authzen` writes what the octets say, and
//!   either it refuses, or the reader takes the text and finds in it what
//!   was written. `grammars/authzen.abnf` matches every such text of at most
//!   [`GRAMMAR_MAX`] octets.
//! - **The grammar, one way.** A text that the grammar matches is refused
//!   only for what the grammar doesn't say ([`beyond_the_grammar`]). The
//!   reader takes more than the grammar does.

use std::{collections::BTreeMap, num::NonZeroU64};

use aspis_authzen::{
    self as authzen, Attributes, Channel, Entity, EnumValue, Items, MAX_ATTRIBUTES,
    MAX_EVALUATIONS, MAX_PAGE_TOKEN, MAX_PARENTS, MAX_SCOPES, MAX_STRING, MAX_TEXT, MAX_VALUES,
    PRINCIPAL, Principal, Semantic, value::Value as Piece,
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_policy::{
    limits::ATTRIBUTE_LEVELS,
    request::{self, Context, Fault, Named, Token},
};
use idl_rt::names::{ActionTarget, is_member_name, is_name, parse_action_ref};
use serde_json::{Map, Value};

use crate::{
    authzen_targets::{GRAMMAR_MAX, not_i_json},
    oracle, repo, seeds,
};

kinds! {
    /// The kinds `authzen-request` reaches: what an accepted request is and
    /// holds, one that the writer wrote and one that it refused to, an input
    /// that isn't UTF-8, and so no text at all, and each [`Fault`].
    pub const REQUEST_KINDS = [
        "token", "remote", "min-epoch", "attributes", "parents", "next-page", "may-end-early",
        "written", "unwritten", "not-utf8",
    ];
    /// The kind of what was read.
    pub fn how_kind(how: How) {
        How::Evaluate => "evaluate",
        How::Evaluations => "evaluations",
        How::Subjects => "search-subject",
        How::Actions => "search-action",
    }
    /// A refusal's kind.
    pub fn fault_kind(f: Fault) {
        Fault::Syntax => "syntax",
        Fault::Shape => "shape",
        Fault::Limit => "limit",
    }
}

/// The most octets that say what to write. A few of them make one value of
/// a request, and one may stand for a string at the limit.
const WRITTEN_MAX: usize = 1 << 10;

/// Which reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// `evaluate`.
    Evaluate,
    /// `evaluations`.
    Evaluations,
    /// `search_subject`.
    Subjects,
    /// `search_action`.
    Actions,
}

impl How {
    const ALL: [How; 4] = [How::Evaluate, How::Evaluations, How::Subjects, How::Actions];

    /// The reader, and whether the rest says what to write.
    fn of(octet: u8) -> (How, bool) {
        (How::ALL[usize::from(octet % 4)], octet % 8 >= 4)
    }

    fn rule(self) -> &'static str {
        match self {
            How::Evaluate => "authzen-evaluate",
            How::Evaluations => "authzen-evaluations",
            How::Subjects => "authzen-search-subject",
            How::Actions => "authzen-search-action",
        }
    }
}

/// An object as both sides give it. An attribute's value is None where
/// `serde_json` has no number for one.
#[derive(Debug, Clone, PartialEq)]
struct Thing {
    object: Named,
    parents: Vec<Named>,
    attributes: BTreeMap<String, Option<Value>>,
}

/// An accepted request, as values that both sides give.
#[derive(Debug, Clone, PartialEq)]
struct Taken {
    /// None for a subject search, which has none.
    subject: Option<ObjectId>,
    context: Context,
    /// Each question's action, which an action search doesn't have, and its
    /// object.
    questions: Vec<(Option<String>, Thing)>,
    /// A batch's.
    semantic: Option<Semantic>,
    page: Option<String>,
}

// ---- The reader ---------------------------------------------------------

/// A value of an attribute, as the walks over it give it.
fn piece(v: Piece<'_>) -> Option<Value> {
    if let Some(members) = v.object() {
        return members
            .map(|(name, v)| Some((name.to_string(), piece(v)?)))
            .collect::<Option<Map<_, _>>>()
            .map(Value::Object);
    }
    if let Some(elements) = v.array() {
        return elements
            .map(piece)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array);
    }
    if let Some(s) = v.string() {
        return Some(Value::String(s.to_string()));
    }
    if let Some(b) = v.bool() {
        return Some(Value::Bool(b));
    }
    // A number, or null.
    serde_json::from_str(v.as_str()).ok()
}

fn thing(r: request::Resource<'_>) -> Thing {
    let n = r.attributes.len();
    let attributes: BTreeMap<_, _> = r
        .attributes
        .into_iter()
        .map(|a| (a.name, piece(a.value)))
        .collect();
    assert_eq!(attributes.len(), n, "two attributes have one name");
    Thing {
        object: r.object,
        parents: r.parents,
        attributes,
    }
}

fn question(q: request::Question<'_>) -> (Option<String>, Thing) {
    (Some(q.action), thing(q.resource))
}

/// What the reader makes of a text.
fn reader(how: How, text: &str) -> Result<Taken, Fault> {
    Ok(match how {
        How::Evaluate => {
            let r = request::evaluate(text)?;
            Taken {
                subject: Some(r.subject),
                context: r.context,
                questions: vec![question(r.question)],
                semantic: None,
                page: None,
            }
        }
        How::Evaluations => {
            let r = request::evaluations(text)?;
            Taken {
                subject: Some(r.subject),
                context: r.context,
                questions: r.questions.into_iter().map(question).collect(),
                semantic: Some(r.semantic),
                page: None,
            }
        }
        How::Subjects => {
            let r = request::search_subject(text)?;
            Taken {
                subject: None,
                context: r.context,
                questions: vec![question(r.question)],
                semantic: None,
                page: r.page,
            }
        }
        How::Actions => {
            let r = request::search_action(text)?;
            Taken {
                subject: Some(r.subject),
                context: r.context,
                questions: vec![(None, thing(r.resource))],
                semantic: None,
                page: r.page,
            }
        }
    })
}

/// Holds a request that was taken to the limits, one by one, without the
/// model.
fn within(text: &str, taken: &Taken) {
    fn levels(v: &Value) -> usize {
        match v {
            Value::Array(a) => 1 + a.iter().map(levels).max().unwrap_or(0),
            Value::Object(o) => 1 + o.values().map(levels).max().unwrap_or(0),
            _ => 0,
        }
    }
    assert!(text.len() <= MAX_TEXT);
    let named = |n: &Named| assert!(is_name(n.kind.as_bytes()));
    assert!((1..=MAX_EVALUATIONS).contains(&taken.questions.len()));
    let mut values = 0;
    for (action, thing) in &taken.questions {
        assert!(action.as_ref().is_none_or(|a| is_method(a)));
        named(&thing.object);
        assert!(thing.parents.len() <= MAX_PARENTS);
        thing.parents.iter().for_each(named);
        let members = thing.attributes.len() + usize::from(!thing.parents.is_empty());
        assert!(members <= MAX_ATTRIBUTES);
        values += members + thing.parents.len();
        for (name, value) in &thing.attributes {
            assert!(is_member_name(name.as_bytes()));
            assert!(value.as_ref().is_none_or(|v| levels(v) <= ATTRIBUTE_LEVELS));
        }
    }
    assert!(values <= MAX_VALUES);
    if let Some(token) = &taken.context.token {
        assert!(token.scopes.len() <= MAX_SCOPES);
        let strings = token.scopes.iter().chain([&token.iss]).chain(&token.acr);
        for s in strings {
            assert!(s.len() <= MAX_STRING && !s.contains('\0'));
        }
        assert!(token.exp >= 0 && token.auth_time.is_none_or(|t| t >= 0));
    }
    let page = taken.page.as_ref();
    assert!(page.is_none_or(|p| (1..=MAX_PAGE_TOKEN).contains(&p.len())));
}

// ---- The model ----------------------------------------------------------

/// Everything that is wrong with a request.
type Problems = Vec<Fault>;

/// Notes a problem of shape where there is no value.
fn shaped<T>(value: Option<T>, p: &mut Problems) -> Option<T> {
    if value.is_none() {
        p.push(Fault::Shape);
    }
    value
}

/// Notes the members that AuthZEN defines here and that ASPIS refuses.
fn refused(o: &Map<String, Value>, names: &[&str], p: &mut Problems) {
    if names.iter().any(|n| o.contains_key(*n)) {
        p.push(Fault::Shape);
    }
}

fn is_method(s: &str) -> bool {
    parse_action_ref(s.as_bytes()).is_ok_and(|a| matches!(a.target, ActionTarget::Method(_)))
}

/// A number in decimal digits, without a zero before it.
fn digits(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    let n: u64 = s.parse().ok()?;
    (n.to_string() == s).then_some(n)
}

fn long(v: &Value) -> Option<i64> {
    digits(v)?.try_into().ok()
}

fn string(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn id(v: &Value) -> Option<ObjectId> {
    v.as_str()?.parse().ok()
}

fn kind(v: &Value) -> Option<String> {
    string(v).filter(|s| is_name(s.as_bytes()))
}

/// An optional member that must be of its type when it is there.
fn may<T>(
    o: &Map<String, Value>,
    name: &str,
    p: &mut Problems,
    f: impl FnOnce(&Value) -> Option<T>,
) -> Option<T> {
    o.get(name).and_then(|v| shaped(f(v), p))
}

fn must<T>(
    o: &Map<String, Value>,
    name: &str,
    p: &mut Problems,
    f: impl FnOnce(&Value) -> Option<T>,
) -> Option<T> {
    shaped(o.get(name).and_then(f), p)
}

fn object(v: Option<&Value>, p: &mut Problems) -> Option<Map<String, Value>> {
    shaped(v.and_then(Value::as_object).cloned(), p)
}

fn model_subject(v: Option<&Value>, searched: bool, p: &mut Problems) -> Option<ObjectId> {
    let o = object(v, p)?;
    refused(&o, &["properties"], p);
    must(&o, "type", p, |v| {
        (v.as_str() == Some(PRINCIPAL)).then_some(())
    });
    if searched {
        refused(&o, &["id"], p);
        return None;
    }
    must(&o, "id", p, id)
}

fn model_action(v: Option<&Value>, p: &mut Problems) -> Option<String> {
    let o = object(v, p)?;
    refused(&o, &["properties"], p);
    must(&o, "name", p, |v| string(v).filter(|s| is_method(s)))
}

fn model_named(v: &Value, p: &mut Problems) -> Option<Named> {
    let o = object(Some(v), p)?;
    refused(&o, &["properties"], p);
    Some(Named {
        kind: must(&o, "type", p, kind)?,
        id: must(&o, "id", p, id)?,
    })
}

fn model_thing(v: Option<&Value>, p: &mut Problems) -> Option<Thing> {
    fn levels(v: &Value) -> usize {
        match v {
            Value::Array(a) => a.iter().fold(1, |n, v| n.max(1 + levels(v))),
            Value::Object(o) => o.values().fold(1, |n, v| n.max(1 + levels(v))),
            _ => 0,
        }
    }
    let o = object(v, p)?;
    let kind = must(&o, "type", p, kind);
    let id = must(&o, "id", p, id);
    let mut properties = may(&o, "properties", p, |v| v.as_object().cloned()).unwrap_or_default();
    let mut parents = Vec::new();
    if let Some(v) = properties.remove("@parents") {
        let all = shaped(v.as_array(), p).cloned().unwrap_or_default();
        if all.len() > MAX_PARENTS {
            p.push(Fault::Limit);
        }
        parents.extend(all.iter().filter_map(|v| model_named(v, p)));
    }
    for (name, value) in &properties {
        if !is_member_name(name.as_bytes()) {
            p.push(Fault::Shape);
        }
        if levels(value) > ATTRIBUTE_LEVELS {
            p.push(Fault::Limit);
        }
    }
    Some(Thing {
        object: Named {
            kind: kind?,
            id: id?,
        },
        parents,
        attributes: properties.into_iter().map(|(n, v)| (n, Some(v))).collect(),
    })
}

fn model_token(v: &Value, p: &mut Problems) -> Option<Token> {
    let o = object(Some(v), p)?;
    let known = ["iss", "scopes", "exp", "acr", "auth_time"];
    if o.keys().any(|k| !known.contains(&k.as_str())) {
        p.push(Fault::Shape);
    }
    let iss = must(&o, "iss", p, string);
    let scopes = must(&o, "scopes", p, |v| {
        v.as_array()?
            .iter()
            .map(string)
            .collect::<Option<Vec<String>>>()
    });
    if o.get("scopes")
        .and_then(Value::as_array)
        .is_some_and(|s| s.len() > MAX_SCOPES)
    {
        p.push(Fault::Limit);
    }
    let exp = must(&o, "exp", p, long);
    let acr = may(&o, "acr", p, string);
    let auth_time = may(&o, "auth_time", p, long);
    Some(Token {
        iss: iss?,
        scopes: scopes?,
        exp: exp?,
        acr,
        auth_time,
    })
}

fn model_context(v: Option<&Value>, p: &mut Problems) -> Option<Context> {
    let o = object(v, p)?;
    if o.keys().any(|k| k != "aspis") {
        p.push(Fault::Shape);
    }
    let aspis = object(o.get("aspis"), p)?;
    // The last two are the policy decision point's own to say.
    let known = [
        "token",
        "channel",
        "node",
        "min_epoch",
        "epoch",
        "action_scopes",
    ];
    if aspis.keys().any(|k| !known.contains(&k.as_str())) {
        p.push(Fault::Shape);
    }
    let token = aspis.get("token").and_then(|v| model_token(v, p));
    let node = may(&aspis, "node", p, id);
    let min_epoch = may(&aspis, "min_epoch", p, |v| {
        digits(v).and_then(NonZeroU64::new)
    });
    let channel = aspis.get("channel").and_then(Value::as_str);
    let channel = match (channel, aspis.contains_key("node")) {
        (Some("local"), false) => Some(Channel::Local),
        (Some("remote"), true) => node.map(Channel::Remote),
        _ => None,
    };
    Some(Context {
        token,
        channel: shaped(channel, p)?,
        min_epoch,
    })
}

fn model_page(o: &Map<String, Value>, p: &mut Problems) -> Option<String> {
    let page = object(Some(o.get("page")?), p)?;
    refused(&page, &["limit", "properties"], p);
    let token = must(&page, "token", p, |v| string(v).filter(|t| !t.is_empty()))?;
    if token.len() > MAX_PAGE_TOKEN {
        p.push(Fault::Limit);
    }
    Some(token)
}

/// The values in a tree, and whether a string or a name holds U+0000.
fn walk(v: &Value, seen: &mut (usize, bool)) {
    seen.0 += 1;
    match v {
        Value::String(s) => seen.1 |= s.contains('\0'),
        Value::Array(a) => a.iter().for_each(|v| walk(v, seen)),
        Value::Object(o) => {
            for (k, v) in o {
                seen.1 |= k.contains('\0');
                walk(v, seen);
            }
        }
        _ => {}
    }
}

/// The octets of the longest string or name of a text, as it is written.
/// Splitting at every quote that isn't escaped leaves the strings at the odd
/// places.
fn longest(text: &str) -> usize {
    let (mut from, mut inside, mut most, mut escaped) = (0, false, 0, false);
    for (i, b) in text.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            if inside {
                most = most.max(i - from);
            }
            inside = !inside;
            from = i + 1;
        }
    }
    most
}

/// What the records' rules make of `serde_json`'s tree: the request, or all
/// that is wrong with it. What is looked at for the whole text comes first,
/// and then nothing else is.
fn model(how: How, text: &str, v: &Value) -> Result<Taken, Problems> {
    let mut seen = (0, false);
    walk(v, &mut seen);
    if seen.1 {
        return Err(vec![Fault::Shape]);
    }
    if seen.0 > MAX_VALUES || longest(text) > MAX_STRING {
        return Err(vec![Fault::Limit]);
    }
    let mut problems = Problems::new();
    let p = &mut problems;
    let taken = model_request(how, v, p);
    match taken {
        Some(taken) if problems.is_empty() => Ok(taken),
        _ => {
            assert!(!problems.is_empty(), "the model gives a reason");
            Err(problems)
        }
    }
}

fn model_request(how: How, v: &Value, p: &mut Problems) -> Option<Taken> {
    let o = object(Some(v), p)?;
    let mut questions = Vec::new();
    let mut semantic = None;
    let one: &[&str] = match how {
        How::Evaluate => &["evaluations", "options", "page"],
        How::Evaluations => &["action", "resource", "page"],
        How::Subjects => &["evaluations", "options"],
        How::Actions => &["action", "evaluations", "options"],
    };
    refused(&o, one, p);
    let subject = model_subject(o.get("subject"), how == How::Subjects, p);
    let context = model_context(o.get("context"), p);
    match how {
        How::Evaluate | How::Subjects => {
            let action = model_action(o.get("action"), p);
            let resource = model_thing(o.get("resource"), p);
            questions.push((Some(action?), resource?));
        }
        How::Actions => questions.push((None, model_thing(o.get("resource"), p)?)),
        How::Evaluations => {
            let all = must(&o, "evaluations", p, |v| {
                v.as_array().filter(|a| !a.is_empty()).cloned()
            })?;
            if all.len() > MAX_EVALUATIONS {
                p.push(Fault::Limit);
            }
            for v in &all {
                let own = object(Some(v), p)?;
                let not_its = ["subject", "context", "evaluations", "options", "page"];
                refused(&own, &not_its, p);
                let action = model_action(own.get("action"), p);
                let resource = model_thing(own.get("resource"), p);
                questions.push((Some(action?), resource?));
            }
            let options = may(&o, "options", p, |v| v.as_object().cloned()).unwrap_or_default();
            let said = may(&options, "evaluations_semantic", p, |v| {
                match v.as_str()? {
                    "execute_all" => Some(Semantic::ExecuteAll),
                    "deny_on_first_deny" => Some(Semantic::DenyOnFirstDeny),
                    "permit_on_first_permit" => Some(Semantic::PermitOnFirstPermit),
                    _ => None,
                }
            });
            semantic = Some(said.unwrap_or(Semantic::ExecuteAll));
        }
    }
    let page = match how {
        How::Subjects | How::Actions => model_page(&o, p),
        _ => None,
    };
    Some(Taken {
        subject: if how == How::Subjects {
            None
        } else {
            Some(subject?)
        },
        context: context?,
        questions,
        semantic,
        page,
    })
}

// ---- The writer ---------------------------------------------------------

/// The octets that say what to write. After the last come zeros, which say
/// the least there is, so that every request ends.
struct Octets<'a>(&'a [u8]);

/// The names that the octets below `RAW` pick.
const TYPES: [&str; 4] = ["aspis.file", "aspis.directory", PRINCIPAL, "aspis.node"];
const ACTIONS: [&str; 3] = [
    "aspis.file/1/read",
    "aspis.file/1/write",
    "org.example.lamp/12/turn-on",
];
/// From here on an octet asks for a string of the input's own as a name.
const RAW: u8 = 0xf8;
/// Deeper than the writer goes, and no deeper, so that nothing here recurses
/// without a bound.
const DEEPEST: usize = aspis_authzen::MAX_NESTING + 2;

impl Octets<'_> {
    fn next(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn u64(&mut self) -> u64 {
        // The ends, and one past what Cedar has a number for.
        match self.next() {
            0 => 0,
            1 => u64::MAX,
            2 => i64::MAX as u64,
            3 => 1 << 63,
            n if n < 0x80 => n.into(),
            n => (0..7).fold(n.into(), |v, _| v << 8 | u64::from(self.next())),
        }
    }

    /// Mostly a few, and up to three past a limit of 64.
    fn count(&mut self) -> usize {
        match self.next() {
            n if n < 0xc0 => usize::from(n % 4),
            n => usize::from(n - 0xc0) + 4,
        }
    }

    fn string(&mut self) -> String {
        match self.next() {
            // Around the limit on one string.
            n if n >= 0xf0 => "s".repeat(MAX_STRING - 8 + usize::from(n - 0xf0)),
            n => {
                let n = usize::from(n).min(self.0.len());
                let (text, rest) = self.0.split_at(n);
                self.0 = rest;
                String::from_utf8_lossy(text).into_owned()
            }
        }
    }

    fn name(&mut self, of: &[&str]) -> String {
        match self.next() {
            RAW.. => self.string(),
            n => of[usize::from(n) % of.len()].into(),
        }
    }

    fn id(&mut self) -> ObjectId {
        let mut octets = [0xab; 32];
        octets[31] = self.next();
        ObjectId::from_octets(octets)
    }

    fn attributes(&mut self, depth: usize) -> Vec<(String, Attribute)> {
        (0..self.count())
            .map(|i| {
                let name = self.name(&[&format!("a{i}")]);
                (name, self.attribute(depth))
            })
            .collect()
    }

    fn attribute(&mut self, depth: usize) -> Attribute {
        match self.next() % 16 {
            0 => Attribute::Bool(self.next() % 2 == 1),
            1 => Attribute::Uint(self.u64() as u32),
            2 => Attribute::Int(self.u64() as i32),
            3 => Attribute::U64(self.u64()),
            4 => Attribute::I64(self.u64() as i64),
            5 | 6 => Attribute::String(self.string()),
            7 => Attribute::Uuid(self.next()),
            8 => Attribute::Id(self.id()),
            9 => Attribute::Entity(self.name(&TYPES), self.id()),
            10 => Attribute::Enum(self.name(&["on"])),
            11 => Attribute::NoName(self.u64()),
            12 => Attribute::Flags(
                (0..self.count()).map(|_| self.name(&["heavy"])).collect(),
                self.u64(),
            ),
            _ if depth == DEEPEST => Attribute::Bool(false),
            13 | 14 => Attribute::Record(self.attributes(depth + 1)),
            _ => Attribute::Seq(
                (0..self.count())
                    .map(|_| self.attribute(depth + 1))
                    .collect(),
            ),
        }
    }
}

/// A value of every type that ADR 0085, rule 3 has.
#[derive(Debug)]
enum Attribute {
    Bool(bool),
    Uint(u32),
    Int(i32),
    U64(u64),
    I64(i64),
    String(String),
    Uuid(u8),
    Id(ObjectId),
    Entity(String, ObjectId),
    Enum(String),
    NoName(u64),
    Flags(Vec<String>, u64),
    Record(Vec<(String, Attribute)>),
    Seq(Vec<Attribute>),
}

/// The two writers take the same calls, one with a name before the value.
macro_rules! write_value {
    ($w:expr, $v:expr $(, $name:expr)?) => {
        match $v {
            Attribute::Bool(v) => $w.bool($($name,)? *v),
            Attribute::Uint(v) => $w.uint($($name,)? *v),
            Attribute::Int(v) => $w.int($($name,)? *v),
            Attribute::U64(v) => $w.u64($($name,)? *v),
            Attribute::I64(v) => $w.i64($($name,)? *v),
            Attribute::String(v) => $w.string($($name,)? v),
            Attribute::Uuid(v) => $w.uuid($($name,)? Uuid::from_octets([*v; 16])),
            Attribute::Id(v) => $w.id($($name,)? *v),
            Attribute::Entity(kind, id) => $w.entity($($name,)? Entity { kind, id: *id }),
            Attribute::Enum(v) => $w.enumeration($($name,)? EnumValue::Known(v)),
            Attribute::NoName(v) => $w.enumeration($($name,)? EnumValue::Unknown(*v)),
            Attribute::Flags(names, unknown) => {
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                $w.flags($($name,)? &names, *unknown);
            }
            Attribute::Record(all) => $w.record($($name,)? |w| write_all(w, all)),
            Attribute::Seq(all) => $w.seq($($name,)? |w| write_items(w, all)),
        }
    };
}

fn write_all(w: &mut Attributes<'_, '_>, all: &[(String, Attribute)]) {
    for (name, v) in all {
        write_value!(w, v, name);
    }
}

fn write_items(w: &mut Items<'_, '_>, all: &[Attribute]) {
    for v in all {
        write_value!(w, v);
    }
}

/// An object to ask about.
struct Made {
    kind: String,
    id: ObjectId,
    parents: Vec<(String, ObjectId)>,
    attributes: Vec<(String, Attribute)>,
}

impl Made {
    fn of(from: &mut Octets<'_>) -> Self {
        Self {
            kind: from.name(&TYPES),
            id: from.id(),
            parents: (0..from.count())
                .map(|_| (from.name(&TYPES), from.id()))
                .collect(),
            attributes: from.attributes(0),
        }
    }
}

/// The same with its parents as the writer takes them.
struct Shown<'a>(&'a Made, Vec<Entity<'a>>);

impl<'a> Shown<'a> {
    fn of(made: &'a Made) -> Self {
        let entity = |(kind, id): &'a (String, ObjectId)| Entity { kind, id: *id };
        Self(made, made.parents.iter().map(entity).collect())
    }
}

impl authzen::Resource for Shown<'_> {
    fn kind(&self) -> &str {
        &self.0.kind
    }

    fn id(&self) -> ObjectId {
        self.0.id
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        write_all(w, &self.0.attributes);
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.1
    }
}

/// Has `aspis-authzen` write what the octets say. The text, or None when it
/// refuses.
fn written(how: How, octets: &[u8]) -> Option<String> {
    let from = &mut Octets(&octets[..octets.len().min(WRITTEN_MAX)]);
    // What a request holds beside its questions: one bit for each part that
    // may be absent.
    let has = from.next();
    let subject = from.id();
    let (iss, scopes) = (
        from.string(),
        (0..if has & 1 == 0 { 0 } else { from.count() })
            .map(|_| from.string())
            .collect::<Vec<_>>(),
    );
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    let acr = (has & 2 != 0).then(|| from.string());
    let context = authzen::Context {
        token: (has & 1 != 0).then(|| authzen::Token {
            iss: &iss,
            scopes: &scopes,
            exp: from.u64(),
            acr: acr.as_deref(),
            auth_time: (has & 4 != 0).then(|| from.u64()),
        }),
        channel: if has & 8 == 0 {
            Channel::Local
        } else {
            Channel::Remote(from.id())
        },
        min_epoch: NonZeroU64::new(if has & 16 == 0 { 0 } else { from.u64() }),
    };
    let page = (has & 32 != 0).then(|| from.string());
    let semantic = [
        Semantic::ExecuteAll,
        Semantic::DenyOnFirstDeny,
        Semantic::PermitOnFirstPermit,
    ][usize::from(has >> 6) % 3];
    let questions = match how {
        How::Evaluations => from.count(),
        _ => 1,
    };
    let made: Vec<(String, Made)> = (0..questions)
        .map(|_| (from.name(&ACTIONS), Made::of(from)))
        .collect();
    let shown: Vec<(&str, Shown)> = made
        .iter()
        .map(|(action, made)| (action.as_str(), Shown::of(made)))
        .collect();

    let mut buf = vec![0xff; MAX_TEXT];
    let who = Principal(subject);
    let page_token = page.as_deref();
    let text = match how {
        How::Evaluate => authzen::evaluate(&mut buf, who, &context, shown[0].0, &shown[0].1),
        How::Evaluations => {
            let questions: Vec<(&str, &dyn authzen::Resource)> = shown
                .iter()
                .map(|(action, thing)| (*action, thing as &dyn authzen::Resource))
                .collect();
            authzen::evaluations(&mut buf, who, &context, semantic, &questions)
        }
        How::Subjects => {
            authzen::search_subject(&mut buf, &context, shown[0].0, &shown[0].1, page_token)
        }
        How::Actions => authzen::search_action(&mut buf, who, &context, &shown[0].1, page_token),
    }
    .ok()?
    .to_string();

    // The reader finds what was written. The values of the attributes are
    // the model's to compare.
    let got = reader(how, &text).unwrap_or_else(|f| panic!("{f:?}: a written request: {text}"));
    assert_eq!(got.subject, (how != How::Subjects).then_some(subject));
    let signed = |n: u64| i64::try_from(n).expect("the writer refuses more");
    let token = context.token.as_ref().map(|t| Token {
        iss: t.iss.into(),
        scopes: t.scopes.iter().map(|s| (*s).into()).collect(),
        exp: signed(t.exp),
        acr: t.acr.map(str::to_string),
        auth_time: t.auth_time.map(signed),
    });
    assert!(got.context.token == token, "another token");
    assert_eq!(got.context.channel, context.channel);
    assert_eq!(got.context.min_epoch, context.min_epoch);
    let searches = matches!(how, How::Subjects | How::Actions);
    assert_eq!(got.page, page.filter(|_| searches));
    assert_eq!(got.semantic, (how == How::Evaluations).then_some(semantic));
    assert_eq!(got.questions.len(), made.len());
    for ((action, thing), (asked, made)) in got.questions.iter().zip(&made) {
        assert_eq!(
            action.as_ref(),
            (how != How::Actions).then_some(asked),
            "another action"
        );
        let named = |n: &Named| (n.kind.clone(), n.id);
        assert_eq!(named(&thing.object), (made.kind.clone(), made.id));
        let parents: Vec<_> = thing.parents.iter().map(named).collect();
        assert_eq!(parents, made.parents);
        assert_eq!(thing.attributes.len(), made.attributes.len());
        for (name, _) in &made.attributes {
            assert!(thing.attributes.contains_key(name), "{name}");
        }
    }
    Some(text)
}

// ---- The entry ----------------------------------------------------------

/// Whether a request that the grammar matches has what the grammar doesn't
/// say no to: a value that nests too deep, a name twice, too many values or
/// too long a string, U+0000, an empty page token or one that is too long.
fn beyond_the_grammar(text: &str, fault: Fault) -> bool {
    match fault {
        Fault::Limit | Fault::Syntax => true,
        Fault::Shape => text.contains("\\u0000") || text.contains(r#""token":"""#),
    }
}

/// Runs the checks, and returns the kinds reached.
fn run(data: &[u8]) -> Vec<&'static str> {
    let (&octet, rest) = data.split_first().unwrap_or((&0, &[]));
    let (how, write) = How::of(octet);
    if write {
        let Some(text) = written(how, rest) else {
            return vec!["unwritten"];
        };
        let mut kinds = read(how, &text);
        if text.len() <= GRAMMAR_MAX {
            let verdict = oracle::names_grammar_accepts("authzen", how.rule(), text.as_bytes());
            assert_ne!(verdict, Some(false), "not the grammar's: {text}");
        }
        kinds.push("written");
        return kinds;
    }
    let Ok(text) = core::str::from_utf8(rest) else {
        return vec!["not-utf8"];
    };
    let kinds = read(how, text);
    if text.len() <= GRAMMAR_MAX
        && oracle::names_grammar_accepts("authzen", how.rule(), text.as_bytes()) == Some(true)
        && let Err(fault) = reader(how, text)
    {
        assert!(
            beyond_the_grammar(text, fault),
            "the grammar takes a request that the reader refuses: {fault:?}"
        );
    }
    kinds
}

/// Reads a text, and holds what comes of it to the model and the limits.
fn read(how: How, text: &str) -> Vec<&'static str> {
    let got = reader(how, text);
    // `assert!`, since a request may have claims, which `Token` keeps out of
    // what is printed.
    assert!(got == reader(how, text), "reading is deterministic");
    if text.len() > MAX_TEXT {
        assert_eq!(got, Err(Fault::Limit));
        return vec!["limit"];
    }
    if let Ok(taken) = &got {
        within(text, taken);
    }
    judge(how, text, &got);
    kinds_of(how, &got)
}

/// Holds what the reader made of a text to `serde_json` and the model.
fn judge(how: How, text: &str, got: &Result<Taken, Fault>) {
    match serde_json::from_str::<Value>(text) {
        // It has no number past an f64's range, which JSON allows, and
        // which the reader passes over or leaves to the schema.
        Err(e) if e.to_string().starts_with("number out of range") => {}
        Err(e) => assert_eq!(*got, Err(Fault::Syntax), "serde_json: {e}"),
        Ok(v) if *got == Err(Fault::Syntax) => {
            assert!(not_i_json(text, &v), "good I-JSON is refused");
        }
        Ok(v) => {
            assert!(!not_i_json(text, &v), "what isn't I-JSON is taken");
            match (got, model(how, text, &v)) {
                (Ok(got), Ok(want)) => assert_eq!(*got, want, "the reader, then the model"),
                (Err(fault), Err(problems)) => assert!(
                    problems.contains(fault),
                    "the reader says {fault:?}, the model {problems:?}"
                ),
                (got, want) => panic!("the reader: {got:?}, the model: {want:?}"),
            }
        }
    }
}

/// Hands [`judge`] a verdict that isn't the reader's, so `tests/oracles.rs`
/// can show that the oracle catches a broken reader: what the reader makes
/// of another request, or a fault.
pub fn judge_broken(data: &[u8], verdict: Result<&[u8], Fault>) {
    fn split(data: &[u8]) -> (How, &str) {
        let (how, write) = How::of(data[0]);
        assert!(!write);
        (how, core::str::from_utf8(&data[1..]).expect("a text"))
    }
    let (how, text) = split(data);
    let broken = verdict.map(|other| {
        let (how, text) = split(other);
        reader(how, text).expect("a good request")
    });
    judge(how, text, &broken);
}

fn kinds_of(how: How, got: &Result<Taken, Fault>) -> Vec<&'static str> {
    let taken = match got {
        Ok(taken) => taken,
        Err(fault) => return vec![fault_kind(*fault)],
    };
    let things = || taken.questions.iter().map(|(_, thing)| thing);
    let mut kinds = vec![how_kind(how)];
    for (kind, reached) in [
        ("token", taken.context.token.is_some()),
        ("remote", taken.context.channel != Channel::Local),
        ("min-epoch", taken.context.min_epoch.is_some()),
        ("attributes", things().any(|t| !t.attributes.is_empty())),
        ("parents", things().any(|t| !t.parents.is_empty())),
        ("next-page", taken.page.is_some()),
        (
            "may-end-early",
            taken.semantic.is_some_and(|s| s != Semantic::ExecuteAll),
        ),
    ] {
        kinds.extend(reached.then_some(kind));
    }
    kinds
}

/// `authzen-request`: an octet that says how, then a request, or what to
/// write.
pub fn request(data: &[u8]) {
    let _ = run(data);
}

/// The kinds an input reaches in `authzen-request`.
pub fn request_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data)
}

/// An input: the reader, and a request's text.
pub fn frame(how: How, text: &str) -> Vec<u8> {
    let mut out = vec![how as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

/// An input that says what to write.
fn to_write(how: How, octets: &[u8]) -> Vec<u8> {
    let mut out = vec![4 + how as u8];
    out.extend_from_slice(octets);
    out
}

/// `authzen-request`'s generated seeds: every request among
/// `grammars/authzen.vectors`' lines, read as its rule says; what the writer
/// makes of some octets, as those and as a text; each member that is refused
/// where it stands; each limit and one past it; and the longest requests.
pub fn request_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let g = repo::GRAMMARS
        .iter()
        .find(|g| g.name == "authzen")
        .expect("authzen.abnf is embedded");
    for v in seeds::vector_lines(g) {
        let text = String::from_utf8(v.octets).expect("the vectors are text");
        if let Some(how) = How::ALL.into_iter().find(|h| h.rule() == v.rule) {
            out.push((seeds::name(g, v.line), frame(how, &text)));
        }
    }

    // Octets for the writer. The first says which parts there are, the
    // second is the subject's.
    let scopes = |n: u8| {
        [
            &[0x21, 1, 1, b'i', 0xc0 + (n - 4)][..],
            &vec![0; usize::from(n)],
        ]
        .concat()
    };
    // A token with a scope, a level and a time; another node's channel; the
    // oldest tree; and a page.
    let session: &[u8] = b"\xbf\x01\x02is\x02\x01a\x00\x01x\x64\x32\x09\x64\x01p";
    // An action, a file, its two parents, and an attribute of each sort: a
    // name, the sort, and what it needs.
    let attributes: &[&[u8]] = &[
        &[0, 0, 1],
        &[0, 1, 9],
        &[0, 2, 0xff, 1, 2, 3, 4, 5, 6, 7],
        &[0, 3, 2],
        &[0, 4, 1],
        b"\x00\x05\x03a\"\x01",
        &[0, 7, 9],
        &[0, 8, 5],
        &[0, 9, 2, 1],
        &[0, 10, 0],
        &[0, 11, 7],
        &[0, 12, 1, 0, 8],
        &[0, 13, 1, 0, 0, 1],
        &[0, 15, 2, 0, 1, 0, 0],
    ];
    let object = [0, 0, 2, 2, 1, 1, 3, 4, 0xc0 + (attributes.len() - 4) as u8];
    let whole = [session, &object, &attributes.concat()].concat();
    for how in How::ALL {
        let name = how_kind(how);
        let mut octets = whole.clone();
        if how == How::Evaluations {
            // Two questions, of which the second is the least there is.
            octets.insert(session.len(), 2);
        }
        for (kind, octets) in [("least", &[][..]), ("whole", &octets[..])] {
            // A batch of none isn't one.
            let octets = match (how, kind) {
                (How::Evaluations, "least") => &[0, 0, 0, 1][..],
                _ => octets,
            };
            out.push((format!("write-{name}-{kind}"), to_write(how, octets)));
            let text = written(how, octets);
            let text = text.unwrap_or_else(|| panic!("write-{name}-{kind} is refused"));
            out.push((format!("written-{name}-{kind}"), frame(how, &text)));
        }
    }
    for n in [64, 65] {
        out.push((
            format!("write-scopes-{n}"),
            to_write(How::Evaluate, &scopes(n)),
        ));
    }
    out.push((
        "write-long-string".into(),
        to_write(How::Evaluate, &[1, 1, 0xf9]),
    ));
    out.push((
        "write-name-twice".into(),
        to_write(
            How::Evaluate,
            &[0, 1, 0, 0, 0, 0, 0, 2, RAW, 1, b'a', 0, 0, RAW, 1, b'a'],
        ),
    ));

    out.extend(texts());
    out
}

/// The seeds that no writer of ASPIS's writes.
fn texts() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, how, text: &str| out.push((name.into(), frame(how, text)));
    let id = ObjectId::from_octets([0xab; 32]);
    let entity = |kind: &str| format!(r#"{{"type":"{kind}","id":"{id}"}}"#);
    let ann = entity(PRINCIPAL);
    let action = r#"{"name":"aspis.file/1/read"}"#;
    let file = |properties: &str| {
        format!(r#"{{"type":"aspis.file","id":"{id}","properties":{{{properties}}}}}"#)
    };
    let context = |aspis: &str| format!(r#"{{"aspis":{{{aspis}"channel":"local"}}}}"#);
    // A request of `evaluate`, with something in place of each part.
    let asked = |action: &str, resource: &str, context: &str| {
        format!(
            r#"{{"subject":{ann},"action":{action},"resource":{resource},"context":{context}}}"#
        )
    };
    let local = context("");
    let good = asked(action, &file(""), &local);
    let with = |properties: &str| asked(action, &file(properties), &local);
    let about = |aspis: &str| asked(action, &file(""), &context(aspis));
    let more = |members: &str| good.replacen('{', &format!("{{{members},"), 1);
    let batch = |of: &str, more: &str| {
        format!(r#"{{"subject":{ann},"context":{local},"evaluations":[{of}]{more}}}"#)
    };
    let question = |more: &str| format!(r#"{{"action":{action},"resource":{}{more}}}"#, file(""));
    let who = |more: &str| {
        format!(
            r#"{{"subject":{{"type":"{PRINCIPAL}"}},"action":{action},"resource":{},"context":{local}{more}}}"#,
            file("")
        )
    };
    use How::{Actions, Evaluate, Evaluations, Subjects};

    add("reversed", Evaluate, &{
        let file = format!(r#"{{"properties":{{}},"id":"{id}","type":"aspis.file"}}"#);
        format!(r#"{{"context":{local},"resource":{file},"action":{action},"subject":{ann}}}"#)
    });
    add(
        "spaced",
        Evaluate,
        &format!("\r\n {} \t", good.replace(':', " :\t").replace(',', "\n, ")),
    );
    add(
        "escaped",
        Evaluate,
        &good
            .replace("subject", "\\u0073ubject")
            .replace("read", "re\\u0061d")
            .replace("local", "l\\u006fcal"),
    );
    add(
        "passed-over",
        Evaluate,
        &more(r#""x":[1e999,{"y":null}],"z":-1.25e-300"#),
    );
    add(
        "epoch-of-a-caller",
        Evaluate,
        &about(r#""epoch":1,"action_scopes":null,"#),
    );
    // A question in a string of a member that is passed over.
    let hidden = good.replace('"', "\\\"");
    add("hidden", Evaluate, &more(&format!(r#""x":"]}}{hidden}""#)));

    add(
        "name-twice",
        Evaluate,
        &more(&format!(r#""subject":{ann}"#)),
    );
    add(
        "name-twice-escaped",
        Evaluate,
        &more(&format!(r#""\u0073ubject":{ann}"#)),
    );
    add("two-values", Evaluate, &format!("{good}{good}"));
    add("nul", Evaluate, &with(r#""a":"\u0000""#));
    add("not-nul", Evaluate, &with(r#""a":"\\u0000""#));
    add("noncharacter", Evaluate, &with("\"a\":\"\u{ffff}\""));

    // Members that can't be honored where they stand.
    for (name, member) in [
        ("evaluations", "[]"),
        ("options", "{}"),
        ("page", r#"{"token":"a"}"#),
    ] {
        let member = format!(r#""{name}":{member}"#);
        add(&format!("refused-{name}"), Evaluate, &more(&member));
        let own = question(&format!(",{member}"));
        add(
            &format!("refused-own-{name}"),
            Evaluations,
            &batch(&own, ""),
        );
    }
    let subject = format!(r#","subject":{ann}"#);
    add(
        "refused-own-subject",
        Evaluations,
        &batch(&question(&subject), ""),
    );
    let own = format!(r#","context":{local}"#);
    add(
        "refused-own-context",
        Evaluations,
        &batch(&question(&own), ""),
    );
    let whole = format!(r#","action":{action}"#);
    add("refused-action", Evaluations, &batch(&question(""), &whole));
    let whole = format!(r#","resource":{}"#, file(""));
    add(
        "refused-resource",
        Evaluations,
        &batch(&question(""), &whole),
    );
    add("refused-subject", Subjects, &good);
    add("refused-a-method", Actions, &good);
    let limited = r#","page":{"token":"a","limit":5}"#;
    add("refused-limit", Subjects, &who(limited));
    let properties = ann.replacen('}', r#","properties":{}}"#, 1);
    add(
        "refused-properties",
        Evaluate,
        &good.replacen(&ann, &properties, 1),
    );
    add("refused-context", Evaluate, &{
        let more = local.replacen('{', r#"{"ip":"::1","#, 1);
        asked(action, &file(""), &more)
    });
    add("refused-unknown", Evaluate, &about(r#""new":1,"#));
    add(
        "refused-group",
        Evaluate,
        &asked(r#"{"name":"aspis.file/1/@read"}"#, &file(""), &local),
    );
    add("refused-attribute", Evaluate, &with(r#""@owner":"a""#));

    // The batch.
    let two = [question(""), question("")].join(",");
    for semantic in [
        "execute_all",
        "deny_on_first_deny",
        "permit_on_first_permit",
        "any",
    ] {
        let options = format!(r#","options":{{"evaluations_semantic":"{semantic}"}}"#);
        add(
            &format!("batch-{}", semantic.replace('_', "-")),
            Evaluations,
            &batch(&two, &options),
        );
    }
    add("batch-unsaid", Evaluations, &batch(&two, ""));
    add("batch-of-none", Evaluations, &batch("", ""));

    // The limits, and one past each.
    let times = |n: usize, one: &str| vec![one; n].join(",");
    let least = format!(
        r#"{{"action":{action},"resource":{}}}"#,
        entity("aspis.file")
    );
    let parent = entity("aspis.directory");
    // A token whose strings are the ones given.
    let token = |iss: &str, scopes: &str| {
        about(&format!(
            r#""token":{{"iss":"{iss}","scopes":[{scopes}],"exp":"1"}},"#
        ))
    };
    for (end, more) in [("at", 0), ("past", 1)] {
        let mut limit = |name: &str, how, text: &str| add(&format!("{name}-{end}"), how, text);
        limit(
            "batch",
            Evaluations,
            &batch(&times(MAX_EVALUATIONS + more, &least), ""),
        );
        let parents = times(MAX_PARENTS + more, &parent);
        limit(
            "parents",
            Evaluate,
            &with(&format!(r#""@parents":[{parents}]"#)),
        );
        limit(
            "scopes",
            Evaluate,
            &token("a", &times(MAX_SCOPES + more, r#""s""#)),
        );
        limit(
            "string",
            Evaluate,
            &token(&"i".repeat(MAX_STRING + more), ""),
        );
        let page = "p".repeat(MAX_PAGE_TOKEN + more);
        limit(
            "page",
            Subjects,
            &who(&format!(r#","page":{{"token":"{page}"}}"#)),
        );
        let levels = ATTRIBUTE_LEVELS + more;
        let nested = format!(r#""a":{}{}"#, "[".repeat(levels), "]".repeat(levels));
        limit("levels", Evaluate, &with(&nested));
        let members: Vec<_> = (0..MAX_ATTRIBUTES + more)
            .map(|i| format!(r#""a{i}":1"#))
            .collect();
        limit("attributes", Evaluate, &with(&members.join(",")));
        // The request has 14 values beside those of the list.
        let elements = times(MAX_VALUES - 14 + more, "1");
        limit("values", Evaluate, &with(&format!(r#""a":[{elements}]"#)));
        let filled = format!("{good}{}", " ".repeat(MAX_TEXT + more - good.len()));
        limit("octets", Evaluate, &filled);
        let exp = (i64::MAX as u64 + more as u64).to_string();
        limit(
            "number",
            Evaluate,
            &token("a", "").replace(r#""exp":"1""#, &format!(r#""exp":"{exp}""#)),
        );
    }
    for (name, page) in [("empty", r#"{"token":""}"#), ("no", "{}")] {
        add(
            &format!("page-{name}-token"),
            Subjects,
            &who(&format!(r#","page":{page}"#)),
        );
    }

    // The dearest I-JSON check: 64 names that differ in their last octets.
    let name = "n".repeat(1000);
    let wide: Vec<String> = (10..70).map(|i| format!("\"{name}{i}\":0")).collect();
    add("long-names", Evaluate, &more(&wide.join(",")));
    // As many long strings as there is room for, all escapes.
    let strings = times(15, &format!("\"{}\"", "\\n".repeat(MAX_STRING / 2)));
    add(
        "long-strings",
        Evaluate,
        &with(&format!(r#""a":[{strings}]"#)),
    );
    let not = [&[0][..], good.as_bytes()].concat();
    let at = not
        .windows(4)
        .position(|w| w == b"read")
        .expect("the action");
    out.push(("not-utf8".into(), {
        let mut not = not;
        not[at] = 0xff;
        not
    }));
    out
}
