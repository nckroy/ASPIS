// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what a realm's administrators write beside a policy's own
//! limits, `schema-text`: the text of a Cedar schema fragment, and the forms
//! that the policy service refuses (ADR 0092, proposed, rules 6, 8 and 11; ADR
//! 0068, rule 4; C32, C33).
//!
//! Octet 0, modulo 5, picks what the rest is ([`What`]): a fragment beside a
//! small realm's, one in the place of that realm's `aspis.pdp/1`, two texts of
//! one fragment with a zero octet between them, a policy, or a template.
//!
//! **Each input runs on a thread of its own with a stack of 1 MiB,** as the
//! two programs have, and with a heap of [`HEAP_MIB`].
//!
//! What must hold:
//!
//! - The same text gets the same answer twice, but for the words of Cedar's
//!   message about fragments that don't join.
//! - [`slow_scan`], written apart from the crate's own, agrees with `scan`.
//! - **A fragment that is taken** is within every limit, and the joined schema
//!   has the types, methods and groups that Cedar's own functions give for the
//!   same texts. Each method is in groups of its own interface alone.
//! - **`widened`** says what a comparison of Cedar's JSON forms says: which
//!   methods joined which groups, whether something is lost, and whether a
//!   type, an attribute, a value's number or the context is another now.
//! - **A policy's forms promise something,** and Cedar's own answers to a few
//!   requests are held to it:
//!   - with a sound one (`misuse`), an object that nobody loaded, and a value
//!     without a name, change no answer without an error;
//!   - one that couldn't stop administrators lets one through to the policy
//!     service, beside a policy that permits everything;
//!   - a `permit` that isn't for the whole realm permits a stranger nothing
//!     with an object that nobody named.
//!
//! **What no input reaches:** [`AllOf::Fragments`], [`AllOf::Octets`] and
//! [`AllOf::Words`], which one text beside so small a realm can't fill. The
//! crate's own tests have them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use aspis_policy_load::{
    Kind, Policies, Schemas, TEXT,
    forms::{Misuse, is_open},
    growth::{Changed, Joined, Lost},
    schema::{AllOf, FRAGMENT_LEVELS, FRAGMENT_WORDS, Fault, Invalid, NoSchema, Odd, Scan, scan},
    templates::{NoTemplate, unlike},
    widened, worst,
};
use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, Entity, EntityUid, Request,
    RestrictedExpression as Value, Schema, SchemaFragment,
};
use serde_json::Value as Json;

use crate::policy_targets::{on_a_programs_stack, slow_count};

/// The target's bound on memory, in MiB.
pub const HEAP_MIB: u32 = 16;

/// The longest input: what it is, two of the longest texts with an octet
/// between them, and 1 KiB.
pub const SCHEMA_MAX: usize = 2 + 2 * TEXT + (1 << 10);

/// The kinds `schema-text` reaches.
pub const SCHEMA_KINDS: &[&str] = &[
    "not-utf8",
    // A fragment.
    "joined",
    "too-long",
    "too-many-words",
    "too-deep",
    "bracket",
    "odd-string",
    "unreadable",
    "common-type",
    "context",
    "entities",
    "long-name",
    "short-name",
    "group",
    "applies",
    "type",
    "values",
    "memberships",
    "checks",
    "unjoined",
    "lacks",
    // Two texts of one.
    "grown",
    "only-types",
    "other-growth",
    "bad-before",
    "bad-after",
    "lost-action",
    "lost-group",
    "lost-type",
    "lost-kind",
    "lost-above",
    "lost-attribute",
    "changed-attribute",
    // A policy or a template.
    "over-a-limit",
    "unknown-name",
    "long-attribute",
    "invalid",
    "sound",
    "unknown-above",
    "no-such-value",
    "value-form",
    "unknown-form",
    "open",
    "could-stop",
    "harmless",
    "alike",
    "unlike",
    "no-grant",
];

/// What an input's text is to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Beside,
    Instead,
    Two,
    Policy,
    Template,
}

impl What {
    fn of(octet: u8) -> What {
        match octet % 5 {
            0 => What::Beside,
            1 => What::Instead,
            2 => What::Two,
            3 => What::Policy,
            _ => What::Template,
        }
    }
}

const PDP: &str = include_str!("../../../interfaces/aspis/pdp/v1.cedarschema");
const DIRECTORY: &str = include_str!("../../../interfaces/aspis/directory/v1.cedarschema");
const POLICY: &str = include_str!("../../../interfaces/aspis/policy/v1.cedarschema");
// The PDP's names their types.
const CA: &str = include_str!("../../../interfaces/aspis/ca/v1.cedarschema");
const REGISTRY: &str = include_str!("../../../interfaces/aspis/registry/v1.cedarschema");
const PEOPLE: &str = include_str!("../../../interfaces/aspis/people/v1.cedarschema");
const NODE: &str = include_str!("../../../interfaces/aspis/node/v1.cedarschema");
const SETTINGS: &str = include_str!("../../../interfaces/aspis/settings/v1.cedarschema");
const PILE: &str = include_str!("../../../std-programs/policy-load/tests/data/pile.cedarschema");

/// The schema that policies are judged by.
static REALM: LazyLock<Schemas> = LazyLock::new(|| {
    let texts = [
        PDP, DIRECTORY, POLICY, CA, REGISTRY, PEOPLE, NODE, SETTINGS, SHELF, PILE,
    ];
    Schemas::join(texts).expect("a realm's fragments")
});

/// The compiler's fixture, for the types that [`PILE`] names.
const SHELF: &str =
    include_str!("../../../crates/idl/tests/data/interfaces/org/example/shelf/v1.cedarschema");

/// The administrators' group.
const ADMINISTRATORS: &str = "admins";
/// In nobody's text but by a miracle, which is looked for.
const STRANGER: &str = "a-stranger-5f0c";

// ---- Fragments ------------------------------------------------------------

/// What [`scan`] says, line by line. A bracket may stay open, which Cedar's
/// parser then refuses. None if it refuses the text, for
/// whichever reason comes first.
fn slow_scan(text: &str) -> Option<Scan> {
    let mut words = 0;
    let mut levels = 0;
    let mut open = Vec::new();
    for line in text.split(['\n', '\r']) {
        let mut rest = line;
        loop {
            // What is outside of a string, up to the next one or a comment.
            let comment = rest.find("//").unwrap_or(rest.len());
            let string = rest.find('"').unwrap_or(rest.len());
            let outside = &rest[..comment.min(string)];
            words += slow_count(outside.as_bytes());
            for sign in outside.chars() {
                let pairs = [('{', '}'), ('[', ']'), ('(', ')'), ('<', '>')];
                if let Some((_, closes)) = pairs.iter().find(|(o, _)| *o == sign) {
                    open.push(*closes);
                    levels = levels.max(open.len());
                }
                if pairs.iter().any(|(_, c)| *c == sign) && open.pop() != Some(sign) {
                    return None;
                }
            }
            if string >= comment {
                break;
            }
            // A string that the line doesn't end has no name in it.
            let (inside, after) = rest[string + 1..].split_once('"')?;
            if inside.contains("//") || inside.contains(|c| "\\{}[]()<>".contains(c)) {
                return None;
            }
            words += 1;
            rest = after;
        }
    }
    (levels <= FRAGMENT_LEVELS).then_some(Scan { words, levels })
}

fn odd_kind(odd: Odd) -> &'static str {
    match odd {
        Odd::CommonType => "common-type",
        Odd::Context => "context",
        Odd::Entities => "entities",
        Odd::LongName(_) => "long-name",
        Odd::ShortName => "short-name",
        Odd::Group => "group",
        Odd::Applies => "applies",
        Odd::Type => "type",
        Odd::Values => "values",
        // Cedar's grammar lets nobody write the first, and the second would be
        // a form that a newer Cedar has.
        Odd::Shape | Odd::Unknown => panic!("{odd:?}: Cedar's own forms have changed"),
    }
}

fn fault_kind(fault: &Fault) -> &'static str {
    match fault {
        Fault::TooLong(_) => "too-long",
        Fault::TooManyWords(_) => "too-many-words",
        Fault::TooDeep => "too-deep",
        Fault::Bracket => "bracket",
        Fault::OddString => "odd-string",
        Fault::Unreadable(_) => "unreadable",
        Fault::Form(_, odd) => odd_kind(*odd),
    }
}

/// Whether a fault that comes before Cedar is the one that is there.
fn is_right(fault: &Fault, text: &str) -> bool {
    let slow = slow_scan(text);
    match fault {
        Fault::TooLong(n) => *n == text.len() && *n > TEXT,
        Fault::TooManyWords(n) => slow.is_some_and(|s| s.words == *n) && *n > FRAGMENT_WORDS,
        Fault::TooDeep | Fault::Bracket | Fault::OddString => slow.is_none(),
        Fault::Unreadable(_) | Fault::Form(..) => within(text),
    }
}

/// Whether a text is within the limits for one fragment.
fn within(text: &str) -> bool {
    text.len() <= TEXT && slow_scan(text).is_some_and(|s| s.words <= FRAGMENT_WORDS)
}

/// A fragment as the last of these.
fn join(others: &[&str], text: &str) -> &'static str {
    let all = || others.iter().copied().chain([text]);
    let schemas = match Schemas::join(all()) {
        Ok(schemas) => schemas,
        Err(why) => {
            match (&why, Schemas::join(all()).err()) {
                // The rest is Cedar's own message, which names two actions in
                // an order that changes from one time to the next.
                (NoSchema::Unjoined(_), Some(NoSchema::Unjoined(_))) => {}
                (_, again) => assert_eq!(again.as_ref(), Some(&why), "twice"),
            }
            return match &why {
                NoSchema::Fragment(at, fault) => {
                    assert!(*at == others.len() && is_right(fault, text), "{why}");
                    fault_kind(fault)
                }
                NoSchema::Full(limit) => {
                    assert!(within(text));
                    match limit {
                        AllOf::Memberships => "memberships",
                        AllOf::Checks => "checks",
                        AllOf::Fragments | AllOf::Octets | AllOf::Words => {
                            panic!("{why}, by one text")
                        }
                    }
                }
                NoSchema::Unjoined(_) => "unjoined",
                NoSchema::Lacks(_) => "lacks",
            };
        }
    };
    assert!(within(text));
    as_cedar_says(&schemas, all());
    // The forms with a schema that nobody has looked at.
    let service = schemas.object_type("aspis.policy").is_some();
    for policy in SAMPLES {
        let _ = schemas.misuse(Kind::Policy, policy);
        let stops = schemas.could_stop_administrators(policy, ADMINISTRATORS);
        assert!(stops.is_ok_and(|stops| stops || service));
    }
    "joined"
}

/// Policies for any schema: each could stop an administrator.
const SAMPLES: [&str; 2] = [
    "forbid (principal, action, resource);",
    "forbid (principal, action, resource) when { resource has owner && resource.owner in \
     aspis::group::\"g\" || resource.color == \"red\" };",
];

/// Holds a joined schema to Cedar's own functions over the same texts.
fn as_cedar_says<'t>(schemas: &Schemas, texts: impl Iterator<Item = &'t str>) {
    let read = texts.map(|text| {
        let read = SchemaFragment::from_cedarschema_str(text);
        read.expect("a text that was taken").0
    });
    let schema = Schema::from_schema_fragments(read).expect("the same join");
    let above = schema.action_entities().expect("no circles");
    let mut actions = BTreeMap::new();
    let mut on_types: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for uid in schema.actions() {
        let name = uid.id().unescaped();
        let groups = above.ancestors(uid).into_iter().flatten();
        let mut scopes: BTreeSet<&str> = groups.map(|g| g.id().unescaped()).collect();
        let (interface, _) = name.rsplit_once('/').unwrap_or(("", name));
        for scope in &scopes {
            let (of, last) = scope.rsplit_once('/').unwrap_or(("", scope));
            assert!(
                of == interface && last.starts_with('@'),
                "{name} in {scope}"
            );
        }
        scopes.insert(name);
        actions.insert(name, scopes);
        for kind in schema.resources_for_action(uid).into_iter().flatten() {
            let kind = kind.to_string().replace("::", ".");
            on_types.entry(kind).or_default().insert(name);
        }
    }
    let ours = schemas.actions().map(|(name, action)| {
        let scopes = action.scopes.iter().map(|scope| &**scope).collect();
        (name, scopes)
    });
    assert_eq!(ours.collect::<BTreeMap<_, _>>(), actions);
    let types: BTreeSet<_> = schema.entity_types().map(ToString::to_string).collect();
    for (name, of) in schemas.object_types() {
        assert!(types.contains(&name.replace('.', "::")), "{name}");
        let of: BTreeSet<&str> = of.actions.iter().map(|a| &**a).collect();
        assert_eq!(of, on_types.remove(name).unwrap_or_default(), "{name}");
    }
    assert!(on_types.is_empty(), "{on_types:?}");
    assert_eq!(schemas.object_types().count(), types.len());
}

/// What Cedar's JSON form of a fragment says of each action: its groups, and
/// the types that it applies to.
type Said = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;

fn said(text: &str) -> Said {
    let read = SchemaFragment::from_cedarschema_str(text);
    let json = read.expect("a text that was taken").0.to_json_value();
    let json = json.expect("its other form");
    let strings = |of: &Json, field: Option<&str>| -> BTreeSet<String> {
        let of = of.as_array().into_iter().flatten();
        let one = |v: &Json| field.map_or(v, |f| &v[f]).as_str().map(Into::into);
        of.filter_map(one).collect()
    };
    let mut out = Said::new();
    for space in json.as_object().into_iter().flatten() {
        for (name, of) in space.1["actions"].as_object().into_iter().flatten() {
            let applies = strings(&of["appliesTo"]["resourceTypes"], None);
            let old = out.insert(
                name.clone(),
                (strings(&of["memberOf"], Some("id")), applies),
            );
            assert!(old.is_none(), "{name} is there twice");
        }
    }
    out
}

/// Everything else that a fragment says, from the same form, each thing by its
/// place: `org.a.b` for a type, `org.a.b>org.a.c` for one that it may be in,
/// `org.a.b<d<e` for a field of an attribute with what it holds, and
/// `org.a.b<d(1` for a value's name. No name has one of the three signs.
fn shapes(text: &str) -> BTreeMap<String, String> {
    fn fields(at: &str, of: &Json, out: &mut BTreeMap<String, String>) {
        for (name, of) in of["attributes"].as_object().into_iter().flatten() {
            let at = format!("{at}<{name}");
            let mut holds = String::new();
            let mut inner = of;
            while inner["type"] == "Set" {
                holds += "a set of ";
                inner = &inner["element"];
            }
            holds += match inner["type"].as_str() {
                Some("Record") => "fields",
                _ => {
                    let name = inner["name"].as_str().expect("a type's name");
                    name.strip_prefix("__cedar::").unwrap_or(name)
                }
            };
            for (how, pairs) in of["annotations"].as_object().into_iter().flatten() {
                let known = how == "values" || how == "flags";
                for pair in pairs.as_str().filter(|_| known).into_iter() {
                    holds += how;
                    for (number, name) in pair.split(',').filter_map(|p| p.split_once('=')) {
                        let number: u64 = number.parse().expect("a number");
                        out.insert(format!("{at}({number}"), name.into());
                    }
                }
            }
            if of["required"] == false {
                holds += ", or nothing";
            }
            out.insert(at.clone(), holds);
            fields(&at, inner, out);
        }
    }
    let read = SchemaFragment::from_cedarschema_str(text);
    let json = read.expect("a text that was taken").0.to_json_value();
    let json = json.expect("its other form");
    let mut out = BTreeMap::new();
    for (space, of) in json.as_object().into_iter().flatten() {
        for (name, of) in of["commonTypes"].as_object().into_iter().flatten() {
            out.insert(format!("{space}.{name}"), "the context".into());
            fields(&format!("{space}.{name}"), of, &mut out);
        }
        for (name, of) in of["entityTypes"].as_object().into_iter().flatten() {
            let at = format!("{space}.{name}").replace("::", ".");
            for above in of["memberOfTypes"].as_array().into_iter().flatten() {
                let above = above.as_str().expect("a type's name").replace("::", ".");
                out.insert(format!("{at}>{above}"), String::new());
            }
            fields(&at, &of["shape"], &mut out);
            out.insert(at, "a type".into());
        }
    }
    out
}

/// The places that aren't what they were, or are gone, and those of a new
/// attribute that has to be there though what it is in was there before.
fn others(before: &str, after: &str) -> BTreeSet<String> {
    let (old, new) = (shapes(before), shapes(after));
    let gone = old.iter().filter(|(at, was)| new.get(*at) != Some(was));
    let added = new.iter().filter(|(at, holds)| {
        let place = at.rsplit_once('<').filter(|_| !at.contains(['>', '(']));
        let was_there = place.is_some_and(|(within, _)| old.contains_key(within));
        let may_lack =
            holds.ends_with("or nothing") || ["a type", "the context"].contains(&&***holds);
        !old.contains_key(*at) && was_there && !may_lack
    });
    let all = gone.chain(added);
    all.map(|(at, _)| at.replace('<', ".")).collect()
}

fn two(before: &str, after: &str) -> &'static str {
    let answer = widened(before, after);
    assert_eq!(answer, widened(before, after), "twice");
    let lost = match &answer {
        Err(Lost::Before(fault)) => {
            assert!(is_right(fault, before), "{fault}");
            return "bad-before";
        }
        Err(Lost::After(fault)) => {
            assert!(is_right(fault, after), "{fault}");
            return "bad-after";
        }
        Err(lost) => Some(lost),
        Ok(_) => None,
    };
    let (old, new) = (said(before), said(after));
    let gone = old.keys().filter(|name| !new.contains_key(*name)).count();
    let mut out_of = BTreeSet::new();
    let mut no_longer = BTreeSet::new();
    for (name, (groups, kinds)) in &old {
        let Some((now, applies)) = new.get(name) else {
            continue;
        };
        out_of.extend(groups.difference(now).map(|g| (name.as_str(), g.as_str())));
        no_longer.extend(kinds.difference(applies).map(|_| name.as_str()));
    }
    match lost {
        Some(Lost::Action(name)) => {
            assert!(old.contains_key(name) && !new.contains_key(name));
            "lost-action"
        }
        Some(Lost::Group(Joined { method, group })) => {
            assert!(out_of.contains(&(method.as_str(), group.as_str())));
            "lost-group"
        }
        Some(Lost::Type { method, kind }) => {
            // Of an object, or of a principal, which the other form isn't read
            // for.
            let is_known = no_longer.contains(method.as_str()) || !before.is_empty();
            assert!(is_known && !kind.is_empty());
            assert!(gone == 0 && out_of.is_empty());
            "lost-type"
        }
        Some(why @ (Lost::Kind(_) | Lost::Above { .. } | Lost::Attribute(..))) => {
            assert!(gone == 0 && out_of.is_empty() && no_longer.is_empty());
            let (at, kind) = match why {
                Lost::Kind(name) => (name.clone(), "lost-kind"),
                Lost::Above { kind, above } => (format!("{kind}>{above}"), "lost-above"),
                Lost::Attribute(at, Changed::Value(n)) => {
                    (format!("{at}({n}"), "changed-attribute")
                }
                Lost::Attribute(at, Changed::NoValue(n)) => (format!("{at}({n}"), "lost-attribute"),
                Lost::Attribute(at, why) if why.is_gone() => (at.clone(), "lost-attribute"),
                Lost::Attribute(at, _) => (at.clone(), "changed-attribute"),
                _ => unreachable!("above"),
            };
            let all = others(before, after);
            assert!(all.contains(&at), "{why}, and not {all:?}");
            kind
        }
        Some(Lost::Before(_) | Lost::After(_)) => unreachable!("above"),
        None => {
            assert!(gone == 0 && out_of.is_empty() && no_longer.is_empty());
            assert_eq!(others(before, after), BTreeSet::new());
            let growth = answer.expect("nothing is lost");
            let mut joined = Vec::new();
            for (method, (groups, _)) in &new {
                let had = old.get(method).map(|(groups, _)| groups);
                for group in groups {
                    if old.contains_key(group) && had.is_none_or(|had| !had.contains(group)) {
                        joined.push(Joined {
                            method: method.clone(),
                            group: group.clone(),
                        });
                    }
                }
            }
            assert_eq!(growth.joined, joined);
            let groups = |of: &Said| -> Vec<_> {
                let one = |(name, (groups, _)): (&String, &(BTreeSet<String>, _))| {
                    (name.clone(), groups.clone())
                };
                of.iter().map(one).collect()
            };
            if before == after {
                assert!(growth.only_types);
            }
            if growth.only_types {
                assert_eq!(groups(&old), groups(&new));
                return "only-types";
            }
            match joined.is_empty() {
                true => "other-growth",
                false => "grown",
            }
        }
    }
}

// ---- Policies -------------------------------------------------------------

fn uid(kind: &str, id: &str) -> EntityUid {
    REALM.entity(kind, id).expect("a type of the realm's")
}

fn action(name: &str) -> EntityUid {
    let uid = format!("aspis::Action::\"{name}\"").parse();
    uid.expect("an action")
}

fn string(s: &str) -> Value {
    Value::new_string(s.into())
}

fn strings(all: &[&str]) -> Value {
    Value::new_set(all.iter().map(|s| string(s)))
}

fn entity(uid: &EntityUid, attributes: Vec<(&str, Value)>, above: &[&EntityUid]) -> Entity {
    let attributes = attributes.into_iter().map(|(name, v)| (name.into(), v));
    let above = above.iter().map(|uid| (*uid).clone()).collect();
    Entity::new(uid.clone(), attributes.collect(), above).expect("plain values")
}

/// What a decision point loads for a question about a pile. The pile has
/// values that no fragment names, as a newer manager's: these. `all` is with
/// the objects of other managers, which no decision point has.
fn world(value: &str, flag: &str, all: bool) -> Entities {
    let group = uid("aspis.group", "g");
    let person = |id: &str, above: &[&EntityUid]| {
        let kind = vec![("kind", string("person"))];
        entity(&uid("aspis.principal", id), kind, above)
    };
    let (next, shelf) = (uid("org.example.box", "b"), uid("org.example.shelf", "s"));
    let other = uid("org.example.box", "c");
    let owner = || Value::new_entity_uid(uid("aspis.principal", "p"));
    let the_next = || Value::new_entity_uid(next.clone());
    let part = Value::new_record([
        ("maker".into(), owner()),
        ("from".into(), the_next()),
        ("wood".into(), string(value)),
    ]);
    let pile = vec![
        ("next", the_next()),
        ("piles", Value::new_set([the_next()])),
        ("owner", owner()),
        ("name", string("n")),
        ("height", Value::new_long(4)),
        ("shade", string(value)),
        ("other", string(value)),
        ("shades", strings(&["red", value])),
        ("marks", strings(&["round", flag])),
        ("part", part.expect("three names")),
    ];
    let mut out = vec![
        entity(&group, vec![], &[]),
        person("p", &[&group]),
        person("q", &[]),
        entity(&uid("org.example.pile", "x"), pile, &[&other]),
    ];
    if all {
        let place = Value::new_record([("row".into(), Value::new_long(1))]);
        let a_box = |uid: &EntityUid, above: &[&EntityUid]| {
            let of = vec![
                ("open", Value::new_bool(true)),
                ("size", Value::new_long(1)),
                ("title", string("n")),
                ("owner", owner()),
                ("color", string("red")),
                ("marks", strings(&["heavy"])),
                ("labels", strings(&[])),
                ("place", place.clone().expect("one name")),
                ("teams", Value::new_set([])),
            ];
            entity(uid, of, above)
        };
        out.push(a_box(&next, &[&other, &shelf]));
        out.push(a_box(&other, &[]));
        out.push(entity(&shelf, vec![("length", Value::new_long(1))], &[]));
    }
    Entities::from_entities(out, None).expect("each once")
}

/// The same question to a policy with each of these.
struct Worlds {
    loaded: Entities,
    /// Other values without a name.
    renamed: Entities,
    whole: Entities,
}

static WORLDS: LazyLock<Worlds> = LazyLock::new(|| Worlds {
    loaded: world("@7", "@64", false),
    renamed: world("@9", "@128", false),
    whole: world("@7", "@64", true),
});

/// A session: without a token, with a weak one, and from another node.
static SESSIONS: LazyLock<[Context; 3]> = LazyLock::new(|| {
    let context = |more: Vec<(&str, Value)>| {
        let all = [
            (
                "channel",
                string(if more.len() > 1 { "remote" } else { "local" }),
            ),
            ("action_scopes", strings(&["aspis.policy/1/@administer"])),
        ];
        let all = all.into_iter().chain(more);
        let all = all.map(|(name, value)| (name.to_string(), value));
        Context::from_pairs(all).expect("each once")
    };
    let token = |more: Vec<(&str, Value)>| {
        let of = [
            ("iss", string("https://a.example")),
            ("scopes", strings(&["aspis.policy/1/@administer"])),
            ("exp", Value::new_long(i64::MAX)),
        ];
        let of = of.into_iter().chain(more);
        let of = Value::new_record(of.map(|(name, v)| (name.to_string(), v)));
        ("token", of.expect("each once"))
    };
    let strong = vec![("acr", string("low")), ("auth_time", Value::new_long(0))];
    let node = Value::new_entity_uid(uid("aspis.principal", "p"));
    [
        context(vec![]),
        context(vec![token(vec![])]),
        context(vec![token(strong), ("node", node)]),
    ]
});

/// Whether the one policy in `set` holds, or what it is that it ends in.
fn holds(set: &Policies, request: &Request, entities: &Entities) -> (bool, usize) {
    let answer = Authorizer::new().is_authorized(request, set.set(), entities);
    let about = answer.diagnostics();
    (about.reason().next().is_some(), about.errors().count())
}

fn request(who: &str, name: &str, what: EntityUid, session: &Context) -> Request {
    let who = uid("aspis.principal", who);
    let request = Request::new(who, action(name), what, session.clone(), None);
    request.expect("no schema to hold it to")
}

/// What a sound policy promises: nobody's guess counts.
fn asks_only_what_is_known(set: &Policies, text: &str) {
    let Worlds {
        loaded,
        renamed,
        whole,
    } = &*WORLDS;
    for session in &*SESSIONS {
        for (who, name) in [("p", "lift"), ("q", "drop")] {
            let name = format!("org.example.pile/1/{name}");
            let q = request(who, &name, uid("org.example.pile", "x"), session);
            let answer = holds(set, &q, loaded);
            assert_eq!(answer, holds(set, &q, renamed), "values: {text}");
            if answer.1 == 0 {
                assert_eq!(answer, holds(set, &q, whole), "objects: {text}");
            }
        }
    }
}

/// What one that can't stop administrators promises.
fn lets_administrators_through(text: &str) {
    let mut both = Policies::new();
    let all = "permit (principal, action, resource);";
    both.load(Kind::Policy, "all", all).expect("the least");
    both.load(Kind::Policy, "p", text).expect("it was taken");
    let group = uid("aspis.group", ADMINISTRATORS);
    let kind = vec![("kind", string("person"))];
    let service = uid("aspis.policy", "service");
    let entities = [
        entity(&uid("aspis.principal", "p"), kind, &[&group]),
        entity(&group, vec![], &[]),
        entity(&service, vec![], &[]),
    ];
    let entities = Entities::from_entities(entities, None).expect("each once");
    for session in &*SESSIONS {
        for name in ["aspis.catalog/1/discover", "aspis.policy/1/put_policy"] {
            let q = request("p", name, service.clone(), session);
            let answer = Authorizer::new().is_authorized(&q, both.set(), &entities);
            let errors = answer.diagnostics().errors().count();
            assert_eq!((answer.decision(), errors), (Decision::Allow, 0), "{text}");
        }
    }
}

/// What a `permit` that isn't open promises.
fn permits_no_stranger(set: &Policies, text: &str) {
    if text.contains(STRANGER) {
        return;
    }
    let person = vec![("kind", string("person"))];
    let entities = [entity(&uid("aspis.principal", STRANGER), person, &[])];
    let entities = Entities::from_entities(entities, None).expect("one");
    for (name, kind) in [
        ("aspis.catalog/1/discover", "aspis.pdp"),
        ("aspis.policy/1/put_policy", "aspis.policy"),
        ("org.example.pile/1/lift", "org.example.pile"),
    ] {
        let q = request(STRANGER, name, uid(kind, STRANGER), &SESSIONS[1]);
        assert!(!holds(set, &q, &entities).0, "{text}");
    }
}

fn misuse_kind(misuse: Option<&Misuse>) -> &'static str {
    match misuse {
        None => "sound",
        Some(Misuse::Refused(_)) => "over-a-limit",
        Some(Misuse::UnknownAbove(_)) => "unknown-above",
        Some(Misuse::NoSuchValue { .. }) => "no-such-value",
        Some(Misuse::ValueForm(_)) => "value-form",
        Some(Misuse::UnknownForm(_)) => "unknown-form",
    }
}

fn policy(kind: Kind, text: &str) -> Vec<&'static str> {
    let valid = REALM.validate(kind, text);
    assert_eq!(valid, REALM.validate(kind, text), "twice");
    let misuse = REALM.misuse(kind, text).err();
    assert_eq!(misuse, REALM.misuse(kind, text).err(), "twice");
    let refused = matches!(misuse, Some(Misuse::Refused(_)));
    assert_eq!(refused, matches!(valid, Err(Invalid::Refused(_))));
    let mut kinds = vec![match &valid {
        Ok(()) => misuse_kind(misuse.as_ref()),
        Err(Invalid::Refused(_)) => return vec!["over-a-limit"],
        Err(Invalid::Unknown(_)) => "unknown-name",
        Err(Invalid::LongName(_)) => "long-attribute",
        Err(Invalid::ByCedar(_)) => "invalid",
    }];
    let mut set = Policies::new();
    set.load(kind, "p", text).expect("it was taken");
    if kind == Kind::Template {
        kinds.push(template(text, &set));
        return kinds;
    }
    let open = is_open(text).expect("it was taken");
    let stops = REALM
        .could_stop_administrators(text, ADMINISTRATORS)
        .expect("it was taken");
    if valid.is_err() {
        return kinds;
    }
    if misuse.is_none() {
        asks_only_what_is_known(&set, text);
    }
    kinds.push(match stops {
        true => "could-stop",
        false => {
            lets_administrators_through(text);
            "harmless"
        }
    });
    let effect = set.set().policies().next().map(|p| p.effect());
    if open {
        assert_eq!(effect, Some(Effect::Permit));
        kinds.push("open");
    } else if effect == Some(Effect::Permit) {
        permits_no_stranger(&set, text);
    }
    kinds
}

/// A template's actions, against those that Cedar's JSON form lists.
fn template(text: &str, set: &Policies) -> &'static str {
    let only = set.set().templates().next().expect("one template");
    let json = only.to_json().expect("its other form");
    let head = &json["action"];
    let of = |uid: &Json| uid["id"].as_str().expect("a name").to_string();
    let names: BTreeSet<String> = match head["entities"].as_array() {
        Some(all) => all.iter().map(of).collect(),
        None if head["entity"].is_object() => BTreeSet::from([of(&head["entity"])]),
        None => BTreeSet::new(),
    };
    let record: Vec<&str> = names.iter().map(String::as_str).collect();
    match unlike(text, &record) {
        Err(NoTemplate::Misfit(_)) => "no-grant",
        Err(NoTemplate::Refused(why)) => {
            // Half of what policies have together.
            assert!(matches!(why, aspis_policy_load::Refused::Full(_)), "{why}");
            "no-grant"
        }
        Ok(None) => {
            for (n, name) in record.iter().enumerate() {
                let mut fewer = record.clone();
                fewer.remove(n);
                assert_eq!(unlike(text, &fewer), Ok(Some(start(name))), "{text}");
            }
            let more = [&record[..], &[STRANGER]].concat();
            assert!(matches!(unlike(text, &more), Ok(Some(_))) || names.contains(STRANGER));
            "alike"
        }
        Ok(Some(name)) => {
            // A group behind `==`, which is itself alone.
            assert!(head["op"] == "==" && record.len() == 1, "{name}: {text}");
            assert!(
                record[0]
                    .rsplit('/')
                    .next()
                    .is_some_and(|n| n.starts_with('@'))
            );
            "unlike"
        }
    }
}

/// As much of a name as an answer has.
fn start(name: &str) -> String {
    name[..name.floor_char_boundary(aspis_policy_load::REASON)].into()
}

// ---- The target -----------------------------------------------------------

/// Runs the checks, and returns the kinds that were reached.
fn run(data: &[u8]) -> Vec<&'static str> {
    let (&octet, rest) = data.split_first().unwrap_or((&0, &[]));
    let Ok(text) = core::str::from_utf8(rest) else {
        return vec!["not-utf8"];
    };
    assert_eq!(scan(text).ok(), slow_scan(text));
    match What::of(octet) {
        What::Beside => vec![join(
            &[PDP, DIRECTORY, POLICY, CA, REGISTRY, PEOPLE, NODE, SETTINGS],
            text,
        )],
        What::Instead => vec![join(
            &[DIRECTORY, POLICY, CA, REGISTRY, PEOPLE, NODE, SETTINGS],
            text,
        )],
        What::Two => {
            let (before, after) = text.split_once('\0').unwrap_or((text, text));
            vec![two(before, after)]
        }
        What::Policy => policy(Kind::Policy, text),
        What::Template => policy(Kind::Template, text),
    }
}

/// The kinds an input reaches in `schema-text`, on a stack of the programs'
/// size.
pub fn schema_kinds(data: &[u8]) -> Vec<&'static str> {
    on_a_programs_stack(|| run(data))
}

/// `schema-text`: an octet that says what the rest is, then one text or two.
pub fn schema(data: &[u8]) {
    schema_kinds(data);
}

/// `schema-text`'s generated seeds: fragments that are committed, each fault
/// and each limit, two texts of a fragment, and policies of each form.
pub fn schema_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, what: u8, text: &str| {
        out.push((name.into(), crate::policy_targets::frame(what, text)));
    };
    // Beside the three that are there, and each of these again.
    add("shelf", 0, SHELF);
    let all = "entity box; entity shelf; entity heap =";
    add("pile", 0, &PILE.replacen("entity heap =", all, 1));
    add("pile-alone", 0, PILE);
    add("twice", 0, POLICY);
    add("pdp", 1, PDP);
    add("nothing", 0, "");
    add(
        "lacks",
        1,
        "namespace aspis { type Context = { a: String }; entity principal; entity pdp; }",
    );
    let least = "namespace aspis { type Context = { a: String }; entity principal in \
                 [aspis::group]; entity group; entity pdp; action \"aspis.pdp/1/@decide\"; }";
    add("least", 1, least);

    // Each fault.
    let of = |inside: &str| format!("namespace org::a {{ entity b = {{ {inside} }}; }}");
    let act = |rest: &str| format!("namespace aspis {{ action \"org.a/1/b\" {rest}; }}");
    let many = |n: usize| {
        let base = "namespace a {}";
        format!("{base}{}", " {}".repeat((n - 4) / 2)) + if n.is_multiple_of(2) { "" } else { " a" }
    };
    let words = |n: usize| {
        // A type is three words.
        let mut text = "namespace org::a { ".to_string();
        for i in 0..(n - 7) / 3 {
            text += &format!("entity a{i}; ");
        }
        text + "}"
    };
    for (name, text) in [
        ("too-long", " ".repeat(TEXT + 1)),
        ("octets", " ".repeat(TEXT)),
        ("too-many-words", many(FRAGMENT_WORDS + 1)),
        ("words", words(FRAGMENT_WORDS)),
        ("too-deep", "{".repeat(FRAGMENT_LEVELS + 1)),
        (
            "levels",
            of(&format!("a: {}Long{}", "Set<".repeat(8), ">".repeat(8))),
        ),
        ("bracket", "{]".into()),
        ("odd-string", of("\"a{\": Long")),
        ("no-end", "\"a".into()),
        ("comment-in-a-string", of("\"a//\": Long")),
        ("string-in-a-comment", format!("// \"\n{}", of("a: Long"))),
        ("unreadable", "namespace".into()),
        ("worst-open", "{[".repeat(FRAGMENT_LEVELS / 2)),
        ("worst-error", words(FRAGMENT_WORDS - 1) + ";"),
        ("common-type", "namespace org::a { type T = Long; }".into()),
        (
            "entities",
            "namespace org::a { entity b tags Long; }".into(),
        ),
        ("list", "namespace org::a { entity b enum [\"c\"]; }".into()),
        ("long-name", of(&format!("{}: Long", "a".repeat(64)))),
        (
            "short-name",
            "namespace org::a { entity b = { c: b }; }".into(),
        ),
        ("group", act("in [\"org.c/1/@d\"]")),
        (
            "applies",
            act("appliesTo { principal: [aspis::principal], resource: [aspis::pdp] }"),
        ),
        ("type", of("c: aspis::Context")),
        ("values", of("@values(\"1\") c: String")),
        (
            "enum",
            of("@values(\"1=a,2=b\") c: String, @flags(\"1=a\") d: Set<String>"),
        ),
        ("unjoined", of("c: org::none")),
        (
            "applies-to",
            act(
                "appliesTo { principal: [aspis::principal], resource: [aspis::pdp], context: \
             aspis::Context }",
            ),
        ),
    ] {
        add(name, 0, &text);
    }
    let parts: String = (0..64).map(|i| format!("a{i}: Long, ")).collect();
    let context = format!(
        "namespace aspis {{ type Context = {{ {parts} }}; entity principal in [aspis::group]; \
         entity group; }}"
    );
    add("context", 1, &context);
    // Many types in one another, and many that an action applies to.
    let chain: String = (0..129)
        .map(|i| format!("entity a{i} in [org::a::a{}]; ", (i + 1) % 129))
        .collect();
    add("memberships", 0, &format!("namespace org::a {{ {chain} }}"));
    // Each of 40 is in all of them, and each counts with all that it is in.
    let ring: String = (0..40)
        .map(|i| format!("entity a{i} in [org::a::a{}]; ", (i + 1) % 40))
        .collect();
    let names: Vec<_> = (0..20).map(|i| format!("org::a::a{i}")).collect();
    let checks: String = (0..3)
        .map(|i| {
            format!(
                "action \"org.a/1/b{i}\" appliesTo {{ principal: [aspis::principal], resource: \
                 [{}], context: aspis::Context }}; ",
                names.join(", ")
            )
        })
        .collect();
    let whole = format!("namespace org::a {{ {ring} }} namespace aspis {{ {checks} }}");
    add("checks", 0, &whole);

    // Two texts.
    let grown = |from: &str, to: &str| {
        let after = SHELF.replacen(from, to, 1);
        assert_ne!(after, SHELF, "{from}");
        format!("{SHELF}\0{after}")
    };
    let chain = "namespace org::b { entity c in [org::b::d, org::b::e]; entity d; entity e; }";
    add("same", 2, SHELF);
    let shake = "action \"org.example.shelf/1/shake\"";
    for (name, text) in [
        (
            "grown",
            grown(
                shake,
                &format!("{shake} in [\"org.example.shelf/1/@read\"]"),
            ),
        ),
        (
            "only-types",
            grown(
                "[org::example::box, ",
                "[org::example::box, org::example::shelf, ",
            ),
        ),
        (
            "other-growth",
            grown("\"length\": Long", "\"length\": Long, \"b\"?: Long"),
        ),
        (
            "lost-action",
            grown(shake, "action \"org.example.shelf/1/other\""),
        ),
        (
            "lost-group",
            grown(" in [\"org.example.shelf/1/@read\"]", ""),
        ),
        ("lost-type", grown("[org::example::box, ", "[")),
        (
            "lost-kind",
            format!("{SHELF}namespace org::b {{ entity c; }}\0{SHELF}"),
        ),
        (
            "lost-above",
            format!(
                "{chain}\0{}",
                chain.replace("[org::b::d, org::b::e]", "[org::b::e]")
            ),
        ),
        ("lost-attribute", grown("\"length\": Long", "\"b\"?: Long")),
        (
            "changed-attribute",
            grown("\"length\": Long", "\"length\": String"),
        ),
        ("lost-value", grown("1=red,2=green", "1=red")),
        ("changed-value", grown("1=red,2=green", "1=green,2=red")),
        ("new-value", grown("1=red,2=green", "1=red,2=green,3=blue")),
        (
            "new-attribute",
            grown("\"length\": Long", "\"length\": Long, \"b\": Long"),
        ),
        ("optional", grown("\"length\": Long", "\"length\"?: Long")),
        (
            "context-of-another",
            format!(
                "{PDP}\0{}",
                PDP.replacen("\"acr\"?: String", "\"acr\"?: Long", 1)
            ),
        ),
        ("bad-before", format!("{{\0{SHELF}")),
        ("bad-after", format!("{SHELF}\0{{")),
    ] {
        add(name, 2, &text);
    }

    // Policies, with the three that say what an administrator needs.
    let lift = "action == aspis::Action::\"org.example.pile/1/lift\"";
    let when = |e: &str| format!("forbid (principal, {lift}, resource) when {{ {e} }};");
    let way = REALM.way_through(ADMINISTRATORS).expect("groups");
    let shipped = crate::policy_targets::shipped();
    for (name, text) in [
        ("all", "permit (principal, action, resource);".into()),
        ("none", "forbid (principal, action, resource);".into()),
        ("way", format!("forbid (principal, action, resource) {way} when {{ context has token && context.token.exp > 1 }};")),
        ("late-way", format!("forbid (principal, action, resource) when {{ context has token && context.token.exp > 1 }} {way};")),
        ("ceiling", shipped[0].clone()),
        ("ask", shipped[1].clone()),
        ("one", format!("permit (principal == aspis::principal::\"p\", {lift}, resource);")),
        ("in-a-box", format!("permit (principal, {lift}, resource in org::example::box::\"c\");")),
        ("owner", when("resource.owner in aspis::group::\"g\" || principal == resource.owner")),
        ("next", when("resource.next == org::example::box::\"b\" || resource.next is org::example::box")),
        ("next-in", when("resource.next in org::example::shelf::\"s\"")),
        ("next-has", when("resource.next has teams")),
        ("next-size", when("resource.next.size > 0")),
        ("node", when("context has node && context.node in aspis::group::\"g\"")),
        ("either", when("(if resource.height > 3 then principal else aspis::principal::\"p\") in aspis::group::\"g\"")),
        ("shade", when("resource.shade == \"red\" || resource.part.wood != \"oak\" || [\"blue\"].contains(resource.other)")),
        ("marks", when("resource.marks.contains(\"flat\") && !resource.shades.contains(\"red\")")),
        ("no-such-value", when("{ a: [resource.shade == \"rod\"] }.a.contains(true)")),
        ("number", when("resource.marks.contains(\"@64\")")),
        ("value-form", when("resource.shade like \"@*\"")),
        ("value-in-a-record", when("{ a: resource.shade } == { a: \"@7\" }")),
        ("tag", when("resource.hasTag(\"a\")")),
        ("unknown", when("resource is org::none")),
        ("long-attribute", when(&format!("resource has {}", "a".repeat(64)))),
        ("invalid", when("resource.shade")),
        ("too-deep-a-policy", when(&"!".repeat(80))),
        ("drop", "forbid (principal, action == aspis::Action::\"org.example.pile/1/drop\", resource) when { resource is org::example::pile && resource.shade == \"red\" };".into()),
    ] {
        add(&format!("policy-{name}"), 3, &text);
    }
    let read = "aspis::Action::\"org.example.shelf/1/@read\"";
    let look = "aspis::Action::\"org.example.shelf/1/look\"";
    let grant = |actions: &str, more: &str| {
        format!("permit (principal in ?principal, {actions}, resource in ?resource) {more};")
    };
    for (name, text) in [
        (
            "grant",
            grant(
                &format!("action in [{look}, {read}]"),
                "when { resource has owner }",
            ),
        ),
        ("grant-of-one", grant(&format!("action == {look}"), "")),
        ("group-alone", grant(&format!("action == {read}"), "")),
        ("any-action", grant("action", "")),
        (
            "misused",
            grant(
                &lift.replace("==", "in"),
                "unless { resource.shade == \"rod\" }",
            ),
        ),
        (
            "forbids",
            grant(&format!("action == {look}"), "").replace("permit", "forbid"),
        ),
    ] {
        add(&format!("template-{name}"), 4, &text);
    }
    // The worst fragments that are known (`policy-load/tests/worst.rs`), and one
    // that ends in the slowest error that was found.
    for (what, texts) in worst::schemas::sets() {
        let name = format!("worst-{}", what.replace([' ', ','], "-"));
        for text in texts.iter().rev().filter(|text| within(text)).take(1) {
            add(&name, 0, text);
            add(&format!("{name}-again"), 2, &format!("{text}\0{text}"));
        }
    }
    let strings = "\"\" ".repeat(FRAGMENT_WORDS - 3);
    add("worst-strings", 0, &format!("namespace a {{ {strings}"));
    out.push(("not-utf8".into(), vec![0, b'"', 0xff, b'"']));
    out
}
