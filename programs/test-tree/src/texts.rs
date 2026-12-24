// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The recipes of the largest and the slowest schemas, policies and templates
//! that are known, as plain text.
//!
//! **This crate knows nothing of Cedar or of the limits.** It is in the product
//! workspace, which must not depend on `aspis-policy-load`. So each recipe has
//! numbers that were found there by a search, and
//! `std-programs/pdp-check/tests/slow.rs` makes the search again: the texts are
//! the same octets, Cedar takes them, and with one more it doesn't.

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write as _;

use aspis_object_id::ObjectId;

use crate::largest::{DEEP, LOOK};

/// What every realm's schema has: principals, groups and the context.
pub const BASE: &str = r#"namespace aspis {
  type Context = {
    "token"?: { "iss": String, "scopes": Set<String>, "exp": Long, "acr"?: String, "auth_time"?: Long },
    "channel": String, "node"?: aspis::principal, "action_scopes": Set<String>
  };
  entity principal in [aspis::group] = { "kind": String };
  entity group in [aspis::group];
}"#;

/// The action that all questions of these realms are about.
const ACTION: &str = "namespace aspis { action \"a.b/1/look\" appliesTo {
    principal: [aspis::principal], resource: [a::thing], context: aspis::Context
}; }";

/// What comes before a static policy's condition, and before a template's.
pub const INSIDE: &str = "permit(principal, action, resource) when { ";
pub const TEMPLATE: &str = "permit (principal in ?principal, action in [aspis::Action::\"a.b/1/look\"], resource in ?resource) when { ";

/// The actions in each of the two fragments that fill the schema.
const ACTIONS: usize = 1_300;
/// The members of a list that fills a static policy, and one that fills a
/// template, behind the first.
const LISTED: usize = 162;
const LISTED_BY_TEMPLATE: usize = 158;
/// The static policies of that size.
pub const STATICS: usize = 16;
/// The commas that a template may have, and is then no policy.
const COMMAS: usize = 965;

/// Which templates fill the cache of a policy decision point.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fill {
    /// As many as it may have.
    Many,
    /// As large as they may be.
    Large,
}

impl Fill {
    /// How many there are.
    pub const fn templates(self) -> usize {
        match self {
            Self::Many => 200,
            Self::Large => 8,
        }
    }
}

/// `inner` inside `times` objects of one member.
fn nested(name: &str, inner: &str, times: usize) -> String {
    format!("{{\"{name}\": ").repeat(times) + inner + &"}".repeat(times)
}

fn kinds(attributes: &str) -> String {
    format!(
        "namespace a {{ entity dir in [a::dir]; entity thing in [a::dir] = {{
            {attributes}
        }}; }}"
    )
}

/// The largest schema that is known, with what the largest question needs. It
/// has as many actions as may be.
pub fn fragments() -> Vec<String> {
    let deep = nested("a", "Long", DEEP);
    let mut all = vec![
        BASE.into(),
        kinds(&format!(
            "people: Set<aspis::principal>, more?: Set<{deep}>"
        )),
        ACTION.into(),
    ];
    for from in [0, ACTIONS] {
        let mut text = String::from("namespace aspis {");
        for n in from..from + ACTIONS {
            let _ = write!(text, "action \"{n}\";");
        }
        all.push(text + "}");
    }
    all
}

/// A list of objects, of which nothing holds. Cedar keeps most for it.
fn list(head: &str, n: usize, more: usize) -> String {
    let more = ",{a:1}".repeat(more);
    format!("{head}[{{a:{n}}}{more}].isEmpty() }};")
}

/// A static policy that takes most of the heap, each with another `n`.
pub fn static_policy(n: usize) -> String {
    list(INSIDE, n, LISTED)
}

/// The templates that fill the cache.
pub fn templates(fill: Fill) -> Vec<String> {
    let one = |n: usize| match fill {
        Fill::Many => format!("{TEMPLATE}0 == {} }};", n + 1),
        Fill::Large => list(TEMPLATE, n, LISTED_BY_TEMPLATE),
    };
    (0..fill.templates()).map(one).collect()
}

/// A template that Cedar refuses, and takes most of the heap for until then. No
/// policy service writes one.
pub fn refused() -> String {
    format!("{TEMPLATE}[{}", ",".repeat(COMMAS))
}

// ---- The slowest static policy ----------------------------------------------

/// The longest string of its request, and the objects in its list.
pub const STRING: usize = 4_000;
pub const OBJECTS: usize = 363;
/// The levels of each of these.
const LEVELS: usize = 6;
/// The policies of that kind that a realm can have.
pub const SLOWEST: usize = 8;
/// The octets of its pattern, less the star and the last.
const PATTERN: usize = 1_022;
/// How often it goes over the list, and how often it sorts it.
const OVER: usize = 43;
const SORTED: usize = 32;

/// The fragments that it needs.
pub fn slowest_fragments() -> Vec<String> {
    let list = nested("b", "Long", LEVELS);
    let kinds = kinds(&format!("s?: String, a?: Set<{list}>"));
    vec![BASE.into(), kinds, ACTION.into()]
}

/// The slowest static policy that is known: the longest pattern over a long
/// string, a list that is sorted, and then gone over again and again.
pub fn slowest_policy() -> String {
    let mut text = format!(
        "permit (principal, action, resource) when {{ resource has s && resource has a && \
         ({{b:(resource.s like \"*{}c\" || [",
        "a".repeat(PATTERN)
    );
    for i in 0..SORTED {
        let comma = if i > 0 { "," } else { "" };
        // Not in order.
        let z = (i * 7_919 + 13) % 10_007;
        let _ = write!(text, "{comma}{{a:resource.a,z:{z}}}");
    }
    text += "].isEmpty())";
    for i in 0..OVER {
        let _ = write!(text, ",a{i}:resource.a.containsAll(resource.a)");
    }
    text + "}.b) };"
}

/// The attributes of the thing that it is asked about.
pub fn slowest_properties() -> String {
    let mut text = format!("\"s\":\"{}\",\"a\":[", "a".repeat(STRING));
    for n in 0..OBJECTS {
        let comma = if n > 0 { "," } else { "" };
        let (open, close) = ("{\"b\":".repeat(LEVELS), "}".repeat(LEVELS));
        let _ = write!(text, "{comma}{open}{n}{close}");
    }
    text + "]"
}

// ---- An administrator beside slow policies ----------------------------------

/// The most static policies that a realm can have beside the five that ship.
pub const BESIDE: usize = 43;
/// The octets of each one's pattern, less the star and the last.
const BESIDE_PATTERN: usize = 166;
/// The octets of the token's issuer.
const ISSUER: usize = 4_000;
/// The scopes of the token, less the one that counts.
const SCOPES: usize = 63;

/// One of them. All together they take the whole limit for patterns. As the
/// policy service asks of each, it isn't about administrators.
pub fn beside(administrators: &ObjectId) -> String {
    let scopes = ["context.token.scopes.containsAll(context.token.scopes)"; 12].join(" && ");
    format!(
        "forbid (principal, action, resource) \
         unless {{ principal in aspis::group::\"{administrators}\" && resource is aspis::policy }} \
         when {{ context has token && {scopes} && context.token.iss like \"*{}c\" }};",
        "a".repeat(BESIDE_PATTERN)
    )
}

/// The largest token of somebody who may administer, as a request has it.
pub fn largest_token() -> String {
    let mut text = format!("{{\"iss\":\"{}\",\"scopes\":[", "a".repeat(ISSUER));
    for n in 0..SCOPES {
        let _ = write!(text, "\"{n:a>23}\",");
    }
    text + "\"aspis.policy/1/@administer\"],\"exp\":\"4000000000\"}"
}

// ---- A template for each grant ----------------------------------------------

/// One that differs from the others by its number, and never permits.
pub fn numbered(n: usize) -> String {
    let filler = "a".repeat(64);
    format!("{TEMPLATE}\"{filler}{n}\" == \"b\" && 1 == 1 }};")
}

/// A record's text that nothing reads, and that fills a tree.
pub fn filler(n: usize, octets: usize) -> String {
    format!("//{n:0>octets$}")
}

/// The action's name, which the texts above have written out.
const _: () = assert!(matches!(LOOK.as_bytes(), b"a.b/1/look"));
