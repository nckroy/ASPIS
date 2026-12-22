// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Helpers shared by the Cedar tests: loading texts, naming things, asking
//! for a decision, and a deterministic generator.

#![allow(dead_code)]

use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request, Schema, SchemaError, SchemaFragment, ValidationMode, Validator,
};
use fuzz_cedar::Text;
use serde_json::Value;

/// A text as Cedar's fragment, and Cedar's warnings about it.
pub fn load(t: &Text) -> (SchemaFragment, Vec<String>) {
    let (f, warnings) = SchemaFragment::from_cedarschema_str(&t.text)
        .unwrap_or_else(|e| panic!("{}: {e:?}\n{}", t.of, t.text));
    (f, warnings.map(|w| w.to_string()).collect())
}

/// Joins texts, none of which may give a warning.
pub fn join<'t>(texts: impl IntoIterator<Item = &'t Text>) -> Result<Schema, Box<SchemaError>> {
    Schema::from_schema_fragments(texts.into_iter().map(|t| {
        let (f, warnings) = load(t);
        assert!(warnings.is_empty(), "{}: {warnings:?}", t.of);
        f
    }))
    .map_err(Box::new)
}

/// A dotted type name as Cedar's.
pub fn type_name(dotted: &str) -> EntityTypeName {
    EntityTypeName::from_str(&dotted.replace('.', "::")).unwrap_or_else(|e| panic!("{dotted}: {e}"))
}

/// An entity of a dotted type.
pub fn uid(dotted: &str, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(type_name(dotted), EntityId::new(id))
}

/// An action, by its action string.
pub fn action(name: &str) -> EntityUid {
    EntityUid::from_str(&format!("aspis::Action::\"{name}\""))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub fn policies(text: &str) -> PolicySet {
    PolicySet::from_str(text).unwrap_or_else(|e| panic!("{text}\n{e:?}"))
}

/// What Cedar's strict validation says of a policy: its errors, empty when
/// it is valid, and its warnings.
pub fn validate(schema: &Schema, policies: &PolicySet) -> (Vec<String>, Vec<String>) {
    let r = Validator::new(schema.clone()).validate(policies, ValidationMode::Strict);
    let errors: Vec<String> = r.validation_errors().map(|e| e.to_string()).collect();
    assert_eq!(r.validation_passed(), errors.is_empty());
    (
        errors,
        r.validation_warnings().map(|w| w.to_string()).collect(),
    )
}

/// Policies that strict validation takes without a word.
#[track_caller]
pub fn valid(schema: &Schema, text: &str) -> PolicySet {
    let p = policies(text);
    assert_eq!(validate(schema, &p), (vec![], vec![]), "{text}");
    p
}

/// A request, checked against the schema.
pub fn request(
    schema: &Schema,
    principal: EntityUid,
    name: &str,
    resource: EntityUid,
    context: Value,
) -> Result<Request, String> {
    let action = action(name);
    let context =
        Context::from_json_value(context, Some((schema, &action))).map_err(|e| e.to_string())?;
    Request::new(principal, action, resource, context, Some(schema)).map_err(|e| e.to_string())
}

/// Cedar's decision, and the errors that policies raised.
pub fn decide(q: &Request, p: &PolicySet, e: &Entities) -> (Decision, Vec<String>) {
    let r = Authorizer::new().is_authorized(q, p, e);
    let errors = r.diagnostics().errors().map(|e| e.to_string()).collect();
    (r.decision(), errors)
}

/// A small deterministic generator (SplitMix64), so a failure replays.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.below(from.len())]
    }
}
