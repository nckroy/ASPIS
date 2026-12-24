// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asking Cedar about one policy at a time (ADR 0092, proposed, rules 5 and
//! 12).
//!
//! Cedar's authorizer goes through a whole set, and nothing can stop it on the
//! way. The slowest set that is known takes seconds on a slow machine. Its
//! evaluator is public, and takes one policy, so its caller can look at the
//! clock between two. What it says of one policy is what the authorizer would
//! have said.
//!
//! **A set that was cut off says nothing.** There may be a `forbid` among the
//! policies that weren't asked. So a verdict is whole, or there is none.

use cedar_policy::{Entities, PolicySet, Request};
use cedar_policy_core::{ast, evaluator::Evaluator, extensions::Extensions};

/// A question that is put to one policy after another.
pub struct Asking<'q>(Evaluator<'q>);

impl<'q> Asking<'q> {
    /// This question.
    pub fn new(request: &Request, entities: &'q Entities) -> Self {
        let request: &ast::Request = request.as_ref();
        let extensions = Extensions::all_available();
        Self(Evaluator::new(
            request.clone(),
            entities.as_ref(),
            extensions,
        ))
    }

    /// Whether a policy holds, whichever effect it has.
    pub(crate) fn holds(&self, policy: &ast::Policy) -> Result<bool, Failed> {
        self.0.evaluate(policy).map_err(|_| Failed)
    }
}

/// A policy ended in an error, such as an overflow. What it was isn't kept: a
/// message can hold a value of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

/// What the static policies say to a question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No, whatever else would allow it: this `forbid` holds, or this policy
    /// ended in an error. The rest wasn't asked.
    Denied(String),
    /// Yes: these permit it. Each was asked.
    Permitted(Vec<String>),
    /// None says yes or no. A grant may.
    Open,
}

/// **The verdict over the static policies** (ADR 0092, proposed, rule 5): a
/// `forbid` that holds denies, and so does any error, in a `permit` too. Else
/// a `permit` that holds permits.
///
/// `go_on` is called before each policy, and may end it all. Then there is no
/// verdict.
pub fn verdict<Stop>(
    set: &PolicySet,
    asking: &Asking<'_>,
    go_on: &mut dyn FnMut() -> Result<(), Stop>,
) -> Result<Verdict, Stop> {
    let set: &ast::PolicySet = set.as_ref();
    let mut permits = Vec::new();
    for policy in set.policies() {
        go_on()?;
        match (asking.holds(policy), policy.effect()) {
            (Err(Failed), _) | (Ok(true), ast::Effect::Forbid) => {
                return Ok(Verdict::Denied(policy.id().to_string()));
            }
            (Ok(true), ast::Effect::Permit) => permits.push(policy.id().to_string()),
            (Ok(false), _) => {}
        }
    }
    Ok(if permits.is_empty() {
        Verdict::Open
    } else {
        Verdict::Permitted(permits)
    })
}
