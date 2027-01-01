// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point (PDP; ADR 0019; ADR 0092).
//!
//! **What is asked of it** is decided here, on the realm's tree as a node has
//! it, and on the host as well as on ASPIS:
//!
//! - [`rules`]: the schema and the static policies that questions are decided
//!   by, and two caches;
//! - [`call`]: the four methods of `aspis.pdp/1`, from a request's text to an
//!   answer's;
//! - [`decide`]: one question, and what a call can end with;
//! - `answer`: the writer of answers;
//! - `accounts`: what each caller used of the time;
//! - `newer`: callers that have seen a newer tree;
//! - [`look`] and [`cost`]: the clock, and what a call may cost;
//! - [`serve`]: the server, on any kernel, and what its program brings;
//! - [`life`]: the end of a server whose machine was restored.
//!
//! The rest of this file is C26a's: two fixed policies, and three questions
//! about them, which show that Cedar works. Only a test build asks them, in the
//! boot test `pdp-ends`.

#![forbid(unsafe_code)]

mod accounts;
mod answer;
pub mod call;
pub mod cost;
pub mod decide;
mod follow;
pub mod life;
pub mod look;
mod newer;
pub mod rules;
pub mod serve;

pub use decide::{At, End};
pub use look::{Look, Piece};
pub use rules::Rules;
pub use serve::Pdp;

use std::str::FromStr as _;

use aspis_policy_load::{DEPTH, Kind, Policies, Refused};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, Request,
};

/// Lets everybody read.
const READERS: &str = r#"permit(principal, action == Action::"read", resource);"#;
/// Lets nobody but Ada near the plans.
const PLANS: &str = r#"
forbid(principal, action, resource == Document::"plans")
unless { principal == User::"ada" };
"#;

/// The engine, with its policies.
pub struct Engine {
    policies: Policies,
    authorizer: Authorizer,
}

/// An answer, and the names of the policies that it comes from, sorted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub permit: bool,
    pub because: Vec<String>,
}

impl Engine {
    /// With the two fixed policies.
    pub fn fixed() -> Result<Self, Refused> {
        let mut policies = Policies::new();
        policies.load(Kind::Policy, "readers", READERS)?;
        policies.load(Kind::Policy, "plans", PLANS)?;
        Ok(Self {
            policies,
            authorizer: Authorizer::new(),
        })
    }

    /// Whether `user` may do `action` to `document`. An evaluation with any
    /// error is no permit.
    pub fn decide(&self, user: &str, action: &str, document: &str) -> Answer {
        let request = Request::new(
            uid("User", user),
            uid("Action", action),
            uid("Document", document),
            Context::empty(),
            None,
        );
        let Ok(request) = request else {
            return Answer {
                permit: false,
                because: Vec::new(),
            };
        };
        let answer =
            self.authorizer
                .is_authorized(&request, self.policies.set(), &Entities::empty());
        let ok = answer.diagnostics().errors().next().is_none();
        let mut because: Vec<String> = answer
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        because.sort_unstable();
        Answer {
            permit: ok && answer.decision() == Decision::Allow,
            because,
        }
    }

    /// Loads a policy that is too deep, and short enough for the count of its
    /// words and signs. It must be refused for its depth.
    pub fn too_deep(&mut self) -> Result<(), Refused> {
        let text = deep();
        self.policies.load(Kind::Policy, "deep", &text)
    }
}

/// A policy whose chain of "or" is twice as deep as a policy may be.
fn deep() -> String {
    let chain = vec!["true"; 2 * DEPTH].join(" || ");
    format!("permit(principal, action, resource) when {{ {chain} }};")
}

fn uid(kind: &'static str, id: &str) -> EntityUid {
    #[expect(
        clippy::disallowed_methods,
        reason = "a short constant of this file, not policy text"
    )]
    let kind = EntityTypeName::from_str(kind).expect("a type's name");
    EntityUid::from_type_name_and_id(kind, EntityId::new(id))
}

/// The line that says what the answer was, to whether `user` may read the
/// plans.
pub fn said(user: &str, answer: &Answer) -> String {
    let word = if answer.permit { "allow" } else { "deny" };
    let because = answer.because.join(" ");
    format!("{user} read plans: {word}, by {because}")
}

/// The trial: an allow, a deny and a refusal. Gives a line for each, or says
/// which was wrong.
pub fn trial() -> Result<[String; 3], String> {
    let mut engine = Engine::fixed().map_err(|e| format!("a fixed policy: {e}"))?;
    let check = |user, want: (bool, &[&str])| {
        let got = engine.decide(user, "read", "plans");
        if got.permit == want.0 && got.because == want.1 {
            Ok(said(user, &got))
        } else {
            Err(format!("{user}: {got:?}, not {want:?}"))
        }
    };
    let allow = check("ada", (true, &["readers"]))?;
    let deny = check("bob", (false, &["plans"]))?;
    // The policy itself takes 2 levels.
    let depth = 2 * DEPTH + 2;
    let says = format!("expression depth {depth} exceeds the configured limit of {DEPTH}");
    match engine.too_deep() {
        Err(Refused::Unreadable(why)) if why == says => {
            Ok([allow, deny, format!("too deep: refused, {why}")])
        }
        other => Err(format!("too deep: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_policy_load::{WORDS, count};

    #[test]
    fn the_trial_on_a_host() {
        let lines = trial().unwrap();
        assert_eq!(lines[0], "ada read plans: allow, by readers");
        assert_eq!(lines[1], "bob read plans: deny, by plans");
        assert_eq!(
            lines[2],
            "too deep: refused, expression depth 66 exceeds the configured limit of 32"
        );
        // The count alone would let it through.
        let words = count(deep().as_bytes());
        assert!(words <= WORDS, "{words}");
    }

    #[test]
    fn nothing_is_allowed_that_no_policy_permits() {
        let engine = Engine::fixed().unwrap();
        let none = Answer {
            permit: false,
            because: Vec::new(),
        };
        assert_eq!(engine.decide("ada", "write", "plans"), none);
        assert!(engine.decide("bob", "read", "notes").permit);
    }
}
