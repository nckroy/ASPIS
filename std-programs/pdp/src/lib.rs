// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the policy decision point does so far (C26a): two fixed policies,
//! and three questions that it asks itself. C32 puts the service here.

#![forbid(unsafe_code)]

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

    /// Loads a policy that is one level too deep, and more. It must be
    /// refused.
    pub fn too_deep(&mut self) -> Result<(), Refused> {
        let chain = vec!["true"; 2 * DEPTH].join(" || ");
        let text = format!("permit(principal, action, resource) when {{ {chain} }};");
        self.policies.load(Kind::Policy, "deep", &text)
    }
}

fn uid(kind: &'static str, id: &str) -> EntityUid {
    #[expect(
        clippy::disallowed_methods,
        reason = "a short constant of this file, not policy text"
    )]
    let kind = EntityTypeName::from_str(kind).expect("a type's name");
    EntityUid::from_type_name_and_id(kind, EntityId::new(id))
}

/// The trial: an allow, a deny and a refusal. Gives a line for each, or says
/// which was wrong.
pub fn trial() -> Result<[String; 3], String> {
    let mut engine = Engine::fixed().map_err(|e| format!("a fixed policy: {e}"))?;
    let check = |user, want: (bool, &[&str])| {
        let got = engine.decide(user, "read", "plans");
        if got.permit == want.0 && got.because == want.1 {
            let word = if got.permit { "allow" } else { "deny" };
            Ok(format!(
                "{user} read plans: {word}, by {}",
                got.because.join(" ")
            ))
        } else {
            Err(format!("{user}: {got:?}, not {want:?}"))
        }
    };
    let allow = check("ada", (true, &["readers"]))?;
    let deny = check("bob", (false, &["plans"]))?;
    match engine.too_deep() {
        Err(Refused::Unreadable(why)) if why.contains("exceeds the configured limit") => {
            Ok([allow, deny, format!("too deep: refused, {why}")])
        }
        other => Err(format!("too deep: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trial_on_a_host() {
        let lines = trial().unwrap();
        assert_eq!(lines[0], "ada read plans: allow, by readers");
        assert_eq!(lines[1], "bob read plans: deny, by plans");
        assert!(
            lines[2].ends_with("the configured limit of 64"),
            "{lines:?}"
        );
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
