// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one way a policy's text gets to Cedar (C26a), for the policy decision
//! point and for the policy service. What is over a limit is refused before
//! Cedar sees it, so no policy can fill the heap or the stack. Both programs
//! have the same limits: a policy that every decision point would refuse is
//! never signed.
//!
//! | Limit | For one text | For all together |
//! |---|---|---|
//! | Octets | [`TEXT`] | [`ALL_TEXT`] |
//! | Words and signs, by [`count`] | [`WORDS`] | [`ALL_WORDS`] |
//! | Depth of its expression, by Cedar's own count | [`DEPTH`] | |
//! | Number | | [`POLICIES`] |
//!
//! **Why words are counted.** One word can cost Cedar's parser 3 KB while it
//! reads: an entry of its stack for each open bracket, or a list of all that
//! could have come, for each error. So a limit on octets alone is no bound on
//! memory. After an error the parser's time grows with the square of the
//! number of words, too.
//!
//! **A request's JSON has a limit too:** [`context`] refuses more than
//! [`VALUES`] values. One costs Cedar about 1,500 octets in three forms.
//!
//! [`Policies::load`] and [`context`] are the only functions that hand Cedar
//! something from outside. `clippy.toml` beside
//! the workspace's manifest forbids Cedar's own, which have no limit.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use cedar_policy::{Context, Policy, PolicyId, PolicySet, Template};
use serde_json::Value;

/// Octets of one text (ADR 0084).
pub const TEXT: usize = 49_152;
/// Words and signs of one text.
pub const WORDS: usize = 2_000;
/// Levels of one expression, by Cedar's count. The policy's own form takes a
/// few, so a chain of "or" may have 62 operands.
pub const DEPTH: usize = 64;
/// Policies and templates.
pub const POLICIES: usize = 512;
/// Words and signs of all of them.
pub const ALL_WORDS: usize = 16_000;
/// Octets of all of them.
pub const ALL_TEXT: usize = 262_144;
/// JSON values of one request, lists and objects included.
pub const VALUES: usize = 4_096;
/// Octets kept of what Cedar says of a text that it can't read.
pub const REASON: usize = 256;

/// The words and signs of a text, and never fewer than Cedar's parser gets.
///
/// A run of ASCII letters, digits and `_` is one, or two if it begins with a
/// digit and has something else too, since Cedar reads `1a` as `1` and `a`.
/// Every other octet is one, but ASCII white space.
///
/// It knows no strings and no comments, on purpose, and counts what is in
/// them. So nobody can hide a word by having this function and Cedar's parser
/// disagree about where a string ends. It counts too much instead.
pub fn count(text: &[u8]) -> usize {
    let mut n = 0;
    let mut rest = text;
    while let Some((&first, after)) = rest.split_first() {
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        if word(&first) {
            let end = rest.iter().position(|b| !word(b)).unwrap_or(rest.len());
            let (run, after) = rest.split_at(end);
            let two = first.is_ascii_digit() && !run.iter().all(u8::is_ascii_digit);
            n += 1 + usize::from(two);
            rest = after;
        } else {
            n += usize::from(!first.is_ascii_whitespace());
            rest = after;
        }
    }
    n
}

/// What a text is to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A policy that stands for itself.
    Policy,
    /// One with a place for a principal or a resource, or both.
    Template,
}

/// Which limit for all policies together would be passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    Policies,
    Words,
    Octets,
}

/// Why a text isn't among the policies. The policies are as they were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// More than [`TEXT`] octets.
    TooLong(usize),
    /// More than [`WORDS`] words and signs.
    TooManyWords(usize),
    /// It would be too much with the others.
    Full(Full),
    /// Another has this name.
    NameTaken,
    /// Cedar can't read it, or it isn't of its kind, or it is deeper than
    /// [`DEPTH`]: the start of the first thing that Cedar says, at most
    /// [`REASON`] octets.
    Unreadable(String),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::TooLong(n) => write!(f, "{n} octets, more than {TEXT}"),
            Refused::TooManyWords(n) => write!(f, "{n} words and signs, more than {WORDS}"),
            Refused::Full(Full::Policies) => write!(f, "more than {POLICIES} policies"),
            Refused::Full(Full::Words) => {
                write!(f, "more than {ALL_WORDS} words and signs in all policies")
            }
            Refused::Full(Full::Octets) => write!(f, "more than {ALL_TEXT} octets in all policies"),
            Refused::NameTaken => f.write_str("another policy has this name"),
            Refused::Unreadable(why) => write!(f, "unreadable: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

/// What a loaded text takes of the limits.
#[derive(Clone, Copy, Debug)]
struct Size {
    kind: Kind,
    words: usize,
    octets: usize,
}

/// The policies and templates that were loaded, within the limits.
#[derive(Debug, Default)]
pub struct Policies {
    set: PolicySet,
    sizes: HashMap<PolicyId, Size>,
    words: usize,
    octets: usize,
}

impl Policies {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads one text and puts it among the policies, under the name `id`,
    /// which is the caller's own and short.
    pub fn load(&mut self, kind: Kind, id: &str, text: &str) -> Result<(), Refused> {
        let octets = text.len();
        if octets > TEXT {
            return Err(Refused::TooLong(octets));
        }
        let words = count(text.as_bytes());
        if words > WORDS {
            return Err(Refused::TooManyWords(words));
        }
        let full = [
            (self.sizes.len() + 1, POLICIES, Full::Policies),
            (self.words + words, ALL_WORDS, Full::Words),
            (self.octets + octets, ALL_TEXT, Full::Octets),
        ];
        if let Some((.., which)) = full.into_iter().find(|(n, most, _)| n > most) {
            return Err(Refused::Full(which));
        }
        let id = PolicyId::new(id);
        if self.sizes.contains_key(&id) {
            return Err(Refused::NameTaken);
        }
        // The name is free, and that is all that adding asks for.
        let named = Some(id.clone());
        #[expect(
            clippy::disallowed_methods,
            reason = "the one place that reads a policy's text, after its limits"
        )]
        match kind {
            Kind::Policy => Policy::parse_with_depth_limit(named, text, DEPTH)
                .map_err(|e| unreadable(&e))
                .and_then(|p| self.set.add(p).map_err(|_| Refused::NameTaken))?,
            Kind::Template => Template::parse_with_depth_limit(named, text, DEPTH)
                .map_err(|e| unreadable(&e))
                .and_then(|t| self.set.add_template(t).map_err(|_| Refused::NameTaken))?,
        }
        self.words += words;
        self.octets += octets;
        self.sizes.insert(
            id,
            Size {
                kind,
                words,
                octets,
            },
        );
        Ok(())
    }

    /// Takes a policy or a template out, so that a new version of it can be
    /// loaded. Whether it was there.
    pub fn remove(&mut self, id: &str) -> bool {
        let id = PolicyId::new(id);
        let Some(size) = self.sizes.get(&id).copied() else {
            return false;
        };
        let gone = match size.kind {
            Kind::Policy => self.set.remove_static(id.clone()).is_ok(),
            Kind::Template => self.set.remove_template(id.clone()).is_ok(),
        };
        if gone {
            self.sizes.remove(&id);
            self.words -= size.words;
            self.octets -= size.octets;
        }
        gone
    }

    /// For `Authorizer::is_authorized`.
    pub fn set(&self) -> &PolicySet {
        &self.set
    }

    /// How many there are, their words and signs, and their octets.
    pub fn sizes(&self) -> (usize, usize, usize) {
        (self.sizes.len(), self.words, self.octets)
    }
}

/// The start of what Cedar says first. All that it says can take megabytes.
fn unreadable(errors: &cedar_policy::ParseErrors) -> Refused {
    Refused::Unreadable(errors.iter().next().map(start_of).unwrap_or_default())
}

fn start_of(e: impl fmt::Display) -> String {
    let mut start = Start(String::new());
    let _ = write!(start, "{e}");
    start.0
}

/// Keeps the first [`REASON`] octets that are written to it.
struct Start(String);

impl fmt::Write for Start {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = REASON - self.0.len();
        let kept = s.get(..s.floor_char_boundary(room)).unwrap_or("");
        self.0.push_str(kept);
        // The rest isn't even formatted.
        if kept.len() < s.len() {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// Why there is no context for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoContext {
    /// More than [`VALUES`] values.
    TooManyValues(usize),
    /// Cedar can't use it: the start of what it says.
    Unusable(String),
}

/// The values in `json`: itself, and all that its lists and objects hold.
pub fn values(json: &Value) -> usize {
    let mut n = 0;
    let mut left = vec![json];
    while let Some(v) = left.pop() {
        n += 1;
        match v {
            Value::Array(list) => left.extend(list),
            Value::Object(members) => left.extend(members.values()),
            _ => {}
        }
    }
    n
}

/// Makes a request's context of a JSON object. Whoever reads the request
/// counts the values of its other parts as well (C32).
pub fn context(json: Value) -> Result<Context, NoContext> {
    let n = values(&json);
    if n > VALUES {
        return Err(NoContext::TooManyValues(n));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that gives Cedar JSON, after its limit"
    )]
    Context::from_json_value(json, None).map_err(|e| NoContext::Unusable(start_of(e)))
}
