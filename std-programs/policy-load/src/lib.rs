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
//! | Parts of its expression, as often as each is evaluated | [`PARTS`] | [`ALL_PARTS`] |
//! | Octets of one string in its expression | [`STRING`] | |
//! | Characters and stars in the patterns of its `like` | [`PATTERNS`] | [`ALL_PATTERNS`] |
//! | Variables inside its lists | [`LISTED`] | [`ALL_LISTED`] |
//! | Number | | [`POLICIES`] |
//!
//! **Why words are counted.** One word can cost Cedar's parser 3 KB while it
//! reads: an entry of its stack for each open bracket, or a list of all that
//! could have come, for each error. So a limit on octets alone is no bound on
//! memory. After an error the parser's time grows with the square of the
//! number of words, too.
//!
//! **Why the depth is 32.** Cedar makes its tree with a function that calls
//! itself for each pair of brackets, of any of the three sorts. In the policy
//! decision point's program each takes 13 KB of the stack, so 61 of them, which
//! 64 levels let through, took 828 KB of 1 MiB. At 32 levels it is less than
//! half. The boot test `pdp-limits` measures it.
//!
//! **Why parts are counted.** Cedar makes `e is T in f` into `e is T && e in f`
//! and evaluates `e` twice. Six of them inside one another evaluate the
//! innermost one 64 times, and are a few words more. So the words say nothing
//! about the work, and the parts of Cedar's tree do, if each counts once for
//! each time that the tree names it. No text without such a doubling comes
//! near this limit, but one that is little else than numbers and signs.
//!
//! **Why patterns are counted.** `like` takes as long as its text times its
//! pattern: Cedar tries the pattern again at each place of the text. A long
//! run of letters is one word, so the count of words is no bound on that.
//!
//! **Why variables in lists are counted.** Cedar sorts the members of a list,
//! and `context` in one member is one word, but all of a request to compare.
//! 1,600 members that differ only behind it took a decision 0.7 s. No other
//! part of an expression was found that goes over a value more than a few
//! times, so with this limit the count of parts bounds that, as far as is
//! known. `containsAll` is the one that goes over it most often.
//!
//! **A request's JSON has limits too:** [`context`] takes the text itself, and
//! refuses it for its octets, its values, its levels or one long string before
//! anything is made of it. An object with one member costs Cedar over 2,000
//! octets in its three forms.
//!
//! **What the policy service asks before it signs a change** (C33) is in
//! [`forms`], [`growth`] and [`templates`]: what a text's form is, and what a
//! new fragment changes. What to do then is the service's.
//!
//! Every text gets to Cedar here, behind these limits, and nowhere else.
//! `clippy.toml` beside the workspace's manifest forbids Cedar's own functions,
//! which have none.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use cedar_policy::{Context, Policy, PolicyId, PolicySet, Template};
// The tree of an expression, which `cedar_policy` gives out by this crate's
// types alone.
use cedar_policy_core::ast;

pub mod ask;
pub mod forms;
pub mod growth;
#[cfg(feature = "tree")]
pub mod question;
pub mod schema;
pub mod templates;
#[cfg(feature = "tree")]
pub mod tree;
#[cfg(feature = "worst")]
pub mod worst;

pub use growth::widened;
pub use schema::Schemas;
pub use templates::Templates;

/// Octets of one text (ADR 0084).
pub const TEXT: usize = 49_152;
/// Words and signs of one text. **This bounds how long Cedar takes to refuse
/// one:** after an error its parser takes a little more than the square of them,
/// 0.2 s for 2,000 on the development Mac, in ASPIS's heap.
pub const WORDS: usize = 1_000;
/// Levels of one expression, by Cedar's count. The policy's own form takes a
/// few, so a chain of "or" may have 30 operands.
pub const DEPTH: usize = 32;
/// Policies and templates.
pub const POLICIES: usize = 512;
/// Words and signs of all of them.
pub const ALL_WORDS: usize = 16_000;
/// Octets of all of them.
pub const ALL_TEXT: usize = 262_144;
/// Parts of one expression in Cedar's tree: each operator, variable, value,
/// attribute, list and object. One that the tree names twice counts twice,
/// with all that is in it, since Cedar evaluates it twice.
pub const PARTS: usize = 1_000;
/// The same in all policies.
pub const ALL_PARTS: usize = 8_000;
/// Octets of one string in a policy's expression, and of one string or name
/// in a request's JSON, as it is written there.
pub const STRING: usize = 4_096;
/// Characters and stars in all patterns of one text.
pub const PATTERNS: usize = 1_024;
/// The same in all policies.
pub const ALL_PATTERNS: usize = 8_192;
/// How often `principal`, `action`, `resource` and `context` may stand inside
/// the lists that one text writes, `[context.a, resource]`. In a list inside
/// of a list each counts twice, and so on.
pub const LISTED: usize = 32;
/// The same in all policies.
pub const ALL_LISTED: usize = 256;
/// Octets of one request (ADR 0085, rule 6).
pub const REQUEST: usize = 65_536;
/// JSON values of one request, lists and objects included.
pub const VALUES: usize = 2_560;
/// Levels of one request's JSON: an object, and in it attributes that nest 8
/// deep (ADR 0085, rule 6).
pub const LEVELS: usize = 9;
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
    Parts,
    Patterns,
    Listed,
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
    /// There is none with this name to replace.
    NotThere,
    /// Its expression has more than [`PARTS`] parts. How many isn't known:
    /// the count ends there.
    ManyParts,
    /// A string of its expression has more than [`STRING`] octets.
    LongString(usize),
    /// Its patterns have more than [`PATTERNS`] characters and stars.
    LongPatterns(usize),
    /// Its lists have variables in more than [`LISTED`] places.
    ManyListed(usize),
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
            Refused::Full(full) => {
                let what = match full {
                    Full::Policies => "policies",
                    Full::Words => "words and signs",
                    Full::Octets => "octets",
                    Full::Parts => "parts of expressions",
                    Full::Patterns => "characters of patterns",
                    Full::Listed => "variables in lists",
                };
                write!(f, "too many {what} together with the other policies")
            }
            Refused::NameTaken => f.write_str("another policy has this name"),
            Refused::NotThere => f.write_str("no policy has this name"),
            Refused::ManyParts => write!(
                f,
                "an expression of more than {PARTS} parts, as often as each is evaluated"
            ),
            Refused::LongString(n) => write!(f, "a string of {n} octets, more than {STRING}"),
            Refused::LongPatterns(n) => {
                write!(f, "{n} characters of patterns, more than {PATTERNS}")
            }
            Refused::ManyListed(n) => write!(f, "{n} variables in lists, more than {LISTED}"),
            Refused::Unreadable(why) => write!(f, "unreadable: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

/// What a loaded text takes of the limits for all together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    /// Policies and templates.
    pub policies: usize,
    /// Words and signs.
    pub words: usize,
    pub octets: usize,
    /// Parts of expressions.
    pub parts: usize,
    /// Characters and stars of patterns.
    pub patterns: usize,
    /// Variables inside lists.
    pub listed: usize,
}

impl Size {
    /// What all policies of a set may take.
    pub const WHOLE: Self = Self {
        policies: POLICIES,
        words: ALL_WORDS,
        octets: ALL_TEXT,
        parts: ALL_PARTS,
        patterns: ALL_PATTERNS,
        listed: ALL_LISTED,
    };
    /// What the templates may take: half of it. One text always fits.
    pub const HALF: Self = Self {
        policies: POLICIES / 2,
        words: ALL_WORDS / 2,
        octets: ALL_TEXT / 2,
        parts: ALL_PARTS / 2,
        patterns: ALL_PATTERNS / 2,
        listed: ALL_LISTED / 2,
    };

    fn each(self, other: Self, f: impl Fn(usize, usize) -> usize) -> Self {
        Self {
            policies: f(self.policies, other.policies),
            words: f(self.words, other.words),
            octets: f(self.octets, other.octets),
            parts: f(self.parts, other.parts),
            patterns: f(self.patterns, other.patterns),
            listed: f(self.listed, other.listed),
        }
    }

    fn plus(self, other: Self) -> Self {
        self.each(other, |a, b| a + b)
    }

    fn minus(self, other: Self) -> Self {
        self.each(other, |a, b| a - b)
    }

    /// Which limit of `most` for all of them this passes.
    fn over(self, most: Self) -> Option<Full> {
        [
            (self.policies, most.policies, Full::Policies),
            (self.words, most.words, Full::Words),
            (self.octets, most.octets, Full::Octets),
            (self.parts, most.parts, Full::Parts),
            (self.patterns, most.patterns, Full::Patterns),
            (self.listed, most.listed, Full::Listed),
        ]
        .into_iter()
        .find_map(|(n, most, which)| (n > most).then_some(which))
    }
}

/// What Cedar made of a text.
#[expect(clippy::large_enum_variant, reason = "one at a time, and never kept")]
enum Made {
    Policy(Policy),
    Template(Template),
}

/// The policies and templates that were loaded, within the limits.
#[derive(Debug, Default)]
pub struct Policies {
    set: PolicySet,
    sizes: HashMap<PolicyId, (Kind, Size)>,
    all: Size,
}

impl Policies {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads one text and puts it among the policies, under the name `id`,
    /// which is the caller's own and short.
    pub fn load(&mut self, kind: Kind, id: &str, text: &str) -> Result<(), Refused> {
        let id = PolicyId::new(id);
        if self.sizes.contains_key(&id) {
            return Err(Refused::NameTaken);
        }
        let (made, size) = read(&id, kind, text, self.all, Size::WHOLE)?;
        self.put(made)?;
        self.sizes.insert(id, (kind, size));
        self.all = self.all.plus(size);
        Ok(())
    }

    /// Puts a new text in the place of the policy or template `id`, all at
    /// once. **If the new one is refused, the old one stays,** so a `forbid`
    /// is never lost to a mistake in its next version. The new one needs room
    /// in the limits only for what it has more than the old.
    pub fn replace(&mut self, kind: Kind, id: &str, text: &str) -> Result<(), Refused> {
        let id = PolicyId::new(id);
        let Some(&(old_kind, old_size)) = self.sizes.get(&id) else {
            return Err(Refused::NotThere);
        };
        let (new, size) = read(&id, kind, text, self.all.minus(old_size), Size::WHOLE)?;
        let old = self.take(old_kind, &id).ok_or(Refused::NotThere)?;
        if let Err(e) = self.put(new) {
            // The name is free, and that is all that `put` asks for.
            self.put(old)?;
            return Err(e);
        }
        self.sizes.insert(id, (kind, size));
        self.all = self.all.minus(old_size).plus(size);
        Ok(())
    }

    /// Takes a policy or a template out for good. For a new version of it
    /// there is [`replace`](Self::replace): between this and a `load` that is
    /// refused, a `forbid` would be missing. Whether it was there.
    pub fn remove(&mut self, id: &str) -> bool {
        let id = PolicyId::new(id);
        let Some(&(kind, size)) = self.sizes.get(&id) else {
            return false;
        };
        let gone = self.take(kind, &id).is_some();
        if gone {
            self.sizes.remove(&id);
            self.all = self.all.minus(size);
        }
        gone
    }

    fn put(&mut self, made: Made) -> Result<(), Refused> {
        match made {
            Made::Policy(p) => self.set.add(p),
            Made::Template(t) => self.set.add_template(t),
        }
        .map_err(|_| Refused::NameTaken)
    }

    fn take(&mut self, kind: Kind, id: &PolicyId) -> Option<Made> {
        match kind {
            Kind::Policy => self.set.remove_static(id.clone()).ok().map(Made::Policy),
            Kind::Template => (self.set.remove_template(id.clone()).ok()).map(Made::Template),
        }
    }

    /// For `Authorizer::is_authorized`.
    pub fn set(&self) -> &PolicySet {
        &self.set
    }

    /// What all of them take of the limits.
    pub fn sizes(&self) -> Size {
        self.all
    }
}

/// Reads one text, if it is within every limit, those for all policies with
/// `others` too, of which there are `most`. What can be known without Cedar
/// is checked before it.
fn read(
    id: &PolicyId,
    kind: Kind,
    text: &str,
    others: Size,
    most: Size,
) -> Result<(Made, Size), Refused> {
    let octets = text.len();
    if octets > TEXT {
        return Err(Refused::TooLong(octets));
    }
    let words = count(text.as_bytes());
    if words > WORDS {
        return Err(Refused::TooManyWords(words));
    }
    let mut size = Size {
        policies: 1,
        words,
        octets,
        parts: 0,
        patterns: 0,
        listed: 0,
    };
    let fits = |size: Size| {
        others
            .plus(size)
            .over(most)
            .map_or(Ok(()), |f| Err(Refused::Full(f)))
    };
    fits(size)?;
    let named = Some(id.clone());
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that reads a policy's text, after its limits"
    )]
    let made = match kind {
        Kind::Policy => Policy::parse_with_depth_limit(named, text, DEPTH).map(Made::Policy),
        Kind::Template => Template::parse_with_depth_limit(named, text, DEPTH).map(Made::Template),
    }
    .map_err(|e| unreadable(&e))?;
    if let Some(e) = form(&made).non_scope_constraints() {
        // First, since the others look at each part as often.
        size.parts = parts(e)?;
        size.patterns = patterns(e)?;
        size.listed = listed(e)?;
    }
    fits(size)?;
    Ok((made, size))
}

/// A policy or a template in Cedar's own form, which is a template's for both.
fn form(made: &Made) -> &ast::Template {
    match made {
        Made::Policy(p) => {
            let p: &ast::Policy = p.as_ref();
            p.template()
        }
        Made::Template(t) => t.as_ref(),
    }
}

/// The parts of an expression, unless they are too many. One that Cedar's tree
/// names twice counts twice: `subexpressions` goes to it each time.
fn parts(expression: &ast::Expr) -> Result<usize, Refused> {
    // Not further than that, since the doublings multiply.
    let all = expression.subexpressions().take(PARTS + 1).count();
    if all > PARTS {
        return Err(Refused::ManyParts);
    }
    Ok(all)
}

/// The characters and stars in all patterns of an expression, unless they are
/// too many, or a string is too long. From Cedar's own tree, so nothing can be
/// hidden by how it is written.
fn patterns(expression: &ast::Expr) -> Result<usize, Refused> {
    let mut all = 0;
    // It keeps a list, and doesn't recurse.
    for e in expression.subexpressions() {
        match e.expr_kind() {
            ast::ExprKind::Like { pattern, .. } => all += pattern.get_elems().len(),
            ast::ExprKind::Lit(ast::Literal::String(s)) if s.len() > STRING => {
                return Err(Refused::LongString(s.len()));
            }
            _ => {}
        }
    }
    if all > PATTERNS {
        return Err(Refused::LongPatterns(all));
    }
    Ok(all)
}

/// How often a variable stands inside a list, once for each list around it,
/// unless that is too often. A tree is at most [`DEPTH`] deep, so this looks at
/// each of its parts at most that often.
fn listed(expression: &ast::Expr) -> Result<usize, Refused> {
    let lists =
        (expression.subexpressions()).filter(|e| matches!(e.expr_kind(), ast::ExprKind::Set(_)));
    let all = lists
        .flat_map(ast::Expr::subexpressions)
        .filter(|e| matches!(e.expr_kind(), ast::ExprKind::Var(_)))
        .count();
    if all > LISTED {
        return Err(Refused::ManyListed(all));
    }
    Ok(all)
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
    /// More than [`REQUEST`] octets.
    TooLong(usize),
    /// More than [`VALUES`] values.
    TooManyValues(usize),
    /// More than [`LEVELS`] levels.
    TooDeep(usize),
    /// A string or a name of more than [`STRING`] octets.
    LongString(usize),
    /// It isn't JSON, or Cedar can't use it: the start of what is said of it.
    Unusable(String),
}

/// What a JSON text takes of the limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Shape {
    /// The value itself, and all that its lists and objects hold.
    pub values: usize,
    /// Lists and objects inside one another.
    pub levels: usize,
    /// Octets of the longest string or name, as it is written.
    pub longest: usize,
}

/// The shape of a JSON text, in one pass that keeps nothing. In a text that
/// isn't JSON, it is that of the part before the first mistake, and of what
/// comes after it as well as can be told. A parser stops at that mistake.
pub fn shape(text: &str) -> Shape {
    let mut octets = text.bytes();
    let mut of = Shape {
        values: 1,
        ..Shape::default()
    };
    let mut level = 0usize;
    // Behind a bracket, so what comes next is a first member, or closes it.
    let mut open = false;
    while let Some(b) = octets.next() {
        let first = open && !b.is_ascii_whitespace() && !matches!(b, b']' | b'}');
        of.values += usize::from(first || b == b',');
        open &= b.is_ascii_whitespace();
        match b {
            b'[' | b'{' => {
                level += 1;
                of.levels = of.levels.max(level);
                open = true;
            }
            b']' | b'}' => level = level.saturating_sub(1),
            b'"' => {
                let mut n = 0;
                while let Some(b) = octets.next().filter(|b| *b != b'"') {
                    n += 1;
                    if b == b'\\' {
                        n += usize::from(octets.next().is_some());
                    }
                }
                of.longest = of.longest.max(n);
            }
            _ => {}
        }
    }
    of
}

/// Makes a request's context of the text of a JSON object. A name that comes
/// twice isn't refused here: the strict reader of C32 does that, and checks
/// the shape of the whole request, of which this may be a part.
pub fn context(text: &str) -> Result<Context, NoContext> {
    if text.len() > REQUEST {
        return Err(NoContext::TooLong(text.len()));
    }
    let of = shape(text);
    if of.values > VALUES {
        return Err(NoContext::TooManyValues(of.values));
    }
    if of.levels > LEVELS {
        return Err(NoContext::TooDeep(of.levels));
    }
    if of.longest > STRING {
        return Err(NoContext::LongString(of.longest));
    }
    let json = serde_json::from_str(text).map_err(|e| NoContext::Unusable(start_of(e)))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that gives Cedar JSON, after its limits"
    )]
    Context::from_json_value(json, None).map_err(|e| NoContext::Unusable(start_of(e)))
}
