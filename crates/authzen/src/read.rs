// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading AuthZEN answers (ADR 0085, rules 6 to 8).
//!
//! 1. The whole answer is at most [`MAX_TEXT`] octets, and one I-JSON value
//!    ([`is_i_json`]): no object has a name twice, however it is escaped, so
//!    no two readers can disagree about which one counts.
//! 2. **A permit** says what it rests on: `context.aspis` with `policies`,
//!    `depends` and `epoch`. Its epoch isn't below the request's. A member
//!    of `context` or of `aspis` that this reader doesn't know may be a
//!    condition, so the permit is refused. So is one with a denial's hints.
//!    It may say when it `expires`.
//! 3. **A denial** needs nothing more, and members it doesn't know are
//!    ignored. One it knows, with the wrong shape, is refused.
//! 4. Members it doesn't know anywhere else are ignored, as AuthZEN's
//!    section 10.1.1 asks.
//! 5. **A batch** is read whole before its first decision is given.
//!
//! An answer with several things wrong gives the first of them in
//! [`Refused`]'s order, whatever the order of its members.

use core::{marker::PhantomData, num::NonZeroU64};

use aspis_object_id::ObjectId;
use idl_rt::{
    json::is_i_json,
    names::{ActionTarget, MAX_ACTION_REF, parse_action_ref},
};

use crate::{
    MAX_DEPENDS, MAX_EVALUATIONS, MAX_PAGE_TOKEN, MAX_POLICIES, MAX_RESULTS, MAX_TEXT, PRINCIPAL,
    Principal, Semantic, TREE_TOO_STALE,
    value::{Elements, Members, Text, Value},
};

/// Why an answer isn't taken. **Every one means no**: there is no permit,
/// and the caller refuses what was asked for. No function of this library
/// makes a decision of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refused {
    /// Longer than [`MAX_TEXT`] octets.
    Size,
    /// Not one I-JSON value, or one with a name twice in an object, more
    /// than 64 members in one, or more than 32 levels.
    Json,
    /// A member is missing, isn't of its type, or doesn't belong: a permit
    /// that says why it is a denial.
    Shape,
    /// More policies, other paths or results than there may be, or a page
    /// token too long.
    Limit,
    /// A permit with a member that this reader doesn't know. It may be a
    /// condition.
    Unknown,
    /// A permit from an older tree than the request accepts.
    Epoch,
    /// A batch with the wrong number of answers for its semantic. Answers
    /// carry no index, so nothing tells which is missing.
    Count,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Refused::Size => "the answer is too long",
            Refused::Json => "the answer isn't one I-JSON value",
            Refused::Shape => "a member of the answer is missing or isn't of its type",
            Refused::Limit => "the answer is over a limit",
            Refused::Unknown => "a permit has a member this reader doesn't know",
            Refused::Epoch => "a permit is from an older tree than the request accepts",
            Refused::Count => "a batch has the wrong number of answers",
        })
    }
}

impl core::error::Error for Refused {}

/// What the reader needs to know beside the answer: what the request asked
/// ([`crate::Context::asked`]), and what happened since ([`Asked::at_least`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The oldest tree a permit may come from.
    pub min_epoch: Option<NonZeroU64>,
}

impl Asked {
    /// The same, for a manager that has applied the tree of epoch `applied`
    /// to its sessions, at the time it reads the answer. A permit from an
    /// older tree is then [`Refused::Epoch`], and the manager asks again.
    ///
    /// **A manager always calls this**, in the step that makes the session,
    /// with no newer tree applied between the two. While a request is on
    /// its way, a new tree may revoke what the permit rests on. The manager
    /// ends the sessions that it touches, and this one doesn't exist yet,
    /// so nothing would ever end it (ADR 0085, rule 8).
    #[must_use]
    pub fn at_least(self, applied: NonZeroU64) -> Asked {
        Asked {
            min_epoch: self.min_epoch.max(Some(applied)),
        }
    }
}

/// A path in the authorization tree: the tree's number and a key (ADR 0085,
/// rule 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeKey(pub [u8; TreeKey::LEN]);

impl TreeKey {
    pub const LEN: usize = 33;
    /// The highest number a tree may have.
    pub const MAX_TREE: u8 = 0x0f;

    /// 66 lowercase hex digits, of which the first two are a tree's number.
    fn read(v: Value<'_>) -> Option<TreeKey> {
        let text: [u8; 2 * TreeKey::LEN] = v.string()?.ascii()?;
        let mut key = [0; TreeKey::LEN];
        for (o, [high, low]) in key.iter_mut().zip(text.as_chunks().0) {
            let digit = |b: &u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            *o = digit(high)? << 4 | digit(low)?;
        }
        (key[0] <= TreeKey::MAX_TREE).then_some(TreeKey(key))
    }
}

/// Paths of an answer, in its order.
#[derive(Clone)]
pub struct Keys<'t> {
    elements: Elements<'t>,
    left: usize,
}

impl<'t> Keys<'t> {
    /// The paths, all of them checked.
    fn read(v: Value<'t>, max: usize) -> Result<Keys<'t>, Refused> {
        let elements = v.array().ok_or(Refused::Shape)?;
        let mut left = 0;
        for e in elements.clone() {
            TreeKey::read(e).ok_or(Refused::Shape)?;
            left += 1;
        }
        if left > max {
            return Err(Refused::Limit);
        }
        Ok(Keys { elements, left })
    }
}

impl Iterator for Keys<'_> {
    type Item = TreeKey;

    fn next(&mut self) -> Option<TreeKey> {
        let key = TreeKey::read(self.elements.next()?)?;
        self.left = self.left.saturating_sub(1);
        Some(key)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for Keys<'_> {}

impl core::fmt::Debug for Keys<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// What the PDP decided.
#[must_use = "only a permit allows anything"]
#[derive(Debug, Clone)]
pub enum Decision<'t> {
    Permit(Permit<'t>),
    Deny(Denial<'t>),
}

/// A permit, and what it rests on. The manager tags the session with every
/// path, and asks again when one changes, or at `expires` (ADR 0085, rule 8).
#[derive(Debug, Clone)]
pub struct Permit<'t> {
    /// The policies that determined it: at least one.
    pub policies: Keys<'t>,
    /// Everything else it relied on.
    pub depends: Keys<'t>,
    /// The tree it was decided from. No session comes of a permit older than
    /// the newest tree the manager has applied: [`Asked::at_least`].
    pub epoch: NonZeroU64,
    /// When the first of what it rests on stops counting, such as a grant
    /// with an expiry date, in seconds since 1970. A tree doesn't change
    /// then, so no path tells the manager. None if nothing ends by itself.
    pub expires: Option<u64>,
}

/// A denial, and what may be done about it.
#[derive(Debug, Clone, Default)]
pub struct Denial<'t> {
    /// The tree it was decided from, if it says.
    pub epoch: Option<NonZeroU64>,
    /// How to authenticate, for it to be a permit.
    pub step_up: Option<StepUp<'t>>,
    /// The node's tree was too old to decide from.
    pub stale: bool,
}

/// The authentication that a denial asks for, in the terms of RFC 9470. At
/// least one of the two is there.
#[derive(Debug, Clone, Copy)]
pub struct StepUp<'t> {
    /// The authentication contexts that would do, separated by spaces.
    pub acr_values: Option<Text<'t>>,
    /// Most seconds since the holder was authenticated.
    pub max_age: Option<u64>,
}

/// The first problem in [`Refused`]'s order, of all that are found.
struct Problems(Option<Refused>);

impl Problems {
    fn add(&mut self, r: Refused) {
        self.0 = Some(self.0.map_or(r, |old| old.min(r)));
    }

    /// What a member holds, or a note that it is wrong.
    fn take<T>(&mut self, r: Result<T, Refused>) -> Option<T> {
        r.map_err(|r| self.add(r)).ok()
    }

    /// The same for a member that may be absent, which is wrong too when it
    /// is `needed`.
    fn find<T>(&mut self, r: Option<Result<T, Refused>>, needed: bool) -> Option<T> {
        match r {
            None if !needed => None,
            None => self.take(Err(Refused::Shape)),
            Some(r) => self.take(r),
        }
    }
}

/// The whole answer, once it is known to be an I-JSON object.
fn whole(text: &str) -> Result<Members<'_>, Refused> {
    if text.len() > MAX_TEXT {
        return Err(Refused::Size);
    }
    if !is_i_json(text) {
        return Err(Refused::Json);
    }
    Value::of(text).object().ok_or(Refused::Shape)
}

fn number(v: Value<'_>) -> Result<u64, Refused> {
    v.string().and_then(|t| t.number()).ok_or(Refused::Shape)
}

fn epoch(v: Value<'_>) -> Result<NonZeroU64, Refused> {
    NonZeroU64::new(number(v)?).ok_or(Refused::Shape)
}

/// A string that ASPIS may hold and send back.
fn text(v: Value<'_>) -> Result<Text<'_>, Refused> {
    v.string().filter(Text::is_wire_text).ok_or(Refused::Shape)
}

fn step_up(v: Value<'_>) -> Result<StepUp<'_>, Refused> {
    let mut out = StepUp {
        acr_values: None,
        max_age: None,
    };
    for (name, v) in v.object().ok_or(Refused::Shape)? {
        if name.is("acr_values") {
            out.acr_values = Some(text(v)?);
        } else if name.is("max_age") {
            out.max_age = Some(number(v)?);
        }
    }
    if out.acr_values.is_none() && out.max_age.is_none() {
        return Err(Refused::Shape);
    }
    Ok(out)
}

/// One decision's members: AuthZEN's Decision (section 5.5).
fn one<'t>(members: Members<'t>, asked: &Asked) -> Result<Decision<'t>, Refused> {
    let (mut decision, mut context) = (None, None);
    for (name, v) in members {
        if name.is("decision") {
            decision = Some(v.bool().ok_or(Refused::Shape)?);
        } else if name.is("context") {
            context = Some(v);
        }
    }
    let permit = decision.ok_or(Refused::Shape)?;

    let mut p = Problems(None);
    let (mut policies, mut depends, mut at, mut expires) = (None, None, None, None);
    let mut denial = Denial::default();
    let mut hints = false;
    let mut aspis = None;
    if let Some(context) = context {
        for (name, v) in context.object().ok_or(Refused::Shape)? {
            if name.is("aspis") {
                aspis = Some(v.object().ok_or(Refused::Shape)?);
            } else if permit {
                p.add(Refused::Unknown);
            }
        }
    }
    for (name, v) in aspis.into_iter().flatten() {
        if name.is("policies") {
            policies = Some(Keys::read(v, MAX_POLICIES));
        } else if name.is("depends") {
            depends = Some(Keys::read(v, MAX_DEPENDS));
        } else if name.is("epoch") {
            at = Some(epoch(v));
        } else if name.is("expires") {
            expires = p.take(number(v));
        } else if name.is("step_up") {
            hints = true;
            denial.step_up = p.take(step_up(v));
        } else if name.is("reason") {
            hints = true;
            denial.stale = p.take(text(v)).is_some_and(|t| t.is(TREE_TOO_STALE));
        } else if permit {
            p.add(Refused::Unknown);
        }
    }

    let policies = p.find(policies, permit);
    let depends = p.find(depends, permit);
    let at = p.find(at, permit);
    if permit && (hints || policies.as_ref().is_some_and(|k| k.len() == 0)) {
        p.add(Refused::Shape);
    }
    if permit && at < asked.min_epoch {
        p.add(Refused::Epoch);
    }
    if let Some(r) = p.0 {
        return Err(r);
    }
    if !permit {
        denial.epoch = at;
        return Ok(Decision::Deny(denial));
    }
    match (policies, depends, at) {
        (Some(policies), Some(depends), Some(epoch)) => Ok(Decision::Permit(Permit {
            policies,
            depends,
            epoch,
            expires,
        })),
        // `find` has noted what is missing already.
        _ => Err(Refused::Shape),
    }
}

/// Reads the answer to [`crate::evaluate`].
pub fn decision<'t>(text: &'t str, asked: &Asked) -> Result<Decision<'t>, Refused> {
    one(whole(text)?, asked)
}

/// A batch's decisions, in the order of its questions. The first denial or
/// permit may have ended it early, as its semantic says: a question past
/// the last decision wasn't answered, and has no permit.
#[must_use = "only a permit allows anything"]
#[derive(Clone)]
pub struct Decisions<'t> {
    elements: Elements<'t>,
    asked: Asked,
    left: usize,
}

impl<'t> Iterator for Decisions<'t> {
    type Item = Decision<'t>;

    fn next(&mut self) -> Option<Decision<'t>> {
        // Each was read once already, so none is refused here. If one were,
        // the batch would end, and what isn't answered isn't permitted.
        let d = one(self.elements.next()?.object()?, &self.asked).ok()?;
        self.left = self.left.saturating_sub(1);
        Some(d)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for Decisions<'_> {}

impl core::fmt::Debug for Decisions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// Reads the answer to [`crate::evaluations`], asked with `questions`
/// questions and `semantic`. Every decision is read before this returns.
///
/// - [`Semantic::ExecuteAll`]: one decision for each question.
/// - The other two: a decision that ends the batch is the last one, and
///   without one there is a decision for each question.
pub fn decisions<'t>(
    text: &'t str,
    asked: &Asked,
    questions: usize,
    semantic: Semantic,
) -> Result<Decisions<'t>, Refused> {
    let mut found = None;
    for (name, v) in whole(text)? {
        // A `decision` beside it is ignored (AuthZEN, section 7.2).
        if name.is("evaluations") {
            found = Some(v.array().ok_or(Refused::Shape)?);
        }
    }
    let elements = found.ok_or(Refused::Shape)?;

    let mut p = Problems(None);
    let mut left = 0;
    // Whether the last decision ends the batch, and whether one before it
    // does.
    let (mut ended, mut early) = (false, false);
    for v in elements.clone() {
        early |= ended;
        left += 1;
        let d = v.object().ok_or(Refused::Shape).and_then(|m| one(m, asked));
        ended = matches!(
            (p.take(d), semantic),
            (Some(Decision::Deny(_)), Semantic::DenyOnFirstDeny)
                | (Some(Decision::Permit(_)), Semantic::PermitOnFirstPermit)
        );
    }
    let asked_for = (1..=MAX_EVALUATIONS).contains(&questions);
    if !asked_for || early || left > questions || (left < questions && !ended) {
        p.add(Refused::Count);
    }
    match p.0 {
        Some(r) => Err(r),
        None => Ok(Decisions {
            elements,
            asked: *asked,
            left,
        }),
    }
}

/// What a page of a search holds.
trait Found<'t>: Sized {
    fn read(v: Value<'t>) -> Option<Self>;
}

impl<'t> Found<'t> for Principal {
    /// `{"type":"aspis.principal","id":"..."}`.
    fn read(v: Value<'t>) -> Option<Principal> {
        let (mut kind, mut id) = (None, None);
        for (name, v) in v.object()? {
            if name.is("type") {
                kind = Some(v.string()?);
            } else if name.is("id") {
                let text: [u8; ObjectId::TEXT_LEN] = v.string()?.ascii()?;
                id = Some(ObjectId::parse_text(&text).ok()?);
            }
        }
        kind.filter(|k| k.is(PRINCIPAL)).and(id).map(Principal)
    }
}

impl<'t> Found<'t> for Text<'t> {
    /// `{"name":"..."}`, where the name is a method's action string.
    fn read(v: Value<'t>) -> Option<Text<'t>> {
        let mut found = None;
        for (name, v) in v.object()? {
            if name.is("name") {
                found = Some(v.string()?);
            }
        }
        let name = found?;
        let mut buf = [0; MAX_ACTION_REF];
        let action = parse_action_ref(name.copy_to(&mut buf)?.as_bytes()).ok()?;
        matches!(action.target, ActionTarget::Method(_)).then_some(name)
    }
}

/// The results on a page, in the answer's order.
struct Results<'t, T> {
    elements: Elements<'t>,
    left: usize,
    of: PhantomData<T>,
}

impl<T> Clone for Results<'_, T> {
    fn clone(&self) -> Self {
        Results {
            elements: self.elements.clone(),
            left: self.left,
            of: PhantomData,
        }
    }
}

impl<'t, T: Found<'t>> Results<'t, T> {
    fn next(&mut self) -> Option<T> {
        let v = T::read(self.elements.next()?)?;
        self.left = self.left.saturating_sub(1);
        Some(v)
    }
}

macro_rules! results {
    ($(#[$m:meta])* $name:ident of $item:ty) => {
        $(#[$m])*
        #[derive(Clone)]
        pub struct $name<'t>(Results<'t, $item>);

        impl<'t> Iterator for $name<'t> {
            type Item = $item;

            fn next(&mut self) -> Option<$item> {
                self.0.next()
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.0.left, Some(self.0.left))
            }
        }

        impl ExactSizeIterator for $name<'_> {}

        impl core::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_list().entries(self.clone()).finish()
            }
        }
    };
}

results! {
    /// The principals on a page of a Subject Search.
    Subjects of Principal
}
results! {
    /// The actions on a page of an Action Search, each a method's action
    /// string.
    Actions of Text<'t>
}

/// A page of a search. It says what a decision would probably be, at the
/// time, and permits nothing: only a [`Decision`] does.
#[derive(Debug, Clone)]
pub struct Page<'t, R> {
    pub results: R,
    /// The token to ask for the next page with, or None after the last.
    pub next: Option<Text<'t>>,
}

fn page<'t, T: Found<'t>>(answer: &'t str) -> Result<Page<'t, Results<'t, T>>, Refused> {
    let mut p = Problems(None);
    let (mut found, mut next) = (None, None);
    for (name, v) in whole(answer)? {
        if name.is("results") {
            found = Some(v.array().ok_or(Refused::Shape)?);
        } else if name.is("page") {
            let mut token = None;
            for (name, v) in v.object().ok_or(Refused::Shape)? {
                if name.is("next_token") {
                    token = Some(text(v)?);
                }
            }
            // AuthZEN requires it (section 8.2.2): a page object without
            // one might be the end, or not.
            let token = token.ok_or(Refused::Shape)?;
            if token.octets() > MAX_PAGE_TOKEN {
                p.add(Refused::Limit);
            }
            next = Some(token).filter(|t| !t.is_empty());
        }
    }
    let elements = found.ok_or(Refused::Shape)?;
    let mut left = 0;
    for v in elements.clone() {
        T::read(v).ok_or(Refused::Shape)?;
        left += 1;
    }
    if left > MAX_RESULTS {
        p.add(Refused::Limit);
    }
    match p.0 {
        Some(r) => Err(r),
        None => Ok(Page {
            results: Results {
                elements,
                left,
                of: PhantomData,
            },
            next,
        }),
    }
}

/// Reads the answer to [`crate::search_subject`].
pub fn subjects(text: &str) -> Result<Page<'_, Subjects<'_>>, Refused> {
    let Page { results, next } = page(text)?;
    Ok(Page {
        results: Subjects(results),
        next,
    })
}

/// Reads the answer to [`crate::search_action`].
pub fn actions(text: &str) -> Result<Page<'_, Actions<'_>>, Refused> {
    let Page { results, next } = page(text)?;
    Ok(Page {
        results: Actions(results),
        next,
    })
}
