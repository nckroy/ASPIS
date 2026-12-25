// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The methods of the service, and how a set of changes is handed in.
//!
//! **No set is ever sent twice.** A set names the epoch that it makes, so the
//! authorization service takes it on top of the tree that it was checked
//! against, or not at all:
//!
//! - *Another came first* (`moved`): the tree is read again, every check is
//!   made again, and the new set is sent. After [`TRIES`] such answers the
//!   caller gets `not_now`.
//! - *It is stored and not signed yet* (`unsigned`): the caller is told so.
//! - *Nobody knows* (`unfinished`): the tree is read until it has that epoch.
//!   If the epoch is there, it says whether the set is in it. Until then the
//!   caller is told that it isn't known, and whoever asks next waits first.

use std::{collections::BTreeSet, time::Duration};

use aspis_interfaces::aspis::policy::v1::types::{
    Change as Asked, Fragment, NewGrant, NewPolicy, NewTemplate, OldPolicy, PassedGrant,
    u2::Path as GivenPath,
};
use aspis_object_id::ObjectId;
use aspis_policy::{
    Records,
    shipped::{SHIPPED, Shipped},
};
use aspis_policy_load::{Kind as Load, growth::Joined};
use aspis_tree::{Hash, Path};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::Seq;

use crate::{
    fragments::{self, Forgets},
    grants,
    look::{Look, Plan},
    outside::{Change, LINE, Made, NoTree, NotMade, Outside, Set},
    passed::{self, Page},
    policies,
    refusal::{Checked, Refusal, Stop, WaitsFor, cut},
    templates,
};

/// How often a change is checked and sent, at most, while others come first.
pub const TRIES: usize = 4;
/// What a caller waits who is told to, when nobody knows how long: a second.
pub const SOON: Duration = Duration::from_secs(1);
/// How long a tree is waited for that has to come, since its epoch was stored.
/// Past that the service goes on with the one it has. The epoch in each set
/// still keeps it from undoing anything.
pub const BEHIND: Duration = Duration::from_secs(60);

/// A change that was made.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Done<T> {
    /// The epoch that it made, or the newest if there was nothing to do.
    pub epoch: u64,
    /// Whether anything changed.
    pub changed: bool,
    /// What the caller is told besides.
    pub answer: T,
}

/// An epoch that this service's own tree has to come to.
#[derive(Clone, Copy, Debug)]
struct Behind {
    epoch: u64,
    /// Whether the authorization service said that it is stored.
    is_stored: bool,
    since: Duration,
}

/// The policy service, over what is outside of it.
#[derive(Debug)]
pub struct Service<O> {
    outside: O,
    shipped: &'static [Shipped],
    behind: Option<Behind>,
    /// Until when the authorization service takes no more sets that add
    /// anything. What only takes away has a limit of its own there.
    held: Option<Duration>,
}

impl<O: Outside> Service<O> {
    /// A service that has done nothing yet.
    pub fn new(outside: O) -> Self {
        Self::with(outside, &SHIPPED)
    }

    /// The same with another list of policies that ship, for tests.
    pub fn with(outside: O, shipped: &'static [Shipped]) -> Self {
        Self {
            outside,
            shipped,
            behind: None,
            held: None,
        }
    }

    /// What is outside.
    pub fn outside(&self) -> &O {
        &self.outside
    }

    /// The same, to change it.
    pub fn outside_mut(&mut self) -> &mut O {
        &mut self.outside
    }

    // ---- The methods -----------------------------------------------------

    /// Makes every check of a change, and writes nothing. The answer is the
    /// methods that would join a group.
    pub fn check(&mut self, change: &Asked<'_>) -> Checked<Vec<Joined>> {
        let checked = self.now(|look| {
            let nothing = Vec::new();
            match change {
                Asked::PutPolicy(new) => policies::put_policy(look, new).map(|_| nothing),
                Asked::RemovePolicy(old) => policies::remove_policy(look, old).map(|_| nothing),
                Asked::PutTemplate(new) => templates::put_template(look, new).map(|_| nothing),
                Asked::RemoveTemplate(old) => {
                    templates::remove_template(look, &crate::look::hash_of(old)?).map(|_| nothing)
                }
                Asked::PutFragment(new) => {
                    fragments::put_fragments(look, new).map(|(plan, _)| plan.answer)
                }
                Asked::Grant(new) => grants::grant(look, new).map(|_| nothing),
                Asked::Revoke(paths) => grants::revoke(look, paths).map(|_| nothing),
                Asked::StartOver(object) => {
                    grants::start_over(look, &ObjectId::from_octets(*object)).map(|_| nothing)
                }
                // One of a later minor, which this service doesn't know.
                Asked::Unknown_ { .. } => Err(Refusal::BadChange.into()),
            }
        });
        self.told(checked)
    }

    /// Writes a static policy. The kernel log has a line for one that changes
    /// once an object's owner is removed.
    pub fn put_policy(&mut self, new: &NewPolicy<'_>) -> Checked<Done<()>> {
        let mut forgotten = BTreeSet::new();
        let done = self.change(Kind::Adds, |look| {
            let (plan, of) = policies::put_policy(look, new)?;
            forgotten = of;
            Ok(plan)
        });
        self.say_what_is_forgotten(&done, "policy", &new.name, &forgotten);
        done
    }

    /// Takes a static policy away.
    pub fn remove_policy(&mut self, old: &OldPolicy<'_>) -> Checked<Done<()>> {
        self.change(Kind::Cuts, |look| policies::remove_policy(look, old))
    }

    /// Writes a template, and gives its hash. The kernel log has the same line
    /// as for a policy.
    pub fn put_template(&mut self, new: &NewTemplate<'_>) -> Checked<Done<Hash>> {
        let mut forgotten = BTreeSet::new();
        let done = self.change(Kind::Adds, |look| {
            let (plan, of) = templates::put_template(look, new)?;
            forgotten = of;
            Ok(plan)
        });
        self.say_what_is_forgotten(&done, "template", &new.name, &forgotten);
        done
    }

    /// Takes a template away.
    pub fn remove_template(&mut self, old: &Hash) -> Checked<Done<()>> {
        self.change(Kind::Cuts, |look| templates::remove_template(look, old))
    }

    /// Writes schema fragments. The answer is every method that joined a
    /// group, and the kernel log has them too. It also names each stored policy
    /// and template that from now on changes once an object's owner is removed.
    pub fn put_fragments(&mut self, new: &Seq<'_, Fragment<'_>>) -> Checked<Done<Vec<Joined>>> {
        // What would join, for the log, if the answer doesn't say it.
        let mut joined = Vec::new();
        let mut forgets = Vec::new();
        let done = self.change(Kind::Adds, |look| {
            let (plan, of) = fragments::put_fragments(look, new)?;
            joined.clone_from(&plan.answer);
            forgets = of;
            Ok(plan)
        });
        if let Some(epoch) = stored(&done) {
            self.say_what_grew(epoch, &joined);
            self.say_what_forgets_now(epoch, &forgets);
        }
        done
    }

    /// Grants something on an object, and gives the grant's path.
    pub fn grant(&mut self, new: &NewGrant<'_>) -> Checked<Done<Path>> {
        self.change(Kind::Adds, |look| grants::grant(look, new))
    }

    /// Passes on a grant that `caller` holds. **Only a principal holds one,**
    /// so a caller that is none is refused before anything else is looked at.
    pub fn pass_on(
        &mut self,
        caller: Option<&ObjectId>,
        new: &PassedGrant<'_>,
    ) -> Checked<Done<Path>> {
        if caller.is_none() {
            return Err(Refusal::NoPrincipal.into());
        }
        self.change(Kind::Adds, |look| grants::pass_on(look, caller, new))
    }

    /// Ends grants, and all that was passed on from them.
    pub fn revoke(&mut self, paths: &Seq<'_, GivenPath<'_>>) -> Checked<Done<()>> {
        self.change(Kind::Cuts, |look| grants::revoke(look, paths))
    }

    /// Ends every grant on an object, and makes room for new ones.
    pub fn start_over(&mut self, object: &ObjectId) -> Checked<Done<()>> {
        self.change(Kind::Adds, |look| grants::start_over(look, object))
    }

    /// One page of what a principal issued or passed on.
    pub fn passed_on(&mut self, issuer: &ObjectId, after: Option<Path>) -> Checked<Page> {
        let page = self.now(|look| passed::page(look, issuer, after));
        self.told(page)
    }

    // ---- Handing in ------------------------------------------------------

    /// Checks a change, hands its set in, and does both again if another set
    /// came first.
    fn change<T>(
        &mut self,
        kind: Kind,
        mut plan: impl FnMut(&Look<'_>) -> Checked<Plan<T>>,
    ) -> Checked<Done<T>> {
        let done = self.tries(kind, &mut plan);
        self.told(done)
    }

    fn tries<T>(
        &mut self,
        kind: Kind,
        plan: &mut dyn FnMut(&Look<'_>) -> Checked<Plan<T>>,
    ) -> Checked<Done<T>> {
        for _ in 0..TRIES {
            let now = self.now(|look| Ok((look.epoch, look.next, plan(look)?)))?;
            let (epoch, next, plan) = now;
            let answer = plan.answer;
            if plan.changes.is_empty() {
                let changed = false;
                return Ok(Done {
                    epoch,
                    changed,
                    answer,
                });
            }
            self.may_send(kind)?;
            let set = Set::new(plan.changes, next, plan.actor);
            match self.outside.submit(&set) {
                Ok(Made { epoch, changed }) => {
                    self.is_behind(epoch, true);
                    return Ok(Done {
                        epoch,
                        changed,
                        answer,
                    });
                }
                Err(NotMade::Unsigned(epoch)) => {
                    self.is_behind(epoch, true);
                    return Err(Refusal::Unsigned { epoch }.into());
                }
                Err(NotMade::Unfinished) => {
                    self.is_behind(next, false);
                    if !self.is_known(&set)? {
                        return Err(Refusal::Unfinished.into());
                    }
                    self.behind = None;
                    if self.has(&set)? {
                        return Ok(Done {
                            epoch: next,
                            changed: true,
                            answer,
                        });
                    }
                    // Another set made that epoch, so this one was never
                    // stored. It is checked again like any that came second.
                }
                // The tree with the epoch before that one is there already.
                Err(NotMade::Moved(then)) => {
                    if !self.outside.reach(then.saturating_sub(1)) {
                        break;
                    }
                }
                Err(NotMade::NotNow {
                    waits_for,
                    retry_after,
                }) => {
                    let after = retry_after.unwrap_or(SOON);
                    if waits_for == WaitsFor::RATE && kind == Kind::Adds {
                        self.held = Some(self.outside.now().saturating_add(after));
                    }
                    return Err(Stop::later(waits_for, after));
                }
                Err(NotMade::NoSpace) => return Err(Refusal::NoSpace.into()),
                Err(NotMade::Fault(why)) => {
                    let why = format!("the authorization service refused a checked set: {why}");
                    return Err(Stop::fault(why));
                }
            }
        }
        Err(Stop::later(WaitsFor::OTHERS, SOON))
    }

    /// Looks at the tree as it is now, once it has all that this service wrote
    /// itself.
    fn now<T>(&mut self, look: impl FnOnce(&Look<'_>) -> Checked<T>) -> Checked<T> {
        if let Some(behind) = self.behind {
            let waited = self.outside.now().saturating_sub(behind.since);
            if !self.outside.reach(behind.epoch) && behind.is_stored && waited < BEHIND {
                return Err(Stop::later(WaitsFor::AUTHORIZATION, SOON));
            }
            self.behind = None;
        }
        let latest = self.outside.date().map(|date| date.latest());
        let tree = self.outside.tree().map_err(|no| match no {
            NoTree::NotYet => Stop::later(WaitsFor::START, SOON),
            NoTree::TooOld { retry_after } => Stop {
                retry_after: Some(retry_after),
                ..Refusal::TreeTooStale.into()
            },
        })?;
        look(&Look {
            tree: tree.records,
            epoch: tree.epoch,
            next: tree.epoch.checked_add(1).ok_or(Damaged)?,
            latest,
            shipped: self.shipped,
        })
    }

    /// Whether the authorization service has said that it takes no such set
    /// now. Asking it all the same would only cost it work.
    fn may_send(&mut self, kind: Kind) -> Checked<()> {
        let Some(until) = self.held.filter(|_| kind == Kind::Adds) else {
            return Ok(());
        };
        let left = until.saturating_sub(self.outside.now());
        if left.is_zero() {
            self.held = None;
            return Ok(());
        }
        Err(Stop::later(WaitsFor::RATE, left))
    }

    fn is_behind(&mut self, epoch: u64, is_stored: bool) {
        let since = self.outside.now();
        self.behind = Some(Behind {
            epoch,
            is_stored,
            since,
        });
    }

    /// Whether the tree says by now what became of a set: it has the set's
    /// epoch, and either no later one or everything that the set wrote. **In a
    /// later one, what is missing may have been there.**
    fn is_known(&mut self, set: &Set) -> Checked<bool> {
        if !self.outside.reach(set.next) {
            return Ok(false);
        }
        let Ok(tree) = self.outside.tree() else {
            return Ok(false);
        };
        Ok(tree.epoch == set.next || has(tree.records, set)?)
    }

    fn has(&self, set: &Set) -> Checked<bool> {
        match self.outside.tree() {
            Ok(tree) => Ok(has(tree.records, set)?),
            // It was there a moment ago.
            Err(_) => Err(Refusal::Unfinished.into()),
        }
    }

    // ---- The log ---------------------------------------------------------

    /// Tells the log what a refusal wants it told.
    fn told<T>(&mut self, result: Checked<T>) -> Checked<T> {
        if let Err(Stop {
            line: Some(line), ..
        }) = &result
        {
            let line = format!("aspis.policy: {line}");
            self.outside.line(&cut(line, LINE as u32));
        }
        result
    }

    /// Names every method that whoever has a group may use now, though nobody
    /// changed a policy or a grant (ADR 0085, rule 5). Without an epoch it
    /// isn't known whether the fragments were stored.
    fn say_what_grew(&mut self, epoch: Option<u64>, joined: &[Joined]) {
        if joined.is_empty() {
            return;
        }
        let many = joined.len();
        let since = since(epoch);
        let line = format!("aspis.policy: {since} {many} methods joined groups that were there");
        self.outside.line(&line);
        for Joined { method, group } in joined {
            let line = format!("aspis.policy: {method} joined {group}");
            if line.len() <= LINE {
                self.outside.line(&line);
                continue;
            }
            // Both names whole, on two lines.
            self.outside.line(&format!("aspis.policy: {method} joined"));
            self.outside.line(&format!("aspis.policy: .. {group}"));
        }
    }

    /// **Says which rule about an owner changes once that owner is removed**
    /// (ADR 0085, rule 13). It is written all the same: whoever wrote it may
    /// mean just that. The names come last, since a line has an end, and as Rust
    /// writes a string, since a name may hold the end of a line.
    fn say_what_is_forgotten<T>(
        &mut self,
        done: &Checked<Done<T>>,
        what: &str,
        name: &str,
        of: &BTreeSet<String>,
    ) {
        // Nothing was written if it was there already.
        let is_new = done.as_ref().is_ok_and(|done| done.changed) || done.is_err();
        let Some(epoch) = stored(done).filter(|_| is_new && !of.is_empty()) else {
            return;
        };
        let since = since(epoch);
        let line = format!(
            "aspis.policy: {since} a {what} was written that says something else once an owner is \
             removed: a principal that was revoked is in no group, and its kind is \"revoked\", \
             for which it doesn't ask. The {what} is {name:?}, about {of:?}"
        );
        self.outside.line(&cut(line, LINE as u32));
    }

    /// The same of what was stored before, and changes that way only since a
    /// fragment brought the attribute. There are at most as many lines as
    /// static policies and templates, and one.
    fn say_what_forgets_now(&mut self, epoch: Option<u64>, forgets: &[Forgets]) {
        if forgets.is_empty() {
            return;
        }
        let (since, many) = (since(epoch), forgets.len());
        let line = format!(
            "aspis.policy: {since} {many} stored policies and templates say something else once \
             an owner is removed, since a fragment brought the attribute: a principal that was \
             revoked is in no group, and its kind is \"revoked\", for which they don't ask"
        );
        self.outside.line(&cut(line, LINE as u32));
        for Forgets { kind, name, of } in forgets {
            let what = match kind {
                Load::Policy => "policy",
                Load::Template => "template",
            };
            let line = format!("aspis.policy: .. the {what} {name:?}, about {of:?}");
            self.outside.line(&cut(line, LINE as u32));
        }
    }
}

/// Whether a change was stored, or may have been: with its epoch, if that is
/// known.
fn stored<T>(done: &Checked<Done<T>>) -> Option<Option<u64>> {
    match done {
        Ok(done) => Some(Some(done.epoch)),
        Err(stop) => match stop.why {
            Refusal::Unsigned { epoch } => Some(Some(epoch)),
            Refusal::Unfinished => Some(None),
            _ => None,
        },
    }
}

/// How a line of the log begins that is about a change.
fn since(epoch: Option<u64>) -> String {
    match epoch {
        Some(epoch) => format!("with epoch {epoch}"),
        None => "if the change was stored, which isn't known,".into(),
    }
}

/// Which of the authorization service's two limits on how fast sets come a
/// change falls under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Adds,
    /// It only takes away what is there.
    Cuts,
}

/// Whether a tree has all that a set wrote.
fn has(tree: &dyn Records, set: &Set) -> Result<bool, Damaged> {
    for change in set.changes() {
        let there = match change {
            Change::Put { path, record, .. } => tree.get(path)? == Held::Record(record),
            Change::Delete { path, .. } => tree.get(path)? == Held::Absent,
            Change::Revoke { prefix } => {
                let held = tree.get(prefix.first())?;
                matches!(held, Held::Revoked { prefix: wide, .. } if wide.bits() <= prefix.bits())
            }
        };
        if !there {
            return Ok(false);
        }
    }
    Ok(true)
}
