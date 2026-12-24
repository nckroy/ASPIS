// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One question, decided (ADR 0092, proposed, rule 5).
//!
//! 1. The static policies come first. A `forbid` that holds denies, and so does
//!    any error. Else a `permit` that holds permits.
//! 2. Then the grants on the object and on everything above it, one by one,
//!    until one permits. A grant whose condition ends in an error gives
//!    nothing, and takes nothing from the others.
//!
//! **That is what Cedar would say to everything at once:** no `forbid` held,
//! and a grant can only permit. `pdp-check` holds it to an unmodified Cedar.

use core::num::NonZeroU64;
use std::{cmp::Reverse, collections::BTreeSet};

use aspis_object_id::ObjectId;
use aspis_policy::{
    Depends, No, People, Records,
    grants::{Asked, Counting, Moment, counting},
    parents::Parents,
    request::{Context, Fault, Question, Token},
    roles::Role,
};
use aspis_policy_load::{
    ask::{Asking, Verdict, verdict},
    question::NoQuestion,
    tree::path_of,
};
use aspis_tree::Path;

use crate::{
    look::{Look, Over, Piece, Turn},
    rules::{Pairs, Rules},
};

/// What a question is decided from, beside the rules.
#[derive(Clone, Copy)]
pub struct At<'a> {
    /// The node's copy of the realm's tree, which is young enough.
    pub records: &'a dyn Records,
    /// Its epoch.
    pub epoch: NonZeroU64,
    /// Which directory is in which.
    pub parents: &'a dyn Parents,
    /// The latest that it can be now, if the node knows the date.
    pub date: Option<Moment>,
    /// What the caller manages.
    pub role: &'a Role<'a>,
    /// The clock, and how long the caller waits.
    pub look: &'a dyn Look,
}

/// Why a call has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// `bad_request`, with this fault. It is [`Fault::Limit`] when the time was
    /// up, too.
    Bad(Fault),
    /// The caller has seen a newer tree than this one (`min_epoch`). It gets
    /// `tree_too_stale`, and the replica should look for a new root.
    Stale,
    /// The tree in memory isn't what it was. **The process has to end:** nothing
    /// may be decided any more.
    Damaged,
}

/// Why a question wasn't decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The time is up. A search may still have a page.
    Over,
    /// The call ends.
    End(End),
}

impl From<Over> for Stop {
    fn from(_: Over) -> Self {
        Self::Over
    }
}

impl From<Stop> for End {
    fn from(why: Stop) -> Self {
        match why {
            Stop::Over => Self::Bad(Fault::Limit),
            Stop::End(end) => end,
        }
    }
}

/// A denial says no more than that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decided {
    Permitted(Permit),
    Denied,
}

/// What a permit rests on (ADR 0085, rule 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Permit {
    /// Each static policy that permitted, or one grant.
    pub(crate) policies: Vec<Path>,
    /// The subject, the principals and groups that the question names with all
    /// groups above them, the grants above the one that is named, and the
    /// templates of all of these.
    pub(crate) depends: Depends,
    /// When the grant, or one above it, ends: in seconds since 1970.
    pub(crate) expires: Option<u64>,
}

/// A denial, or what ends the call.
fn no(why: No) -> Result<Decided, Stop> {
    match why {
        No::Denied(_) => Ok(Decided::Denied),
        No::Limit => Err(Stop::End(End::Bad(Fault::Limit))),
        No::Damaged => Err(Stop::End(End::Damaged)),
    }
}

/// Whether a token's end is reached. The manager has verified the token, so
/// without a date it isn't compared.
fn has_ended(token: Option<&Token>, date: Option<Moment>) -> bool {
    match (token, date) {
        (Some(token), Some(date)) => date.seconds >= token.exp,
        _ => false,
    }
}

impl Rules {
    /// Decides one question, and counts it.
    pub(crate) fn decide(
        &mut self,
        at: &At<'_>,
        turn: &Turn<'_>,
        subject: &ObjectId,
        context: &Context,
        asked: &Question<'_>,
    ) -> Result<Decided, Stop> {
        let decided = self.weigh(at, turn, subject, context, asked)?;
        self.decided.all += 1;
        self.decided.denied += u64::from(decided == Decided::Denied);
        Ok(decided)
    }

    fn weigh(
        &mut self,
        at: &At<'_>,
        turn: &Turn<'_>,
        subject: &ObjectId,
        context: &Context,
        asked: &Question<'_>,
    ) -> Result<Decided, Stop> {
        // Before anything is read about an object that isn't the caller's.
        if at.role.manages(&asked.resource.object.kind).is_none() {
            return Ok(Decided::Denied);
        }
        if has_ended(context.token.as_ref(), at.date) {
            return Ok(Decided::Denied);
        }

        turn.begin(Piece::Entities)?;
        let mut people = People::new(at.records);
        let question = self
            .schemas
            .question(&mut people, subject, context, asked, at.parents);
        let question = match question {
            Ok(question) => question,
            Err(NoQuestion::Shape) => return Err(Stop::End(End::Bad(Fault::Shape))),
            Err(NoQuestion::No(why)) => return no(why),
        };

        let asking = Asking::new(&question.request, &question.entities);
        let mut go_on = || turn.begin(Piece::Static);
        match verdict(self.statics.set(), &asking, &mut go_on)? {
            Verdict::Denied(_) => return Ok(Decided::Denied),
            Verdict::Permitted(names) => {
                let policies = names.iter().map(|name| path_of(name)).collect();
                return Ok(Decided::Permitted(Permit {
                    // Each has its path for a name.
                    policies: Option::ok_or(policies, Stop::End(End::Damaged))?,
                    depends: people.depends,
                    expires: None,
                }));
            }
            Verdict::Open => {}
        }

        let Some(action) = self.schemas.action(&asked.action) else {
            return Err(Stop::End(End::Bad(Fault::Shape)));
        };
        let names: Vec<&str> = action.scopes.iter().map(|s| &**s).collect();
        let who = match people.subject(subject, &asked.action) {
            Ok(who) => who.clone(),
            Err(why) => return no(why),
        };
        let object = &asked.resource.object;
        let mut objects = vec![(object.id, &*object.kind)];
        objects.extend(question.above.iter().map(|a| (a.id, a.directory.kind)));

        // All grants that count, the best one first.
        let mut grants: Vec<(usize, Counting<'_>)> = Vec::new();
        for (n, (id, _)) in objects.iter().enumerate() {
            turn.begin(Piece::Grants)?;
            let asked = Asked {
                object: id,
                who: &who,
                names: &names,
                now: at.date,
            };
            match self.pairs.counting(&self.schemas, at, &asked, turn)? {
                Ok(found) => grants.extend(found.into_iter().map(|g| (n, g))),
                Err(why) => return no(why),
            }
        }
        grants.sort_by_key(|(_, grant)| rank(grant));

        // Everything that a condition can name is the same for two grants by
        // one template on one object: its two blanks stand in the head alone,
        // and that the principal is or is in the grantee is known. So Cedar is
        // asked once for both.
        let mut useless = BTreeSet::new();
        for (n, grant) in &grants {
            let pair = (grant.template.hash, *n);
            if useless.contains(&pair) {
                continue;
            }
            if self.permits(grant, objects[*n], &asking, turn)?
                && let Ok(expires) = grant.ends.map(|end| end.seconds.try_into()).transpose()
            {
                let mut depends = people.depends;
                for path in grant.rests_on() {
                    if let Err(why) = depends.add(*path) {
                        return no(why);
                    }
                }
                return Ok(Decided::Permitted(Permit {
                    policies: vec![grant.path],
                    depends,
                    expires,
                }));
            }
            useless.insert(pair);
        }
        Ok(Decided::Denied)
    }

    /// Whether a grant that counts permits the question.
    fn permits(
        &mut self,
        grant: &Counting<'_>,
        (id, kind): (ObjectId, &str),
        asking: &Asking<'_>,
        turn: &Turn<'_>,
    ) -> Result<bool, Stop> {
        let grantee = ObjectId::from_octets(grant.grant.grantee);
        let (Some(grantee), Some(object)) = (
            self.schemas.grantee(&grantee),
            self.schemas.object(kind, &id),
        ) else {
            return Ok(false);
        };
        if !self.templates.has(&grant.template, turn)? {
            return Ok(false);
        }
        turn.begin(Piece::Ask)?;
        let name = aspis_policy_load::tree::name_of(&grant.template.path);
        let said = self.templates.0.permits(&name, grantee, object, asking);
        Ok(said == Some(Ok(true)))
    }
}

/// **Which grant an answer names, if several permit:** the one that ends last,
/// then the one passed on least, then the first by its path. One that ends in a
/// minute would end the session in a minute, so nobody can spoil another's
/// session with an extra grant.
fn rank(grant: &Counting<'_>) -> (bool, Reverse<Option<Moment>>, u8, Path) {
    let ends = grant.ends;
    // One with no end comes first.
    (
        ends.is_some(),
        Reverse(ends),
        grant.levels.depth(),
        grant.path,
    )
}

impl Pairs {
    /// The grants of one object that count, with this cache for the comparisons.
    fn counting<'a>(
        &mut self,
        schemas: &aspis_policy_load::Schemas,
        at: &At<'a>,
        asked: &Asked<'_>,
        turn: &Turn<'_>,
    ) -> Result<Result<Vec<Counting<'a>>, No>, Over> {
        let mut over = None;
        let found = counting(at.records, asked, &mut |lower, upper| {
            self.narrows(schemas, lower, upper, turn).map_err(|why| {
                over = Some(why);
                No::Limit
            })
        });
        match over {
            Some(why) => Err(why),
            None => Ok(found),
        }
    }
}
