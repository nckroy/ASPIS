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
use std::cmp::Reverse;

use aspis_object_id::ObjectId;
use aspis_policy::{
    Depends, No, People, Records,
    grants::{Asked, Counting, Moment, again, counting, is_of_another_type},
    parents::Parents,
    request::{Context, Fault, Question, Token},
    roles::Role,
};
use aspis_policy_load::{
    Schemas,
    ask::{Asking, Verdict, verdict},
    question::NoQuestion,
    tree::path_of,
};
use aspis_tree::{Hash, Path};

use crate::{
    look::{Look, Over, Piece, Turn},
    rules::{Cache, Pairs, Rules},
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
    /// The caller has seen this epoch (`min_epoch`), and the tree is older. It
    /// gets `tree_too_stale`, and the replica should look for a new root.
    Stale(NonZeroU64),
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
    /// The same, to the nanosecond.
    pub(crate) ends: Option<Moment>,
}

/// A denial, or what ends the call.
fn no(why: No) -> Result<Decided, Stop> {
    match why {
        No::Denied(_) => Ok(Decided::Denied),
        No::Limit => Err(Stop::End(End::Bad(Fault::Limit))),
        No::Damaged => Err(Stop::End(End::Damaged)),
    }
}

/// Whether a token's end is reached. **With no date, nobody knows,** so it is,
/// as with a grant that ends some day.
fn has_ended(token: Option<&Token>, date: Option<Moment>) -> bool {
    token.is_some_and(|token| date.is_none_or(|date| date.seconds >= token.exp))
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
        match &decided {
            Decided::Permitted(permit) => {
                let token = context.token.as_ref().map(|token| Moment {
                    seconds: token.exp,
                    nanos: 0,
                });
                let ends = [permit.ends, token].into_iter().flatten().min();
                self.decided.add(true, ends);
            }
            Decided::Denied => self.decided.add(false, None),
        }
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
        let object = &asked.resource.object;
        let Some(managed) = at.role.manages(&object.kind) else {
            return Ok(Decided::Denied);
        };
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
        // So far its type is only what the caller says.
        match is_of_another_type(at.records, &object.id, managed) {
            Ok(false) => {}
            Ok(true) => return Ok(Decided::Denied),
            Err(why) => return no(why),
        }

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
                    ends: None,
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
        let mut objects = vec![(object.id, &*object.kind)];
        objects.extend(question.above.iter().map(|a| (a.id, a.directory.kind)));

        let about = |n: usize| {
            objects.get(n).map(|(object, _)| Asked {
                object,
                who: &who,
                names: &names,
                now: at.date,
            })
        };

        // Everything that a condition can name is the same for two grants by
        // one template on one object: its two blanks stand in the head alone,
        // and that the principal is or is in the grantee is known. So Cedar is
        // asked once for both, and the better one is enough to keep.
        // Those of each object are a list of its own, which never has to grow.
        let mut grants: Vec<Vec<Candidate>> = Vec::new();
        for (n, about) in (0..).map_while(|n| Some((n, about(n)?))) {
            turn.begin(Piece::Grants)?;
            let found = match self.pairs.counting(&self.schemas, at, &about, turn)? {
                Ok(found) => found,
                Err(why) => return no(why),
            };
            let mut best: Vec<_> = found.iter().map(|g| Candidate::new(n, g)).collect();
            drop(found);
            best.sort_unstable_by_key(|g| (g.template, g.rank));
            best.dedup_by_key(|g| g.template);
            best.shrink_to_fit();
            grants.push(best);
        }
        let mut in_order: Vec<&Candidate> = grants.iter().flatten().collect();
        // Each has a path of its own, so this order is a whole one.
        in_order.sort_unstable_by_key(|g| g.rank);

        for grant in in_order {
            let Some(&object) = objects.get(grant.object) else {
                continue;
            };
            let (schemas, templates) = (&self.schemas, &mut self.templates);
            if !permits(schemas, templates, at.records, grant, object, &asking, turn)? {
                continue;
            }
            let of = about(grant.object).map(|about| again(at.records, &about, &grant.path()));
            // It counted a moment ago, in the same tree.
            let of = match of {
                Some(Ok(Some(of))) => of,
                _ => return Err(Stop::End(End::Damaged)),
            };
            let Ok(expires) = of.ends.map(|end| end.seconds.try_into()).transpose() else {
                continue;
            };
            let mut depends = people.depends;
            for path in of.rests_on() {
                if let Err(why) = depends.add(*path) {
                    return no(why);
                }
            }
            return Ok(Decided::Permitted(Permit {
                policies: vec![of.path],
                depends,
                expires,
                ends: of.ends,
            }));
        }
        Ok(Decided::Denied)
    }
}

/// Whether a grant that counts permits the question.
fn permits(
    schemas: &Schemas,
    templates: &mut Cache,
    records: &dyn Records,
    grant: &Candidate,
    (id, kind): (ObjectId, &str),
    asking: &Asking<'_>,
    turn: &Turn<'_>,
) -> Result<bool, Stop> {
    let (Some(grantee), Some(object)) =
        (schemas.grantee(&grant.grantee), schemas.object(kind, &id))
    else {
        return Ok(false);
    };
    let Some(name) = templates.has(records, grant.template, turn)? else {
        return Ok(false);
    };
    turn.begin(Piece::Ask)?;
    let said = templates.0.permits(&name, grantee, object, asking);
    Ok(said == Some(Ok(true)))
}

/// **Which grant an answer names, if several permit:** the one that ends last,
/// then the one passed on least, then the first by its path. One that ends in a
/// minute would end the session in a minute, so nobody can spoil another's
/// session with an extra grant.
type Rank = (bool, Reverse<Option<Moment>>, u8, Path);

/// What is kept of a grant that counts until its turn comes. **There can be
/// 1,024 on each object,** and all that is known of one takes ten times as much.
struct Candidate {
    rank: Rank,
    /// Which of the question's objects it is on.
    object: usize,
    template: Hash,
    grantee: ObjectId,
}

impl Candidate {
    fn new(object: usize, grant: &Counting<'_>) -> Self {
        let ends = grant.ends;
        Self {
            // One with no end comes first.
            rank: (
                ends.is_some(),
                Reverse(ends),
                grant.levels.depth(),
                grant.path,
            ),
            object,
            template: grant.template.hash,
            grantee: ObjectId::from_octets(grant.grant.grantee),
        }
    }

    const fn path(&self) -> Path {
        self.rank.3
    }
}

impl Pairs {
    /// The grants of one object that count, with this cache for the comparisons.
    fn counting<'a>(
        &mut self,
        schemas: &Schemas,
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
