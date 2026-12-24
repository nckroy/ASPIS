// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Grants on objects: new ones, ones that are passed on, and their end.
//!
//! **What somebody passed on stays when that person is revoked** (the project
//! owner's answer Q15). A grant ends when it, or one above it, is revoked, or
//! when its own time is up.

use std::num::NonZeroU8;

use aspis_interfaces::aspis::{
    policy::v1::types::{NewGrant, PassedGrant, u1::Date as Given, u2::Path as GivenPath},
    tree::record::v1::types::u1::Date,
};
use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    No, People, Records,
    grants::{Counts, Moment, count},
    limits,
    principals::may_be_named,
    records::{At, read},
};
use aspis_tree::{
    Path, Prefix, hash,
    key::{Key, Levels},
    record::{Entry, Grant, ObjectHead, PrincipalKind, are_about, check},
};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::{Seq, Unknown};

use crate::{
    look::{Look, Plan, grant_key, hash_of, path_of, put},
    outside::Change,
    policies::schemas_now,
    refusal::{Checked, EndFault, Excess, GrantsLimit, Part, Refusal, State, Stop, damaged},
};

/// The most times that a grant which wasn't passed on may be.
const PASSES: u8 = 2;
/// The method that asks. A principal that may not ask holds nothing here.
const PASS_ON: &str = "aspis.policy/1/pass_on";
/// Octets of a path up to an object's generation.
const GENERATION: u16 = 26;

fn unusable(part: Part, state: State) -> Stop {
    Refusal::Unusable { part, state }.into()
}

/// Grants something on an object. Its checks: the values of the call; the
/// object; the grantee (7, 5) and the template (7); how many grants the object
/// has (12); and when it ends (13).
pub fn grant(look: &Look<'_>, new: &NewGrant<'_>) -> Checked<Plan<Path>> {
    let expires = date(new.expires.as_ref())?;
    // The type that an object's first grant gives is the object's for good: the
    // authorization service takes no other later. Nothing here can tell which
    // one is right, but whether it is a type's ID.
    let is_a_type = ObjectId::from_octets(new.object_type).class() == Class::TYPE;
    if new.may_pass_on > PASSES || !is_a_type {
        return Err(Refusal::BadChange.into());
    }
    let object = ObjectId::from_octets(new.object);
    let grantee = ObjectId::from_octets(new.grantee);
    let (was, mut head) = match look.head(&object)? {
        Some((_, head)) if head.object_type != new.object_type => {
            return Err(unusable(Part::OBJECT, State::OTHER));
        }
        Some((hash, head)) => (Some(hash), head),
        None => {
            let head = ObjectHead {
                object: new.object,
                object_type: new.object_type,
                generation: 1,
                highest_grant: 0,
                unknown_: Unknown::default(),
            };
            (None, head)
        }
    };
    may_get_one(look, &grantee)?;
    let (template, _) = look.template(&hash_of(&new.template)?)?;

    // One more than a level can be, and it is used up.
    let first = head.highest_grant.saturating_add(1);
    let levels = Levels::new(first, 0, 0).ok_or(Refusal::UsedUp)?;
    let generation = NonZeroU8::new(head.generation).ok_or(Damaged)?;
    let key = grant_key(&object, generation, levels);
    if matches!(look.tree.get(&key.path())?, Held::Revoked { .. }) {
        // Its whole generation was, and `start_over` begins another.
        return Err(unusable(Part::OBJECT, State::REVOKED));
    }
    head.highest_grant = first;
    let head_key = Key::Head(aspis_tree::key::ObjectKey::of(&object));
    let of = Grant {
        object: new.object,
        grantee: new.grantee,
        template: idl_rt::view::Array(Seq::Owned(template.octets().to_vec())),
        issuer: crate::look::nobody().octets(),
        epoch: look.next,
        may_pass_on: new.may_pass_on,
        highest_child: 0,
        expires: expires.clone(),
        unknown_: Unknown::default(),
    };
    let changes = vec![
        put(&head_key, &Entry::Object(head), was)?,
        put(&key, &Entry::Grant(of), None)?,
    ];
    has_room(look, &changes, &object, generation)?;
    ends_in_time(look, expires.as_ref(), None)?;
    Ok(Plan::new(changes, key.path()))
}

/// Passes on a grant that the caller holds. **Who asks comes first:** a caller
/// that is no principal holds none. Then: the path; the one above (7); whether
/// it is the caller's, and may be passed on so often (8); the grantee (7, 5)
/// and the template (7), and whether that one gives no more (8); how many
/// grants there are (12); and when it ends (13).
pub fn pass_on(
    look: &Look<'_>,
    caller: Option<&ObjectId>,
    new: &PassedGrant<'_>,
) -> Checked<Plan<Path>> {
    let caller = caller.ok_or(Refusal::NoPrincipal)?;
    let expires = date(new.expires.as_ref())?;
    let path = path_of(&new.above)?;
    let Some(Key::Grant {
        generation, levels, ..
    }) = Key::parse(&path)
    else {
        return Err(Refusal::BadChange.into());
    };
    let above = |state| unusable(Part::ABOVE, state);
    let octets = match look.tree.get(&path)? {
        Held::Record(octets) => octets,
        Held::Revoked { .. } => return Err(above(State::REVOKED)),
        Held::Absent => return Err(above(State::MISSING)),
    };
    let Ok(Entry::Grant(mut upper)) = check(&path, octets) else {
        return Err(above(State::OTHER));
    };
    let was = hash::record(octets);
    let object = ObjectId::from_octets(upper.object);
    let is_the_heads = match look.head(&object)? {
        Some((_, head)) => head.generation == generation.get() && are_about(&object, &head, &upper),
        None => false,
    };
    let end = upper.expires.as_ref().map(Moment::from);
    let has_ended = end.zip(look.latest).is_some_and(|(end, now)| now >= end);
    if !is_the_heads || has_ended {
        return Err(above(State::NOT_ACTIVE));
    }

    let holds = {
        let mut people = People::new(look.tree);
        match people.subject(caller, PASS_ON) {
            Ok(who) => who.is_or_is_in(&ObjectId::from_octets(upper.grantee)),
            Err(no) => damaged(no).map_or(Ok(false), Err)?,
        }
    };
    if !holds {
        return Err(Refusal::Exceeds(Excess::NOT_YOURS).into());
    }
    if new.may_pass_on >= upper.may_pass_on {
        return Err(Refusal::Exceeds(Excess::COUNT).into());
    }
    may_get_one(look, &ObjectId::from_octets(new.grantee))?;
    let wanted = hash_of(&new.template)?;
    let (_, lower) = look.template(&wanted)?;
    let upper_hash = hash_of(&upper.template)?;
    if wanted != upper_hash {
        // Its record has to say so, and its text has to be so.
        let named = lower.narrows.as_ref().map(hash_of).transpose()?;
        let (_, wider) = look.template(&upper_hash)?;
        let narrows = || {
            // This call brings neither a fragment nor a text, so whatever is
            // wrong with one is no answer to it.
            let schemas = schemas_now(look.tree).map_err(|why| match why.why {
                Refusal::NotLoaded { why, .. } => Stop::fault(format!("no schema: {why}")),
                _ => why,
            })?;
            let narrows = schemas.narrows(&lower.text, &wider.text);
            narrows.map_err(|_| unusable(Part::TEMPLATE, State::OTHER))
        };
        if named != Some(upper_hash) || !narrows()? {
            return Err(Refusal::Exceeds(Excess::TEMPLATE).into());
        }
    }

    let child = upper.highest_child.checked_add(1).ok_or(Refusal::UsedUp)?;
    let levels = match levels.depth() {
        1 => Levels::new(levels.first(), child, 0),
        2 => Levels::new(levels.first(), levels.second(), child),
        // One of the third level may never be passed on, so its count says
        // no before this.
        _ => None,
    };
    let levels = levels.ok_or(Refusal::Exceeds(Excess::COUNT))?;
    upper.highest_child = child;
    let of = Grant {
        object: object.octets(),
        grantee: new.grantee,
        template: new.template.clone(),
        issuer: caller.octets(),
        epoch: look.next,
        may_pass_on: new.may_pass_on,
        highest_child: 0,
        expires: expires.clone(),
        unknown_: Unknown::default(),
    };
    let key = grant_key(&object, generation, levels);
    let upper_key = Key::parse(&path).ok_or(Refusal::BadChange)?;
    let changes = vec![
        put(&upper_key, &Entry::Grant(upper), Some(was))?,
        put(&key, &Entry::Grant(of), None)?,
    ];
    has_room(look, &changes, &object, generation)?;
    ends_in_time(look, expires.as_ref(), Some(end))?;
    Ok(Plan {
        changes,
        actor: *caller,
        answer: key.path(),
    })
}

/// Ends grants, each with all that was passed on from it. The answer has no
/// changes if every one had ended so before.
///
/// **A path where no grant ever was is refused.** Its marker would stay in the
/// tree for good, and would count.
pub fn revoke(look: &Look<'_>, grants: &Seq<'_, GivenPath<'_>>) -> Checked<Plan<()>> {
    let mut branches: Vec<Prefix> = Vec::new();
    let mut paths = grants
        .iter()
        .map(|path| path_of(&path))
        .collect::<Checked<Vec<_>>>()?;
    paths.sort_unstable();
    let twice = paths.iter().zip(paths.iter().skip(1)).any(|(a, b)| a == b);
    if paths.is_empty() || twice {
        return Err(Refusal::BadChange.into());
    }
    for path in paths {
        let Some(Key::Grant { levels, .. }) = Key::parse(&path) else {
            return Err(Refusal::BadChange.into());
        };
        match look.tree.get(&path)? {
            Held::Revoked { .. } => continue,
            Held::Absent => return Err(Refusal::BadChange.into()),
            Held::Record(_) => {}
        }
        let bits = 8 * (GENERATION + 1 + 2 * u16::from(levels.depth()));
        let branch = Prefix::new(&path, bits).ok_or(Damaged)?;
        // In the order of their paths, one above comes before those beneath.
        if !branches.iter().any(|above| above.covers(&path)) {
            branches.push(branch);
        }
    }
    let changes = branches.into_iter().map(|prefix| Change::Revoke { prefix });
    Ok(Plan::new(changes.collect(), ()))
}

/// Ends every grant on an object, and begins a new generation.
pub fn start_over(look: &Look<'_>, object: &ObjectId) -> Checked<Plan<()>> {
    let Some((was, mut head)) = look.head(object)? else {
        return Err(unusable(Part::OBJECT, State::MISSING));
    };
    let old = NonZeroU8::new(head.generation).ok_or(Damaged)?;
    let new = old.checked_add(1).ok_or(Refusal::UsedUp)?;
    let first = Levels::new(1, 0, 0).ok_or(Damaged)?;
    let first = grant_key(object, old, first).path();
    let prefix = Prefix::new(&first, 8 * GENERATION).ok_or(Damaged)?;
    (head.generation, head.highest_grant) = (new.get(), 0);
    let key = Key::Head(aspis_tree::key::ObjectKey::of(object));
    let changes = vec![
        put(&key, &Entry::Object(head), Some(was))?,
        Change::Revoke { prefix },
    ];
    Ok(Plan::new(changes, ()))
}

/// Whether somebody can get a grant: a group, or a principal that is active
/// and isn't external.
fn may_get_one(look: &Look<'_>, grantee: &ObjectId) -> Checked<()> {
    let grantee = Key::Principal(*grantee);
    let state = match read(look.tree, &grantee)? {
        At::Entry(Entry::Group(_)) => return Ok(()),
        // `external-principals` ships, is protected, and forbids them
        // everything (ADR 0092, rule 11).
        At::Entry(Entry::Principal(p)) if p.kind == PrincipalKind::EXTERNAL => {
            return Err(Refusal::ExternalGrantee.into());
        }
        At::Entry(Entry::Principal(p)) if may_be_named(p.state, p.kind) => return Ok(()),
        At::Entry(Entry::Principal(_)) => State::NOT_ACTIVE,
        At::Entry(_) | At::Unreadable => State::OTHER,
        At::Revoked => State::REVOKED,
        At::Missing => State::MISSING,
    };
    Err(unusable(Part::GRANTEE, state))
}

/// Whether the object has room for what these changes add. **The marker of a
/// revoked grant counts like a grant.**
fn has_room(
    look: &Look<'_>,
    changes: &[Change],
    object: &ObjectId,
    generation: NonZeroU8,
) -> Checked<()> {
    // The one above comes first, and a head before its grants.
    let after = look.after(changes)?;
    let too_many = |limit| Err(Refusal::TooManyGrants(limit).into());
    let Counts {
        passed_on,
        beneath_one,
        ..
    } = match count(&after as &dyn Records, object, generation) {
        Ok(counts) => counts,
        // Past all that an object may have, nobody counts further.
        Err(No::Limit) => return too_many(GrantsLimit::OBJECT),
        Err(no) => return Err(damaged(no).unwrap_or(Damaged.into())),
    };
    if passed_on > limits::PASSED_ON {
        return too_many(GrantsLimit::PASSED_ON);
    }
    if beneath_one > limits::BENEATH_ONE {
        return too_many(GrantsLimit::BENEATH_ONE);
    }
    Ok(())
}

/// Whether a grant's end is still to come, and no later than that of the one
/// `above`. **Without a date nobody can tell,** and that is a no.
fn ends_in_time(
    look: &Look<'_>,
    expires: Option<&Date>,
    above: Option<Option<Moment>>,
) -> Checked<()> {
    let end = expires.map(Moment::from);
    let bad = |how, latest| Err(Refusal::BadEnd { how, latest }.into());
    if let Some(end) = end {
        match look.latest {
            None => return bad(EndFault::NO_DATE, None),
            Some(now) if now >= end => return bad(EndFault::PAST, None),
            Some(_) => {}
        }
    }
    if let Some(latest) = above.flatten()
        && end.is_none_or(|end| end > latest)
    {
        return bad(EndFault::AFTER_ABOVE, Some(latest));
    }
    Ok(())
}

/// A date of the call, as a record has it.
fn date(given: Option<&Given>) -> Checked<Option<Date>> {
    let Some(given) = given else { return Ok(None) };
    if given.nanos >= 1_000_000_000 {
        return Err(Refusal::BadChange.into());
    }
    let (seconds, nanos) = (given.seconds, given.nanos);
    Ok(Some(Date { seconds, nanos }))
}
