// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who the realm's administrators are, and whether somebody is left who may
//! change its rules.
//!
//! The policy service asks before it changes a policy, and the registry
//! before it removes, suspends or moves a person (C36). Neither needs the
//! policy engine for it.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use aspis_object_id::ObjectId;
use aspis_tree::{
    Path, Prefix,
    key::Key,
    record::{Entry, PrincipalKind, PrincipalState, check},
};

use crate::{
    Denial, No,
    principals::{Depends, People},
    records::{After, At, Change, Place, Records, read},
    shipped::{ADMINISTRATORS_ASK, ADMINISTRATORS_CHANGE, Same, Shipped},
};

/// The number of the tree of principals and groups (ADR 0084, rule 1).
const PRINCIPALS: u8 = 2;

/// What one of the two policies says of the administrators.
enum Says {
    Absent,
    /// It was revoked, can't be read, or isn't the text that ships.
    Unclear,
    Group(ObjectId),
}

fn says(records: &dyn Records, shipped: &Shipped) -> Result<Says, No> {
    Ok(match read(records, &Key::policy(shipped.name))? {
        At::Missing => Says::Absent,
        At::Entry(Entry::Policy(policy)) => match shipped.same(&policy.text) {
            Some(Same::For(group)) => Says::Group(group),
            _ => Says::Unclear,
        },
        _ => Says::Unclear,
    })
}

/// The group whose members are the administrators.
///
/// The policy `administrators-change` names it. **Until C33 puts that policy
/// into the first tree, `administrators-ask` does.** If the two name
/// different groups, or if the one that counts isn't the text that ships,
/// nobody can say who the administrators are, and that denies.
pub fn group(records: &dyn Records) -> Result<ObjectId, No> {
    let change = says(records, &ADMINISTRATORS_CHANGE)?;
    let ask = says(records, &ADMINISTRATORS_ASK)?;
    match (change, ask) {
        (Says::Group(one), Says::Group(other)) if one != other => {
            Err(Denial::Administrators.into())
        }
        (Says::Group(group), _) | (Says::Absent, Says::Group(group)) => Ok(group),
        _ => Err(Denial::Administrators.into()),
    }
}

/// The administrators who can act, at most `most` of them, in the order of
/// their IDs: persons who are active, and in the group, at any of the levels
/// that count. **A service, an external principal or somebody suspended
/// doesn't count:** only a person can log in and repair something. Neither
/// does a person who is denied everything, for a group that is gone.
pub fn active(records: &dyn Records, most: usize) -> Result<Vec<ObjectId>, No> {
    let group = group(records)?;
    let all = Path::new(PRINCIPALS, [0; 32])
        .and_then(|path| Prefix::new(&path, 8))
        .ok_or(No::Damaged)?;
    let mut people = People::new(records);
    let mut found = Vec::new();
    let mut damaged = false;
    records.walk(all, None, &mut |place| {
        if found.len() >= most {
            return ControlFlow::Break(());
        }
        let Place::Record { path, octets } = place else {
            return ControlFlow::Continue(());
        };
        let Ok(Entry::Principal(record)) = check(&path, octets) else {
            return ControlFlow::Continue(());
        };
        if record.kind != PrincipalKind::PERSON || record.state != PrincipalState::ACTIVE {
            return ControlFlow::Continue(());
        }
        // Each person's paths are counted for themselves, and each group is
        // read once for all.
        people.depends = Depends::new();
        match people.of_record(&record) {
            Ok(person) if person.all.contains(&group) => found.push(person.id),
            Err(No::Damaged) => {
                damaged = true;
                return ControlFlow::Break(());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    })?;
    if damaged {
        return Err(No::Damaged);
    }
    Ok(found)
}

/// **Whether the realm still has an administrator after these changes.**
/// Whoever is about to write a set asks this first, and sends the epoch it
/// was asked of with the set, so that no other set comes in between.
///
/// Only `Ok(true)` is a yes. A set that the tree wouldn't take is a no, and
/// so is one after which nobody can say who the administrators are.
///
/// **So is one that takes `administrators-change` away,** revoked or deleted.
/// No other policy that ships lets anybody change policies, so nobody could
/// write it back. [`group`] falls back to `administrators-ask` for a tree that
/// never had the first, and not for one that loses it.
pub fn keeps_an_administrator(tree: &dyn Records, changes: &[Change<'_>]) -> Result<bool, No> {
    // No answer here looks at when something was revoked.
    let after = After::new(tree, u64::MAX, changes).map_err(|e| match e {
        aspis_tree::Error::Damaged | aspis_tree::Error::Store(_) => No::Damaged,
        _ => Denial::Changes.into(),
    })?;
    let change = |of: &dyn Records| says(of, &ADMINISTRATORS_CHANGE);
    if !matches!(change(tree)?, Says::Absent) && matches!(change(&after)?, Says::Absent) {
        return Err(Denial::Administrators.into());
    }
    Ok(!active(&after, 1)?.is_empty())
}
