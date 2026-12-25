// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who the realm's administrators are, and whether somebody is left who may
//! change its rules.
//!
//! The policy service asks before it changes a policy, and the login service
//! before it removes, suspends or moves a person (C38). Neither needs the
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
    shipped::{ADMINISTRATORS_CHANGE, Same},
};

/// The number of the tree of principals and groups (ADR 0084, rule 1).
const PRINCIPALS: u8 = 2;

/// The group whose members are the administrators.
///
/// The policy `administrators-change` names it, the one that lets anybody
/// change policies. If it isn't there, was revoked, can't be read, or isn't
/// the text that ships, nobody can say who the administrators are, and that
/// denies.
pub fn group(records: &dyn Records) -> Result<ObjectId, No> {
    let shipped = &ADMINISTRATORS_CHANGE;
    if let At::Entry(Entry::Policy(policy)) = read(records, &Key::policy(shipped.name))?
        && let Some(Same::For(group)) = shipped.same(&policy.text)
    {
        return Ok(group);
    }
    Err(Denial::Administrators.into())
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
/// write it back.
pub fn keeps_an_administrator(tree: &dyn Records, changes: &[Change<'_>]) -> Result<bool, No> {
    // No answer here looks at when something was revoked.
    let after = After::new(tree, u64::MAX, changes).map_err(|e| match e {
        aspis_tree::Error::Damaged | aspis_tree::Error::Store(_) => No::Damaged,
        _ => Denial::Changes.into(),
    })?;
    Ok(!active(&after, 1)?.is_empty())
}
