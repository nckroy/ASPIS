// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Static policies: those that hold for the whole realm.

use std::collections::BTreeSet;

use aspis_interfaces::aspis::policy::v1::types::{NewPolicy, OldPolicy};
use aspis_policy::{Records, shipped::Kept};
use aspis_policy_load::{Kind, Schemas, forms::is_open};
use aspis_tree::{
    key::Key,
    record::{Entry, StaticPolicy},
};
use idl_rt::view::Unknown;

use crate::{
    lockout::check_whole,
    look::{Look, Plan, hash_of, put},
    outside::Change,
    refusal::{Checked, Refusal, invalid, misuse, refused, stopped, stored},
};

/// The realm's schema, which a change of a policy leaves as it is.
pub fn schemas_now(tree: &dyn Records) -> Checked<Schemas> {
    // Whatever is wrong with it isn't the call's.
    Schemas::whole(tree).map_err(|why| {
        let stop = stopped(&why, |_| false);
        match stop.why {
            Refusal::NotLoaded { .. } => stored(why),
            _ => stop,
        }
    })
}

/// Writes a policy. Its checks, in their order: its name; whether the name is
/// one that ships (refusal 4); what is there now; whether it loads (9) and is
/// valid (1); whether it permits something to everybody (3); what a decision
/// point can't judge (10, 11); whether all of them load together (9), and
/// whether an administrator is left who can change them (6).
///
/// Beside the plan it gives [`Schemas::forgets_the_revoked`], for the log.
pub fn put_policy(look: &Look<'_>, new: &NewPolicy<'_>) -> Checked<(Plan<()>, BTreeSet<String>)> {
    if new.name.is_empty() {
        return Err(Refusal::BadChange.into());
    }
    let shipped = look.shipped.iter().find(|s| s.name == &*new.name);
    if shipped.is_some_and(|shipped| shipped.same(&new.text).is_none()) {
        return Err(Refusal::Protected.into());
    }
    let key = Key::policy(&new.name);
    let was = new.was.as_ref().map(hash_of).transpose()?;
    look.standing(&key, was, 0)?;

    let schemas = schemas_now(look.tree)?;
    let text = &*new.text;
    let valid = schemas.validate(Kind::Policy, text);
    valid.map_err(|why| invalid(None, &why))?;
    if shipped.is_none() && is_open(text).map_err(|why| refused(None, &why))? {
        return Err(Refusal::OpenPermit.into());
    }
    let used = schemas.forgets_the_revoked(Kind::Policy, text);
    let forgotten = used.map_err(|why| misuse(None, &why))?;

    let record = Entry::Policy(StaticPolicy {
        name: new.name.clone(),
        text: new.text.clone(),
        unknown_: Unknown::default(),
    });
    let changes = vec![put(&key, &record, was)?];
    check_whole(look, &look.after(&changes)?, &schemas, Some(&key))?;
    Ok((Plan::new(changes, ()), forgotten))
}

/// Takes a policy away. Its checks: its name (4); what is there now; whether
/// the others load (9), and whether an administrator is left (6).
pub fn remove_policy(look: &Look<'_>, old: &OldPolicy<'_>) -> Checked<Plan<()>> {
    if old.name.is_empty() {
        return Err(Refusal::BadChange.into());
    }
    let shipped = look.shipped.iter().find(|s| s.name == &*old.name);
    match shipped.map(|shipped| shipped.kept) {
        Some(Kept::Protected) => return Err(Refusal::Protected.into()),
        Some(Kept::Needed) if !old.needed => return Err(Refusal::Needed.into()),
        _ => {}
    }
    let key = Key::policy(&old.name);
    let was = hash_of(&old.was)?;
    look.standing(&key, Some(was), 0)?;
    let path = key.path();
    let changes = vec![Change::Delete { path, was }];
    let after = look.after(&changes)?;
    check_whole(look, &after, &schemas_now(look.tree)?, None)?;
    Ok(Plan::new(changes, ()))
}

/// The same refusal again, for a stored text that a change of the schema makes
/// unsound. For one that stays sound it gives
/// [`Schemas::forgets_the_revoked`].
pub fn sound(
    schemas: &Schemas,
    kind: Kind,
    at: &aspis_tree::Path,
    text: &str,
) -> Checked<BTreeSet<String>> {
    let valid = schemas.validate(kind, text);
    valid.map_err(|why| invalid(Some(at), &why))?;
    let used = schemas.forgets_the_revoked(kind, text);
    used.map_err(|why| misuse(Some(at), &why))
}
