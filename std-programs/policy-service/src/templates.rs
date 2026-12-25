// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Templates: what a grant by one permits. A template never changes. Its hash
//! names it.

use std::{collections::BTreeSet, ops::ControlFlow};

use aspis_interfaces::aspis::policy::v1::{consts, types::NewTemplate};
use aspis_policy::records::Place;
use aspis_policy_load::{Kind, templates::unlike};
use aspis_tree::{
    Hash, Path, Prefix, hash,
    key::Key,
    record::{Entry, Template, check, encode},
};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::{Str, Unknown};

use crate::{
    look::{Look, Plan, all_of, hash_of, put},
    outside::Change,
    policies::schemas_now,
    refusal::{
        Checked, Excess, Load, NoTemplates, Part, Refusal, State, cut, invalid, misuse,
        no_template, not_loaded,
    },
};

/// Octets of an action string.
const ACTION: u32 = consts::MAX_ACTION;

/// Writes a template, unless it is there. Its checks: its name; whether it
/// loads (9) and is valid (1); whether it has a grant's form, and the actions
/// that it says (2); what a decision point can't judge (10, 11); whether it
/// narrows the one that it says (7, 8); and whether there is room for one more
/// (9).
///
/// Beside the plan it gives what [`put_policy`](crate::policies::put_policy)
/// does.
pub fn put_template(
    look: &Look<'_>,
    new: &NewTemplate<'_>,
) -> Checked<(Plan<Hash>, BTreeSet<String>)> {
    if new.name.is_empty() {
        return Err(Refusal::BadChange.into());
    }
    let schemas = schemas_now(look.tree)?;
    let text = &*new.text;
    let valid = schemas.validate(Kind::Template, text);
    valid.map_err(|why| invalid(None, &why))?;
    let actions: Vec<Str<'_>> = new.actions.iter().collect();
    let actions: Vec<&str> = actions.iter().map(|a| &**a).collect();
    // It holds the text to a grant's form first.
    let differs = unlike(text, &actions).map_err(|why| no_template(None, &why))?;
    if let Some(name) = differs {
        let (misfit, name) = (NoTemplates::ACTIONS, Some(cut(name, ACTION)));
        return Err(Refusal::NotATemplate { misfit, name }.into());
    }
    let used = schemas.forgets_the_revoked(Kind::Template, text);
    let forgotten = used.map_err(|why| misuse(None, &why))?;
    if let Some(upper) = &new.narrows {
        let (_, upper) = look.template(&hash_of(upper)?)?;
        // The new one has a grant's form, so the fault is the other's.
        let (part, state) = (Part::TEMPLATE, State::OTHER);
        let narrows = schemas.narrows(text, &upper.text);
        if !narrows.map_err(|_| Refusal::Unusable { part, state })? {
            return Err(Refusal::Exceeds(Excess::TEMPLATE).into());
        }
    }

    let record = Entry::Template(Template {
        name: new.name.clone(),
        actions: new.actions.clone(),
        text: new.text.clone(),
        narrows: new.narrows.clone(),
        unknown_: Unknown::default(),
    });
    let octets = encode(&record).map_err(|_| Refusal::BadChange)?;
    let named = hash::record(&octets);
    let key = Key::template(&named);
    let changes = match look.tree.get(&key.path())? {
        Held::Record(there) if there == octets => Vec::new(),
        // Two records whose hashes share 31 octets: nobody can make them.
        Held::Record(_) => return Err(Damaged.into()),
        Held::Revoked { .. } => return Err(Refusal::Covered.into()),
        Held::Absent => {
            has_room(look)?;
            vec![put(&key, &record, None)?]
        }
    };
    Ok((Plan::new(changes, named), forgotten))
}

/// Whether the realm may have one more template. **Whoever writes a fragment has
/// all of them checked again,** and meanwhile nobody can revoke anything.
fn has_room(look: &Look<'_>) -> Checked<()> {
    let mut there = 0;
    all_of(look.tree, &Key::Template([0; 31]), |_, _| {
        there += 1;
        match there < consts::MAX_TEMPLATES {
            true => Ok(()),
            false => {
                let most = consts::MAX_TEMPLATES;
                let why = format!("the realm has {most} templates, and may have no more");
                Err(not_loaded(Load::TEMPLATES, why))
            }
        }
    })
}

/// Takes a template away that no grant uses.
pub fn remove_template(look: &Look<'_>, old: &Hash) -> Checked<Plan<()>> {
    look.template(old)?;
    if let Some(grant) = user_of(look, old)? {
        return Err(Refusal::InUse { grant }.into());
    }
    let (path, was) = (Key::template(old).path(), *old);
    Ok(Plan::new(vec![Change::Delete { path, was }], ()))
}

/// The first grant by a template, whether it has ended or not. It goes through
/// all of tree 1, which the tree's own limits bound, and keeps nothing.
fn user_of(look: &Look<'_>, template: &Hash) -> Checked<Option<Path>> {
    let mut found = None;
    look.tree.walk(all_grants()?, None, &mut |place| {
        if let Place::Record { path, octets } = place
            && let Ok(Entry::Grant(grant)) = check(&path, octets)
            && grant.template.iter().eq(template.octets())
        {
            found = Some(path);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

/// Tree 1: every object's head, and every grant.
pub fn all_grants() -> Checked<Prefix> {
    let first = Path::new(1, [0; 32]).ok_or(Damaged)?;
    Ok(Prefix::new(&first, 8).ok_or(Damaged)?)
}
