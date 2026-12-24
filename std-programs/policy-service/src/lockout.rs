// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! That no change locks every administrator out (ADR 0092, rule 11).
//!
//! **In two parts, in this order.**
//!
//! 1. By form: each static policy that could reach an administrator's call to
//!    this service has to let administrators by, before its first condition.
//!    One try can't show that. A rule may deny just the tokens that the try
//!    doesn't look like.
//! 2. By trying: with the whole new set, somebody who is an administrator now
//!    is permitted everything that such a call needs, from this node and from
//!    another, and whether or not the token has the claims that not every
//!    provider sends.
//!
//! It is asked of every change that can alter a static policy or a fragment,
//! and of taking a policy away as well: that may have been the one that let
//! administrators in.

use std::ops::ControlFlow;

use aspis_authzen::Channel;
use aspis_object_id::ObjectId;
use aspis_policy::{
    No, People, Records, administrators,
    parents::Table,
    records::Place,
    request::{Context, Named, Question, Resource, Token},
};
use aspis_policy_load::{Schemas, question::NoQuestion, tree::Statics};
use aspis_tree::{
    Path, Prefix,
    key::Key,
    record::{Entry, PrincipalKind, check},
};
use aspis_tree_replica::Damaged;
use cedar_policy::{Authorizer, Decision};

use crate::{
    look::{Look, all_of, nobody},
    refusal::{Checked, Lockout, Refusal, Stop, damaged, refused, stopped, stored},
};

/// The tree of principals and groups (ADR 0084, rule 4).
const PRINCIPALS: u8 = 2;

/// Administrators that are tried, at most. One is enough.
pub const TRIED: usize = 64;

/// What finds an object. A bind asks for it with the rest (ADR 0072, rule 3).
const DISCOVER: &str = "aspis.catalog/1/discover";
/// The group with every method that changes the rules.
const ADMINISTER: &str = "aspis.policy/1/@administer";
/// This service's type of object.
const SERVICE: &str = "aspis.policy";
/// When the token of the try expires, in seconds since 1970: in 2100. No
/// policy that ships looks at it, and all others let administrators by first.
const EXPIRES: i64 = 4_102_444_800;

/// Refuses a tree whose policies don't load whole, or could lock the
/// administrators out. `schemas` are its fragments. `ours` is the key of the
/// policy that the call brings.
pub fn check_whole(
    look: &Look<'_>,
    after: &dyn Records,
    schemas: &Schemas,
    ours: Option<&Key>,
) -> Checked<()> {
    let ours = ours.map(Key::path);
    let statics = Statics::whole(after).map_err(|why| stopped(&why, |at| ours == Some(*at)))?;
    let nobody_left = || {
        Stop::from(Refusal::LocksOut {
            how: Lockout::NOBODY,
            add: None,
        })
    };
    let group = match administrators::group(after) {
        Ok(group) => group,
        Err(no) => return Err(damaged(no).unwrap_or_else(nobody_left)),
    };
    by_form(look, after, schemas, &group, ours.as_ref())?;
    match by_trying(after, schemas, &statics)? {
        true => Ok(()),
        false => Err(nobody_left()),
    }
}

/// The first part. **A policy under a name that ships isn't asked:** its text
/// can only be one that ASPIS shipped, of this release or an earlier one, and
/// the ceiling itself would be refused.
fn by_form(
    look: &Look<'_>,
    after: &dyn Records,
    schemas: &Schemas,
    group: &ObjectId,
    ours: Option<&aspis_tree::Path>,
) -> Checked<()> {
    let group = group.to_string();
    all_of(after, &Key::Policy([0; 31]), |path, octets| {
        let Ok(Entry::Policy(policy)) = check(&path, octets) else {
            return Err(stored("a static policy that can't be read").about(Some(&path)));
        };
        if look.shipped.iter().any(|s| s.name == &*policy.name) {
            return Ok(());
        }
        let theirs = Some(&path).filter(|at| ours != Some(*at));
        let could = schemas.could_stop_administrators(&policy.text, &group);
        if could.map_err(|why| refused(theirs, &why))? {
            let (how, add) = (Lockout::FORM, schemas.way_through(&group));
            return Err(Stop::from(Refusal::LocksOut { how, add }).about(theirs));
        }
        Ok(())
    })
}

/// The second part: whether anybody gets in, by static policies alone. A grant
/// is never looked at for an administrator's call.
fn by_trying(after: &dyn Records, schemas: &Schemas, statics: &Statics) -> Checked<bool> {
    let people = match administrators::active(after, TRIED) {
        Ok(people) => people,
        Err(no) => return damaged(no).map_or(Ok(false), Err),
    };
    let mut wanted = vec![DISCOVER];
    let is_in =
        |of: &aspis_policy_load::schema::Action| of.scopes.iter().any(|s| **s == *ADMINISTER);
    let methods = schemas
        .actions()
        .filter(|(name, of)| *name != ADMINISTER && is_in(of));
    wanted.extend(methods.map(|(name, _)| name));
    // A schema without them lets nobody change anything.
    if wanted.len() < 2 {
        return Ok(false);
    }
    let contexts = contexts(a_node(after)?);
    'people: for person in people {
        for context in &contexts {
            for action in &wanted {
                if !is_permitted(after, schemas, statics, &person, action, context)? {
                    continue 'people;
                }
            }
        }
        return Ok(true);
    }
    Ok(false)
}

/// What an administrator's session can be: from here and from another node, and
/// with a token that has every claim or only those that each one has (ADR 0085,
/// rule 7). **All of them have to do.** A provider that sends a claim sends it
/// with every token.
fn contexts(node: Option<ObjectId>) -> Vec<Context> {
    let channels = [Some(Channel::Local), node.map(Channel::Remote)];
    let with = |channel: &Channel, claims: bool| Context {
        token: Some(Token {
            iss: String::new(),
            // Exactly what the call needs, by the names that cover it.
            scopes: vec![DISCOVER.into(), ADMINISTER.into()],
            exp: EXPIRES,
            acr: claims.then(String::new),
            auth_time: claims.then_some(0),
        }),
        channel: channel.clone(),
        min_epoch: None,
    };
    let channels = channels.iter().flatten();
    channels
        .flat_map(|c| [with(c, false), with(c, true)])
        .collect()
}

/// A node of the realm that a call can come from: the first active one. A realm
/// without any has nobody who calls from elsewhere.
fn a_node(after: &dyn Records) -> Checked<Option<ObjectId>> {
    let mut found = None;
    let all = Path::new(PRINCIPALS, [0; 32]).and_then(|path| Prefix::new(&path, 8));
    after.walk(all.ok_or(Damaged)?, None, &mut |place| {
        if let Place::Record { path, octets } = place
            && let Ok(Entry::Principal(p)) = check(&path, octets)
            && p.kind == PrincipalKind::NODE
        {
            let id = ObjectId::from_octets(p.principal);
            // One that a decision point takes, with its groups. Another one's
            // damage is no reason to refuse a change.
            found = People::new(after).node(&id).is_ok().then_some(id);
        }
        if found.is_some() {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

/// Whether the static policies permit one method of this service. As in the
/// decision point, **an error in one of them is a no,** in a `permit` too.
fn is_permitted(
    after: &dyn Records,
    schemas: &Schemas,
    statics: &Statics,
    person: &ObjectId,
    action: &str,
    context: &Context,
) -> Checked<bool> {
    let asked = Question {
        action: action.into(),
        resource: Resource {
            object: Named {
                kind: SERVICE.into(),
                id: nobody(),
            },
            parents: Vec::new(),
            attributes: Vec::new(),
        },
    };
    // It has no parents, so nothing about directories is needed.
    let parents = Table::new();
    let mut people = People::new(after);
    let question = match schemas.question(&mut people, person, context, &asked, &parents) {
        Ok(question) => question,
        Err(NoQuestion::No(No::Damaged)) => return Err(Damaged.into()),
        Err(_) => return Ok(false),
    };
    let answer =
        Authorizer::new().is_authorized(&question.request, statics.set(), &question.entities);
    let errors = answer.diagnostics().errors().next().is_some();
    Ok(answer.decision() == Decision::Allow && !errors)
}
