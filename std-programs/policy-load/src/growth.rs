// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a new fragment of an interface changes against the one before it
//! (ADR 0085, rule 5).
//!
//! **A minor may add a method to a group,** and then whoever may use the group
//! may use the method, though nobody changed a policy or a grant (the project
//! owner's decision on Q16). So every such method is named, to be printed when
//! the fragment is put in the tree. The audit log holds both texts, so
//! [`widened`] can say it again at any time.
//!
//! **It may take nothing away.** A policy that names the action would no
//! longer hold, and a `forbid` that doesn't hold permits.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::schema::{Declared, Fault};

/// A method that is in a group now which was there before.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Joined {
    /// The method, by its action string.
    pub method: String,
    /// The group.
    pub group: String,
}

/// How a fragment grew.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Growth {
    /// The methods that joined a group, in order.
    pub joined: Vec<Joined>,
    /// Whether nothing differs but that actions apply to more types of
    /// objects, or not even that.
    ///
    /// **An interface's fragment changes like this without a new minor,** when
    /// another interface declares an object type that implements it (ADR 0085,
    /// rule 1). `aspis.catalog/1/discover` lists every type, so its fragment
    /// does with each new one.
    pub only_types: bool,
}

/// Why one fragment can't take the place of another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lost {
    /// The text before isn't a fragment that a realm takes.
    Before(Fault),
    /// The new one isn't.
    After(Fault),
    /// It lacks this method or group.
    Action(String),
    /// The method isn't in this group any more.
    Group(Joined),
    /// The method can't be asked about objects of this type any more.
    Type {
        /// The method.
        method: String,
        /// The type, by its dotted name.
        kind: String,
    },
}

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Before(why) => write!(f, "the fragment before: {why}"),
            Self::After(why) => write!(f, "{why}"),
            Self::Action(name) => write!(f, "it lacks `{name}`, which policies may name"),
            Self::Group(Joined { method, group }) => {
                write!(f, "`{method}` isn't in `{group}` any more")
            }
            Self::Type { method, kind } => {
                write!(f, "`{method}` doesn't apply to `{kind}` any more")
            }
        }
    }
}

impl std::error::Error for Lost {}

/// What `after` gives that `before` didn't, or what it takes away. Both are
/// fragments of one interface with one major, which the caller checks.
///
/// Whether the new one joins with the others, and whether every policy is
/// still valid then, is for [`Schemas`](crate::Schemas) to say.
pub fn widened(before: &str, after: &str) -> Result<Growth, Lost> {
    let before = Declared::of(before).map_err(Lost::Before)?;
    let after = Declared::of(after).map_err(Lost::After)?;
    for (name, groups) in &before.actions {
        let Some(now) = after.actions.get(name) else {
            return Err(Lost::Action(name.clone()));
        };
        if let Some(group) = groups.difference(now).next() {
            return Err(Lost::Group(Joined {
                method: name.clone(),
                group: group.clone(),
            }));
        }
    }
    let (applied, applies) = (by_action(&before), by_action(&after));
    for (method, kinds) in &applied {
        let now = applies.get(method);
        let mut lost = kinds
            .iter()
            .filter(|kind| now.is_none_or(|now| !now.contains(*kind)));
        if let Some((_, kind)) = lost.next() {
            return Err(Lost::Type {
                method: (*method).into(),
                kind: (*kind).into(),
            });
        }
    }
    let mut joined = Vec::new();
    for (method, groups) in &after.actions {
        let had = before.actions.get(method);
        for group in groups {
            let is_new = had.is_none_or(|had| !had.contains(group));
            if is_new && before.actions.contains_key(group) {
                joined.push(Joined {
                    method: method.clone(),
                    group: group.clone(),
                });
            }
        }
    }
    let only_types = before.actions == after.actions
        && before.types == after.types
        && before.attributes == after.attributes
        && before.context == after.context
        && only_objects(&applied, &applies);
    Ok(Growth { joined, only_types })
}

/// The methods and groups that a fragment declares, by their action strings,
/// in order. Each begins with an interface and its major. A type of entities
/// says nothing of whose it is, so nobody can tell of a fragment without
/// actions.
pub fn actions(text: &str) -> Result<Vec<String>, Fault> {
    Ok(Declared::of(text)?.actions.into_keys().collect())
}

/// Each method's types, those of principals with true.
type Applies<'d> = BTreeMap<&'d str, BTreeSet<(bool, &'d str)>>;

fn by_action(of: &Declared) -> Applies<'_> {
    let mut all = Applies::new();
    for (name, [who, what]) in &of.applies {
        let kinds = all.entry(name).or_default();
        kinds.extend(who.iter().map(|kind| (true, &**kind)));
        kinds.extend(what.iter().map(|kind| (false, &**kind)));
    }
    all
}

/// Whether each method that applied to something applies to the same types of
/// principals.
fn only_objects(before: &Applies<'_>, after: &Applies<'_>) -> bool {
    before.iter().all(|(name, kinds)| {
        let now = after.get(name).into_iter().flatten();
        now.filter(|(who, _)| *who)
            .eq(kinds.iter().filter(|(who, _)| *who))
    })
}
