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
//! **It may take nothing away, and change nothing.** A policy that names the
//! action would no longer hold, and a `forbid` that doesn't hold permits. The
//! same goes for an attribute, a value's number and what a session is: a
//! manager that was built at the older minor still sends what it sent, and a
//! decision point denies whatever doesn't fit the schema. So a new attribute
//! or field has to be optional (ADR 0065, rule 10).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::schema::{Attribute, Declared, Fault, Type, Values};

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
    /// It lacks this type of entities, by its dotted name.
    Kind(String),
    /// Entities of this type can't be in ones of the other any more.
    Above {
        /// The type.
        kind: String,
        /// The one that it could be in.
        above: String,
    },
    /// An attribute, a field in one, or a member of the context: its type's
    /// name with the way to it, and what is wrong.
    Attribute(String, Changed),
}

/// What of an attribute isn't what it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changed {
    /// It is gone.
    Gone,
    /// It has another type.
    Kind,
    /// It was always there and is optional now, or the other way round.
    Optional,
    /// This number of an enum's value, or this flag's bit, has no name any
    /// more.
    NoValue(u64),
    /// It has another name.
    Value(u64),
    /// It is new, and not optional. Whoever was built before doesn't send it.
    New,
}

impl Changed {
    /// Whether something isn't there any more. Else it is, and is another, or
    /// it is new.
    pub fn is_gone(self) -> bool {
        matches!(self, Self::Gone | Self::NoValue(_))
    }
}

impl fmt::Display for Changed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gone => f.write_str("is gone"),
            Self::Kind => f.write_str("has another type"),
            Self::Optional => f.write_str("was optional and isn't, or the other way round"),
            Self::NoValue(number) => write!(f, "has no value {number} any more"),
            Self::Value(number) => write!(f, "has another name for its value {number}"),
            Self::New => f.write_str("is new, and has to be optional"),
        }
    }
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
            Self::Kind(name) => write!(f, "it lacks the type `{name}`"),
            Self::Above { kind, above } => {
                write!(f, "a `{kind}` can't be in a `{above}` any more")
            }
            Self::Attribute(at, why) => write!(f, "`{at}` {why}"),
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
    let nothing = BTreeMap::new();
    for (kind, above) in &before.types {
        let Some(now) = after.types.get(kind) else {
            return Err(Lost::Kind(kind.clone()));
        };
        if let Some(above) = above.difference(now).next() {
            let (kind, above) = (kind.clone(), above.clone());
            return Err(Lost::Above { kind, above });
        }
        let had = before.attributes.get(kind).unwrap_or(&nothing);
        let has = after.attributes.get(kind).unwrap_or(&nothing);
        keeps_all(kind, had, has)?;
    }
    if let Some(had) = &before.context {
        let at = "aspis.Context";
        let has = after.context.as_ref();
        keeps(
            at,
            had,
            has.ok_or(Lost::Attribute(at.into(), Changed::Gone))?,
        )?;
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

/// Whether each attribute is what it was, and each new one optional. What an
/// attribute's types have in them the limit on a text's brackets bounds, and so
/// how deep this goes.
fn keeps_all(at: &str, had: &Attributes, has: &Attributes) -> Result<(), Lost> {
    let lost = |name: &str, why| Err(Lost::Attribute(format!("{at}.{name}"), why));
    for (name, old) in had {
        let Some(new) = has.get(name) else {
            return lost(name, Changed::Gone);
        };
        if old.required != new.required {
            return lost(name, Changed::Optional);
        }
        keeps(&format!("{at}.{name}"), &old.kind, &new.kind)?;
    }
    let new = has
        .iter()
        .find(|(name, of)| of.required && !had.contains_key(*name));
    new.map_or(Ok(()), |(name, _)| lost(name, Changed::New))
}

fn keeps(at: &str, had: &Type, has: &Type) -> Result<(), Lost> {
    match (had, has) {
        (Type::Enum(had), Type::Enum(has)) | (Type::Flags(had), Type::Flags(has)) => {
            keeps_values(at, had, has)
        }
        (Type::Set(had), Type::Set(has)) => keeps(at, had, has),
        (Type::Record(had), Type::Record(has)) => keeps_all(at, had, has),
        _ if had == has => Ok(()),
        _ => Err(Lost::Attribute(at.into(), Changed::Kind)),
    }
}

/// Whether each number still has its name. A manager may send the number, and
/// a policy says the name.
fn keeps_values(at: &str, had: &Values, has: &Values) -> Result<(), Lost> {
    for (number, name) in had {
        let why = match has.get(number) {
            Some(now) if now == name => continue,
            Some(_) => Changed::Value(*number),
            None => Changed::NoValue(*number),
        };
        return Err(Lost::Attribute(at.into(), why));
    }
    Ok(())
}

type Attributes = BTreeMap<String, Attribute>;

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
