// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The objects above an object.
//!
//! A manager sends an object's direct parents (ADR 0085, rule 6). The levels
//! above them come from a table in the policy decision point's own memory,
//! which the name service fills from C39 on. The policy decision point asks
//! nobody for them, since the name service may be waiting for its answer.
//! **An object above that isn't in the table denies.**

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use aspis_object_id::ObjectId;

use crate::{Denial, No, limits};

/// What the table knows of a directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Directory<'t> {
    /// Its object type's name, such as `aspis.directory`.
    pub kind: &'t str,
    /// The directory that it is in, or `None` at the top.
    pub parent: Option<ObjectId>,
}

/// Says where directories are.
pub trait Parents {
    /// What is known of this one, or `None`.
    fn directory(&self, id: &ObjectId) -> Option<Directory<'_>>;
}

/// The table in memory. How large it may grow is C39's to say, with whoever
/// fills it.
#[derive(Clone, Default, Debug)]
pub struct Table(BTreeMap<ObjectId, (Box<str>, Option<ObjectId>)>);

impl Table {
    /// Nothing yet, so every object with a parent is denied.
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Says where a directory is, in place of what was said before.
    pub fn put(&mut self, id: ObjectId, directory: &Directory<'_>) {
        self.0.insert(id, (directory.kind.into(), directory.parent));
    }

    /// Forgets a directory.
    pub fn remove(&mut self, id: &ObjectId) {
        self.0.remove(id);
    }

    /// How many it knows.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it knows none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Parents for Table {
    fn directory(&self, id: &ObjectId) -> Option<Directory<'_>> {
        let (kind, parent) = self.0.get(id)?;
        Some(Directory {
            kind,
            parent: *parent,
        })
    }
}

/// An object above another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ancestor<'t> {
    /// Its ID.
    pub id: ObjectId,
    /// Its object type's name, and what it is in.
    pub directory: Directory<'t>,
}

/// Every object above `object`, whose direct parents a manager gave with
/// their types, each once. There are at most
/// [`limits::PARENT_LEVELS`] levels, and a circle is `Limit` too, since it
/// has no end.
pub fn ancestors<'t, 'k>(
    object: &ObjectId,
    direct: impl IntoIterator<Item = (&'k str, ObjectId)>,
    table: &'t dyn Parents,
) -> Result<Vec<Ancestor<'t>>, No> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (kind, id) in direct {
        let mut next = Some(id);
        let mut levels = 0;
        while let Some(id) = next {
            levels += 1;
            // An object can't be above itself.
            if levels > limits::PARENT_LEVELS || id == *object {
                return Err(No::Limit);
            }
            let directory = table.directory(&id).ok_or(Denial::Parent)?;
            if levels == 1 && directory.kind != kind {
                return Err(Denial::Parent.into());
            }
            next = directory.parent;
            if seen.insert(id) {
                out.push(Ancestor { id, directory });
            }
        }
    }
    Ok(out)
}
