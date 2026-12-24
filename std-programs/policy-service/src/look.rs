// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What every check looks at: the tree at one epoch, the date, and the
//! policies that ship. And what comes out of the checks of a change.

use std::{num::NonZeroU8, ops::ControlFlow};

use aspis_object_id::{ObjectId, well_known};
use aspis_policy::{
    After, Records,
    grants::Moment,
    records::{At, Place, read},
    shipped::Shipped,
};
use aspis_tree::{
    Hash, Path, Prefix, hash,
    key::{Key, Levels, ObjectKey},
    record::{Entry, ObjectHead, Template, check, encode},
};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::Array;

use crate::{
    outside::Change,
    refusal::{Checked, Part, Refusal, State, Stop},
};

/// The tree at one epoch, and what else a check needs.
#[derive(Clone, Copy)]
pub struct Look<'a> {
    /// What is in the tree.
    pub tree: &'a dyn Records,
    /// Its epoch.
    pub epoch: u64,
    /// The epoch that a change makes.
    pub next: u64,
    /// The latest that it can be now, or `None` if nobody knows the date.
    pub latest: Option<Moment>,
    /// The policies that ship.
    pub shipped: &'a [Shipped],
}

/// What a change writes, once it has passed every check.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Plan<T> {
    /// The changes of its set. **With none there is nothing to do,** and no
    /// epoch is made.
    pub changes: Vec<Change>,
    /// Who the audit log says asked for it.
    pub actor: ObjectId,
    /// What the caller is told besides.
    pub answer: T,
}

/// Who issues what a caller without a principal asks for: this interface
/// itself, `reserved(0x021f)`. **It can never be a principal's ID,** so nobody
/// is taken for the one who did it.
pub fn nobody() -> ObjectId {
    // The table has the row, which a test holds.
    well_known::reserved(well_known::POLICY).unwrap_or(ObjectId::from_octets([0; 32]))
}

impl<T> Plan<T> {
    /// A change that nobody in particular asks for.
    pub fn new(changes: Vec<Change>, answer: T) -> Self {
        Self {
            changes,
            actor: nobody(),
            answer,
        }
    }
}

/// A hash as the interface has it. The binding takes no other length.
pub fn hash_of(octets: &Array<'_, u8, 32>) -> Checked<Hash> {
    let octets: Vec<u8> = octets.iter().collect();
    let octets = octets.try_into().map_err(|_| Refusal::BadChange)?;
    Ok(Hash::from_octets(octets))
}

/// A path as the interface has it.
pub fn path_of(octets: &Array<'_, u8, 33>) -> Checked<Path> {
    let octets: Vec<u8> = octets.iter().collect();
    let octets = octets.try_into().map_err(|_| Refusal::BadChange)?;
    Path::from_octets(octets).ok_or_else(|| Refusal::BadChange.into())
}

/// The change that writes a record, which has to mean something at its path.
pub fn put(key: &Key, entry: &Entry<'_>, was: Option<Hash>) -> Checked<Change> {
    let path = key.path();
    let record = encode(entry).map_err(|_| Refusal::BadChange)?;
    check(&path, &record).map_err(|_| Refusal::BadChange)?;
    Ok(Change::Put { path, record, was })
}

/// A template, with its record's hash and octets.
pub type TemplateOf<'a> = (Hash, Template<'a>);

impl<'a> Look<'a> {
    /// The record at a key that the caller wants to change, whose hash the
    /// caller gave as `was`. `index` is the change's place in the call.
    pub fn standing(
        &self,
        key: &Key,
        was: Option<Hash>,
        index: u16,
    ) -> Checked<Option<(Hash, &'a [u8])>> {
        let there = match self.tree.get(&key.path())? {
            Held::Record(octets) => Some((hash::record(octets), octets)),
            Held::Revoked { .. } => return Err(Refusal::Covered.into()),
            Held::Absent => None,
        };
        if there.map(|(hash, _)| hash) != was {
            return Err(Refusal::Conflict { index }.into());
        }
        Ok(there)
    }

    /// The template with this hash. A key has 31 of its 32 octets, so the
    /// whole of it is compared.
    pub fn template(&self, of: &Hash) -> Checked<TemplateOf<'a>> {
        let part = Part::TEMPLATE;
        let path = Key::template(of).path();
        let state = match self.tree.get(&path)? {
            Held::Record(octets) => match check(&path, octets) {
                Ok(Entry::Template(template)) if hash::record(octets) == *of => {
                    return Ok((*of, template));
                }
                _ => State::OTHER,
            },
            Held::Revoked { .. } => State::REVOKED,
            Held::Absent => State::MISSING,
        };
        Err(Refusal::Unusable { part, state }.into())
    }

    /// An object's head, with its record's hash. None if it has none.
    pub fn head(&self, object: &ObjectId) -> Checked<Option<(Hash, ObjectHead<'a>)>> {
        let key = Key::Head(ObjectKey::of(object));
        let state = match read(self.tree, &key)? {
            At::Missing => return Ok(None),
            // A key has 24 of the ID's 32 octets.
            At::Entry(Entry::Object(head)) if head.object == object.octets() => {
                let Held::Record(octets) = self.tree.get(&key.path())? else {
                    return Err(Damaged.into());
                };
                return Ok(Some((hash::record(octets), head)));
            }
            At::Revoked => State::REVOKED,
            _ => State::OTHER,
        };
        let part = Part::OBJECT;
        Err(Refusal::Unusable { part, state }.into())
    }

    /// The tree as these changes would leave it.
    pub fn after<'c>(&self, changes: &'c [Change]) -> Checked<After<'c>>
    where
        'a: 'c,
    {
        let mut over: Vec<_> = changes.iter().map(Change::over).collect();
        over.sort_by_key(aspis_policy::Change::place);
        After::new(self.tree, self.next, &over)
            .map_err(|e| Stop::fault(format!("a set of its own making that no tree takes: {e:?}")))
    }
}

/// Hands out every record in tree 3 with this kind of key, in order, until
/// `each` breaks off. The markers aren't among them.
pub fn all_of<'r>(
    records: &'r dyn Records,
    first: &Key,
    mut each: impl FnMut(Path, &'r [u8]) -> Checked<()>,
) -> Checked<()> {
    // The tree's number, and the octet that says which kind it is.
    let under = Prefix::new(&first.path(), 16).ok_or(Damaged)?;
    let mut done = Ok(());
    records.walk(under, None, &mut |place| {
        if let Place::Record { path, octets } = place {
            done = each(path, octets);
        }
        match done {
            Ok(()) => ControlFlow::Continue(()),
            Err(_) => ControlFlow::Break(()),
        }
    })?;
    done
}

/// A grant's key.
pub fn grant_key(object: &ObjectId, generation: NonZeroU8, levels: Levels) -> Key {
    Key::Grant {
        object: ObjectKey::of(object),
        generation,
        levels,
    }
}
