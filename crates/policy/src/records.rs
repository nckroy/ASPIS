// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading an authorization tree: a node's copy of it ([`Tree`]), or what a
//! set of changes would make of one ([`After`]).
//!
//! The policy service and the registry have to know what a set does before
//! they send it. The authorization service alone can make a signed tree, so
//! they ask an `After`.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use aspis_tree::{
    Error, Item, Path, Prefix, RECORD_MAX,
    key::Key,
    record::{Entry, check},
};
use aspis_tree_replica::{Damaged, Tree, tree::Held};

/// Something in a tree, and where it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place<'a> {
    /// A record. **`aspis_tree::record::check` says whether its octets mean
    /// something here.**
    Record {
        /// Its path.
        path: Path,
        /// Its octets.
        octets: &'a [u8],
    },
    /// The marker of a revoked branch.
    Marker {
        /// The branch.
        prefix: Prefix,
        /// When it was revoked.
        epoch: u64,
    },
}

impl Place<'_> {
    /// The path or the branch.
    pub const fn prefix(&self) -> Prefix {
        match self {
            Self::Record { path, .. } => Prefix::whole(path),
            Self::Marker { prefix, .. } => *prefix,
        }
    }
}

/// What a walk does with each thing that it finds.
pub type Each<'e, 'a> = &'e mut dyn FnMut(Place<'a>) -> ControlFlow<()>;

/// A tree that can be read.
pub trait Records {
    /// What is at a path.
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged>;

    /// Hands out everything beneath `under`, in order, from after the path
    /// `after` on, until `each` breaks off. A marker on a branch that holds
    /// all of `under` comes too, as in [`Tree::items`].
    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged>;
}

impl Records for Tree {
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        Tree::get(self, path)
    }

    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged> {
        for item in self.items(under, after) {
            let place = match item? {
                (Item::Leaf { path, .. }, Some(octets)) => Place::Record { path, octets },
                (Item::Marker { prefix, epoch }, _) => Place::Marker { prefix, epoch },
                (Item::Leaf { .. }, None) => return Err(Damaged),
            };
            if each(place).is_break() {
                break;
            }
        }
        Ok(())
    }
}

/// A tree with nothing in it: what a realm's first set of changes changes.
#[derive(Clone, Copy, Default, Debug)]
pub struct Nothing;

impl Records for Nothing {
    fn get(&self, _: &Path) -> Result<Held<'_>, Damaged> {
        Ok(Held::Absent)
    }

    fn walk<'a>(&'a self, _: Prefix, _: Option<Path>, _: Each<'_, 'a>) -> Result<(), Damaged> {
        Ok(())
    }
}

/// One change of a set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change<'a> {
    /// Writes a record, in place of one that is there.
    Put {
        /// Where.
        path: Path,
        /// Its octets.
        record: &'a [u8],
    },
    /// Takes the record at a path away. There must be one.
    Delete {
        /// Where.
        path: Path,
    },
    /// Revokes a branch, and everything in it.
    Revoke {
        /// The branch, of 2 to 33 whole octets.
        prefix: Prefix,
    },
}

impl Change<'_> {
    /// The path or the branch that it changes. A set is in this order.
    pub const fn place(&self) -> Prefix {
        match self {
            Self::Put { path, .. } | Self::Delete { path } => Prefix::whole(path),
            Self::Revoke { prefix } => *prefix,
        }
    }
}

/// A tree with a set of changes over it: what `aspis_tree::apply` would make
/// of the two.
pub struct After<'a> {
    tree: &'a dyn Records,
    epoch: u64,
    /// The changes that change something, in order. No two overlap.
    changes: Vec<Change<'a>>,
}

impl<'a> After<'a> {
    /// The tree that these changes make of `tree` in the epoch `epoch`. The
    /// set is refused as `aspis_tree::apply` refuses it, with the same number
    /// of the change at fault. What a writer expects to be at a path isn't
    /// asked here.
    pub fn new(
        tree: &'a dyn Records,
        epoch: u64,
        changes: &[Change<'a>],
    ) -> Result<Self, Error<Damaged>> {
        if epoch == 0 {
            return Err(Error::Epoch);
        }
        let mut last: Option<Prefix> = None;
        for (i, change) in changes.iter().enumerate() {
            match change {
                Change::Put { record, .. } if record.len() > RECORD_MAX => {
                    return Err(Error::Length(i));
                }
                Change::Revoke { prefix } if !may_have_a_marker(prefix) => {
                    return Err(Error::Prefix(i));
                }
                _ => {}
            }
            let place = change.place();
            match last {
                Some(last) if last.overlaps(&place) => return Err(Error::Overlap(i)),
                Some(last) if last > place => return Err(Error::Order(i)),
                _ => last = Some(place),
            }
        }
        let mut kept = Vec::with_capacity(changes.len());
        for (i, change) in changes.iter().enumerate() {
            let place = change.place();
            let held = tree.get(place.first()).map_err(|Damaged| Error::Damaged)?;
            let is_revoked =
                matches!(held, Held::Revoked { prefix, .. } if prefix.bits() <= place.bits());
            match change {
                // The marker that is there keeps its epoch.
                Change::Revoke { .. } if is_revoked => continue,
                Change::Revoke { .. } => {}
                _ if is_revoked => return Err(Error::Revoked(i)),
                Change::Delete { .. } if !matches!(held, Held::Record(_)) => {
                    return Err(Error::Absent(i));
                }
                _ => {}
            }
            kept.push(*change);
        }
        Ok(Self {
            tree,
            epoch,
            changes: kept,
        })
    }

    /// The change of the branch that `place` is in, or of the path itself.
    fn change_of(&self, place: &Prefix) -> Option<&Change<'a>> {
        // The changes don't overlap, so only the last one that begins at or
        // before the place can hold it.
        let next = self.changes.partition_point(|c| c.place() <= *place);
        let change = self.changes.get(next.checked_sub(1)?)?;
        let own = change.place();
        (own.bits() <= place.bits() && own.covers(place.first())).then_some(change)
    }

    /// What a change leaves at its place.
    fn left(&self, change: &Change<'a>) -> Option<Place<'a>> {
        match *change {
            Change::Put { path, record } => Some(Place::Record {
                path,
                octets: record,
            }),
            Change::Delete { .. } => None,
            Change::Revoke { prefix } => Some(Place::Marker {
                prefix,
                epoch: self.epoch,
            }),
        }
    }
}

impl Records for After<'_> {
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        let Some(change) = self.change_of(&Prefix::whole(path)) else {
            return self.tree.get(path);
        };
        Ok(match self.left(change) {
            Some(Place::Record { octets, .. }) => Held::Record(octets),
            Some(Place::Marker { prefix, epoch }) => Held::Revoked { prefix, epoch },
            None => Held::Absent,
        })
    }

    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged> {
        let mut own = self
            .changes
            .iter()
            .filter_map(|change| self.left(change))
            .filter(|place| {
                let place = place.prefix();
                place.overlaps(&under) && after.is_none_or(|after| place.last() > after)
            })
            .peekable();
        let mut flow = ControlFlow::Continue(());
        self.tree.walk(under, after, &mut |old| {
            let place = old.prefix();
            while let Some(new) = own.next_if(|new| new.prefix() <= place) {
                flow = each(new);
                if flow.is_break() {
                    return flow;
                }
            }
            if self.change_of(&place).is_none() {
                flow = each(old);
            }
            flow
        })?;
        for new in own {
            if flow.is_break() {
                break;
            }
            flow = each(new);
        }
        Ok(())
    }
}

/// Whether the tree's hashing has a marker of this length (ADR 0084, rule 2).
fn may_have_a_marker(prefix: &Prefix) -> bool {
    prefix.bits().is_multiple_of(8) && (2..=33).contains(&(prefix.bits() / 8))
}

/// What a reader finds under a key.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant, reason = "there is one, for a moment")]
pub enum At<'a> {
    /// A record that means something at this path. A head or a grant may
    /// still be about another object: `aspis_tree::record::are_about`.
    Entry(Entry<'a>),
    /// A record that doesn't.
    Unreadable,
    /// It was revoked.
    Revoked,
    /// Nothing.
    Missing,
}

/// Reads and checks what is under a key.
pub fn read<'a>(records: &'a dyn Records, key: &Key) -> Result<At<'a>, Damaged> {
    let path = key.path();
    Ok(match records.get(&path)? {
        Held::Record(octets) => check(&path, octets).map_or(At::Unreadable, At::Entry),
        Held::Revoked { .. } => At::Revoked,
        Held::Absent => At::Missing,
    })
}
