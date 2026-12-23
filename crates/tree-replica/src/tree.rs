// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One epoch of the realm's tree, whole and compared with its signed root.

use alloc::boxed::Box;

use aspis_object_id::ObjectId;
use aspis_tree::{Cursor, Found, Item, Key, Link, Path, Prefix, get, root, root::VerifiedRoot};

use crate::{
    octets::staleness_s,
    roots::is_fresh,
    source::{SECOND, Time},
    store::{Damaged, Store, View},
};

/// What the tree has at a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Held<'a> {
    /// A record's octets. **They are what the tree commits to, and that is
    /// all:** `aspis_tree::record::check` says whether they mean something at
    /// this path, and `are_about` whether a grant is about the whole ID that is
    /// asked for (ADR 0084, rules 6 and 10).
    Record(&'a [u8]),
    /// The path is in a revoked branch.
    Revoked {
        /// The branch.
        prefix: Prefix,
        /// When it was revoked.
        epoch: u64,
    },
    /// Nothing.
    Absent,
}

/// The tree of one epoch, whose root is the signed one.
pub struct Tree {
    pub(crate) store: Store,
    pub(crate) top: Option<Link>,
    pub(crate) root: VerifiedRoot,
    pub(crate) staleness_s: u32,
    pub(crate) confirmed: Option<Time>,
    /// The era of the roots in which it was read. A tree of an earlier one is
    /// good only as a place to go on from.
    pub(crate) era: u32,
}

impl Tree {
    /// The tree, if it is the one that the root commits to and has a record of
    /// this realm.
    pub(crate) fn new(
        store: Store,
        top: Option<Link>,
        root_of: VerifiedRoot,
        domain: &str,
        confirmed: Option<Time>,
        era: u32,
    ) -> Result<Self, Box<Store>> {
        let staleness = settings(&store, top, &root_of, domain);
        match staleness {
            Some(staleness_s) => Ok(Self {
                store,
                top,
                root: root_of,
                staleness_s,
                confirmed,
                era,
            }),
            None => Err(Box::new(store)),
        }
    }

    /// Its epoch.
    pub const fn epoch(&self) -> u64 {
        self.root.body().epoch().get()
    }

    /// Its signed root.
    pub const fn root(&self) -> &VerifiedRoot {
        &self.root
    }

    /// The realm.
    pub const fn realm(&self) -> &ObjectId {
        self.root.body().realm()
    }

    /// For how many seconds after a confirmation the realm lets a node decide
    /// from it (Q12: 600 by default, as the project owner decided).
    pub const fn staleness_s(&self) -> u32 {
        self.staleness_s
    }

    /// Until when it may be used if nothing confirms it again. It is stale
    /// from that nanosecond on.
    pub fn stands_until(&self) -> Option<Time> {
        let long = u64::from(self.staleness_s) * SECOND;
        self.confirmed.map(|then| then.after(long))
    }

    pub(crate) fn is_fresh(&self, now: Time) -> bool {
        is_fresh(self.confirmed, now, self.staleness_s)
    }

    /// What is at a path.
    pub fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        held(&self.store, self.top, path)
    }

    /// Everything beneath a prefix, in order, from after a path on. A marker on
    /// a branch that holds the whole prefix comes too.
    pub fn items(&self, under: Prefix, after: Option<Path>) -> Items<'_> {
        Items {
            store: &self.store,
            cursor: Some(Cursor::new(self.top, under, after)),
        }
    }

    /// How many nodes and records it has in memory, and the octets of the
    /// records. While an epoch is being applied, its new ones count too.
    pub fn size(&self) -> (usize, usize, usize) {
        self.store.size()
    }
}

/// The hash is right, and the realm's record is this realm's.
fn settings(store: &Store, top: Option<Link>, of: &VerifiedRoot, domain: &str) -> Option<u32> {
    if root(top) != of.body().contents().tree {
        return None;
    }
    match held(store, top, &Key::Realm.path()) {
        Ok(Held::Record(octets)) => staleness_s(octets, of.body().realm(), domain),
        _ => None,
    }
}

fn held<'a>(store: &'a Store, top: Option<Link>, path: &Path) -> Result<Held<'a>, Damaged> {
    Ok(match get(&mut View(store), top, path)? {
        Found::Present(record) => Held::Record(store.octets_of(&record).ok_or(Damaged)?),
        Found::Revoked { prefix, epoch } => Held::Revoked { prefix, epoch },
        Found::Absent => Held::Absent,
    })
}

/// The items of a tree, each with its record's octets if it is a leaf. It ends
/// after a [`Damaged`].
pub struct Items<'a> {
    store: &'a Store,
    cursor: Option<Cursor>,
}

impl<'a> Iterator for Items<'a> {
    type Item = Result<(Item, Option<&'a [u8]>), Damaged>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.cursor.as_mut()?.next(&mut View(self.store));
        let item = match next {
            Ok(Some(item)) => match item {
                Item::Leaf { record, .. } => match self.store.octets_of(&record) {
                    Some(octets) => Ok((item, Some(octets))),
                    None => Err(Damaged),
                },
                Item::Marker { .. } => Ok((item, None)),
            },
            Ok(None) => return None,
            Err(e) => Err(e.into()),
        };
        if item.is_err() {
            self.cursor = None;
        }
        Some(item)
    }
}
