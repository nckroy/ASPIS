// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who may ask, and in which groups a principal is.
//!
//! **Anything that isn't known denies:** a principal or a group that is
//! missing or revoked, that can't be read, or whose kind or state this
//! version doesn't know (ADR 0085, rule 13). There are two exceptions, and they
//! are for whom an attribute names alone: an owner that is suspended, or that
//! was itself revoked, closes nothing to the others ([`People::named`]).

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use aspis_object_id::{Class, ObjectId};
use aspis_tree::{
    Path, Prefix,
    key::Key,
    record::{Entry, PrincipalKind, PrincipalRecord, PrincipalState},
};
use aspis_tree_replica::tree::Held;

use crate::{
    Denial, No, limits,
    records::{At, Records, read},
};

/// The one action that a node may ask for before it is active: its own
/// enrollment (C36).
pub const ENROLL: &str = "aspis.ca/1/enroll";

/// **Whether a question goes on to the policies at all,** by who asks it. The
/// policies then decide.
///
/// Whoever is active may ask for anything. Beyond that there is one exception:
/// a node that was admitted to the realm and isn't active yet may ask for
/// [`ENROLL`], by exactly that name. No policy can say this, since the schema
/// gives a policy the principal's kind and not its state.
///
/// It is for the subject of a question alone. For the node that a question
/// comes from it is [`may_be_named`], and for whom an attribute names
/// [`may_be_an_owner`].
pub fn may_ask(state: PrincipalState, kind: PrincipalKind, action: &str) -> bool {
    may_be_named(state, kind)
        || (state == PrincipalState::ADMITTED && kind == PrincipalKind::NODE && action == ENROLL)
}

/// Whether a principal may act or be given something: as who asks, as the node
/// that a question comes from, or as whom a new grant names. It is active, and
/// of a known kind.
///
/// **It isn't for whom an attribute names.** That is [`may_be_an_owner`], which
/// is wider: with it here, somebody who is suspended could ask.
pub fn may_be_named(state: PrincipalState, kind: PrincipalKind) -> bool {
    state == PrincipalState::ACTIVE && is_known(kind)
}

/// **Whether a principal that an attribute names, such as an object's owner,
/// closes the object to nobody:** it is active or suspended, and of a known
/// kind. For one that was revoked, [`People::named`] has a rule of its own.
///
/// The project owner's decision of 2026-12-24: what somebody owns who is only
/// suspended stays open to everybody else who had access, and only the
/// suspended one has nothing (ADR 0085, rule 13). This function is the one
/// place that says for whom that holds. A policy sees such an owner as the
/// record has it, with its kind and its groups, and can't tell that it is
/// suspended. That is Claude's default, and so no rule about the owner changes
/// with a suspension.
///
/// One that was only admitted isn't in use yet, which is no suspension.
pub fn may_be_an_owner(state: PrincipalState, kind: PrincipalKind) -> bool {
    matches!(state, PrincipalState::ACTIVE | PrincipalState::SUSPENDED) && is_known(kind)
}

fn is_known(kind: PrincipalKind) -> bool {
    matches!(
        kind,
        PrincipalKind::PERSON
            | PrincipalKind::SERVICE
            | PrincipalKind::NODE
            | PrincipalKind::EXTERNAL
    )
}

/// **Whether a principal that an attribute names, such as an object's owner,
/// counts as revoked, and closes the object to nobody.** Then it is in no
/// group, and a policy sees its ID, that it was revoked, and nothing else (ADR
/// 0085, rule 13).
///
/// The project owner's decision of 2026-12-24: what a removed person owned
/// stays open to everybody else who had access. **It has a cost.** A rule about
/// the owner's group, or about what the owner is, stops holding for their
/// things on the day they are removed, unless it names the revoked too. One
/// that asks that the owner is in no such group begins to hold.
///
/// This function is the one place that says for whom it holds. That a marker
/// has to be on exactly this path is Claude's default. Under the marker of a
/// whole authority nobody can tell who ever was in the tree, so there everybody
/// denies, as one does who never was in it. A marker doesn't say what was
/// there, so it holds for a service and a node as for a person.
fn is_revoked_itself(path: &Path, held: &Held<'_>) -> bool {
    matches!(held, Held::Revoked { prefix, .. } if *prefix == Prefix::whole(path))
}

/// The records of the tree that an answer rests on: a set of at most
/// [`limits::DEPENDS`] paths.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Depends(BTreeSet<Path>);

impl Depends {
    /// Nothing yet.
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Adds a path. One that is there already takes no more room.
    pub fn add(&mut self, path: Path) -> Result<(), No> {
        if self.0.len() >= limits::DEPENDS && !self.0.contains(&path) {
            return Err(No::Limit);
        }
        self.0.insert(path);
        Ok(())
    }

    /// The paths, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Path> {
        self.0.iter()
    }

    /// Whether a path is there.
    pub fn contains(&self, path: &Path) -> bool {
        self.0.contains(path)
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A principal, with every group that it is in.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Principal {
    /// Its ID.
    pub id: ObjectId,
    /// What it is.
    pub kind: PrincipalKind,
    /// Whether it may act.
    pub state: PrincipalState,
    /// The groups that it is directly in.
    pub groups: Vec<ObjectId>,
    /// The groups that it is in at any level.
    pub all: BTreeSet<ObjectId>,
}

impl Principal {
    /// Whether a grant for `grantee` is one for this principal.
    pub fn is_or_is_in(&self, grantee: &ObjectId) -> bool {
        self.id == *grantee || self.all.contains(grantee)
    }
}

/// Whom an attribute names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Named<'a> {
    /// Somebody whose record is there, and who is active or suspended.
    Known(&'a Principal),
    /// Somebody who was revoked. Nobody can say what it was.
    Revoked,
}

/// The principals and groups of one question, read from the tree once each,
/// and the records that they rest on.
pub struct People<'a> {
    records: &'a dyn Records,
    principals: BTreeMap<ObjectId, Principal>,
    /// Whom an attribute names, and who was revoked. **They are never among
    /// `principals`,** so whoever else asks for one goes to the tree, and is
    /// denied. One who is suspended is among them, since each use of a
    /// principal there asks its own rule again.
    revoked: BTreeSet<ObjectId>,
    /// Each group that was read, and the groups that it is directly in.
    groups: BTreeMap<ObjectId, Vec<ObjectId>>,
    /// The groups that an attribute names, with every group above each.
    named: BTreeMap<ObjectId, BTreeSet<ObjectId>>,
    /// The record of each of them.
    pub depends: Depends,
}

impl<'a> People<'a> {
    /// Nobody yet.
    pub const fn new(records: &'a dyn Records) -> Self {
        Self {
            records,
            principals: BTreeMap::new(),
            revoked: BTreeSet::new(),
            groups: BTreeMap::new(),
            named: BTreeMap::new(),
            depends: Depends::new(),
        }
    }

    /// Reads who asks for `action`, with its groups at all levels.
    /// [`may_ask`] is the rule.
    pub fn subject(&mut self, id: &ObjectId, action: &str) -> Result<&Principal, No> {
        self.principal(id, |p| may_ask(p.state, p.kind, action))
    }

    /// Reads a principal that an attribute of the object names, with its
    /// groups at all levels. [`may_be_an_owner`] is the rule.
    ///
    /// **One that is suspended denies nobody,** and is loaded like one that is
    /// active. **Nor does one that was itself revoked.** Both are for an
    /// attribute alone: as the subject or the node the same one denies, whatever
    /// was asked first. What a question is about may be suspended, and not
    /// revoked.
    pub fn named(&mut self, id: &ObjectId) -> Result<Named<'_>, No> {
        // Groups are in the same tree, so a group's marker looks the same.
        if id.class() == Class::GROUP {
            return Err(Denial::NotThat.into());
        }
        let path = Key::Principal(*id).path();
        if is_revoked_itself(&path, &self.records.get(&path)?) {
            self.depends.add(path)?;
            self.revoked.insert(*id);
            return Ok(Named::Revoked);
        }
        self.principal(id, |p| may_be_an_owner(p.state, p.kind))
            .map(Named::Known)
    }

    /// Reads the node that a question comes from. One that was revoked denies
    /// in any case, and so does one that isn't a node.
    pub fn node(&mut self, id: &ObjectId) -> Result<&Principal, No> {
        let node = self.principal(id, |p| may_be_named(p.state, p.kind))?;
        if node.kind != PrincipalKind::NODE {
            return Err(Denial::NotThat.into());
        }
        Ok(node)
    }

    /// Reads a group that an attribute of the object names, with the groups
    /// that it is in, at all levels. Those are the answer.
    pub fn group(&mut self, id: &ObjectId) -> Result<&BTreeSet<ObjectId>, No> {
        if !self.named.contains_key(id) {
            let direct = self.group_record(id)?.clone();
            let above = self.above(&direct)?;
            self.named.insert(*id, above);
        }
        self.named.get(id).ok_or(No::Damaged)
    }

    /// Reads the principal that a question is about, with its groups at all
    /// levels. **Its state doesn't count:** else nobody could make somebody
    /// active again who is suspended. One that is missing or revoked denies,
    /// since nobody can say what groups it is in. For a group it is
    /// [`group`](Self::group).
    pub fn about(&mut self, id: &ObjectId) -> Result<&Principal, No> {
        self.principal(id, |_| true)
    }

    /// Every principal that was read. One that the question is about may be in
    /// any state, and one that an attribute names may be suspended. Those that
    /// were revoked are in [`revoked`](Self::revoked) alone.
    pub fn principals(&self) -> impl ExactSizeIterator<Item = &Principal> {
        self.principals.values()
    }

    /// Everybody whom an attribute names and who was revoked, in order.
    pub fn revoked(&self) -> impl ExactSizeIterator<Item = &ObjectId> {
        self.revoked.iter()
    }

    /// Every group that was read, and the groups that it is directly in.
    pub fn groups(&self) -> impl ExactSizeIterator<Item = (&ObjectId, &[ObjectId])> {
        self.groups.iter().map(|(id, of)| (id, of.as_slice()))
    }

    /// Every group that an attribute names, and all groups above it. In a
    /// circle of groups a group is above itself.
    pub fn named_groups(&self) -> impl ExactSizeIterator<Item = (&ObjectId, &BTreeSet<ObjectId>)> {
        self.named.iter()
    }

    fn principal(
        &mut self,
        id: &ObjectId,
        may: impl FnOnce(&Principal) -> bool,
    ) -> Result<&Principal, No> {
        if !self.principals.contains_key(id) {
            let principal = self.load(id)?;
            self.principals.insert(*id, principal);
        }
        // Each use asks its own rule: who may ask to be enrolled may still not
        // be named.
        match self.principals.get(id) {
            Some(principal) if may(principal) => Ok(principal),
            _ => Err(Denial::NotActive.into()),
        }
    }

    fn load(&mut self, id: &ObjectId) -> Result<Principal, No> {
        let key = Key::Principal(*id);
        self.depends.add(key.path())?;
        let Entry::Principal(record) = entry(self.records, &key)? else {
            return Err(Denial::NotThat.into());
        };
        self.of_record(&record)
    }

    /// A principal by its record, with its groups at all levels. Its own path
    /// counts with those of the groups. **Whoever counts administrators uses
    /// this too,** so that nobody counts whose every question passes the bound.
    pub(crate) fn of_record(&mut self, record: &PrincipalRecord<'_>) -> Result<Principal, No> {
        let id = ObjectId::from_octets(record.principal);
        self.depends.add(Key::Principal(id).path())?;
        let groups: Vec<_> = record.groups.iter().map(ObjectId::from_octets).collect();
        let all = self.above(&groups)?;
        Ok(Principal {
            id,
            kind: record.kind,
            state: record.state,
            groups,
            all,
        })
    }

    /// Reads these groups and all above them, a level at a time, so that a
    /// group's level is that of the shortest way to it. One that was seen
    /// isn't gone up from again, so a circle ends.
    fn above(&mut self, direct: &[ObjectId]) -> Result<BTreeSet<ObjectId>, No> {
        let mut all: BTreeSet<ObjectId> = direct.iter().copied().collect();
        let mut level: Vec<ObjectId> = all.iter().copied().collect();
        let mut levels = 0;
        while !level.is_empty() {
            levels += 1;
            if levels > limits::GROUP_LEVELS {
                return Err(No::Limit);
            }
            let mut next = Vec::new();
            for group in &level {
                for above in self.group_record(group)? {
                    if all.insert(*above) {
                        next.push(*above);
                    }
                }
            }
            level = next;
        }
        Ok(all)
    }

    /// The groups that a group is directly in.
    fn group_record(&mut self, id: &ObjectId) -> Result<&Vec<ObjectId>, No> {
        let key = Key::Principal(*id);
        // Also when it was read before, since `administrators` counts each
        // person's paths anew.
        self.depends.add(key.path())?;
        if !self.groups.contains_key(id) {
            if id.class() != Class::GROUP {
                return Err(Denial::NotThat.into());
            }
            let Entry::Group(record) = entry(self.records, &key)? else {
                return Err(Denial::NotThat.into());
            };
            let above = record.groups.iter().map(ObjectId::from_octets).collect();
            self.groups.insert(*id, above);
        }
        self.groups.get(id).ok_or(No::Damaged)
    }
}

/// The record of a principal or a group, or the denial that there is none.
fn entry<'a>(records: &'a dyn Records, key: &Key) -> Result<Entry<'a>, No> {
    match read(records, key)? {
        At::Entry(entry) => Ok(entry),
        At::Unreadable => Err(Denial::Unreadable.into()),
        At::Revoked => Err(Denial::Revoked.into()),
        At::Missing => Err(Denial::Missing.into()),
    }
}
