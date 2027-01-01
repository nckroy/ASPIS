// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service checks of a set against the tree (ADR 0091, rule 4,
//! Proposed; ADR 0084, rules 5 to 7 and 10).
//!
//! `record::check` sees one record at a time, and `apply` takes any deletion.
//! So each head and each grant is compared here with the one that was there.
//! "Was" is what the tree holds before the set. "Is there" and "is live" are
//! asked of the tree as the whole set leaves it, so one set can write a head,
//! a grant and its grantee.
//!
//! It doesn't check what a policy says, nor whether a grant has expired: a
//! change never waits for a clock.

use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};
use core::num::NonZeroU8;

use aspis_object_id::ObjectId;
use aspis_tree::{
    Change, Cursor, Found, Item, Key, Link, Path, Prefix, ReadError, RecordRef, Was, get,
    key::{Levels, ObjectKey, Unit},
    record::{self, Entry},
};

use crate::{
    disk::{Disk, Trouble, settings},
    error::{SetError, Why},
    set::{Asked, PRINCIPALS, Set, Writer, invalid, is_people},
    world::World,
};

/// Why a set goes no further.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Stop {
    /// It is refused.
    Refused(SetError),
    /// The files.
    Trouble(Trouble),
}

impl From<SetError> for Stop {
    fn from(e: SetError) -> Self {
        Self::Refused(e)
    }
}

impl From<Trouble> for Stop {
    fn from(e: Trouble) -> Self {
        Self::Trouble(e)
    }
}

pub(crate) fn trouble(e: ReadError<Trouble>) -> Trouble {
    match e {
        ReadError::Store(e) => e,
        ReadError::Damaged => Trouble::Damaged("the tree"),
    }
}

/// An object's head, but for what no rule asks of.
#[derive(Clone, Copy)]
struct Head {
    object: [u8; 32],
    object_type: [u8; 32],
    generation: u8,
    highest: u32,
}

/// A grant, likewise.
#[derive(Clone, Copy)]
struct Grant {
    object: [u8; 32],
    grantee: [u8; 32],
    template: [u8; 32],
    issuer: [u8; 32],
    epoch: u64,
    may_pass_on: u8,
    highest_child: u16,
}

fn head(octets: &[u8]) -> Option<Head> {
    match record::decode(octets) {
        Ok(Entry::Object(head)) => Some(Head {
            object: head.object,
            object_type: head.object_type,
            generation: head.generation,
            highest: head.highest_grant,
        }),
        _ => None,
    }
}

fn grant(octets: &[u8]) -> Option<Grant> {
    match record::decode(octets) {
        Ok(Entry::Grant(grant)) => Some(Grant {
            object: grant.object,
            grantee: grant.grantee,
            template: crate::octets::from_array(&grant.template),
            issuer: grant.issuer,
            epoch: grant.epoch,
            may_pass_on: grant.may_pass_on,
            highest_child: grant.highest_child,
        }),
        _ => None,
    }
}

/// The ID in an issuer's head, or the issuer's in a certificate.
fn issuer(octets: &[u8]) -> Option<[u8; 32]> {
    match record::decode(octets) {
        Ok(Entry::Issuer(head)) => Some(head.issuer),
        Ok(Entry::Certificate(certificate)) => Some(certificate.issuer),
        _ => None,
    }
}

/// What is at a path once the set is made.
#[derive(Clone, Copy)]
enum After {
    /// The record of this change.
    New(usize),
    /// The record that was there.
    Old(RecordRef),
    Nothing,
}

/// The levels of the grant above, if there is one.
fn above(levels: &Levels) -> Option<Levels> {
    let (first, second) = (levels.first(), levels.second());
    match levels.depth() {
        1 => None,
        2 => Levels::new(first, 0, 0),
        _ => Levels::new(first, second, 0),
    }
}

/// The number that the last level has.
fn last_level(levels: &Levels) -> u32 {
    match levels.depth() {
        1 => levels.first(),
        2 => levels.second().into(),
        _ => levels.third().into(),
    }
}

/// The grant below `levels`, or of the first level, with this number.
fn below(levels: Option<&Levels>, number: u32) -> Option<Levels> {
    let Some(levels) = levels else {
        return Levels::new(number, 0, 0);
    };
    let number = u16::try_from(number).ok()?;
    match levels.depth() {
        1 => Levels::new(levels.first(), number, 0),
        2 => Levels::new(levels.first(), levels.second(), number),
        _ => None,
    }
}

/// A set that may be made.
#[derive(Debug)]
pub(crate) struct Allowed {
    /// The record that each change's path had.
    pub old: Vec<Option<RecordRef>>,
    /// Whether the set changes nothing: no change, or revocations of what is
    /// revoked already.
    pub idle: bool,
    /// Whether it does nothing but take away what is there, and the tree of
    /// its first change. A revocation of a place where nothing is only adds a
    /// marker, which stays for good.
    pub cuts: Option<u8>,
}

/// The check of one set.
pub(crate) struct Check<'c, 'd, 'a, 's, W> {
    pub disk: &'c mut Disk<'d, W>,
    /// The tree before the set.
    pub top: Option<Link>,
    pub set: &'a Set<'s>,
    pub writer: Writer,
    pub realm: ObjectId,
    /// The epoch that the set would make.
    pub epoch: u64,
    /// What each change's path had.
    old: Vec<Option<RecordRef>>,
    /// Paths that were looked up before.
    known: BTreeMap<Path, Found>,
}

impl<'c, 'd, 'a, 's, W: World> Check<'c, 'd, 'a, 's, W> {
    pub fn new(
        disk: &'c mut Disk<'d, W>,
        top: Option<Link>,
        set: &'a Set<'s>,
        writer: Writer,
        realm: ObjectId,
        epoch: u64,
    ) -> Self {
        Self {
            disk,
            top,
            set,
            writer,
            realm,
            epoch,
            old: Vec::with_capacity(set.changes.len()),
            known: BTreeMap::new(),
        }
    }

    /// Whether the set may be made. It writes nothing.
    pub fn run(mut self) -> Result<Allowed, Stop> {
        let (mut idle, mut cuts) = (true, true);
        for (i, change) in self.set.changes.iter().enumerate() {
            self.disk.look()?;
            let found = self.before(change.place().first())?;
            let index = i as u16;
            let old = match (change, found) {
                (Asked::Revoke { prefix, .. }, Found::Revoked { prefix: wide, .. })
                    if wide.bits() <= prefix.bits() =>
                {
                    self.old.push(None);
                    continue;
                }
                (Asked::Revoke { prefix, .. }, found) => {
                    self.has_an_issuer(i)?;
                    cuts &= !matches!(found, Found::Absent) || self.is_there(prefix)?;
                    None
                }
                (_, Found::Revoked { .. }) => return Err(SetError::Covered(index).into()),
                (Asked::Put { was, .. }, found) => {
                    let old = present(found);
                    if old.map(|r| r.hash) != *was {
                        return Err(SetError::Conflict(index).into());
                    }
                    cuts = false;
                    old
                }
                (Asked::Delete { was, .. }, found) => {
                    let old = present(found);
                    if old.map(|r| r.hash) != Some(*was) {
                        return Err(SetError::Conflict(index).into());
                    }
                    old
                }
            };
            idle = false;
            self.old.push(old);
            self.is_a_persons(change, present(found))?;
        }
        for (i, change) in self.set.changes.iter().enumerate() {
            self.disk.look()?;
            match change {
                Asked::Put { key, octets, .. } => self.put(i, key, octets)?,
                Asked::Delete { key, .. } => self.delete(i, key)?,
                Asked::Revoke { unit, .. } => {
                    if *unit == Unit::Record(Key::Realm) {
                        return Err(invalid(Why::REALM_RECORD, i).into());
                    }
                }
            }
        }
        let first = self.set.changes.first().map(Asked::place);
        Ok(Allowed {
            old: self.old,
            idle,
            cuts: first.filter(|_| cuts).map(|place| place.first().tree()),
        })
    }

    /// A certificate authority revokes nothing of an issuer whose head isn't
    /// there, as it writes no certificate of one. Else it could fill the tree
    /// with the markers of issuers that never were.
    fn has_an_issuer(&mut self, i: usize) -> Result<(), Stop> {
        let (Writer::Client(_), Some(Asked::Revoke { unit, .. })) =
            (self.writer, self.set.changes.get(i))
        else {
            return Ok(());
        };
        let (Unit::Week(part, _) | Unit::Record(Key::Certificate { issuer: part, .. })) = unit
        else {
            return Ok(());
        };
        match self.before(&Key::IssuerHead(*part).path())? {
            Found::Present(_) => Ok(()),
            _ => Err(invalid(Why::ISSUER, i).into()),
        }
    }

    /// Whether what a change of the provider's replaces or takes away is a
    /// person's or a group's. A new record goes where nothing is, or over one
    /// of those. A revocation where nothing is would end an ID that may be a
    /// node's.
    fn is_a_persons(&mut self, change: &Asked<'_>, old: Option<RecordRef>) -> Result<(), Stop> {
        if change.place().first().tree() != PRINCIPALS || !self.writer.has_people_only() {
            return Ok(());
        }
        let right = match old {
            Some(old) => {
                let octets = self.disk.record(&old)?;
                record::decode(&octets).is_ok_and(|old| is_people(&old))
            }
            None => matches!(change, Asked::Put { .. }),
        };
        if right {
            Ok(())
        } else {
            Err(SetError::NotYours.into())
        }
    }

    /// Whether anything is in a branch before the set.
    fn is_there(&mut self, prefix: &Prefix) -> Result<bool, Trouble> {
        let mut cursor = Cursor::new(self.top, *prefix, None);
        Ok(cursor.next(self.disk).map_err(trouble)?.is_some())
    }

    // ---- The tree before and after ---------------------------------------

    /// What the tree has at a path before the set.
    fn before(&mut self, path: &Path) -> Result<Found, Trouble> {
        if let Some(found) = self.known.get(path) {
            return Ok(*found);
        }
        let found = get(self.disk, self.top, path).map_err(trouble)?;
        self.known.insert(*path, found);
        Ok(found)
    }

    /// What it has once the set is made.
    fn after(&mut self, path: &Path) -> Result<After, Trouble> {
        Ok(match self.set.at(path) {
            Some((i, Asked::Put { .. })) => After::New(i),
            Some(_) => After::Nothing,
            None => match self.before(path)? {
                Found::Present(record) => After::Old(record),
                _ => After::Nothing,
            },
        })
    }

    fn octets(&mut self, after: After) -> Result<Option<Cow<'s, [u8]>>, Trouble> {
        Ok(match after {
            After::New(i) => match self.set.changes.get(i) {
                Some(Asked::Put { octets, .. }) => Some(Cow::Borrowed(*octets)),
                _ => None,
            },
            After::Old(record) => Some(Cow::Owned(self.disk.record(&record)?)),
            After::Nothing => None,
        })
    }

    /// The record that is at a path once the set is made.
    fn record_after(&mut self, path: &Path) -> Result<Option<Cow<'s, [u8]>>, Trouble> {
        let after = self.after(path)?;
        self.octets(after)
    }

    /// The record that a change's path had before the set.
    fn old_record(&mut self, i: usize) -> Result<Option<Vec<u8>>, Trouble> {
        match self.old.get(i).copied().flatten() {
            Some(record) => self.disk.record(&record).map(Some),
            None => Ok(None),
        }
    }

    fn is_new(&self, path: &Path) -> bool {
        self.set.at(path).is_some_and(|(i, change)| {
            matches!(change, Asked::Put { .. }) && self.old.get(i).copied().flatten().is_none()
        })
    }

    /// Whether the numbers after `old` up to `new` are all new grants of the
    /// set, below `levels` or at the first level.
    fn all_new(
        &self,
        object: &ObjectKey,
        generation: NonZeroU8,
        levels: Option<&Levels>,
        old: u32,
        new: u32,
    ) -> bool {
        // More than there are changes can't all be there.
        let few = new.saturating_sub(old) as usize <= self.set.changes.len();
        few && (old..new).all(|number| {
            below(levels, number + 1).is_some_and(|levels| {
                let object = *object;
                let key = Key::Grant {
                    object,
                    generation,
                    levels,
                };
                self.is_new(&key.path())
            })
        })
    }

    // ---- The rules -------------------------------------------------------

    fn put(&mut self, i: usize, key: &Key, octets: &[u8]) -> Result<(), Stop> {
        let wrong = |why| Err(invalid(why, i).into());
        match key {
            Key::Realm => {
                // `submit` was refused before, by its writer.
                let Ok(Entry::Realm(realm)) = record::decode(octets) else {
                    return wrong(Why::RECORD);
                };
                if !matches!(self.writer, Writer::Founder | Writer::Ceremony) {
                    return wrong(Why::REALM_RECORD);
                }
                if realm.realm != self.realm.octets() {
                    return wrong(Why::OTHER_REALM);
                }
                // Every certificate of the realm has its name.
                let old = self.old_record(i)?;
                let old = old.as_deref().and_then(settings);
                if old.is_some_and(|old| old.domain != *realm.domain) {
                    return wrong(Why::FIXED);
                }
            }
            Key::Head(object) => {
                let Some(new) = head(octets) else {
                    return wrong(Why::RECORD);
                };
                let old = self.old_record(i)?;
                if let Err(why) = self.head_put(object, &new, old.as_deref().and_then(head))? {
                    return wrong(why);
                }
            }
            Key::Grant {
                object,
                generation,
                levels,
            } => {
                let Some(new) = grant(octets) else {
                    return wrong(Why::RECORD);
                };
                let old = self.old_record(i)?.as_deref().and_then(grant);
                let place = (object, *generation, levels);
                if let Err(why) = self.grant_put(place, &new, old)? {
                    return wrong(why);
                }
            }
            Key::IssuerHead(_) => {
                let old = self.old_record(i)?;
                if old.is_some_and(|old| issuer(&old) != issuer(octets)) {
                    return wrong(Why::FIXED);
                }
            }
            Key::Certificate { issuer: part, .. } => {
                let head = self.record_after(&Key::IssuerHead(*part).path())?;
                if head.and_then(|h| issuer(&h)) != issuer(octets) {
                    return wrong(Why::ISSUER);
                }
            }
            // A record's own check has a setting's bounds, and only a client
            // with the bit `settings` comes this far with one.
            Key::TokenKey(_)
            | Key::RealmSettings
            | Key::NodeSettings(_)
            | Key::Principal(_)
            | Key::Template(_)
            | Key::Policy(_)
            | Key::Schema(_) => {}
        }
        Ok(())
    }

    fn delete(&mut self, i: usize, key: &Key) -> Result<(), Stop> {
        let wrong = |why| Err(invalid(why, i).into());
        match key {
            Key::Realm => wrong(Why::REALM_RECORD),
            Key::Head(_) | Key::IssuerHead(_) => wrong(Why::HEAD_DELETED),
            Key::Grant { levels, .. } if self.is_beneath(&key.path(), levels)? => {
                wrong(Why::BENEATH)
            }
            _ => Ok(()),
        }
    }

    fn head_put(
        &mut self,
        object: &ObjectKey,
        new: &Head,
        old: Option<Head>,
    ) -> Result<Result<(), Why>, Trouble> {
        // The highest number that was used in the new generation.
        let used = match old {
            None if new.generation != 1 => return Ok(Err(Why::GENERATION)),
            None => 0,
            Some(old) => {
                if (old.object, old.object_type) != (new.object, new.object_type) {
                    return Ok(Err(Why::FIXED));
                }
                if new.generation == old.generation {
                    old.highest
                } else if old.generation.checked_add(1) == Some(new.generation)
                    && self.is_revoked(object, old.generation)?
                {
                    0
                } else {
                    return Ok(Err(Why::GENERATION));
                }
            }
        };
        let Some(generation) = NonZeroU8::new(new.generation) else {
            return Ok(Err(Why::GENERATION));
        };
        let right =
            new.highest >= used && self.all_new(object, generation, None, used, new.highest);
        Ok(if right { Ok(()) } else { Err(Why::INDEX) })
    }

    /// Whether a whole generation of an object's grants is revoked once the
    /// set is made.
    fn is_revoked(&mut self, object: &ObjectKey, generation: u8) -> Result<bool, Trouble> {
        let Some(generation) = NonZeroU8::new(generation) else {
            return Ok(false);
        };
        let Some(levels) = Levels::new(1, 0, 0) else {
            return Ok(false);
        };
        let key = Key::Grant {
            object: *object,
            generation,
            levels,
        };
        let path = key.path();
        // The tree's number, the object's 24 octets and the generation.
        let whole = |prefix: &Prefix| prefix.bits() <= 26 * 8;
        if let Some((_, change)) = self.set.at(&path) {
            return Ok(matches!(change, Asked::Revoke { prefix, .. } if whole(prefix)));
        }
        let found = self.before(&path)?;
        Ok(matches!(found, Found::Revoked { prefix, .. } if whole(&prefix)))
    }

    fn grant_put(
        &mut self,
        (object, generation, levels): (&ObjectKey, NonZeroU8, &Levels),
        new: &Grant,
        old: Option<Grant>,
    ) -> Result<Result<(), Why>, Trouble> {
        let at = |levels: Levels| {
            let object = *object;
            let key = Key::Grant {
                object,
                generation,
                levels,
            };
            key.path()
        };
        let head_path = Key::Head(*object).path();
        // The whole ID, since a key holds 24 octets of it (rule 6).
        let octets = self.record_after(&head_path)?;
        let Some(head_now) = octets.as_deref().and_then(head) else {
            return Ok(Err(Why::HEAD));
        };
        if head_now.object != new.object {
            return Ok(Err(Why::HEAD));
        }
        let used = match &old {
            Some(old) => {
                let fixed = |g: &Grant| (g.object, g.grantee, g.issuer, g.epoch);
                if fixed(old) != fixed(new) {
                    return Ok(Err(Why::FIXED));
                }
                if new.may_pass_on > old.may_pass_on {
                    return Ok(Err(Why::PASSES));
                }
                old.highest_child
            }
            None => {
                if let Err(why) = self.new_grant(generation, levels, new, &head_now, &at)? {
                    return Ok(Err(why));
                }
                0
            }
        };
        let (from, to) = (used.into(), new.highest_child.into());
        if from > to || !self.all_new(object, generation, Some(levels), from, to) {
            return Ok(Err(Why::INDEX));
        }
        let key = Key::template(&aspis_tree::Hash::from_octets(new.template));
        let hash = match self.after(&key.path())? {
            After::New(i) => match self.set.changes.get(i) {
                Some(Asked::Put { hash, .. }) => Some(*hash),
                _ => None,
            },
            After::Old(record) => Some(record.hash),
            After::Nothing => None,
        };
        if hash.map(|h| h.octets()) != Some(new.template) {
            return Ok(Err(Why::TEMPLATE));
        }
        Ok(Ok(()))
    }

    fn new_grant(
        &mut self,
        generation: NonZeroU8,
        levels: &Levels,
        new: &Grant,
        head_now: &Head,
        at: &impl Fn(Levels) -> Path,
    ) -> Result<Result<(), Why>, Trouble> {
        if head_now.generation != generation.get() {
            return Ok(Err(Why::GENERATION));
        }
        // Whoever counts its number: the grant above, or the head.
        let counter = match above(levels) {
            Some(above) => at(above),
            None => {
                let object = ObjectKey::of(&ObjectId::from_octets(new.object));
                Key::Head(object).path()
            }
        };
        let count = |octets: &[u8]| {
            let of_grant = || grant(octets).map(|g| g.highest_child.into());
            head(octets).map(|h| h.highest).or_else(of_grant)
        };
        // Every grant above it is live, and may be passed on this far, however
        // much further those between once could be.
        let mut next = above(levels);
        let mut fewest = new.may_pass_on;
        while let Some(levels) = next {
            let octets = self.record_after(&at(levels))?;
            let Some(g) = octets.as_deref().and_then(grant) else {
                return Ok(Err(Why::ABOVE));
            };
            if g.may_pass_on <= fewest {
                return Ok(Err(Why::ABOVE));
            }
            // At most the largest that it was compared with.
            fewest += 1;
            if g.object != new.object {
                return Ok(Err(Why::HEAD));
            }
            next = above(&levels);
        }
        // The counter is raised in the same set, from below this number to it
        // or past it. That none is left out is the counter's own rule.
        let number = last_level(levels);
        let raised = match self.set.at(&counter) {
            Some((i, Asked::Put { octets, .. })) => {
                let was = self.old_record(i)?;
                let was = was.as_deref().filter(|was| {
                    // A new generation counts from 0.
                    head(was).is_none_or(|h| h.generation == generation.get())
                });
                let was = was.and_then(count).unwrap_or(0);
                count(octets).is_some_and(|now| was < number && number <= now)
            }
            _ => false,
        };
        if !raised {
            return Ok(Err(Why::INDEX));
        }
        let grantee = Key::Principal(ObjectId::from_octets(new.grantee));
        if matches!(self.after(&grantee.path())?, After::Nothing) {
            return Ok(Err(Why::GRANTEE));
        }
        if self.set.next != Some(self.epoch) || new.epoch != self.epoch {
            return Ok(Err(Why::EPOCH));
        }
        Ok(Ok(()))
    }

    /// Whether anything is beneath a grant once the set is made. A marker
    /// counts: the branch then has to be revoked as a whole.
    fn is_beneath(&mut self, path: &Path, levels: &Levels) -> Result<bool, Trouble> {
        // The octets before the levels, and those of the levels in use.
        let octets = 26 + 1 + 2 * u16::from(levels.depth());
        let Some(under) = Prefix::new(path, octets * 8) else {
            return Ok(false);
        };
        let mut cursor = Cursor::new(self.top, under, None);
        // The grant itself comes first. Each one beneath it is deleted by the
        // set, or the walk ends.
        for _ in 0..=self.set.changes.len() + 1 {
            let next = cursor.next(self.disk).map_err(trouble)?;
            match next {
                None => break,
                Some(Item::Leaf { path, .. })
                    if matches!(self.set.at(&path), Some((_, Asked::Delete { .. }))) => {}
                Some(_) => return Ok(true),
            }
        }
        // A new one beneath it needs a live grant above, so only a new marker
        // is left.
        let first = self.set.changes.iter().any(|c| match c {
            Asked::Revoke { prefix, .. } => under.covers(prefix.first()),
            _ => false,
        });
        Ok(first)
    }
}

fn present(found: Found) -> Option<RecordRef> {
    match found {
        Found::Present(record) => Some(record),
        _ => None,
    }
}

/// The changes as the tree's library takes them, with where each record is.
pub(crate) fn changes(set: &Set<'_>, places: &[u32]) -> Vec<Change> {
    let mut places = places.iter();
    let changes = set.changes.iter().map(|change| match change {
        Asked::Put {
            path,
            octets,
            hash,
            was,
            ..
        } => Change::Put {
            path: *path,
            record: RecordRef {
                hash: *hash,
                // At most `RECORD_MAX`.
                len: octets.len() as u32,
                at: aspis_tree::Addr(places.next().copied().unwrap_or(0).into()),
            },
            was: was.map_or(Was::Absent, Was::Record),
        },
        Asked::Delete { path, was, .. } => Change::Delete {
            path: *path,
            was: Was::Record(*was),
        },
        Asked::Revoke { prefix, .. } => Change::Revoke { prefix: *prefix },
    });
    changes.collect()
}
