// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Commits, promotion, and what mount does with working versions (ADR 0077,
//! rules 2 and 3).
//!
//! **A commit** flags the working header of every object it is of, all in
//! one step, and makes that durable. A flagged version is the committed
//! one, wherever its records are. Since no checkpoint falls within the
//! step, a crash leaves every flag or none.
//!
//! A small commit is a transaction in the intent log, with one flush. It
//! has every working record of its objects, as the tree has them. A commit
//! that is larger than a transaction, or finds too little room in the log
//! or on the volume, is a checkpoint.
//!
//! **Promotion** then puts the records where committed ones are, one a
//! step, so that the working version is free for the next change. It keeps
//! nothing in memory but the object's ID: what the tree holds says what is
//! left. So it goes on from wherever a crash left it, and may wait.
//!
//! - Of a deleted object, every record goes, the headers last.
//! - Of any other, the committed pages from the floor on go, and then the
//!   floor. Then each working record takes the committed one's place, and
//!   at last the header does.
//!
//! What a promotion frees is held for two checkpoints, as every committed
//! page is: the durable root records may name it.

use aspis_object_id::ObjectId;

use crate::{
    BlockDevice, Error, Source,
    format::{
        key::{Key, Part},
        log::MAX_SET,
        record::{DELETED, NO_FLOOR, ObjectHeader, Value},
    },
    object::past,
    reserve::Reservation,
    store::{MAX_PROMOTING, Record, Store, Versions},
};

/// The working headers that a commit flags.
pub(crate) struct Set {
    headers: [Option<(ObjectId, ObjectHeader)>; MAX_SET],
    count: usize,
}

impl Set {
    pub(crate) const NONE: Self = Self {
        headers: [None; MAX_SET],
        count: 0,
    };

    pub(crate) fn add(&mut self, id: ObjectId, header: ObjectHeader) -> Result<(), Error> {
        let place = self.headers.get_mut(self.count);
        *place.ok_or(Error::Corrupt)? = Some((id, header));
        self.count += 1;
        Ok(())
    }

    pub(crate) const fn len(&self) -> u64 {
        self.count as u64
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = (ObjectId, ObjectHeader)> + '_ {
        self.headers.iter().flatten().copied()
    }
}

impl<D: BlockDevice, S: Source> Store<'_, D, S> {
    /// Makes every change so far of these objects durable, their deletion
    /// too: of all of them, or, after a crash or an error, of none. When
    /// this returns `Ok`, it is durable. An object without changes already
    /// is.
    ///
    /// - `Invalid`: no object, more than 16
    ///   ([`MAX_SET`](crate::format::log::MAX_SET)), or one of them twice.
    /// - `NoSuchObject`: one of them isn't there. No object is committed.
    /// - `Media`: whether the commit is durable shows only at the next
    ///   mount, if the volume is offline. If it isn't, nothing changed.
    pub fn commit(&mut self, objects: &[ObjectId]) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        let set = self.check_set(objects)?;
        if set.count == 0 {
            return Ok(());
        }
        while self.promoting.len() + set.count > MAX_PROMOTING {
            let oldest = self.promoting.first().ok_or(Error::Corrupt)?;
            self.finish(oldest)?;
        }

        let blocks = self.engine.log_size(set.all().map(|(id, _)| id))?;
        self.begin_step_with(set.len(), blocks.unwrap_or(0) as u64)?;
        // The step takes some of what is free, and a mount that replays the
        // commit needs some.
        let most = self.most_nodes();
        let engine = &self.engine;
        let need = |b| engine.step_cost(set.len()) + b as u64 + engine.replay_room(most);
        let free = engine.tree.space().free();
        let blocks = blocks.filter(|&b| engine.log_has_room(b) && need(b) <= free);
        self.flag(&set)?;
        self.make_durable(&set, blocks)?;
        for (id, _) in set.all() {
            self.promoting.add(id)?;
        }
        Ok(())
    }

    /// Makes the flags that a commit just set durable. Until then they are
    /// only in memory, and an error takes the volume offline. `blocks` is
    /// what they take in the log, if that is where they go.
    fn make_durable(&mut self, set: &Set, blocks: Option<usize>) -> Result<(), Error> {
        let Some(blocks) = blocks else {
            return self.checkpoint();
        };
        let ids = set.all().map(|(id, _)| id);
        let logged = self.engine.append_commit(ids, blocks);
        logged.map_err(|e| self.abandon(e))
    }

    /// Checks the objects of a commit, and gives those that have changes.
    fn check_set(&mut self, objects: &[ObjectId]) -> Result<Set, Error> {
        if objects.is_empty() || objects.len() > MAX_SET {
            return Err(Error::Invalid);
        }
        let mut rest = objects;
        while let [id, after @ ..] = rest {
            if after.contains(id) {
                return Err(Error::Invalid);
            }
            rest = after;
        }
        let mut set = Set::NONE;
        for id in objects {
            let versions = self.versions(*id)?;
            if let Some(header) = versions.uncommitted() {
                set.add(*id, header)?;
            } else if versions.live().is_none() {
                return Err(Error::NoSuchObject);
            }
        }
        Ok(set)
    }

    /// Promotes committed objects, the oldest commit first, for at most
    /// `budget` steps of one record each. Returns whether some are left.
    ///
    /// The server calls it when it has nothing else to do. Without it,
    /// commits and changes that need the promotion do it themselves. That
    /// takes as long as the commit was large, so before one the server
    /// calls [`work_on`](Self::work_on).
    ///
    /// After an error in reading, the object it was at comes last in the
    /// next call.
    pub fn work(&mut self, budget: u64) -> Result<bool, Error> {
        self.engine.tree.check_online()?;
        for _ in 0..budget {
            let Some(oldest) = self.promoting.first() else {
                return Ok(false);
            };
            match self.promote(oldest) {
                Ok(true) => self.promoting.remove(oldest),
                Ok(false) => {}
                Err(e) => {
                    self.promoting.postpone();
                    return Err(e);
                }
            }
        }
        Ok(self.promoting.first().is_some())
    }

    /// Promotes one object for at most `budget` steps of one record each.
    /// Returns whether some of its promotion is left. For any object that
    /// has none, there or not, that is false.
    ///
    /// A change of an object finishes its promotion first, however long
    /// that takes. So the server calls this before it makes one, as often as
    /// it takes, and serves faults between the calls.
    pub fn work_on(&mut self, id: ObjectId, budget: u64) -> Result<bool, Error> {
        self.engine.tree.check_online()?;
        for _ in 0..budget {
            if self.promote(id)? {
                self.promoting.remove(id);
                return Ok(false);
            }
        }
        Ok(self.versions(id)?.promoting().is_some())
    }

    /// Promotes an object to the end.
    pub(crate) fn finish(&mut self, id: ObjectId) -> Result<(), Error> {
        // Each step takes a record away, or is one of the last two.
        while !self.promote(id)? {}
        self.promoting.remove(id);
        Ok(())
    }

    /// One step of an object's promotion. True if it was the last.
    fn promote(&mut self, id: ObjectId) -> Result<bool, Error> {
        let versions = self.versions(id)?;
        let Some(header) = versions.promoting() else {
            return Ok(true);
        };
        if header.flags & DELETED != 0 {
            return self.promote_deletion(id, &versions);
        }
        if header.floor != NO_FLOOR {
            let first = Key::new(id, Part::Page(header.floor), false);
            if let Some((key, page @ Record::Page(_))) = self.next_record(&first)? {
                self.drop_record(&key, &page, false)?;
            } else {
                let header = ObjectHeader {
                    floor: NO_FLOOR,
                    ..header
                };
                self.put_header(id, true, header)?;
            }
            return Ok(false);
        }
        if let Some((key, record)) = self.next_record(&Key::new(id, Part::Page(0), true))? {
            self.promote_record(&key, &record)?;
            return Ok(false);
        }

        let header = ObjectHeader {
            commits: header.commits.saturating_add(1),
            flags: 0,
            ..header
        };
        let after = Versions {
            committed: Some(header),
            working: None,
        };
        self.begin_step(2)?;
        let key = Key::new(id, Part::Header, false);
        let tree = &mut self.engine.tree;
        tree.insert_or_replace(&key, &Value::Header(header))?;
        self.remove_after(&key.with_working(true))?;
        self.recharge(versions.reserved(), after.reserved())?;
        Ok(true)
    }

    /// Removes one record of a deleted object, or at last its headers.
    fn promote_deletion(&mut self, id: ObjectId, versions: &Versions) -> Result<bool, Error> {
        for working in [false, true] {
            let first = Key::new(id, Part::Page(0), working);
            if let Some((key, record)) = self.next_record(&first)? {
                self.drop_record(&key, &record, false)?;
                return Ok(false);
            }
        }
        self.begin_step(2)?;
        let key = Key::new(id, Part::Header, false);
        self.engine.tree.remove(&key)?;
        self.remove_after(&key.with_working(true))?;
        self.recharge(versions.reserved(), Reservation::NONE)?;
        Ok(true)
    }

    /// Puts a working record in the place of the committed one, in one step:
    /// a checkpoint between the two changes would name its page twice, or
    /// lose it.
    fn promote_record(&mut self, key: &Key, record: &Record) -> Result<(), Error> {
        self.begin_step(2)?;
        let place = key.with_working(false);
        let old = self.record_at(&place)?;
        let tree = &mut self.engine.tree;
        match record {
            Record::Tombstone => {
                tree.remove(&place)?;
            }
            Record::Header(_) => return Err(self.abandon(Error::Corrupt)),
            _ => tree.insert_or_replace(&place, &record.value())?,
        }
        self.remove_after(key)?;
        if let Record::Page(old) = &old {
            self.release(old, false)?;
        }
        // The new record reserves what it did where it was.
        self.recharge(old.reserved(), Reservation::NONE)
    }

    /// Removes a record, as the second change of a step.
    fn remove_after(&mut self, key: &Key) -> Result<(), Error> {
        let removed = self.engine.tree.remove(key);
        removed.map(|_| ()).map_err(|e| self.abandon(e))
    }

    /// Drops an object's working version, which nobody committed: its
    /// header last, since every other record belongs to it.
    pub(crate) fn drop_working(&mut self, id: ObjectId, versions: &Versions) -> Result<(), Error> {
        let first = Key::new(id, Part::Page(0), true);
        let mut begun = false;
        let done = self.drop_from(&first, false, u64::MAX, &mut begun);
        let done = done.and_then(|()| self.begin_step(1)).and_then(|()| {
            let header = Key::new(id, Part::Header, true);
            self.engine.tree.remove(&header)
        });
        done.map_err(|e| self.end_early(begun, e))?;
        let after = Versions {
            working: None,
            ..*versions
        };
        self.recharge(versions.reserved(), after.reserved())
    }

    /// What mount does with the working versions it finds, of which there
    /// are `left`: finishes those that are committed, and drops the others.
    /// Returns how many of each there were.
    pub(crate) fn settle(&mut self, mut left: u64) -> Result<(u64, u64), Error> {
        let (mut finished, mut dropped) = (0, 0);
        let mut from = Key::MIN;
        while left > 0 {
            let next = self.engine.tree.at_or_after(&from)?;
            let Some(id) = next.map(|(key, _)| key.object) else {
                break;
            };
            let versions = self.versions(id)?;
            if versions.promoting().is_some() {
                self.finish(id)?;
                finished += 1;
                left -= 1;
            } else if versions.uncommitted().is_some() {
                self.drop_working(id, &versions)?;
                dropped += 1;
                left -= 1;
            }
            from = past(id);
        }
        Ok((finished, dropped))
    }
}
