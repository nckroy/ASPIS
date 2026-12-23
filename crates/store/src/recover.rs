// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Recovery (ADR 0077, rule 2): how a mount brings a volume to its last
//! commit.
//!
//! 1. Objects whose commit is in the tree are promoted, and every other
//!    working version is dropped (`settle`).
//! 2. The log's transactions are replayed, in order. A commit's records go
//!    back in the tree as an uncommitted working version, a step each.
//!    Then one step flags them and moves the log's place on, and they are
//!    promoted.
//! 3. Every counter's mark is raised ([`raise`]).
//! 4. A checkpoint starts a new log.
//!
//! A volume may be too full for that, so there may be a checkpoint before
//! any step. It keeps the place of the first transaction that isn't
//! replayed, and the crash that follows it is like any other: a commit that
//! was half replayed is an uncommitted version, which step 1 drops.
//!
//! Until step 4, whatever recovery frees is held, even a block that no root
//! record names: the log may name it.
//!
//! [`raise`]: Store::raise_marks

use aspis_object_id::ObjectId;

use crate::{
    BlockDevice, Error, Source,
    commit::Set,
    format::{
        key::{Key, Part},
        log::Position,
        record::{COMMITTED, ObjectHeader},
    },
    intent::Entry,
    mount::MountReport,
    reserve::Reservation,
    store::{Record, Store, Versions, pages_of},
};

impl<D: BlockDevice, S: Source> Store<'_, D, S> {
    /// All of recovery, on a volume that was just opened.
    pub(crate) fn recover(&mut self, report: &mut MountReport) -> Result<(), Error> {
        self.engine.tree.space.hold_all(true);
        self.engine.clears_head = true;
        (report.finished, report.dropped) = self.settle(report.totals.working)?;
        while let Some(rest) = self.engine.rest {
            self.replay(rest.position)?;
            report.replayed += 1;
        }
        let raised = self.raise_marks()?;
        self.checkpoint()?;
        if raised {
            // Numbers may be issued once this returns. If the disk loses
            // the newest root record after all, the older one has to have
            // the raised marks too, or the next mount raises the same marks
            // to the same numbers.
            self.checkpoint()?;
        }
        self.engine.clears_head = false;
        self.engine.tree.space.hold_all(false);
        Ok(())
    }

    /// Replays the transaction at `start`.
    fn replay(&mut self, start: Position) -> Result<(), Error> {
        let mut set = Set::NONE;
        let mut at = start;
        loop {
            let (next, last) = self.engine.read_log(&at)?;
            let mut index = 0;
            while let Some(entry) = self.engine.log_entry(index) {
                match entry {
                    Entry::Counter(authority, mark) => self.replay_mark(&authority, mark)?,
                    Entry::Record(key, Record::Header(header)) => {
                        self.replay_header(key.object, header)?;
                        set.add(key.object, header)?;
                    }
                    Entry::Record(key, record) => self.replay_record(&key, &record)?,
                }
                index += 1;
            }
            at = next;
            if last {
                break;
            }
        }
        self.begin_step(set.len())?;
        self.flag(&set)?;
        self.engine.replayed(at);
        for (id, _) in set.all() {
            self.finish(id)?;
        }
        Ok(())
    }

    /// Gives an object the working version that a commit had, still
    /// uncommitted.
    fn replay_header(&mut self, id: ObjectId, header: ObjectHeader) -> Result<(), Error> {
        let versions = self.versions(id)?;
        let pages = versions.committed.map_or(0, |c| pages_of(c.size));
        if versions.working.is_some() || !header.ends(pages) {
            return Err(Error::Corrupt);
        }
        let header = ObjectHeader {
            flags: header.flags & !COMMITTED,
            ..header
        };
        let after = Versions {
            working: Some(header),
            ..versions
        };
        let (old, new) = (versions.reserved(), after.reserved());
        self.check_room(old, new)?;
        self.put_header(id, true, header)?;
        self.recharge(old, new)
    }

    /// Puts back another record of the working version.
    fn replay_record(&mut self, key: &Key, record: &Record) -> Result<(), Error> {
        self.check_room(Reservation::NONE, record.reserved())?;
        self.begin_step(1)?;
        if let Record::Page(page) = record {
            // Each version of a page has a block of its own.
            let committed = self.record_at(&key.with_working(false))?;
            if matches!(committed, Record::Page(old) if old.address == page.address) {
                return Err(Error::Corrupt);
            }
            self.engine.tree.space.keep(page.address);
        }
        self.engine.tree.insert_or_replace(key, &record.value())?;
        self.recharge(Reservation::NONE, record.reserved())
    }

    /// The headers of the objects of a commit are flagged, in one step that
    /// the caller began. Then their working versions are the committed
    /// ones.
    pub(crate) fn flag(&mut self, set: &Set) -> Result<(), Error> {
        for (i, (id, mut header)) in set.all().enumerate() {
            header.flags |= COMMITTED;
            let key = Key::new(id, Part::Header, true);
            let value = Record::Header(header);
            let put = self.engine.tree.insert_or_replace(&key, &value.value());
            put.map_err(|e| self.end_early(i > 0, e))?;
        }
        Ok(())
    }
}
