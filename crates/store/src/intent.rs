// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The intent log of a mounted volume (ADR 0077, rule 2): its blocks, what
//! is appended to it, and what a mount finds in it.
//!
//! **Appending.** The next block's address is always taken, since the block
//! before it, or the root record, names it. A transaction goes to that
//! block and to new ones, and one flush makes it durable, with every page
//! written before it. So a crash can leave a log without the pages it
//! names, and a mount reads each of those before it takes the transaction.
//!
//! **What a mount finds** is every transaction from the root record on, up
//! to the first that isn't whole. Until recovery has replayed one, its
//! blocks and the pages it names are kept: by a checkpoint too, which then
//! writes a root record with the log's place instead of a new log.
//!
//! The octets are [`format::log`](mod@crate::format::log)'s.

use aspis_object_id::{ObjectId, Uuid};

use crate::{
    BlockDevice, Error, Source,
    engine::Engine,
    format::{
        key::{Key, Part},
        log::{
            self, Item, LogRef, LogSize, LogWriter, MAX_LOG_BLOCKS, MAX_SET,
            MAX_TRANSACTION_BLOCKS, Position, Transaction,
        },
        record::Value,
    },
    memory::Buffers,
    store::Record,
    tree::Tree,
    witness::Seen,
};

/// The blocks of the log since the last checkpoint: those written, and the
/// one the next write goes to.
pub(crate) struct LogBlocks {
    addresses: [u64; MAX_LOG_BLOCKS as usize + 1],
    count: usize,
}

impl LogBlocks {
    pub(crate) const fn new(head: u64) -> Self {
        let mut addresses = [0; MAX_LOG_BLOCKS as usize + 1];
        let [first, ..] = &mut addresses;
        *first = head;
        Self {
            addresses,
            count: 1,
        }
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = u64> + '_ {
        self.addresses.iter().take(self.count).copied()
    }

    fn push(&mut self, address: u64) -> Result<(), Error> {
        *self.addresses.get_mut(self.count).ok_or(Error::Corrupt)? = address;
        self.count += 1;
        Ok(())
    }
}

/// The transactions that recovery has found and not yet replayed.
#[derive(Clone, Copy)]
pub(crate) struct Rest {
    /// Where the next one starts.
    pub(crate) position: Position,
    /// The index after the last one's.
    end: u64,
}

/// How large a log and a transaction get. Tests make both smaller, to see
/// commits of both kinds in small volumes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) log: u64,
    pub(crate) transaction: usize,
}

impl Limits {
    pub(crate) const FORMAT: Self = Self {
        log: MAX_LOG_BLOCKS,
        transaction: MAX_TRANSACTION_BLOCKS,
    };
}

/// What a log block says, copied out of it.
// There is no allocator to box the record with, and one at a time.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Entry {
    Record(Key, Record),
    Counter(Uuid, u64),
}

/// The working records of the objects of a commit, in the log's order.
struct Records {
    /// In ascending order.
    ids: [Option<ObjectId>; MAX_SET],
    at: usize,
    /// The last one that was passed.
    last: Option<Key>,
}

impl Records {
    fn new(objects: impl Iterator<Item = ObjectId>) -> Self {
        let mut ids = [None; MAX_SET];
        for (place, id) in ids.iter_mut().zip(objects) {
            *place = Some(id);
        }
        ids.sort_unstable_by_key(|id| (id.is_none(), *id));
        Self {
            ids,
            at: 0,
            last: None,
        }
    }

    /// The next record's key, and its value's length.
    fn peek<D: BlockDevice, S: Source>(
        &mut self,
        tree: &mut Tree<'_, D, S>,
    ) -> Result<Option<(Key, usize)>, Error> {
        while let Some(Some(id)) = self.ids.get(self.at).copied() {
            let next = match self.last.filter(|k| k.object == id) {
                Some(last) => tree.after(&last)?,
                None => tree.at_or_after(&Key::new(id, Part::Header, true))?,
            };
            // Working records are an object's last ones.
            if let Some((key, value)) = next.filter(|(k, _)| k.object == id) {
                return Ok(Some((key, value.octets_len())));
            }
            self.at += 1;
        }
        Ok(None)
    }

    fn pass(&mut self, key: Key) {
        self.last = Some(key);
    }
}

impl<D: BlockDevice, S: Source> Engine<'_, D, S> {
    /// How many blocks of the log the working records of these objects
    /// take. `None` if a transaction doesn't have that many.
    pub(crate) fn log_size(
        &mut self,
        objects: impl Iterator<Item = ObjectId>,
    ) -> Result<Option<usize>, Error> {
        let mut records = Records::new(objects);
        let mut size = LogSize::new();
        while let Some((key, len)) = records.peek(&mut self.tree)? {
            size.add(key.object, len);
            if size.blocks() > self.limits.transaction {
                return Ok(None);
            }
            records.pass(key);
        }
        Ok(Some(size.blocks()))
    }

    /// Whether the log has room for so many blocks more.
    pub(crate) fn log_has_room(&self, blocks: usize) -> bool {
        self.position.index + blocks as u64 <= self.limits.log
    }

    /// How many blocks the log has since the last checkpoint.
    pub(crate) fn log_len(&self) -> u64 {
        self.position.index
    }

    /// Appends the commit of these objects, which takes `blocks`, and makes
    /// it durable.
    pub(crate) fn append_commit(
        &mut self,
        objects: impl Iterator<Item = ObjectId>,
        blocks: usize,
    ) -> Result<(), Error> {
        let Self { tree, work, .. } = self;
        let uuid = tree.volume().uuid;
        let mut records = Records::new(objects);
        for n in 1..=blocks {
            let block = &mut work.io.0;
            let mut writer = LogWriter::new(block, &self.position, n == 1);
            let mut left = records.peek(tree)?;
            while let Some((key, _)) = left {
                let value = tree.get(&key)?.ok_or(Error::Corrupt)?;
                match writer.record(&key, &value) {
                    Ok(()) => records.pass(key),
                    Err(crate::format::EditError::NoRoom) => break,
                    Err(_) => return Err(Error::Corrupt),
                }
                left = records.peek(tree)?;
            }
            // The size was counted before, and nothing changed since.
            if left.is_none() != (n == blocks) {
                return Err(Error::Corrupt);
            }
            let next = tree.space.allocate().ok_or(Error::NoSpace)?;
            let done = writer.finish(next, n == blocks);
            done.map_err(|_| Error::Corrupt)?;
            let (at, block) = (&self.position, &mut work.io.0);
            let position = log::seal(&mut tree.sealer(), &uuid, at, block)?;
            tree.device.write(self.position.address, &work.io)?;
            tree.news = true;
            self.log.push(next)?;
            self.position = position;
        }
        self.end_append()
    }

    /// Makes what was appended durable.
    fn end_append(&mut self) -> Result<(), Error> {
        self.tree.device.flush()?;
        self.witness_log();
        Ok(())
    }

    /// Writes down how far the log of the last root record is durable.
    pub(crate) fn witness_log(&mut self) {
        let seen = Seen::new(&self.work.root, &self.position);
        self.witness.note(&seen);
    }

    /// Appends an authority's new mark, and makes it durable.
    pub(crate) fn append_counter(&mut self, authority: &Uuid, mark: u64) -> Result<(), Error> {
        let Self { tree, work, .. } = self;
        let uuid = tree.volume().uuid;
        let mut writer = LogWriter::new(&mut work.io.0, &self.position, true);
        let put = writer.counter(authority, mark);
        put.map_err(|_| Error::Corrupt)?;
        let next = tree.space.allocate().ok_or(Error::NoSpace)?;
        writer.finish(next, true).map_err(|_| Error::Corrupt)?;
        let (at, block) = (&self.position, &mut work.io.0);
        let position = log::seal(&mut tree.sealer(), &uuid, at, block)?;
        tree.device.write(self.position.address, &work.io)?;
        tree.news = true;
        self.log.push(next)?;
        self.position = position;
        self.end_append()
    }

    /// Finds the transactions of the log, and marks their blocks and the
    /// pages they name. Mount calls it once, after the tree was walked.
    ///
    /// Returns why the log ended, if it ended in something that says it is
    /// a part of it: a commit that a crash cut off, which never returned,
    /// or damage. What it named is held until the next checkpoint.
    ///
    /// `Older` if the log doesn't get as far as `seen`, which a witness says
    /// it was.
    pub(crate) fn find_log(&mut self, seen: Option<&Seen>) -> Result<Option<Error>, Error> {
        let first = self.position;
        let mut reached = seen.is_none();
        let cut = loop {
            reached |= seen.is_some_and(|seen| seen.is_at(&self.position));
            let count = self.log.count;
            match self.check_transaction()? {
                Ok(next) => self.position = next,
                Err(why) => {
                    self.log.count = count;
                    break why;
                }
            }
        };
        if !reached {
            return Err(Error::Older);
        }
        if self.position.index > first.index {
            self.rest = Some(Rest {
                position: first,
                end: self.position.index,
            });
            self.keep_rest()?;
        }
        Ok(cut)
    }

    /// Checks the transaction that starts at the log's position, and every
    /// page that it names. Gives the position after it, or, if there is no
    /// whole one, why not.
    fn check_transaction(&mut self) -> Result<Result<Position, Option<Error>>, Error> {
        let Self { tree, work, .. } = self;
        let volume = *tree.volume();
        let mut at = self.position;
        let mut transaction = Transaction::new();
        loop {
            let begun = at.index > self.position.index;
            if at.index >= MAX_LOG_BLOCKS {
                return Ok(Err(begun.then_some(Error::Corrupt)));
            }
            tree.device.read(at.address, &mut work.log)?;
            let block = &mut work.log.0;
            // Opening a block that isn't right clears it.
            let ours = begun || LogRef::claims(block, tree.key, &at);
            let log = match LogRef::open(block, tree.key, &volume, &at) {
                Ok(log) => log,
                Err(why) => {
                    return Ok(Err(ours.then(|| why.into())));
                }
            };
            let last = match transaction.add(&log) {
                Ok(last) => last,
                Err(why) => return Ok(Err(Some(why.into()))),
            };
            // Each block is used once, or the volume is a hostile one.
            if !tree.space.mark_older(log.next_address()) {
                return Ok(Err(Some(Error::Corrupt)));
            }
            for item in log.items() {
                let Item::Record(key, Value::Page(page)) = item else {
                    continue;
                };
                // A checkpoint since the page was written may have put it
                // in the tree too, in the same object's working version.
                if !tree.space.mark_older(page.address)
                    && tree.get(&key)? != Some(Value::Page(page))
                {
                    return Ok(Err(Some(Error::Corrupt)));
                }
                match tree.read_page(&key.object, key.offset, &page, &mut work.io) {
                    Ok(()) => {}
                    Err(e @ Error::Media) => return Err(e),
                    Err(why) => return Ok(Err(Some(why))),
                }
            }
            self.log.push(log.next_address())?;
            at = log.next();
            if last {
                return Ok(Ok(at));
            }
        }
    }

    /// Makes sure that nothing frees the log, or a page that a transaction
    /// names which isn't replayed yet.
    pub(crate) fn keep_rest(&mut self) -> Result<(), Error> {
        let Some(rest) = self.rest else {
            return Ok(());
        };
        let Self { tree, work, .. } = self;
        let volume = *tree.volume();
        for address in self.log.all() {
            tree.space.keep(address);
        }
        let mut at = rest.position;
        while at.index < rest.end {
            tree.device.read(at.address, &mut work.io)?;
            let log = LogRef::open(&mut work.io.0, tree.key, &volume, &at)?;
            for item in log.items() {
                if let Item::Record(_, Value::Page(page)) = item {
                    tree.space.keep(page.address);
                }
            }
            at = log.next();
        }
        Ok(())
    }

    /// Reads the log's block at `at`, for [`log_entry`](Self::log_entry).
    /// Gives the position after it, and whether a transaction ends with it.
    pub(crate) fn read_log(&mut self, at: &Position) -> Result<(Position, bool), Error> {
        let Self { tree, work, .. } = self;
        tree.device.read(at.address, &mut work.log)?;
        let log = LogRef::open(&mut work.log.0, tree.key, tree.volume(), at)?;
        Ok((log.next(), log.is_last()))
    }

    /// The entry of this number in the block that was read last.
    pub(crate) fn log_entry(&self, index: usize) -> Option<Entry> {
        let item = LogRef::new(&self.work.log.0).items().nth(index)?;
        Some(match item {
            Item::Record(key, value) => Entry::Record(key, Record::of(&value)),
            Item::Counter(authority, mark) => Entry::Counter(authority, mark),
        })
    }

    /// Every transaction before `next` is replayed.
    pub(crate) fn replayed(&mut self, next: Position) {
        self.rest = self.rest.filter(|rest| next.index < rest.end);
        if let Some(rest) = &mut self.rest {
            rest.position = next;
        }
    }
}

/// Holds the log of the older root record, and the pages it names, as far
/// as it can be read.
pub(crate) fn hold_log<D: BlockDevice, S: Source>(tree: &mut Tree<'_, D, S>, work: &mut Buffers) {
    let mut at = work.other.log();
    let volume = *tree.volume();
    tree.space.mark_older(at.address);
    while at.index < MAX_LOG_BLOCKS && tree.device.read(at.address, &mut work.log).is_ok() {
        let Ok(log) = LogRef::open(&mut work.log.0, tree.key, &volume, &at) else {
            break;
        };
        for item in log.items() {
            if let Item::Record(_, Value::Page(page)) = item {
                tree.space.mark_older(page.address);
            }
        }
        at = log.next();
        tree.space.mark_older(at.address);
    }
}
