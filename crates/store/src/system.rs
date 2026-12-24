// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's own records, which are in the root record (ADR 0077, rule 4):
//! the counter table, the persisted seed and the genesis record.
//!
//! **No number is issued twice** (ADR 0070, rule 7), even by a disk that
//! loses a root record it said was durable. Three things see to that:
//!
//! - A new mark is in the log, and flushed, before its block is returned.
//! - Every mount raises each mark by [`RAISE`]. If the root record that
//!   mount takes isn't the newest there was, the newest one is lost with
//!   its log. They had at most 65 marks that the older one's log hasn't,
//!   each for a block of [`MAX_SEQUENCE_BLOCK`] numbers: a quarter of that.
//! - A new row, and a mount's raise, are in both root records before
//!   anything is issued.
//!
//! **The seed, the genesis record and the lock** are never in the log. Each
//! change goes to both root records before it returns, so that no slot keeps
//! the old one. A new lock always comes with a genesis record, in one write:
//! whoever opens one with a passphrase opens the other with it too. No
//! `Debug` prints any.

use aspis_object_id::{Counter, SequenceError, Uuid};

use crate::{
    BlockDevice, Error, LOCK_LEN, Source,
    format::{
        EditError,
        root::{MAX_GENESIS, SEED_LEN},
    },
    store::Store,
};

/// The most numbers in one sequence block.
pub const MAX_SEQUENCE_BLOCK: u32 = 1 << 16;

/// What a mount adds to each mark.
const RAISE: u64 = 1 << 24;

/// A mark is at least this after a mount: the number before the first that
/// is ever minted.
const FIRST_MARK: u64 = aspis_object_id::ObjectId::FIRST_MINTED - 1;

impl<D: BlockDevice, S: Source> Store<'_, D, S> {
    /// Gives an authority a row in the counter table. It is in both root
    /// records when this returns.
    ///
    /// - `Invalid`: the UUID is Nil or Max.
    /// - `Exists`: it has a row. No row ever goes.
    /// - `Full`: there are 64 rows
    ///   ([`MAX_COUNTERS`](crate::format::root::MAX_COUNTERS)).
    pub fn add_authority(&mut self, authority: &Uuid) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        self.new_row(authority)?;
        self.engine.tree.news = true;
        self.checkpoint_twice()
    }

    /// Whether any authority has a row in the counter table.
    pub fn has_authorities(&self) -> bool {
        self.engine.work.root.counters().next().is_some()
    }

    /// Reserves the authority's next `count` numbers, and gives the first
    /// and the last. When this returns, they are durably taken: whatever
    /// happens, no other call gives any of them. There may be gaps between
    /// blocks. A block is shorter than asked only at the counter's end.
    ///
    /// - `Invalid`: `count` is 0 or past [`MAX_SEQUENCE_BLOCK`].
    /// - `NoAuthority`: the authority has no row.
    /// - `Exhausted`: it has no numbers left.
    pub fn reserve_block(&mut self, authority: &Uuid, count: u32) -> Result<(u64, u64), Error> {
        self.engine.tree.check_online()?;
        if count > MAX_SEQUENCE_BLOCK {
            return Err(Error::Invalid);
        }
        let stored = self.mark(authority).ok_or(Error::NoAuthority)?;
        let stored = (stored != 0).then_some(stored);
        let pending = Counter::resume(stored).reserve(count.into());
        let pending = pending.map_err(|e| match e {
            SequenceError::ZeroSize => Error::Invalid,
            SequenceError::Exhausted => Error::Exhausted,
        })?;
        let mark = pending.mark(stored);

        self.begin_step_with(0, 1)?;
        self.set_mark(authority, mark)?;
        if self.engine.log_has_room(1) {
            let logged = self.engine.append_counter(authority, mark);
            logged.map_err(|e| self.abandon(e))?;
        } else {
            self.checkpoint()?;
        }
        pending.recorded().bounds().ok_or(Error::Corrupt)
    }

    /// The persisted seed, if there is one.
    pub fn seed(&self) -> Option<&[u8; SEED_LEN]> {
        self.engine.work.root.seed()
    }

    /// Replaces the persisted seed. When this returns, neither root record
    /// has the old one.
    pub fn replace_seed(&mut self, seed: &[u8; SEED_LEN]) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        self.engine.work.root.set_seed(Some(seed));
        self.engine.tree.news = true;
        self.checkpoint_twice()
    }

    /// The genesis record, which is empty if there is none. What it says is
    /// the key service's.
    pub fn genesis(&self) -> &[u8] {
        self.engine.work.root.genesis()
    }

    /// The lock in the root record: the volume's key, wrapped. What it says
    /// is for whoever opens it.
    pub fn lock(&self) -> [u8; LOCK_LEN] {
        self.engine.work.root.lock()
    }

    /// Replaces the genesis record. When this returns, neither root record
    /// has the old one.
    ///
    /// With `relock`, the volume gets this lock in the same write: after a
    /// crash, each root record has the old record and the old lock, or the
    /// new ones. The volume's key stays as it is.
    ///
    /// `Invalid` if the record is longer than 8,192 octets, or the lock is
    /// all zeros.
    pub fn set_genesis(
        &mut self,
        record: &[u8],
        relock: Option<&[u8; LOCK_LEN]>,
    ) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        if record.len() > MAX_GENESIS || relock == Some(&[0; LOCK_LEN]) {
            return Err(Error::Invalid);
        }
        self.write_genesis(record, relock)
    }

    /// Replaces the genesis record, and gives an authority that has none a row
    /// in the counter table, at mark 0. With `relock`, the volume gets this
    /// lock too, as in [`Self::set_genesis`]. It is all in one write of a root
    /// record: after a crash, each root record has the old record, no row and
    /// the old lock, or everything new. Both have the new when this returns.
    ///
    /// It is for a node that takes a new genesis identity, whose numbers start
    /// again under a new authority (ADR 0070, rule 7). After a refusal nothing
    /// has changed:
    ///
    /// - `Invalid`: the record is longer than 8,192 octets, the lock is all
    ///   zeros, or the UUID is Nil or Max.
    /// - `Exists`: the authority has a row already.
    /// - `Full`: there are 64 rows
    ///   ([`MAX_COUNTERS`](crate::format::root::MAX_COUNTERS)).
    pub fn renew_genesis(
        &mut self,
        record: &[u8],
        authority: &Uuid,
        relock: Option<&[u8; LOCK_LEN]>,
    ) -> Result<(), Error> {
        self.engine.tree.check_online()?;
        if record.len() > MAX_GENESIS || relock == Some(&[0; LOCK_LEN]) {
            return Err(Error::Invalid);
        }
        self.new_row(authority)?;
        // Nothing is refused from here on.
        self.write_genesis(record, relock)
    }

    /// The authority's mark: the last number that may have been issued, or
    /// 0 for none.
    fn mark(&self, authority: &Uuid) -> Option<u64> {
        let mut rows = self.engine.work.root.counters();
        rows.find(|(uuid, _)| uuid == authority)
            .map(|(_, mark)| mark)
    }

    /// Gives an authority that has none a row, at mark 0. After an error the
    /// table is as it was.
    fn new_row(&mut self, authority: &Uuid) -> Result<(), Error> {
        if self.mark(authority).is_some() {
            return Err(Error::Exists);
        }
        let set = self.engine.work.root.set_mark(authority, 0);
        set.map_err(|e| match e {
            EditError::NoRoom => Error::Full,
            EditError::Misuse => Error::Invalid,
        })
    }

    /// Writes a genesis record, whose length was checked, and the lock.
    fn write_genesis(
        &mut self,
        record: &[u8],
        relock: Option<&[u8; LOCK_LEN]>,
    ) -> Result<(), Error> {
        let root = &mut self.engine.work.root;
        root.set_genesis(record).map_err(|_| Error::Invalid)?;
        if let Some(lock) = relock {
            root.set_lock(lock);
        }
        self.engine.tree.news = true;
        self.checkpoint_twice()
    }

    fn set_mark(&mut self, authority: &Uuid, mark: u64) -> Result<(), Error> {
        let set = self.engine.work.root.set_mark(authority, mark);
        self.engine.tree.news = true;
        set.map_err(|_| self.abandon(Error::Corrupt))
    }

    /// Sets a mark that the log has, unless there is a higher one.
    pub(crate) fn replay_mark(&mut self, authority: &Uuid, mark: u64) -> Result<(), Error> {
        let stored = self.mark(authority).ok_or(Error::Corrupt)?;
        self.set_mark(authority, mark.max(stored))
    }

    /// Raises every mark, as each mount does, for the numbers that a lost
    /// log may have had. Returns whether there are any.
    pub(crate) fn raise_marks(&mut self) -> Result<bool, Error> {
        let mut row = 0;
        loop {
            let next = self.engine.work.root.counters().nth(row);
            let Some((authority, mark)) = next else {
                return Ok(row > 0);
            };
            let raised = mark.max(FIRST_MARK).saturating_add(RAISE);
            self.set_mark(&authority, raised)?;
            row += 1;
        }
    }

    /// Makes the root record's records durable in both slots.
    fn checkpoint_twice(&mut self) -> Result<(), Error> {
        self.checkpoint()?;
        self.checkpoint()
    }
}
