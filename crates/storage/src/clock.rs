// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the storage server does next: receive, and until when, or one piece
//! of background work, and which.
//!
//! [`Clock::next`] decides, and the server's loop does it and says so. Each
//! round handles one message or one piece:
//!
//! 1. Receive. The deadline is already past if a piece waits. Else it is the
//!    time of the next checkpoint. Else there is none, so an idle server
//!    uses no processor time.
//! 2. A message is answered in full in its turn.
//! 3. If nothing came, the first piece that waits is done: a step of an
//!    eviction, a checkpoint, or work that commits left over.
//!
//! A flood of messages would put the pieces off for ever, so after
//! [`FLOOD`] messages in a row one piece is done anyway.
//!
//! **Many pieces must not make the server deaf.** The memory server's
//! requests to evict go only to a server that waits in a receive at that
//! moment, and a receive whose deadline is past doesn't wait. A large commit
//! leaves seconds of work, in which no request would arrive, and the memory
//! server gives a pager 5 s. So before a piece that isn't a step of an
//! eviction, the receive waits for [`LISTEN_MS`] if none has for
//! [`DEAF_MS`].

/// The messages in a row after which one piece is done.
pub const FLOOD: u32 = 32;
/// The most time between a change and the checkpoint that has it, and
/// between a checkpoint and the second one that the store wants
/// (`Store::wants_second`), in seconds.
pub const CHECKPOINT_SECONDS: u64 = 5;
/// The budget of one piece of [`Piece::Work`], in the store's units.
pub const WORK: u64 = 8;

/// The longest that pieces follow each other with no receive that waits, but
/// for the last one's own time. The memory server gives a job that is short
/// 1 s to get memory from other jobs.
pub const DEAF_MS: u64 = 250;
/// How long a receive waits then. The memory server looks every 10 ms, and
/// has some time to run in every 20 ms.
pub const LISTEN_MS: u64 = 50;

/// A piece of background work, in the order they go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Piece {
    /// One step of an open eviction, of at most 64 pages.
    Evict,
    /// A checkpoint.
    Checkpoint,
    /// `Store::work`, with [`WORK`].
    Work,
}

/// What the server and the store want, asked before each round.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Wants {
    /// An eviction is open.
    pub evict: bool,
    /// `Store::wants_checkpoint`: soon there is no room without one.
    pub checkpoint: bool,
    /// `Store::wants_second`: the older root record hasn't everything yet.
    pub second: bool,
    /// `Store::work` said that there is more.
    pub work: bool,
    /// The volume takes no changes, so it gets neither a checkpoint nor
    /// work.
    pub offline: bool,
}

/// What the server does next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// Receives one message, and waits until this count at the latest. None:
    /// for as long as it takes.
    Receive {
        /// The count, which may be past: then only a message that waits
        /// already is taken, and none that is sent only to a server that
        /// waits.
        until: Option<u64>,
    },
    /// Does this piece.
    Do(Piece),
}

/// The times that decide (module docs). All are the node's virtual count.
#[derive(Debug)]
pub struct Clock {
    /// Counts in [`CHECKPOINT_SECONDS`].
    period: u64,
    /// When the oldest change was made that no checkpoint has.
    oldest: Option<u64>,
    /// When the last checkpoint was made.
    last: u64,
    /// Until when no checkpoint and no work are tried, since the last one
    /// failed.
    rest: [Option<u64>; 2],
    /// Messages since the last piece, or since nothing came.
    messages: u32,
    /// Whether the last receive ended with nothing.
    idle: bool,
    /// Counts in [`DEAF_MS`] and in [`LISTEN_MS`].
    deaf: u64,
    listen: u64,
    /// When the last receive ended that waited that long, and in vain.
    heard: u64,
    /// The deadline of the receive that is next, if it waits that long.
    waits: Option<u64>,
}

impl Clock {
    /// The clock of a volume that was mounted now, which is a checkpoint.
    /// `hz` is how many counts a second has.
    pub fn new(now: u64, hz: u64) -> Self {
        Self {
            period: hz.saturating_mul(CHECKPOINT_SECONDS),
            oldest: None,
            last: now,
            rest: [None; 2],
            messages: 0,
            idle: false,
            deaf: hz.saturating_mul(DEAF_MS) / 1_000,
            listen: hz.saturating_mul(LISTEN_MS) / 1_000,
            heard: now,
            waits: None,
        }
    }

    /// The store changed: something of its waits for a checkpoint.
    pub fn changed(&mut self, now: u64) {
        self.oldest.get_or_insert(now);
    }

    /// A checkpoint was made, by whomever: the store makes them by itself
    /// too.
    pub fn checkpointed(&mut self, now: u64) {
        self.oldest = None;
        self.last = now;
    }

    /// A message was handled.
    pub fn message(&mut self) {
        self.messages = self.messages.saturating_add(1);
        self.idle = false;
        self.waits = None;
    }

    /// A receive ended with no message.
    pub fn nothing(&mut self) {
        self.messages = 0;
        self.idle = true;
        if let Some(until) = self.waits.take() {
            self.heard = until;
        }
    }

    /// The piece was done. After a [`Piece::Checkpoint`] the caller says
    /// [`Clock::checkpointed`] too.
    pub fn did(&mut self) {
        self.messages = 0;
        self.idle = false;
    }

    /// The piece was tried, and failed. One that the store still wants would
    /// else be tried again at once, and for ever: it waits for
    /// [`CHECKPOINT_SECONDS`].
    pub fn failed(&mut self, piece: Piece, now: u64) {
        self.did();
        let until = Some(now.saturating_add(self.period));
        let [checkpoint, work] = &mut self.rest;
        match piece {
            Piece::Evict => {}
            Piece::Checkpoint => *checkpoint = until,
            Piece::Work => *work = until,
        }
    }

    /// What to do now.
    pub fn next(&mut self, now: u64, wants: &Wants) -> Next {
        // When each piece is due. A time that has come is as good as now.
        let evict = wants.evict.then_some(now);
        let checkpoint = self.checkpoint(now, wants).filter(|_| !wants.offline);
        let work = (wants.work && !wants.offline).then_some(now);
        let [no_checkpoint, no_work] = self.rest;
        let checkpoint = checkpoint.map(|at| at.max(no_checkpoint.unwrap_or(0)));
        let work = work.map(|at| at.max(no_work.unwrap_or(0)));
        let all = [
            (Piece::Evict, evict),
            (Piece::Checkpoint, checkpoint),
            (Piece::Work, work),
        ];
        let due = |&(_, at): &(Piece, Option<u64>)| at.is_some_and(|at| at <= now);
        if let Some((piece, _)) = all.into_iter().find(due)
            && (self.idle || self.messages >= FLOOD)
        {
            return Next::Do(piece);
        }
        let until = all.into_iter().filter_map(|(_, at)| at).min();
        let is_deaf = !wants.evict && now.saturating_sub(self.heard) >= self.deaf;
        let listened = now.saturating_add(self.listen);
        let until = until.map(|at| match is_deaf && at <= now {
            true => listened,
            false => at,
        });
        self.waits = until.filter(|&at| at >= listened);
        Next::Receive { until }
    }

    fn checkpoint(&self, now: u64, wants: &Wants) -> Option<u64> {
        let short = wants.checkpoint.then_some(now);
        let old = self.oldest.map(|at| at.saturating_add(self.period));
        let second = wants.second.then(|| self.last.saturating_add(self.period));
        [short, old, second].into_iter().flatten().min()
    }
}
