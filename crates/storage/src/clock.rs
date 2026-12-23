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
//! [`FLOOD`] messages in a row one piece is done anyway. An eviction doesn't
//! wait so long, since a client waits for its pages, and the memory server
//! gives it 5 s: one step of it follows each message.
//!
//! **No piece makes the server deaf to the memory server**, whose requests
//! to evict another thread receives ([`crate::ear`]). The server looks for
//! one before each round, so one that comes in a piece waits for that piece
//! and for nothing else.

/// The messages in a row after which one piece is done, but for a step of an
/// eviction, which follows the first.
pub const FLOOD: u32 = 32;
/// The most time between a change and the checkpoint that has it, and
/// between a checkpoint and the second one that the store wants
/// (`Store::wants_second`), in seconds.
pub const CHECKPOINT_SECONDS: u64 = 5;
/// The budget of one piece of [`Piece::Work`], in the store's units.
pub const WORK: u64 = 8;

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
        /// already is taken.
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
    /// Messages since the last piece that wasn't a step of an eviction, or
    /// since nothing came.
    messages: u32,
    /// Whether one came since the last step of an eviction.
    heard: bool,
    /// Whether the last receive ended with nothing.
    idle: bool,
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
            heard: false,
            idle: false,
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
        self.heard = true;
        self.idle = false;
    }

    /// A receive ended with no message.
    pub fn nothing(&mut self) {
        self.messages = 0;
        self.idle = true;
    }

    /// The piece was done. After a [`Piece::Checkpoint`] the caller says
    /// [`Clock::checkpointed`] too.
    pub fn did(&mut self) {
        self.messages = 0;
        self.idle = false;
    }

    /// A step of an eviction was done. It doesn't count for the others, or
    /// they would wait for ever while one request follows another.
    pub fn swept(&mut self) {
        self.heard = false;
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
    pub fn next(&self, now: u64, wants: &Wants) -> Next {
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
        let turn = |&(piece, _): &(Piece, Option<u64>)| match piece {
            Piece::Evict => self.idle || self.heard,
            _ => self.idle || self.messages >= FLOOD,
        };
        if let Some((piece, _)) = all.into_iter().filter(due).find(turn) {
            return Next::Do(piece);
        }
        let until = all.into_iter().filter_map(|(_, at)| at).min();
        Next::Receive { until }
    }

    fn checkpoint(&self, now: u64, wants: &Wants) -> Option<u64> {
        let short = wants.checkpoint.then_some(now);
        let old = self.oldest.map(|at| at.saturating_add(self.period));
        let second = wants.second.then(|| self.last.saturating_add(self.period));
        [short, old, second].into_iter().flatten().min()
    }
}
