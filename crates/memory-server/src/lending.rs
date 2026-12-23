// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How many pages a job may have now.
//!
//! **The rule.** The server lends only while this holds afterward:
//!
//! ```text
//! free pages >= 1,024 + the sum, over all 32 rows but the asking job's,
//!               of max(0, 64 - what the row's job borrowed as pages)
//! ```
//!
//! So each job can always borrow 64 pages. A row with no job counts for all
//! 64, so a job that registers late finds its floor there.
//!
//! **Each event keeps it.** A take-back moves pages from a job's count to
//! the free pages. A job's end returns all of them. A piece changes neither
//! side: it comes from an original, not from the free pages, and a returned
//! one adds nothing to them. That is why only what was borrowed *as pages*
//! counts here. A piece's record may take one page, which is lent as pages
//! are ([`Pool::for_piece`]).

use crate::settings::{FLOOR_PAGES, KEPT_PAGES, ROWS, Settings};

/// A job keeps the records of its first pieces, whoever gave them to it, in
/// its own object. Each later piece's may take a page (kernel
/// specification, "A piece record").
pub const INLINE_RECORDS: usize = 8;

/// What each row's job borrowed as pages: 0 for a row with no job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Borrowed([u64; ROWS]);

impl Borrowed {
    /// Takes a job's counts, as `job_memory/info` gives them: all that it
    /// borrowed, and how much of that is pieces.
    pub fn set(&mut self, row: usize, borrowed: u64, of_pieces: u64) {
        if let Some(b) = self.0.get_mut(row) {
            *b = borrowed.saturating_sub(of_pieces);
        }
    }

    /// The row's job has ended.
    pub fn clear(&mut self, row: usize) {
        self.set(row, 0, 0);
    }

    pub fn of(&self, row: usize) -> u64 {
        self.0.get(row).copied().unwrap_or(0)
    }

    /// What must stay free when this row's job is lent something.
    pub fn kept(&self, row: usize) -> u64 {
        let others = self.0.iter().enumerate().filter(|&(r, _)| r != row);
        let floors = others.map(|(_, &b)| FLOOR_PAGES.saturating_sub(b));
        KEPT_PAGES + floors.sum::<u64>()
    }
}

/// Why nothing is lent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The job's own limit doesn't allow it.
    AtLimit,
    /// Too few pages are free.
    Short,
}

/// The root job's free pages, and who has a claim on them.
#[derive(Clone, Copy, Debug)]
pub struct Pool<'a> {
    pub free: u64,
    pub borrowed: &'a Borrowed,
    pub settings: &'a Settings,
}

impl Pool<'_> {
    /// How many pages the rule lets this row's job have.
    fn most(&self, row: usize) -> u64 {
        self.free.saturating_sub(self.borrowed.kept(row))
    }

    /// What to lend for `asked`, of `most` that the row's job may have: a
    /// whole batch, so that a job which grows page by page doesn't ask for
    /// each. What was too much is the first that reclaim takes back.
    ///
    /// Below the low watermark it is no more than half of `most`. So a job
    /// gets the last pages in a few requests, each time a smaller part, and
    /// doesn't wait for a request with each page.
    fn wanted(&self, asked: u64, most: u64) -> u64 {
        let batch = self.settings.batch();
        if self.free > self.settings.low_watermark() {
            asked.max(batch)
        } else {
            asked.max(batch.min(most / 2))
        }
    }

    /// What to lend for the kernel's memory request of `asked` pages, where
    /// a thread waits in a fault. `room` is how much the job's own limit
    /// still allows.
    pub fn for_fault(&self, row: usize, asked: u64, room: u64) -> Result<u64, Refusal> {
        if asked > room {
            return Err(Refusal::AtLimit);
        }
        let most = self.most(row);
        if asked > most {
            return Err(Refusal::Short);
        }
        Ok(self.wanted(asked, most).min(room).min(most))
    }

    /// What to lend a runtime that asked for `asked` pages. It stops at the
    /// low watermark, and leaves the rest to the kernel's requests, but for
    /// the job's floor.
    pub fn for_runtime(&self, row: usize, asked: u64, room: u64) -> Result<u64, Refusal> {
        if asked == 0 {
            return Ok(0);
        }
        if asked > room {
            return Err(Refusal::AtLimit);
        }
        let most = self.most(row);
        let plenty = self.free.saturating_sub(self.settings.low_watermark());
        if asked <= plenty.min(most) {
            return Ok(self.wanted(asked, most).min(room).min(plenty).min(most));
        }
        let floor = FLOOR_PAGES.saturating_sub(self.borrowed.of(row));
        if asked <= floor.min(most) {
            Ok(asked)
        } else {
            Err(Refusal::Short)
        }
    }

    /// Whether the row's job may have one more piece, of this many pages, as
    /// far as pages go. `held` is how many pieces it has already, its
    /// manager's included.
    ///
    /// A piece past the first [`INLINE_RECORDS`] may need a page for its
    /// record. The server can't tell whether it does, so the page must be
    /// there. The kernel is the judge of whether that page still fits the
    /// job's limit.
    pub fn for_piece(&self, row: usize, pages: u64, held: usize, room: u64) -> Result<(), Refusal> {
        if pages > room {
            Err(Refusal::AtLimit)
        } else if held >= INLINE_RECORDS && self.most(row) == 0 {
            Err(Refusal::Short)
        } else {
            Ok(())
        }
    }
}
