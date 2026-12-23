// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The loop of a source: when it submits, and how long it waits for demand
//! (`interfaces/aspis/entropy/source/v1.idl`).
//!
//! ```text
//! loop {
//!     count = demand's count
//!     feeder.begin()
//!     next = Submit
//!     while next is Submit {
//!         next = feeder.answered(submit(samples)), or feeder.nothing() when
//!                it has no samples
//!     }
//!     Wait { at_most_ms }: wait until demand's count passes `count`
//!     Stop: submit no more in this boot
//! }
//! ```
//!
//! **No wakeup is lost.** If the service began to want entropy after the
//! count was read, the count has moved, and the wait ends at once. If it
//! wanted some all along, the last answer said `more`, and the wait has a
//! limit.

use crate::limits::{AGAIN, ROUND};

/// What came of a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It was taken. `more`: the service wants more.
    Taken {
        more: bool,
    },
    NotWanted,
    Stopped,
    /// No answer came, though the call was sent again. Whether the samples
    /// were taken isn't known, so they are dropped.
    Lost,
}

/// What the source does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// It gets new samples, and submits them.
    Submit,
    /// It waits until demand's count passes what it read before the round,
    /// and for no longer than this. Then it begins the next round.
    Wait { at_most_ms: Option<u32> },
    /// It submits no more in this boot.
    Stop,
}

/// How long a source waits at most that has something else to do every `ms`
/// milliseconds. `again` is when its wait for demand ends, if that has a
/// limit. When that time has passed, the source doesn't wait.
pub fn until_next(ms: u64, again: Option<u64>, now: u64) -> u64 {
    again.map_or(ms, |at| ms.min(at.saturating_sub(now)))
}

/// A source's place in its round.
#[derive(Clone, Copy, Debug, Default)]
pub struct Feeder {
    /// The submissions of this round.
    made: u32,
}

impl Feeder {
    /// Begins a round. The source has just read demand's count.
    pub fn begin(&mut self) {
        self.made = 0;
    }

    /// The source has nothing to submit now, though the round isn't over. The
    /// service may still want entropy, and then demand's count doesn't move
    /// again. So the source tries again after a second.
    pub fn nothing(&self) -> Next {
        Next::Wait {
            at_most_ms: Some(AGAIN),
        }
    }

    /// Takes the answer to a submission.
    pub fn answered(&mut self, answer: Answer) -> Next {
        self.made += 1;
        match answer {
            Answer::Stopped => Next::Stop,
            Answer::NotWanted | Answer::Taken { more: false } => Next::Wait { at_most_ms: None },
            Answer::Lost | Answer::Taken { more: true } if self.made < ROUND => Next::Submit,
            Answer::Lost | Answer::Taken { more: true } => Next::Wait {
                at_most_ms: Some(AGAIN),
            },
        }
    }
}
