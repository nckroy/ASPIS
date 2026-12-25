// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The text in a window of dm, ASPIS's display manager (C46, step dm 1). A
//! window has a **pad**: a transcript of what programs wrote and a person
//! typed, above an input line, as on Apollo's Display Manager.
//!
//! It knows nothing of pixels, colors, messages or clocks, and calls no
//! kernel. No text makes it panic, and no text makes it take more memory or
//! time than [its bounds](limits) say.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::collections::TryReserveError;

pub mod clean;
pub mod cluster;
pub mod copied;
pub mod edit;
pub mod input;
pub mod limits;
pub mod pad;
pub mod picture;
pub mod rows;
pub mod search;
pub mod secret;
pub mod shown;
pub mod taste;
pub mod transcript;
pub mod view;
pub mod wiped;

/// Memory that can't be had. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

impl From<TryReserveError> for NoMemory {
    fn from(_: TryReserveError) -> Self {
        NoMemory
    }
}

/// Why something that a person did wasn't done. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NoMemory,
    /// The text would be longer than it may.
    TooLong,
    /// More lines would wait for the program than may.
    TooManyWait,
    /// The cursor is in a text that is only read.
    OnlyRead,
    /// The beginning of the line is gone from the transcript, and the rest would
    /// be another command.
    NotWhole,
    /// A program has replaced what was marked. To copy once more takes what is
    /// under the cursor.
    MarkLost,
    /// The text to search for has a sign that is kept for patterns.
    IsPattern,
}

impl From<NoMemory> for Refused {
    fn from(_: NoMemory) -> Self {
        Refused::NoMemory
    }
}

impl From<TryReserveError> for Refused {
    fn from(_: TryReserveError) -> Self {
        Refused::NoMemory
    }
}
