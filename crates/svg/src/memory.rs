// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Counting the heap before it is taken.

use crate::refused::Fault;

/// What each block of the heap is counted for beside its octets: the most that
/// an allocator keeps for one, with what it rounds up. That of ASPIS's programs
/// has 16 octets before a block, and rounds up to 32 octets.
const BLOCK: usize = 47;

/// What a block of so many octets counts. An empty one takes nothing.
pub(crate) const fn block(octets: usize) -> usize {
    if octets == 0 { 0 } else { octets + BLOCK }
}

/// How much is held, and how much may be.
#[derive(Debug)]
pub(crate) struct Meter {
    held: usize,
    room: usize,
}

impl Meter {
    pub(crate) const fn new(held: usize) -> Self {
        Self {
            held,
            room: usize::MAX,
        }
    }

    pub(crate) const fn held(&self) -> usize {
        self.held
    }

    /// From now on it holds at most so much.
    pub(crate) const fn allow(&mut self, room: usize) {
        self.room = room;
    }

    /// Before memory is taken.
    pub(crate) fn take(&mut self, octets: usize) -> Result<(), Fault> {
        let held = self.held.checked_add(octets).ok_or(Fault::Memory)?;
        if octets > 0 && held > self.room {
            return Err(Fault::Memory);
        }
        self.held = held;
        Ok(())
    }

    /// After memory was given back.
    pub(crate) const fn give(&mut self, octets: usize) {
        self.held = self.held.saturating_sub(octets);
    }
}
