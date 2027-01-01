// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What lies between the threads: the heap, and what [`Between`] holds.

use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_shell::between::Between;

/// The arenas, by their threads. A line is made by the first, and dropped by
/// the second.
pub const FIRST_ARENA: usize = 0;
pub const SECOND_ARENA: usize = 1;
const ARENAS: usize = 2;

/// 32 lines that were typed ahead of an answer, at 4 KiB each, and one that
/// runs.
const FIRST_HEAP: usize = 192 << 10;
/// What a command shows, a page of its answer at a time, and the names that a
/// completion finds. A command that needs more says that there is no memory.
const SECOND_HEAP: usize = 1_536 << 10;

pub struct Arenas;

impl Sizes<ARENAS> for Arenas {
    const OCTETS: [usize; ARENAS] = [FIRST_HEAP, SECOND_HEAP];
    /// The second takes its pages when a command needs them.
    const TOUCHED: [bool; ARENAS] = [true, false];
}

/// Every block is cleared when it is freed, since a passphrase may be typed
/// into any line.
#[global_allocator]
pub static HEAP: Clearing<Crossing<ThreadPointer, Arenas, ARENAS, { total::<Arenas, ARENAS>() }>> =
    Clearing::new(Crossing::new());

pub static BETWEEN: Between = Between::new();
