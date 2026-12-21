// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `fuzz-root` and `fuzz-worker` agree on: the addresses in a
//! worker's space, and the words they share.
//!
//! Both the executors' process and the victims' run `fuzz-worker`. Its
//! first thread only tells the supervisor where [`Main`]'s addresses are,
//! then sleeps. The supervisor makes every other thread, each with an
//! *area* of its own: one memory object, mapped in pieces with nothing
//! between them ([`PARTS`]), at [`area`]. The area's shared part holds
//! [`word`]s and the program's octets. The supervisor has it mapped too, and
//! no random call can reach it: no capability in the pool names the object
//! or the executors' space.

use crate::pool::{WINDOW_PAGES, Window};

const PAGE: u64 = 4096;

/// The first area, and how far apart they are: addresses that no part of a
/// spawned process uses (`aspis_startup_block::layout`).
const AREAS: u64 = 0x1000_0000_0000;
const AREA_STRIDE: u64 = 1 << 24;

/// Area `n`'s address.
pub const fn area(n: u64) -> u64 {
    AREAS + n * AREA_STRIDE
}

/// A part of an area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// Its first page in the area's object.
    pub page: u64,
    pub pages: u64,
    /// Where it is mapped, in octets from the area's address.
    pub at: u64,
}

impl Part {
    /// The address just past it, from the area's.
    pub const fn end(self) -> u64 {
        self.at + self.pages * PAGE
    }

    /// The part after this one, with a page between them that nothing maps.
    const fn next(self, pages: u64) -> Part {
        Part {
            page: self.page + self.pages,
            pages,
            at: self.end() + PAGE,
        }
    }
}

/// The [`word`]s, then the program's octets, from [`PROGRAM`].
pub const SHARED: Part = Part {
    page: 0,
    pages: 3,
    at: 0,
};
/// The thread control block: two words.
pub const CONTROL: Part = SHARED.next(1);
/// The IPC buffer.
pub const BUFFER: Part = CONTROL.next(1);
pub const STACK: Part = BUFFER.next(16);
/// An executor's [`Window::Own`].
pub const OWN: Part = STACK.next(WINDOW_PAGES);
/// Every part, in order.
pub const PARTS: [Part; 5] = [SHARED, CONTROL, BUFFER, STACK, OWN];
/// The pages of an area's object.
pub const PAGES: u64 = OWN.page + OWN.pages;

/// Where the program's octets are in the shared part.
pub const PROGRAM: u64 = PAGE;
const _: () = assert!(PROGRAM + crate::program::MAX_BYTES as u64 <= SHARED.pages * PAGE);
const _: () = assert!(OWN.end() <= AREA_STRIDE);

/// The shared part's words, by index. The supervisor writes the first
/// ones before it starts the thread. The thread writes the rest.
pub mod word {
    /// What the thread is: an executor's actor number, or
    /// [`VICTIM`] and more.
    pub const ROLE: usize = 0;
    /// The [`ROLE`] of victim 0. Victim `n`'s is `n` more.
    pub const VICTIM: u64 = 0x100;
    /// How many octets the program has.
    pub const LENGTH: usize = 1;
    /// The audit spacing ([`crate::exec::Audit`]).
    pub const SPACING: usize = 2;
    /// Where [`super::Window::Code`] starts.
    pub const CODE: usize = 3;
    /// What an executor runs: 0 for the program, or one of
    /// [`super::check`]'s.
    pub const CHECK: usize = 4;
    /// Not 0 for a [`crate::program::Mode::Serve`] victim that the
    /// supervisor makes a passive server: its receive has no deadline,
    /// since it runs only on its callers' contexts.
    pub const PASSIVE: usize = 5;
    /// Not 0 when the victims' data is a starved job's, so its pages come
    /// only as the supervisor answers memory requests: the victims don't
    /// touch every page of it first.
    pub const STARVED: usize = 6;

    /// 1 more than the place of the record whose call it makes, or 0
    /// before the first.
    pub const AT: usize = 16;
    /// What it found wrong ([`crate::exec::Finding`]): a
    /// [`crate::exec::Why`] or 0, the record's place, and a word.
    pub const WHY: usize = 17;
    pub const PLACE: usize = 18;
    pub const DETAIL: usize = 19;
    /// How often a victim has gone round its loop.
    pub const LOOPS: usize = 20;
    /// The refusals by their error's code ([`crate::exec::Tally::errors`]).
    pub const ERRORS: usize = 32;
    const _: () = assert!(ERRORS + crate::exec::ERROR_CODES <= COUNTS);
    /// A [`crate::exec::Count`] for each method.
    pub const COUNTS: usize = 64;
    const _: () = assert!(COUNTS + crate::table::METHODS.len() <= 512);
}

/// What an executor does in place of a program, to check the fuzzer itself.
pub mod check {
    /// Every CNode call on every address, then a look at its own pool.
    pub const CNODE: u64 = 1;
    /// A panic.
    pub const PANIC: u64 = 2;
    /// The message of [`PANIC`].
    pub const MESSAGE: &str = "this worker panics on purpose";
}

/// The status an executor exits with when it has done its work.
pub const FINISHED: u64 = 0;

/// What a worker's first thread tells the supervisor, in a message of two
/// little-endian words: where the threads the supervisor makes start, and
/// the first page of the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Main {
    pub entry: u64,
    pub code: u64,
}

impl Main {
    pub const LEN: usize = 16;

    pub fn encode(self) -> [u8; Main::LEN] {
        let mut b = [0; Main::LEN];
        b[..8].copy_from_slice(&self.entry.to_le_bytes());
        b[8..].copy_from_slice(&self.code.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Main> {
        let (entry, code) = b.split_first_chunk()?;
        Some(Main {
            entry: u64::from_le_bytes(*entry),
            code: u64::from_le_bytes(*code.first_chunk()?),
        })
    }
}

/// The address `offset` octets into window `w`, for an executor whose area
/// is at `area`, with the victims' code at `code`. Every window but the
/// executors' own is in the victims' space. The executors' own is the
/// first executor's scratch pages, which every executor of a program
/// shares, so that one's word wait can meet another's wake: so it doesn't
/// depend on `area`.
pub const fn window(w: Window, offset: u64, area: u64, code: u64) -> u64 {
    const WINDOWS: u64 = 0x2000_0000_0000;
    let _ = area;
    offset
        + match w {
            Window::Code => code,
            Window::Own => self::area(0) + OWN.at,
            Window::Data | Window::Paged | Window::Hole => WINDOWS + (w as u64) * AREA_STRIDE,
        }
}
