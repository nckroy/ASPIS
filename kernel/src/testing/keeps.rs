// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whether 8 MiB of RAM survive a reset (test builds only; C85; ADR 0098,
//! rule 9), for `cargo xtask boot-test`'s rows `region`.
//!
//! The crash copier is to keep a crashed server's encrypted copy in 8 MiB
//! behind the panic records, so that a crash that resets the node leaves its
//! copy. No production build has those 8 MiB yet. A test build's stub takes
//! them with the panic region, and its kernel maps them as it maps the
//! region: non-cacheable, and out of everything that it gives away.
//!
//! With `test.panic=reset` the first boot writes a word of its own at every
//! place there, and then come the panic and PSCI's reset. The second boot
//! looks at all of it, before the kernel makes or starts anything more, and
//! says in one line whether it is whole, or how many pages changed.
//!
//! What this doesn't show: a reset by the watchdog, a power cut, and real
//! hardware.

use crate::log::Line;
use crate::{panic_region, timer, uart};
use core::fmt::Write as _;
use kmem::PAGE_SIZE;

/// The place of a crashed server's copy. The stub's `COPY` is the same
/// number: with less, the kernel takes no region at all, and the tests fail.
pub const BYTES: u64 = 8 << 20;
const PAGES: u64 = BYTES / PAGE_SIZE;

/// The word at `at`: another at every place, and never 0 or a repeated octet
/// for long, as memory that nothing wrote might have.
fn word(at: u64) -> u64 {
    let w = (at + 0x4153_5049_535f_4b50).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    w ^ (w >> 32)
}

/// With `fill`, writes the words, and otherwise compares them, and says so on
/// the UART. Without a region it does nothing, and the row fails by that.
pub fn check(fill: bool) {
    let Some(va) = panic_region::testing::behind() else {
        return;
    };
    let began = timer::now();
    let mut line = Line::new();
    if fill {
        for at in (0..BYTES).step_by(8) {
            // SAFETY: an aligned word of the pages behind the panic records,
            // which `mm::init` mapped writable for the kernel's life. Only
            // this function reaches them, on the boot core, before the
            // others start.
            unsafe { ((va + at) as *mut u64).write_volatile(word(at)) };
        }
        // SAFETY: a barrier: every word is in memory before the reset.
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
        let _ = write!(line, "keeps: wrote {PAGES} pages behind the panic region");
    } else {
        let whole = |page: u64| {
            let words = (page * PAGE_SIZE..(page + 1) * PAGE_SIZE).step_by(8);
            // SAFETY: as above, mapped readable, and any value is good.
            let same = |at: u64| unsafe { ((va + at) as *const u64).read_volatile() } == word(at);
            // All of them, so that the time is the same whatever is there.
            words.fold(true, |all, at| all & same(at))
        };
        let mut changed = (0..PAGES).filter(|&p| !whole(p));
        let _ = match changed.next() {
            None => write!(
                line,
                "keeps: all {PAGES} pages behind the panic region are as the last boot wrote them"
            ),
            Some(first) => write!(
                line,
                "keeps: {} of {PAGES} pages behind the panic region changed, page {first} first",
                1 + changed.count()
            ),
        };
    }
    let us = (timer::now() - began) * 1_000_000 / timer::frequency();
    let _ = writeln!(line, ", in {us} us");
    uart::write(line.as_str());
}
