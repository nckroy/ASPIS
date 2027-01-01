// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's threads: their core, their shares and their priorities, in one
//! place for the program and for the boot manifest's row.
//!
//! The thread that takes keys comes before the one that draws, so a key is
//! never held up by a document.
//!
//! **The shares are measured** with `cargo xtask boot-test screen-times`, in QEMU
//! on the development machine. A change costs the thread that takes keys 2.3 to
//! 3.4 ms of processor time, however small it is: the call, the wake-ups, the
//! event that says that it was shown, and the end of its stack, which is wiped.
//! With 5% of a core that was the longest part of everything: a row of text took
//! 45 ms. With 14% it takes 4 ms, or 24 in some boots, and a window of 1024 by
//! 700 that scrolls by a line 7 to 28 ms, or 52 when a budget is just spent. The
//! thread that draws takes 3 to 4 ms of its processor time for that.
//!
//! **Twice the period was tried,** with the same shares, when a frame still took
//! 7 to 10 ms to draw. One line that scrolls took 14 ms then, not 43, but ten
//! without a rest as long as before, and the attention key among floods 210 ms,
//! not 174. On Apple's hypervisor, where every frame fits its budget anyway,
//! that was 50 ms, not 27.

/// The endpoint, as the boot manifest names it.
pub const ENDPOINT: &str = "main";

/// The core of every thread, modulo the cores online: the trusted core.
pub const CORE: u16 = 3;
/// It isn't started on a node with fewer cores: beside the other servers one
/// core or two have no room for it.
pub const FEWEST_CORES: u16 = 4;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

/// The one that takes keys and calls.
pub const KEYS: Share = Share {
    budget_us: 2_800,
    period_us: 20_000,
    priority: 150,
};
/// The one that draws.
pub const DRAWING: Share = Share {
    budget_us: 7_000,
    period_us: 20_000,
    priority: 120,
};
/// The one that waits for the kernel's log.
pub const WAKER: Share = Share {
    budget_us: 100,
    period_us: 20_000,
    priority: 150,
};

/// The one that fetches letters. Nobody waits for it. The letters of a new page
/// come in some 15 calls for each 12,800 octets, so with this they are there in a
/// moment (`screen-times`).
pub const FONTS: Share = Share {
    budget_us: 1_000,
    period_us: 20_000,
    priority: 100,
};

/// The period of [`WHOLE_US`].
pub const PERIOD_US: u32 = 20_000;
/// The entry's share, for all of its threads.
pub const WHOLE_US: u32 = part(KEYS) + part(DRAWING) + part(WAKER) + part(FONTS);

const fn part(s: Share) -> u32 {
    assert!(PERIOD_US.is_multiple_of(s.period_us));
    s.budget_us * (PERIOD_US / s.period_us)
}

/// In how long it must answer that it lives (ADR 0082, rule 7). The thread that
/// draws may take half of it for one pass. The longest that was seen took 4.7 s,
/// with every limit reached (`screen-full`): the pictures' memory is borrowed
/// page by page then. Half of this is 3.2 times as long, and a machine for tests
/// is 1.6 times slower. Without new memory the longest is 0.17 s.
pub const LIVENESS_MS: u32 = 30_000;
