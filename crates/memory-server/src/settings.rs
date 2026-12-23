// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server's settings, which the boot manifest gives it (ADR 0074,
//! rules 2 and 10), and the constants that aren't settings.

/// The most jobs registered at once: the boot manifest's `max_entries`.
pub const ROWS: usize = 32;

/// How many pages every job can always borrow, whatever the others hold and
/// however late it registers.
pub const FLOOR_PAGES: u64 = 64;

/// The free pages that no lend touches. The root server needs some for a
/// spawn, and the kernel's calls take some with no request.
pub const KEPT_PAGES: u64 = 1_024;

/// The least low watermark: what stays free when every job has its floor
/// still to come. Below it, a runtime's request could take another job's
/// floor.
pub const MIN_LOW_WATERMARK_PAGES: u32 = (KEPT_PAGES + ROWS as u64 * FLOOR_PAGES) as u32;

/// In how long the server must answer that it still takes calls, which the boot
/// manifest's row for it says (ADR 0082, rule 7).
pub const LIVENESS_MS: u32 = 20_000;

/// How long C may leave a question of S's ([`crate::shared::Pulse`]) before S
/// says that it hangs. The other half of [`LIVENESS_MS`] is for S's own answer.
pub const HANGS_MS: u32 = LIVENESS_MS / 2;

/// How often the server looks again while a request or a pass is open.
pub const TICK_MS: u32 = 10;

/// When a caller may ask again for what is on its way.
pub const SOON_MS: u32 = 10;

/// The most pages lent at once beyond what was asked, and the most that one
/// request asks of a pager.
pub const MAX_BATCH_PAGES: u32 = 1_024;

/// The most requests sent to pagers in one round.
pub const ASKS_IN_ROUND: usize = 8;

/// The most looks at a job for memory to take back, over all passes in one
/// round.
pub const LOOKS_IN_ROUND: usize = 64;

/// A pager that had less time than this to answer isn't silent.
pub const FAIR_ASK_MS: u32 = 100;

/// How long after a failed pass the next one of the same scope may start.
pub const PASS_REST_MS: u32 = 250;

/// How long a memory request waits for an original that is on its way to the
/// store.
pub const GIVE_WITHIN_MS: u32 = 5_000;

/// After this many requests in a row with no answer, a pager is skipped for
/// [`SKIP_MS`].
pub const STRIKES: u8 = 3;
pub const SKIP_MS: u32 = 10_000;

/// What a job's calls may take of the server's processor time at once, and
/// how much of it comes back each second.
pub const CALLS_BURST_US: u32 = 10_000;
pub const CALLS_US_PER_S: u32 = 1_000;

/// After this many calls in a row that came too early, a job's sessions end.
pub const EARLY_CALLS: u8 = 64;

/// What the boot manifest asks for, as it gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The pool's free pages below which the store gets another original.
    pub low_watermark_pages: u32,
    /// How long reclaim may take before the server turns to the job's own
    /// pages.
    pub reclaim_within_ms: u32,
    /// How long it waits after it signals pressure.
    pub pressure_wait_ms: u32,
    /// The deadline it gives a pager.
    pub pager_within_ms: u32,
    /// The fewest pages it lends at once.
    pub lending_batch_pages: u32,
}

/// The defaults. ADR 0074, rule 10, has what was measured for each, on QEMU.
/// The Raspberry Pi 4 isn't measured yet, and `pressure_wait_ms` nowhere: no
/// program gives memory back on that signal yet.
pub const DEFAULTS: Wanted = Wanted {
    low_watermark_pages: 4_096,
    reclaim_within_ms: 1_000,
    pressure_wait_ms: 100,
    pager_within_ms: 5_000,
    lending_batch_pages: FLOOR_PAGES as u32,
};

/// Which setting is out of its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadSetting {
    /// Under [`MIN_LOW_WATERMARK_PAGES`].
    LowWatermark,
    /// Under one [`TICK_MS`], so it would be over before the server looked.
    ReclaimWithin,
    /// 0, or longer than all of reclaim may take.
    PressureWait,
    /// Under one [`TICK_MS`].
    PagerWithin,
    /// 0, or over [`MAX_BATCH_PAGES`].
    LendingBatch,
}

/// Settings that passed the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings(Wanted);

impl Settings {
    /// Checks them, and names the first that is out of its range.
    pub fn new(w: Wanted) -> Result<Settings, BadSetting> {
        let bad = [
            (
                w.low_watermark_pages < MIN_LOW_WATERMARK_PAGES,
                BadSetting::LowWatermark,
            ),
            (w.reclaim_within_ms < TICK_MS, BadSetting::ReclaimWithin),
            (
                !(1..=w.reclaim_within_ms).contains(&w.pressure_wait_ms),
                BadSetting::PressureWait,
            ),
            (w.pager_within_ms < TICK_MS, BadSetting::PagerWithin),
            (
                !(1..=MAX_BATCH_PAGES).contains(&w.lending_batch_pages),
                BadSetting::LendingBatch,
            ),
        ];
        match bad.into_iter().find(|&(is, _)| is) {
            Some((_, which)) => Err(which),
            None => Ok(Settings(w)),
        }
    }

    pub fn low_watermark(&self) -> u64 {
        self.0.low_watermark_pages.into()
    }

    pub fn batch(&self) -> u64 {
        self.0.lending_batch_pages.into()
    }

    pub fn reclaim_within_ms(&self) -> u32 {
        self.0.reclaim_within_ms
    }

    pub fn pressure_wait_ms(&self) -> u32 {
        self.0.pressure_wait_ms
    }

    pub fn pager_within_ms(&self) -> u32 {
        self.0.pager_within_ms
    }
}
