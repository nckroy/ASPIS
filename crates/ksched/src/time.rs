// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Microseconds and counts of the virtual timer (kernel specification, "The
//! timer and deadlines").
//!
//! Budgets and periods are configured in microseconds (ADR 0051, rule 1)
//! and enforced in counts of `CNTVCT_EL0`, whose frequency is `CNTFRQ_EL0`.
//! Every conversion is in u128, so none overflows, and each rounds in the
//! direction that keeps the guarantee: a budget rounds down and a period
//! rounds up, so the enforced bandwidth never exceeds the configured one.
//! A result past `u64::MAX` saturates: the count never gets there.
//!
//! **The budget minimums** (ADR 0051, rule 1; K94) are a platform's, not
//! the kernel's: [`Timing`] holds the minimum left for a call and the time
//! from a dispatch to the trap, and [`PLATFORMS`] has a row for each
//! platform, picked by the device tree root's `compatible` ([`pick`]). No
//! platform is measured yet, so every row is [`Timing::UNMEASURED`]. C63
//! measures the Raspberry Pi 4.

use crate::smp::psci::strings;

/// The longest a platform's shortest budget may be, in microseconds, as a
/// row gives it (a host test checks each) or [`Timing::raised`] raises it:
/// well below the first thread's own budget, 5 ms, which the kernel must be
/// able to configure (ADR 0051, rule 1).
pub const MAX_SHORTEST_US: u64 = 1_000;
/// The longest period, in microseconds: one hour.
pub const MAX_PERIOD_US: u64 = 3_600_000_000;
/// While a core has batch work left, its compare value is at most this far
/// ahead, so a thread that never enters the kernel can't hold the work off
/// (K24).
pub const BATCH_GAP_US: u64 = 100;
/// The compare value that never fires: the timer's "disarmed" value.
pub const NEVER: u64 = u64::MAX;

const MICROS: u128 = 1_000_000;

/// The virtual counter's frequency, from `CNTFRQ_EL0`. Never 0: the kernel
/// stops the boot without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    freq: u64,
}

fn saturate(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl Clock {
    /// A clock of `freq` Hz, or None for 0.
    pub const fn new(freq: u64) -> Option<Clock> {
        if freq == 0 {
            None
        } else {
            Some(Clock { freq })
        }
    }

    pub const fn freq(self) -> u64 {
        self.freq
    }

    /// `us` microseconds in counts, rounded down.
    pub fn counts_floor(self, us: u64) -> u64 {
        saturate(us as u128 * self.freq as u128 / MICROS)
    }

    /// `us` microseconds in counts, rounded up.
    pub fn counts_ceil(self, us: u64) -> u64 {
        saturate((us as u128 * self.freq as u128).div_ceil(MICROS))
    }

    /// `counts` in microseconds, rounded down: for reports.
    pub fn us_floor(self, counts: u64) -> u64 {
        saturate(counts as u128 * MICROS / self.freq as u128)
    }

    /// `counts` in microseconds, rounded up.
    pub fn us_ceil(self, counts: u64) -> u64 {
        saturate((counts as u128 * MICROS).div_ceil(self.freq as u128))
    }

    /// A configured budget in counts: rounded down, and at least one count,
    /// so a context always makes progress.
    pub fn budget(self, us: u64) -> u64 {
        self.counts_floor(us).max(1)
    }

    /// A configured period in counts: rounded up, and never shorter than
    /// the budget.
    pub fn period(self, us: u64, budget: u64) -> u64 {
        self.counts_ceil(us).max(budget)
    }
}

/// A platform's budget minimums, in microseconds (ADR 0051, rule 1; K94).
///
/// A system call goes ahead only with [`left`](Timing::left) of its head
/// refill left at its trap, and a thread is dispatched only on a head of at
/// least that. A context's budget is at least
/// [`shortest`](Timing::shortest), the minimum left plus the time to the
/// trap. So where a platform's dispatches do reach a retried call's trap
/// within `to_trap_us`:
///
/// - a turned-away call, whose refills have merged into the whole budget,
///   goes ahead at its next dispatch, if that dispatch isn't preempted
///   before the trap;
/// - the budget's timer ends no dispatch of a retried call before its trap,
///   since every head is at least the minimum left, which is at least
///   `to_trap_us`.
///
/// A charge before the trap can still end one that was never turned away.
/// The kernel charges the running thread before a batch of interrupt work,
/// and a head that leaves below the minimum left joins the next refill
/// ([`crate::refill`]). A turned-away call's merged refill can't be left so
/// small: it holds the minimum left on top of `to_trap_us`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// The minimum left for a call, L: at least `to_trap_us`. On a measured
    /// platform it covers the kernel's longest charged path twice, as
    /// seL4's `MIN_BUDGET` does the worst-case execution time set for its
    /// platform.
    pub left_us: u64,
    /// The longest charged time from a dispatch to the trap of a call that
    /// is made again, D.
    pub to_trap_us: u64,
    /// Whether the two come from measurements on the platform. The records
    /// claim no guarantee where they don't.
    pub measured: bool,
}

impl Timing {
    /// Every platform with no measurements: the kernel's fixed values from
    /// before the table. They promise nothing. Under QEMU's TCG the times
    /// are the host's.
    pub const UNMEASURED: Timing = Timing {
        left_us: 5,
        to_trap_us: 5,
        measured: false,
    };

    /// A platform's minimums from the longest times measured on it (C63),
    /// in whole microseconds, rounded up: the kernel's longest charged
    /// path, W, and a retried call's dispatch to its trap, D. The table
    /// takes one and a half times each. The minimum left is twice W, and
    /// never less than D.
    pub const fn measured(longest_path_us: u64, to_trap_us: u64) -> Timing {
        const fn with_margin(us: u64) -> u64 {
            us.saturating_mul(3).div_ceil(2)
        }
        let path = with_margin(longest_path_us).saturating_mul(2);
        let to_trap = with_margin(to_trap_us);
        Timing {
            left_us: if path > to_trap { path } else { to_trap },
            to_trap_us: to_trap,
            measured: true,
        }
    }

    /// Both values times `by`, for a slow simulator: the kernel argument
    /// `sched.scale`. None if `by` is 0, which would lower them, or would
    /// take the shortest budget past [`MAX_SHORTEST_US`]. So the result is
    /// never below the row, and keeps the minimum left at least the time to
    /// the trap.
    pub fn raised(self, by: u64) -> Option<Timing> {
        let t = Timing {
            left_us: self.left_us.checked_mul(by)?,
            to_trap_us: self.to_trap_us.checked_mul(by)?,
            ..self
        };
        let shortest = t.left_us.checked_add(t.to_trap_us)?;
        (by > 0 && shortest <= MAX_SHORTEST_US).then_some(t)
    }

    /// The minimum left for a call in counts, rounded up: also the smallest
    /// head refill a thread is dispatched on.
    pub fn left(self, clock: Clock) -> u64 {
        clock.counts_ceil(self.left_us)
    }

    /// The shortest budget in counts: the sum of the two values, rounded up
    /// once. Two roundings would refuse a budget of exactly the sum: at
    /// QEMU's 62.5 MHz, 10 µs is 625 counts, but 5 µs rounds up to 313. One
    /// is enough: a budget of this many counts, less [`left`](Timing::left),
    /// holds every whole count of `to_trap_us`.
    pub fn shortest(self, clock: Clock) -> u64 {
        clock.counts_ceil(self.left_us.saturating_add(self.to_trap_us))
    }

    /// The shortest budget [`check_limits`] accepts, in microseconds: the
    /// sum of the two values where that is a whole number of counts, and
    /// the next microsecond that covers it where it isn't.
    pub fn shortest_us(self, clock: Clock) -> u64 {
        clock.us_ceil(self.shortest(clock))
    }
}

/// A platform's row: the string that names it in the `compatible` list of
/// its device tree's root, and its minimums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub compatible: &'static str,
    pub timing: Timing,
}

/// The platforms' minimums (ADR 0051, rule 1; K94). A row names a board,
/// not a chip, since boards with one chip differ in their clocks. None is
/// measured yet.
pub const PLATFORMS: &[Platform] = &[
    // The Raspberry Pi 4 Model B: C63 measures it.
    Platform {
        compatible: "raspberrypi,4-model-b",
        timing: Timing::UNMEASURED,
    },
    // QEMU's `virt` machine, whose times are its host's.
    Platform {
        compatible: "linux,dummy-virt",
        timing: Timing::UNMEASURED,
    },
];

/// The row of the platform whose device tree's root has `compatible`, a
/// string list from the most specific name to the least: the first of its
/// names that has one. None without a device tree, or for a platform with
/// no row, which uses [`Timing::UNMEASURED`].
pub fn pick(compatible: Option<&[u8]>) -> Option<&'static Platform> {
    pick_from(PLATFORMS, compatible)
}

/// [`pick`], from `table`.
pub fn pick_from<'t>(table: &'t [Platform], compatible: Option<&[u8]>) -> Option<&'t Platform> {
    strings(compatible?).find_map(|s| table.iter().find(|p| p.compatible.as_bytes() == s))
}

/// Why a budget and period can't be configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The budget is below the platform's shortest ([`Timing::shortest`]).
    BudgetTooShort,
    /// The budget is longer than the period.
    BudgetPastPeriod,
    /// The period is longer than [`MAX_PERIOD_US`].
    PeriodTooLong,
}

/// Checks a configuration's limits: the platform's shortest budget ≤ budget
/// ≤ period ≤ [`MAX_PERIOD_US`]. The shortest budget is compared in counts,
/// as the budget is enforced. A budget equal to its period is round-robin.
pub fn check_limits(
    timing: Timing,
    clock: Clock,
    budget_us: u64,
    period_us: u64,
) -> Result<(), Invalid> {
    if clock.budget(budget_us) < timing.shortest(clock) {
        Err(Invalid::BudgetTooShort)
    } else if budget_us > period_us {
        Err(Invalid::BudgetPastPeriod)
    } else if period_us > MAX_PERIOD_US {
        Err(Invalid::PeriodTooLong)
    } else {
        Ok(())
    }
}

/// What a core's next compare value depends on (kernel specification,
/// "The timer and deadlines": tickless, as in seL4 MCS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wakeups {
    /// The running context's budget end: its dispatch time plus the head
    /// refill's amount. None while the core is idle.
    pub budget_end: Option<u64>,
    /// The release tree's earliest refill.
    pub release: Option<u64>,
    /// The deadline tree's earliest deadline.
    pub deadline: Option<u64>,
    /// Whether the core has interrupt work left (K24).
    pub batch_pending: bool,
}

/// The compare value for `w` at count `now`: the earliest of its times, or
/// [`NEVER`]. A time already passed is returned as is, and fires at once.
pub fn compare_value(clock: Clock, now: u64, w: Wakeups) -> u64 {
    let gap = if w.batch_pending {
        Some(now.saturating_add(clock.counts_ceil(BATCH_GAP_US)))
    } else {
        None
    };
    [w.budget_end, w.release, w.deadline, gap]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(NEVER)
}
