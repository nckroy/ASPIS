// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The probes that a platform's budget minimums are measured with (test
//! builds only; C63; ADR 0051, rule 1; kernel specification, K94).
//!
//! A platform's row in `ksched::time` needs two times, D and W below. The
//! probes keep the longest seen of each, and count what the rule says can't
//! happen where the row holds. All are in counts of the virtual timer.
//!
//! - **D, dispatch to trap** ([`Seen::to_trap`]): the time charged to a
//!   call that is made again, from its thread's dispatch to its trap. The
//!   thread is back on its `svc`, so this is the rest of the exit path, the
//!   return to EL0, the `svc` and the vector. A turn-away, a preemption
//!   point and a stall of an entering call each leave a mark on the thread
//!   ([`retried`], [`turned_away`]), and its next trap takes it. An
//!   interrupt in between adds its charged part, less the batch, which is
//!   charged to no context. A dispatch that is preempted gives no time, and
//!   nor does one whose thread does anything but make the call again.
//! - **Dispatch to return** ([`Seen::to_return`]): from every dispatch to
//!   the lock's release right before the registers are restored. It bounds
//!   D's kernel part, for every thread.
//! - **Cuts** ([`Seen::cut_by_budget`], [`Seen::cut_by_charge`],
//!   [`Seen::cut_by_preemption`]): dispatches with a call to make again that
//!   ended before the trap. D can't see them, and a call cut every period
//!   never goes ahead. Three things end one:
//!   - the budget's timer. With the minimum left at least D, it ends none
//!     where the row holds;
//!   - a charge before a batch of interrupt work, which left the head below
//!     the minimum left, so that it joined the next refill. A row that holds
//!     doesn't rule these out, so they are counted apart;
//!   - a higher priority.
//!
//!   The test driver's own stops aren't counted ([`driver_stops`]).
//! - **Turned away again** ([`Seen::turned_again`]): turn-aways of a call
//!   that was turned away before, at the first dispatch after it, with no
//!   preemption. On a budget of at least the shortest, there are none where
//!   the row holds. One a test forces isn't counted.
//! - **W, the kernel's longest charged path** ([`Seen::paths`]): each
//!   entry's time from its trap to the return to EL0, or to idle, without
//!   its wait for the lock and its batches, for each system call by its
//!   number, and for aborts, other exceptions and interrupts. A path ends
//!   at a preemption point, since an interrupt pending there would stop the
//!   call. A point that finds none lets the call go on ([`passed_point`]),
//!   and is taken as a stop: the path up to it gets the longest dispatch to
//!   return seen so far, for the exit it would have run, and the path from
//!   it the time this entry took to get the lock. A test build's other
//!   checks are in it, but for the audits ([`leave_out`]), so it is no less
//!   than a production build's. An `svc` that is no call is an exception,
//!   which raises a fault. Only the test trap's calls are kept apart: some
//!   do work no kernel call does.
//!
//! The runner prints them after the last test ([`report`]). Nothing asserts
//! a time: under TCG they are the host's. C63 runs them on the Raspberry Pi
//! 4 and checks its row against them.

use crate::sched::object::Tcb;
use crate::sched::percore::{self, this_core};
use crate::sched::run::Stop;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kirq::MAX_CORES;

/// A thread's mark ([`Tcb`]'s `retry`, 0 for none): its next `svc` makes a
/// call again.
const AGAIN: u64 = 1;
/// As [`AGAIN`], after a turn-away, with nothing charged since: its next
/// dispatch starts on the merged refill of the whole budget.
const TURNED: u64 = 2;

/// The longest of some times, and how many there were.
pub struct Longest {
    pub counts: AtomicU64,
    pub times: AtomicU64,
}

impl Longest {
    const fn new() -> Longest {
        Longest {
            counts: AtomicU64::new(0),
            times: AtomicU64::new(0),
        }
    }

    fn note(&self, counts: u64) {
        self.counts.fetch_max(counts, Relaxed);
        self.times.fetch_add(1, Relaxed);
    }

    /// The longest in counts, and how many.
    pub fn get(&self) -> (u64, u64) {
        (self.counts.load(Relaxed), self.times.load(Relaxed))
    }
}

/// How many system calls there are.
const CALLS: usize = kabi::call::ALL.len();
/// The paths after the system calls', in [`Seen::paths`].
pub const ABORT: usize = CALLS;
/// Any other exception, an `svc` that is no call among them.
pub const OTHER: usize = CALLS + 1;
pub const IRQ: usize = CALLS + 2;
/// The test trap ([`crate::testing::trap`]): not in W.
pub const TRAP: usize = CALLS + 3;
const PATHS: usize = CALLS + 4;

/// What the probes have seen (module docs).
pub struct Seen {
    pub to_trap: Longest,
    pub to_return: Longest,
    pub cut_by_budget: AtomicU64,
    pub cut_by_charge: AtomicU64,
    pub cut_by_preemption: AtomicU64,
    pub turned_again: AtomicU64,
    pub paths: [Longest; PATHS],
}

impl Seen {
    const fn new() -> Seen {
        Seen {
            to_trap: Longest::new(),
            to_return: Longest::new(),
            cut_by_budget: AtomicU64::new(0),
            cut_by_charge: AtomicU64::new(0),
            cut_by_preemption: AtomicU64::new(0),
            turned_again: AtomicU64::new(0),
            paths: [const { Longest::new() }; PATHS],
        }
    }

    /// W so far: the longest path and which it was.
    fn longest_path(&self) -> (usize, u64) {
        (0..TRAP)
            .map(|i| (i, self.paths[i].get().0))
            .max_by_key(|&(_, c)| c)
            .unwrap_or((0, 0))
    }
}

/// Everything seen since boot, on every core.
pub static SEEN: Seen = Seen::new();

/// What a core is in the middle of. Only the core itself touches its own,
/// partly before it holds the kernel lock.
struct Core {
    /// The running dispatch's mark, [`AGAIN`] or [`TURNED`], or 0 when it
    /// has no call to make again.
    armed: AtomicU64,
    /// What commits have charged since that dispatch.
    charged: AtomicU64,
    /// 1 once one of them left the head too small to go on with.
    sliver: AtomicU64,
    /// 1 between a dispatch and its return to EL0.
    fresh: AtomicU64,
    /// 1 in the entry of a call turned away before, at the first dispatch
    /// after it.
    clean: AtomicU64,
    /// The path the entry is on, plus one, or 0 for none.
    path: AtomicU64,
    /// Where the path began: the count at the trap, moved later by the wait
    /// for the lock and by what is left out.
    began: AtomicU64,
    /// The core's batch time when the path began.
    batches: AtomicU64,
    /// The entry's time from its trap to the lock, without the wait.
    entry: AtomicU64,
}

impl Core {
    const fn new() -> Core {
        Core {
            armed: AtomicU64::new(0),
            charged: AtomicU64::new(0),
            sliver: AtomicU64::new(0),
            fresh: AtomicU64::new(0),
            clean: AtomicU64::new(0),
            path: AtomicU64::new(0),
            began: AtomicU64::new(0),
            batches: AtomicU64::new(0),
            entry: AtomicU64::new(0),
        }
    }

    fn dispatched(&self, mark: u64) {
        self.armed.store(mark, Relaxed);
        self.charged.store(0, Relaxed);
        self.sliver.store(0, Relaxed);
        self.fresh.store(1, Relaxed);
    }

    fn charge(&self, used: u64, sliver: bool) {
        self.charged.fetch_add(used, Relaxed);
        self.sliver.store(u64::from(sliver), Relaxed);
    }

    /// The running thread's `svc` at `at`, dispatched, or last charged, at
    /// `dispatch`.
    fn trapped(&self, seen: &Seen, dispatch: u64, at: u64) {
        let mark = self.armed.swap(0, Relaxed);
        self.clean.store(u64::from(mark == TURNED), Relaxed);
        if mark != 0 {
            let last = at.saturating_sub(dispatch);
            seen.to_trap.note(self.charged.load(Relaxed) + last);
        }
    }

    /// The budget check turned the call away, by itself unless `forced`.
    fn turned_away(&self, seen: &Seen, forced: bool) {
        if self.clean.swap(0, Relaxed) != 0 && !forced {
            seen.turned_again.fetch_add(1, Relaxed);
        }
    }

    /// The running thread stopped: whether a call it had to make again was
    /// still not made.
    fn stopped(&self, seen: &Seen, how: Stop) -> bool {
        let cut = self.armed.swap(0, Relaxed) != 0;
        self.fresh.store(0, Relaxed);
        if cut {
            match how {
                Stop::BudgetEnd if self.sliver.load(Relaxed) != 0 => &seen.cut_by_charge,
                Stop::BudgetEnd => &seen.cut_by_budget,
                Stop::Preempted => &seen.cut_by_preemption,
                // Suspended, or its context taken: nothing ended its slice.
                Stop::Blocked | Stop::TurnedAway | Stop::Yield => return cut,
            }
            .fetch_add(1, Relaxed);
        }
        cut
    }

    fn returned(&self, seen: &Seen, dispatch: u64, now: u64) {
        if self.fresh.swap(0, Relaxed) != 0 {
            seen.to_return.note(now.saturating_sub(dispatch));
        }
    }

    fn path_begins(&self, path: usize, began: u64, now: u64, batches: u64) {
        self.path.store(path as u64 + 1, Relaxed);
        self.began.store(began, Relaxed);
        self.batches.store(batches, Relaxed);
        self.entry.store(now.saturating_sub(began), Relaxed);
    }

    /// A preemption point at `now` found no interrupt pending. No batch has
    /// run yet: they are the exit path's.
    fn passed_point(&self, seen: &Seen, now: u64) {
        let Some(path) = self.path.load(Relaxed).checked_sub(1) else {
            return;
        };
        let took = now.saturating_sub(self.began.load(Relaxed));
        seen.paths[path as usize].note(took + seen.to_return.get().0);
        let again = now.saturating_sub(self.entry.load(Relaxed));
        self.began.store(again, Relaxed);
    }

    fn path_ends(&self, seen: &Seen, now: u64, batches: u64) {
        let Some(path) = self.path.swap(0, Relaxed).checked_sub(1) else {
            return;
        };
        let batches = batches - self.batches.load(Relaxed);
        let took = now
            .saturating_sub(self.began.load(Relaxed))
            .saturating_sub(batches);
        seen.paths[path as usize].note(took);
    }
}

static CORES: [Core; MAX_CORES] = [const { Core::new() }; MAX_CORES];

fn core() -> &'static Core {
    &CORES[percore::index()]
}

fn mark(t: Tcb, m: u64) {
    t.update(|s| s.retry = m);
}

/// `t`'s PC went back to its `svc` (`crate::sched::entry::retry`).
pub fn retried(t: Tcb) {
    mark(t, AGAIN);
}

/// The budget check turned `t`'s call away; `forced` when a test made it.
pub fn turned_away(t: Tcb, forced: bool) {
    core().turned_away(&SEEN, forced);
    mark(t, TURNED);
}

/// `t`'s next `svc` isn't the call it was to make again: it did something
/// else, or its registers were written.
pub fn forget(t: Tcb) {
    mark(t, 0);
    if this_core().current == t.0 {
        core().armed.store(0, Relaxed);
    }
}

/// `t` became the running thread.
pub fn dispatched(t: Tcb) {
    core().dispatched(t.with(|b| b.s.retry));
}

/// A commit charged the running thread `used` counts, and restarted its
/// dispatch. `sliver`: it used only part of the head refill, and left less
/// than the minimum left, with no other refill ready.
pub fn charged(used: u64, sliver: bool) {
    core().charge(used, sliver);
}

/// The running thread `t` stops, for `how`. What it was charged comes off
/// the refill it was dispatched on.
pub fn stopped(t: Tcb, how: Stop) {
    if core().stopped(&SEEN, how) {
        mark(t, AGAIN);
    }
}

/// The test driver is about to stop the running thread, which is no cut,
/// and the entry's path ends with it.
pub fn driver_stops() {
    let c = core();
    if c.armed.swap(0, Relaxed) != 0 {
        mark(Tcb(this_core().current), AGAIN);
    }
    c.path.store(0, Relaxed);
}

/// The running thread `t` trapped with an `svc` at `at`, before the entry
/// waits for the lock.
pub fn trapped(t: Tcb, at: u64) {
    core().trapped(&SEEN, this_core().dispatch, at);
    mark(t, 0);
}

/// The path of an entry with vector `irq` or not, and syndrome `esr`.
fn path_of(irq: bool, esr: u64) -> usize {
    if irq {
        return IRQ;
    }
    match (esr >> 26) & 0x3f {
        // SVC64: a system call's number is its immediate. One that is no
        // call raises a fault, as other exceptions do.
        0x15 if esr & 0xffff == super::trap::IMM => TRAP,
        0x15 => kabi::call::ALL
            .iter()
            .position(|&n| u64::from(n) == esr & 0xffff)
            .unwrap_or(OTHER),
        // An instruction or data abort from EL0.
        0x20 | 0x24 => ABORT,
        _ => OTHER,
    }
}

/// An entry holds the lock: it trapped at `trapped`, and waited for the
/// lock from `asked` to now.
pub fn path_begins(irq: bool, esr: u64, trapped: u64, asked: u64) {
    let now = crate::timer::now();
    core().path_begins(
        path_of(irq, esr),
        trapped.saturating_add(now.saturating_sub(asked)),
        now,
        this_core().stats.batch_counts,
    );
}

/// A preemption point of the running call found nothing pending.
pub fn passed_point() {
    core().passed_point(&SEEN, crate::timer::now());
}

/// Runs `f`, a test build's own work, and leaves its time out of the path.
pub fn leave_out<R>(f: impl FnOnce() -> R) -> R {
    let from = crate::timer::now();
    let r = f();
    let took = crate::timer::now().saturating_sub(from);
    core().began.fetch_add(took, Relaxed);
    r
}

/// The core is about to release the lock, to return to EL0 or to idle.
pub fn returned() {
    let (now, c) = (crate::timer::now(), this_core());
    let me = core();
    if c.current != 0 {
        me.returned(&SEEN, c.dispatch, now);
    }
    me.path_ends(&SEEN, now, c.stats.batch_counts);
}

/// Prints what the probes saw, for the runner's last step (module docs).
pub fn report() {
    let clock = crate::sched::run::clock();
    let us = |counts: u64| clock.us_ceil(counts);
    let mut line = crate::log::Line::new();
    let (trap, calls) = SEEN.to_trap.get();
    let (ret, dispatches) = SEEN.to_return.get();
    let _ = writeln!(
        line,
        "timing: dispatch to trap at most {} us over {calls} calls made again; \
         dispatch to return {} us over {dispatches}",
        us(trap),
        us(ret),
    );
    crate::uart::write(line.as_str());
    let mut line = crate::log::Line::new();
    let _ = writeln!(
        line,
        "timing: before the trap, {} cut by the budget, {} by a batch's charge and {} by a preemption; \
         {} turned away again",
        SEEN.cut_by_budget.load(Relaxed),
        SEEN.cut_by_charge.load(Relaxed),
        SEEN.cut_by_preemption.load(Relaxed),
        SEEN.turned_again.load(Relaxed),
    );
    crate::uart::write(line.as_str());
    let mut line = crate::log::Line::new();
    let (path, counts) = SEEN.longest_path();
    let _ = write!(line, "timing: longest path {} us, ", us(counts));
    let _ = match path {
        ABORT => writeln!(line, "an abort's"),
        OTHER => writeln!(line, "an exception's"),
        IRQ => writeln!(line, "an interrupt's"),
        i => writeln!(line, "call {:#06x}'s", kabi::call::ALL[i]),
    };
    crate::uart::write(line.as_str());
}

crate::kernel_test!(timing_probes_count_what_they_should, {
    // On made-up counts, through a core and totals of the test's own.
    let (c, seen) = (Core::new(), Seen::new());
    let cuts = |s: &Seen| {
        (
            s.cut_by_budget.load(Relaxed),
            s.cut_by_charge.load(Relaxed),
            s.cut_by_preemption.load(Relaxed),
            s.turned_again.load(Relaxed),
        )
    };
    // A dispatch with nothing to make again: only its return counts.
    c.dispatched(0);
    c.returned(&seen, 100, 130);
    c.trapped(&seen, 100, 900);
    assert_eq!(
        (seen.to_return.get(), seen.to_trap.get()),
        ((30, 1), (0, 0))
    );
    // A call made again, with a commit of 40 on the way: 40 and 25.
    c.dispatched(AGAIN);
    c.returned(&seen, 1_000, 1_010);
    c.charge(40, false);
    c.trapped(&seen, 1_050, 1_075);
    assert_eq!(
        (seen.to_return.get(), seen.to_trap.get()),
        ((30, 2), (65, 1))
    );
    // Its next call isn't one, and a shorter one leaves the longest.
    c.trapped(&seen, 1_050, 9_000);
    c.dispatched(AGAIN);
    c.trapped(&seen, 2_000, 2_005);
    assert_eq!(seen.to_trap.get(), (65, 2));
    // Dispatches that end before the trap, by each cause, once each.
    for how in [Stop::BudgetEnd, Stop::Preempted, Stop::Blocked] {
        c.dispatched(AGAIN);
        assert!(c.stopped(&seen, how));
        assert!(!c.stopped(&seen, how), "one dispatch is cut once");
    }
    assert_eq!(cuts(&seen), (1, 0, 1, 0));
    c.dispatched(0);
    assert!(!c.stopped(&seen, Stop::BudgetEnd));
    assert_eq!(cuts(&seen), (1, 0, 1, 0));
    // A batch's charge that left too little ends a slice, not the timer. A
    // charge that left enough doesn't, nor does the dispatch before's.
    c.dispatched(AGAIN);
    c.charge(10, true);
    assert!(c.stopped(&seen, Stop::BudgetEnd));
    assert_eq!(cuts(&seen), (1, 1, 1, 0));
    c.dispatched(AGAIN);
    c.charge(10, false);
    assert!(c.stopped(&seen, Stop::BudgetEnd));
    assert_eq!(cuts(&seen), (2, 1, 1, 0));
    // Turned away at the first dispatch after a turn-away: counted, unless
    // a test forced it. After anything else, not.
    for (mark, forced, again) in [(TURNED, true, 0), (AGAIN, false, 0), (TURNED, false, 1)] {
        c.dispatched(mark);
        c.trapped(&seen, 3_000, 3_010);
        c.turned_away(&seen, forced);
        assert_eq!(cuts(&seen), (2, 1, 1, again));
    }
    // A path without its batches; none begun, none ended.
    c.path_ends(&seen, 9_999, 0);
    c.passed_point(&seen, 9_999);
    c.path_begins(IRQ, 5_000, 5_002, 7);
    c.path_ends(&seen, 5_100, 27);
    c.path_begins(TRAP, 5_000, 5_002, 27);
    c.path_ends(&seen, 9_000, 27);
    assert_eq!(seen.paths[IRQ].get(), (80, 1));
    assert_eq!(seen.longest_path(), (IRQ, 80), "the test trap isn't in W");
    // An `svc` that is no call is in W; only the test trap's isn't.
    let svc = |imm: u64| path_of(false, 0x15 << 26 | imm);
    assert_eq!(svc(super::trap::IMM), TRAP);
    assert_eq!(svc(u64::from(kabi::call::ALL[1])), 1);
    let unknown = (0..=0xffff)
        .find(|&n| n != super::trap::IMM && kabi::call::ALL.iter().all(|&c| u64::from(c) != n));
    assert_eq!(svc(unknown.unwrap()), OTHER);
    assert_eq!(path_of(false, 0x24 << 26), ABORT);
    assert_eq!(path_of(true, 0x15 << 26), IRQ);
    // A call that passes a preemption point at 200 and another at 260, and
    // returns at 300: 200 and an exit of 30; 60 and the entry's 5, with
    // another exit; and 40 and 5.
    c.path_begins(0, 1_000, 1_005, 27);
    c.passed_point(&seen, 1_200);
    assert_eq!(seen.paths[0].get(), (230, 1));
    c.passed_point(&seen, 1_260);
    c.path_ends(&seen, 1_300, 27);
    assert_eq!(seen.paths[0].get(), (230, 3));
    c.path_begins(1, 1_000, 1_005, 27);
    c.passed_point(&seen, 1_010);
    c.passed_point(&seen, 1_070);
    c.path_ends(&seen, 1_080, 27);
    assert_eq!(seen.paths[1].get(), (95, 3));
});
