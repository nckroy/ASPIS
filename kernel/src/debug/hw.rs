// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Hardware debug state: breakpoints, watchpoints and single steps for
//! EL0 threads (ADR 0061, rule 3; kernel specification K70, "Fault
//! delivery" and "Debugger access to threads and memory").
//!
//! The logic is `aspis_kdebug`'s, tested on the host; this module is the
//! kernel's side of it: the registers, the per-core state and the hooks
//! the scheduler calls.
//!
//! - **Boot setup** ([`init_cpu`]), on each core as it comes online: the
//!   OS double lock cleared where `ID_AA64DFR0_EL1.DoubleLock` says it
//!   exists, the OS lock unlocked (`OSLAR_EL1`), every implemented slot's
//!   control cleared, and `MDSCR_EL1` = `TDCC` alone, so EL0's accesses
//!   to the debug communications channel trap (a user exception), `KDE`
//!   stays 0 so EL1 takes no debug exception, and no slot or step is
//!   enabled. The core's own slot counts are kept. The stub's EL2 path
//!   and the secondary entry clear `MDCR_EL2`'s traps and, with FEAT_FGT,
//!   the fine-grained debug traps before they drop to EL1.
//! - **Counts** ([`publish_counts`]), once every core is up: the minimum
//!   over the online cores, capped at 6 and 4, and 0 before
//!   (`aspis_kdebug::counts`).
//! - **Per-thread state** in the thread's object from 0x740
//!   (`aspis_kdebug::state::ThreadDebug`), changed through the thread's
//!   capability ([`set_breakpoint`], [`set_watchpoint`], [`unset`],
//!   [`configure_single_stepping`]): a thread running on another core is
//!   stalled first, through C12's remote call, and each change takes a
//!   fresh epoch.
//! - **Lazy loading** ([`returning`]), in the exit path under the kernel
//!   lock, before the lock is released: a thread with an enabled slot has
//!   every slot up to the count written when the core's epoch differs
//!   from its own, and `MDE` set; a thread without has `MDE` cleared.
//!   `MDSCR_EL1.SS` follows the thread's stepping flag. The idle path
//!   clears `MDE` and `SS` ([`idle`]).
//! - **`SPSR.SS`**, owned by the kernel: kept from the entry on a return
//!   to EL0 while the thread steps, set where the step table says
//!   ([`rewound`], [`registers_written`], a step), and dropped otherwise
//!   (`aspis_kdebug::step::ss_after`).
//! - **Debug exceptions from EL0** ([`exception`]): a breakpoint, a
//!   software step or a watchpoint is a debug fault, counted down for a
//!   step, or dropped as spurious when the thread's state no longer
//!   matches it (`aspis_kdebug::step`). The stall that comes before any
//!   change to a thread running elsewhere already drops an exception
//!   still entering (`crate::sched::entry`), so that check is defense in
//!   depth. A `BRK` stays `crate::sched::entry`'s.
//!
//! **Why the kernel never trips a user watchpoint.** `MDSCR_EL1.KDE` is
//! 0, so no debug exception is taken at EL1, not even for an unprivileged
//! `LDTR` that matches an EL0 watchpoint; and the kernel reaches user
//! memory only through the direct map (ADR 0048, rule 5).
//!
//! In test builds, each return to EL0 checks the invariants C71's fuzzer
//! inherits ([`check`]): `KDE` 0, `TDCC` set, `SS` set only while the
//! thread steps, the OS lock unlocked, and, after a load, the slots
//! matching the thread (`aspis_kdebug::state::loaded_matches`), every
//! enabled slot safe (`aspis_kdebug::compose::is_safe`) and none at or
//! past the count.

use crate::sched::fault::{self, Kind as FaultKind};
use crate::sched::object::Tcb;
use crate::sched::percore::{self, this_core};
use aspis_kdebug::compose::Refusal;
use aspis_kdebug::counts::{self, Counts};
use aspis_kdebug::regs::{SPSR_SS, ec, mdscr};
use aspis_kdebug::state::{self, ThreadDebug};
use aspis_kdebug::step::{self, Case, Outcome};
use core::arch::asm;
use core::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::rights::Rights;
use kirq::MAX_CORES;

/// Each core's implemented slot counts, from its `ID_AA64DFR0_EL1`, as
/// [`Counts::to_u16`] packs them; 0 until the core has run [`init_cpu`].
static CORE_COUNTS: [AtomicU16; MAX_CORES] = [const { AtomicU16::new(0) }; MAX_CORES];

/// The counts every thread sees: 0 until [`publish_counts`].
static COUNTS: AtomicU16 = AtomicU16::new(0);

/// The last epoch given to a change of a thread's debug state. Advanced
/// under the kernel lock; at one change a nanosecond it would take
/// centuries to wrap, so it never repeats.
static EPOCH: AtomicU64 = AtomicU64::new(0);

/// `ID_AA64DFR0_EL1`.
fn id_aa64dfr0() -> u64 {
    let v: u64;
    // SAFETY: reading an ID register has no side effects.
    unsafe {
        asm!("mrs {}, id_aa64dfr0_el1", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Writes `MDSCR_EL1`. The `ISB` makes the change take effect before the
/// next instruction, as the `ERET` that follows on the way to EL0 would.
fn write_mdscr(v: u64) {
    // SAFETY: MDSCR_EL1 is the kernel's own. The values it writes keep
    // KDE clear, so EL1 takes no debug exception, and enable breakpoints,
    // watchpoints and steps only for EL0 (module docs).
    unsafe { asm!("msr mdscr_el1, {}", "isb", in(reg) v, options(nostack, preserves_flags)) };
}

/// `MDSCR_EL1` now.
#[cfg(aspis_test_build)]
pub fn mdscr() -> u64 {
    let v: u64;
    // SAFETY: reading the register has no side effects.
    unsafe { asm!("mrs {}, mdscr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// `OSLSR_EL1` now: the OS lock's state.
#[cfg(aspis_test_build)]
pub fn oslsr() -> u64 {
    let v: u64;
    // SAFETY: reading the register has no side effects.
    unsafe { asm!("mrs {}, oslsr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// The slots' registers, by number: `DBGBVR<n>_EL1`, `DBGBCR<n>_EL1`,
/// `DBGWVR<n>_EL1` and `DBGWCR<n>_EL1`, n from 0 to 15, the most
/// `ID_AA64DFR0_EL1` can name. Only implemented slots are reached: the
/// callers bound `n` by the core's counts.
macro_rules! slot_registers {
    ($($n:literal)*) => {
        /// Writes breakpoint slot `n`'s value and control.
        fn write_breakpoint(n: u8, value: u64, control: u32) {
            let control = u64::from(control);
            match n {
                $(
                    // SAFETY: an implemented slot (above). Its control
                    // is 0 or `aspis_kdebug::compose`'s, which matches at
                    // EL0 only, and EL1 takes no debug exception (KDE is
                    // 0), so nothing the kernel runs is affected.
                    $n => unsafe {
                        asm!(
                            concat!("msr dbgbvr", $n, "_el1, {v}"),
                            concat!("msr dbgbcr", $n, "_el1, {c}"),
                            v = in(reg) value,
                            c = in(reg) control,
                            options(nostack, preserves_flags)
                        )
                    },
                )*
                _ => {}
            }
        }

        /// Writes watchpoint slot `n`'s value and control.
        fn write_watchpoint(n: u8, value: u64, control: u32) {
            let control = u64::from(control);
            match n {
                $(
                    // SAFETY: as for `write_breakpoint`.
                    $n => unsafe {
                        asm!(
                            concat!("msr dbgwvr", $n, "_el1, {v}"),
                            concat!("msr dbgwcr", $n, "_el1, {c}"),
                            v = in(reg) value,
                            c = in(reg) control,
                            options(nostack, preserves_flags)
                        )
                    },
                )*
                _ => {}
            }
        }

        /// Breakpoint slot `n`'s value and control, read back.
        #[cfg(aspis_test_build)]
        fn read_breakpoint(n: u8) -> (u64, u32) {
            let (v, c): (u64, u64);
            match n {
                $(
                    // SAFETY: reading an implemented slot's registers has
                    // no side effects.
                    $n => unsafe {
                        asm!(
                            concat!("mrs {v}, dbgbvr", $n, "_el1"),
                            concat!("mrs {c}, dbgbcr", $n, "_el1"),
                            v = out(reg) v,
                            c = out(reg) c,
                            options(nomem, nostack, preserves_flags)
                        )
                    },
                )*
                _ => return (0, 0),
            }
            (v, c as u32)
        }

        /// Watchpoint slot `n`'s value and control, read back.
        #[cfg(aspis_test_build)]
        fn read_watchpoint(n: u8) -> (u64, u32) {
            let (v, c): (u64, u64);
            match n {
                $(
                    // SAFETY: as for `read_breakpoint`.
                    $n => unsafe {
                        asm!(
                            concat!("mrs {v}, dbgwvr", $n, "_el1"),
                            concat!("mrs {c}, dbgwcr", $n, "_el1"),
                            v = out(reg) v,
                            c = out(reg) c,
                            options(nomem, nostack, preserves_flags)
                        )
                    },
                )*
                _ => return (0, 0),
            }
            (v, c as u32)
        }
    };
}

slot_registers!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);

/// This core's boot setup (module docs; kernel specification, "Fault
/// delivery"), from `crate::sched::boot::init_cpu`, before the core takes
/// the kernel lock.
pub fn init_cpu() {
    let dfr0 = id_aa64dfr0();
    if counts::has_double_lock(dfr0) {
        // SAFETY: OSDLR_EL1 exists where `DoubleLock` is 0. Clearing the
        // OS double lock lets the core take debug exceptions; nothing is
        // enabled yet.
        unsafe { asm!("msr osdlr_el1, xzr", options(nostack, preserves_flags)) };
    }
    // SAFETY: writing 0 to OSLAR_EL1 unlocks the OS lock, which resets
    // locked; the ISB makes the unlock take effect before the slots are
    // written.
    unsafe {
        asm!(
            "msr oslar_el1, xzr",
            "isb",
            options(nostack, preserves_flags)
        )
    };
    let mine = counts::implemented(dfr0);
    for n in 0..mine.breakpoints {
        write_breakpoint(n, 0, 0);
    }
    for n in 0..mine.watchpoints {
        write_watchpoint(n, 0, 0);
    }
    write_mdscr(mdscr::TDCC);
    if let Some(c) = CORE_COUNTS.get(percore::index()) {
        c.store(mine.to_u16(), Ordering::Release);
    }
}

/// Publishes the counts every thread sees (module docs), once the bring-up
/// has settled: `crate::smp::start_secondaries` calls it as it ends.
pub fn publish_counts() {
    let online = (0..MAX_CORES)
        .filter(|&i| crate::smp::is_online(i))
        .filter_map(|i| CORE_COUNTS.get(i))
        .map(|c| Counts::from_u16(c.load(Ordering::Acquire)));
    let c = counts::published(crate::smp::settled(), online);
    COUNTS.store(c.to_u16(), Ordering::Release);
    crate::klog!(
        Info,
        "debug",
        "{} breakpoints and {} watchpoints per thread",
        c.breakpoints,
        c.watchpoints
    );
}

/// Core `k`'s own implemented counts, as its `ID_AA64DFR0_EL1` gave them
/// (test builds: `crate::debug::tests`).
#[cfg(aspis_test_build)]
pub fn counts_of(k: usize) -> Counts {
    CORE_COUNTS.get(k).map_or(Counts::NONE, |c| {
        Counts::from_u16(c.load(Ordering::Acquire))
    })
}

/// How many times each core has loaded a thread's slots (test builds), so
/// a test can see that a core reloads only when the state it holds isn't
/// the returning thread's.
#[cfg(aspis_test_build)]
static LOADS: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// Core `k`'s loads so far (test builds).
#[cfg(aspis_test_build)]
pub fn loads(k: usize) -> u64 {
    LOADS.get(k).map_or(0, |l| l.load(Ordering::Relaxed))
}

/// The counts every thread sees: none before [`publish_counts`].
pub fn counts() -> Counts {
    Counts::from_u16(COUNTS.load(Ordering::Acquire))
}

/// The counts this core loads: the published counts, bounded by its own.
fn core_counts() -> Counts {
    let mine = CORE_COUNTS.get(percore::index()).map_or(Counts::NONE, |c| {
        Counts::from_u16(c.load(Ordering::Relaxed))
    });
    counts().min(mine)
}

/// The next epoch, for a change of a thread's debug state. Under the
/// kernel lock.
fn next_epoch() -> u64 {
    EPOCH.fetch_add(1, Ordering::Relaxed) + 1
}

/// Called by the exit path as it returns to `t`, under the kernel lock and
/// before it is released: loads `t`'s slots if the core holds another
/// state, sets `MDSCR_EL1` for `t`, and returns whether `t`'s saved
/// `SPSR.SS` is kept (module docs; the step table's first rows).
pub fn returning(t: Tcb) -> bool {
    let d = t.debug();
    let c = this_core();
    let mut want = mdscr::TDCC;
    let mut loaded = false;
    if d.has_enabled_slots() {
        if state::needs_load(d.epoch, c.debug_epoch, true) {
            for w in state::load_plan(&d, core_counts()) {
                match w.kind {
                    aspis_kdebug::compose::Kind::Breakpoint => {
                        write_breakpoint(w.n, w.pair.value, w.pair.control)
                    }
                    aspis_kdebug::compose::Kind::Watchpoint => {
                        write_watchpoint(w.n, w.pair.value, w.pair.control)
                    }
                }
            }
            c.debug_epoch = d.epoch;
            loaded = true;
            #[cfg(aspis_test_build)]
            if let Some(l) = LOADS.get(c.index) {
                l.fetch_add(1, Ordering::Relaxed);
            }
        }
        want |= mdscr::MDE;
    }
    if d.stepping() {
        want |= mdscr::SS;
    }
    if want != c.mdscr || loaded {
        write_mdscr(want);
        c.mdscr = want;
    }
    #[cfg(aspis_test_build)]
    check(&d, loaded);
    let saved = t.with(|b| b.ctx.spsr & SPSR_SS != 0);
    step::ss_after(Case::Exit, d.stepping(), saved)
}

/// Called by the idle path, under the kernel lock: no slot and no step is
/// enabled while the core idles, so the invariants hold there too, and
/// C71's oracle needn't know what ran last.
pub fn idle() {
    let c = this_core();
    if c.mdscr != mdscr::TDCC {
        write_mdscr(mdscr::TDCC);
        c.mdscr = mdscr::TDCC;
    }
}

/// Sets or clears `t`'s saved `SPSR.SS` as the step table's `case` says.
fn set_ss(t: Tcb, case: Case) {
    let stepping = t.debug().stepping();
    t.with(|b| {
        let saved = b.ctx.spsr & SPSR_SS != 0;
        if step::ss_after(case, stepping, saved) {
            b.ctx.spsr |= SPSR_SS;
        } else {
            b.ctx.spsr &= !SPSR_SS;
        }
    });
}

/// `t`'s PC went back to its `svc`: a restart, a budget retry or a stall's
/// rewind (`crate::sched::entry::retry`). A stepping thread's step covers
/// the `svc` again.
pub fn rewound(t: Tcb) {
    set_ss(t, Case::Rewound);
}

/// `t`'s entry of an exception other than a system call was dropped by a
/// stall (`crate::smp::remote`): a step exception among them keeps its
/// saved `SPSR.SS`, so it is taken again when `t` next runs.
pub fn entry_dropped(t: Tcb) {
    set_ss(t, Case::StepDropped);
}

/// `t`'s registers were written through its capability: a stepping thread
/// steps one instruction from the new PC.
pub fn registers_written(t: Tcb) {
    set_ss(t, Case::RegistersWritten);
}

/// A debug exception from EL0, other than a `BRK`: a hardware breakpoint,
/// a software step or a watchpoint (module docs). `far` is `FAR_EL1`,
/// valid for a watchpoint.
pub fn exception(t: Tcb, esr: u64, far: u64) {
    let class = ec::of(esr);
    let pc = t.with(|b| b.ctx.pc);
    match t.with_debug(|d| step::on_exception(class, d, pc, far)) {
        // The thread's state no longer matches the exception: it returns
        // to EL0 with no fault. A breakpoint's or watchpoint's instruction
        // runs again; a step's SPSR.SS goes with the stepping flag.
        Some(Outcome::Spurious) => {
            #[cfg(aspis_test_build)]
            crate::testing::trap::spurious(t);
        }
        // A step short of the count: the next instruction is stepped.
        Some(Outcome::Counted) => set_ss(t, Case::Stepped),
        Some(Outcome::Fault { address, .. }) => {
            if class == ec::SOFTWARE_STEP_LOWER {
                set_ss(t, Case::Stepped);
            }
            fault::raise(t, FaultKind::Debug, esr, address);
        }
        // Not a debug exception: the entry sends only those here.
        None => fault::raise(t, FaultKind::UserException, esr, far),
    }
}

/// Why a debugger's change of a thread's debug state was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The capability: empty, the wrong kind, or without the right.
    Thread(crate::sched::Error),
    /// The request: `invalid_argument` or `misaligned`.
    Refused(Refusal),
}

impl From<crate::sched::Error> for Error {
    fn from(e: crate::sched::Error) -> Error {
        Error::Thread(e)
    }
}

impl From<Refusal> for Error {
    fn from(e: Refusal) -> Error {
        Error::Refused(e)
    }
}

/// Applies `f` to the thread's debug state with a fresh epoch, after its
/// checks passed: the thread is stalled first if it runs on another core,
/// so it loads the new state at its next return to EL0.
fn change(t: Tcb, f: impl FnOnce(&mut ThreadDebug) -> Result<(), Refusal>) -> Result<(), Error> {
    crate::smp::remote::stall(t);
    let epoch = next_epoch();
    t.with_debug(|d| {
        f(d)?;
        d.epoch = epoch;
        Ok(())
    })
}

/// `set_breakpoint(number, address)` on the thread in `thread`, with the
/// write right: replaces slot `number`. The checks come before any change.
pub fn set_breakpoint(thread: SlotRef, number: u8, address: u64) -> Result<(), Error> {
    let t = crate::sched::thread::thread_of(thread, Rights::WRITE)?;
    let counts = counts();
    state::check_breakpoint(counts, number, address)?;
    change(t, |d| d.set_breakpoint(counts, number, address))
}

/// `set_watchpoint(number, address, size, access)`, as [`set_breakpoint`].
pub fn set_watchpoint(
    thread: SlotRef,
    number: u8,
    address: u64,
    size: u8,
    access: u8,
) -> Result<(), Error> {
    let t = crate::sched::thread::thread_of(thread, Rights::WRITE)?;
    let counts = counts();
    state::check_watchpoint(counts, number, address, size, access)?;
    change(t, |d| {
        d.set_watchpoint(counts, number, address, size, access)
    })
}

/// `unset_breakpoint(kind, number)`, as [`set_breakpoint`].
pub fn unset(thread: SlotRef, kind: u8, number: u8) -> Result<(), Error> {
    let t = crate::sched::thread::thread_of(thread, Rights::WRITE)?;
    let counts = counts();
    state::check_unset(counts, kind, number)?;
    change(t, |d| d.unset(counts, kind, number))
}

/// `configure_single_stepping(instructions)`: a debug fault every
/// `instructions` instructions, or none with 0. Turned on, the next
/// instruction the thread runs is the first step.
pub fn configure_single_stepping(thread: SlotRef, instructions: u64) -> Result<(), Error> {
    let t = crate::sched::thread::thread_of(thread, Rights::WRITE)?;
    change(t, |d| {
        d.configure_stepping(instructions);
        Ok(())
    })?;
    set_ss(t, Case::SteppingConfigured);
    Ok(())
}

/// The thread's debug state and the counts, for `read_debug`, with the
/// read right. The state changes only under the kernel lock, so no stall
/// is needed.
pub fn read(thread: SlotRef) -> Result<(ThreadDebug, Counts), Error> {
    let t = crate::sched::thread::thread_of(thread, Rights::READ)?;
    Ok((t.debug(), counts()))
}

/// The test build's invariants after each return to EL0's load (module
/// docs), with `d` the thread's state and `loaded` whether this exit
/// loaded it.
#[cfg(aspis_test_build)]
fn check(d: &ThreadDebug, loaded: bool) {
    use aspis_kdebug::compose::{Kind, is_safe};
    use aspis_kdebug::regs::OSLSR_OSLK;
    let m = mdscr();
    assert_eq!(m & mdscr::KDE, 0, "MDSCR_EL1.KDE is set: {m:#x}");
    assert_ne!(m & mdscr::TDCC, 0, "MDSCR_EL1.TDCC is clear: {m:#x}");
    assert_eq!(
        m & mdscr::SS != 0,
        d.stepping(),
        "MDSCR_EL1.SS doesn't follow the thread's stepping flag: {m:#x}"
    );
    assert_eq!(oslsr() & OSLSR_OSLK, 0, "the OS lock is locked");
    let counts = core_counts();
    let mut view = state::CoreView {
        epoch: this_core().debug_epoch,
        mde: m & mdscr::MDE != 0,
        ..state::CoreView::default()
    };
    if d.has_enabled_slots() {
        for n in 0..counts.breakpoints {
            let (v, c) = read_breakpoint(n);
            if let (Some(bv), Some(bc)) =
                (view.bvr.get_mut(n as usize), view.bcr.get_mut(n as usize))
            {
                (*bv, *bc) = (v, c);
            }
        }
        for n in 0..counts.watchpoints {
            let (v, c) = read_watchpoint(n);
            if let (Some(wv), Some(wc)) =
                (view.wvr.get_mut(n as usize), view.wcr.get_mut(n as usize))
            {
                (*wv, *wc) = (v, c);
            }
        }
    }
    assert!(
        state::loaded_matches(d, &view, counts),
        "the core's debug registers don't match the thread's state: {view:x?}, {d:x?}"
    );
    if loaded {
        // Every slot the core implements: an enabled one is below the
        // count, and safe.
        let mine = CORE_COUNTS.get(percore::index()).map_or(Counts::NONE, |c| {
            Counts::from_u16(c.load(Ordering::Relaxed))
        });
        for (kind, implemented, below) in [
            (Kind::Breakpoint, mine.breakpoints, counts.breakpoints),
            (Kind::Watchpoint, mine.watchpoints, counts.watchpoints),
        ] {
            for n in 0..implemented {
                let (v, c) = match kind {
                    Kind::Breakpoint => read_breakpoint(n),
                    Kind::Watchpoint => read_watchpoint(n),
                };
                if c & aspis_kdebug::regs::ctrl::E != 0 {
                    assert!(n < below, "{kind:?} slot {n} is enabled past the count");
                    assert!(
                        is_safe(kind, v, c),
                        "{kind:?} slot {n} is unsafe: {v:#x}, {c:#x}"
                    );
                }
            }
        }
    }
}
