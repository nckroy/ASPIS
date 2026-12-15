// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Debug exceptions from EL0, and single steps (kernel specification K70,
//! "Fault delivery" and "Debugger access to threads and memory"; ADR 0061,
//! rule 3).
//!
//! **Which fault.** A debug exception from EL0 is a debug fault of
//! `aspis.kernel.fault/1` ([`on_exception`]):
//!
//! | `ESR_EL1.EC` | Exception | `debug_event` | `address` |
//! |---|---|---|---|
//! | 0x30 | hardware breakpoint | breakpoint | the PC |
//! | 0x32 | software step | single_step | the PC, the next instruction |
//! | 0x34 | watchpoint | watchpoint | `FAR_EL1` |
//! | 0x3c | `BRK` | breakpoint | the PC, the `BRK` itself |
//!
//! **Spurious exceptions** ([`is_spurious`]). A change to a thread running
//! on another core (an unset slot, stepping turned off, a detach) stalls
//! it first, and the stall makes an exception still entering find another
//! thread current and drop, so the kernel never sees it. The check is
//! defense in depth, for any path that changes the state without a stall:
//! the entry checks the exception against the thread's current state, and
//! a spurious one returns to EL0 with no fault: a breakpoint whose PC no
//! enabled slot holds, a step while not stepping, a watchpoint with no
//! watchpoint slot enabled. A breakpoint's or watchpoint's instruction
//! hasn't run, so it runs again; a step's `SPSR.SS` is dropped, since the
//! thread no longer steps. A watchpoint is matched by kind, not address:
//! the fault address of a wide access needn't fall in the watched
//! doubleword.
//!
//! **Stepping**, Linux's way with seL4's count (ADR 0047, rule 3). The
//! kernel owns `SPSR.SS`: on every return to EL0, `MDSCR_EL1.SS` follows
//! the thread's stepping flag, and the saved `SPSR.SS` follows
//! [`ss_after`]'s table. Each step exception counts the steps left down,
//! and only the one that reaches 0 is a fault; the count then restarts
//! from the interval. So a step over an `svc` stops right after the call
//! returns, and a step interrupted by an interrupt or a page fault still
//! runs its instruction once.

use crate::regs::ec;
use crate::state::ThreadDebug;

/// `aspis.kernel.fault/1`'s `debug_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    Breakpoint = 1,
    Watchpoint = 2,
    SingleStep = 3,
}

/// The event of a debug exception of class `class`, if it is one from EL0.
pub const fn event_of(class: u64) -> Option<Event> {
    match class {
        ec::BREAKPOINT_LOWER | ec::BRK64 => Some(Event::Breakpoint),
        ec::SOFTWARE_STEP_LOWER => Some(Event::SingleStep),
        ec::WATCHPOINT_LOWER => Some(Event::Watchpoint),
        _ => None,
    }
}

/// Whether an exception of class `class`, taken from EL0 at `pc` by a
/// thread whose state is now `d`, is spurious (module docs). A `BRK` never
/// is, nor is anything that isn't a debug exception.
pub fn is_spurious(class: u64, d: &ThreadDebug, pc: u64) -> bool {
    match class {
        ec::BREAKPOINT_LOWER => !d.has_breakpoint_at(pc),
        ec::SOFTWARE_STEP_LOWER => !d.stepping(),
        ec::WATCHPOINT_LOWER => !d.has_watchpoint(),
        _ => false,
    }
}

/// What the entry does with a debug exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Return to EL0 with no fault (module docs).
    Spurious,
    /// A step counted down, short of 0: return to EL0 with `SPSR.SS` set,
    /// to step the next instruction.
    Counted,
    /// A debug fault.
    Fault { event: Event, address: u64 },
}

/// The outcome of a debug exception of class `class` taken from EL0 at
/// `pc`, with `far` the fault address (valid for a watchpoint), for a
/// thread whose state is `d`. A step counts the steps left down, and
/// restarts them from the interval when it delivers. `None` if `class`
/// isn't a debug exception.
pub fn on_exception(class: u64, d: &mut ThreadDebug, pc: u64, far: u64) -> Option<Outcome> {
    let event = event_of(class)?;
    if is_spurious(class, d, pc) {
        return Some(Outcome::Spurious);
    }
    Some(match event {
        Event::SingleStep => {
            d.steps_left = d.steps_left.saturating_sub(1);
            if d.steps_left > 0 {
                Outcome::Counted
            } else {
                d.steps_left = d.step_interval;
                Outcome::Fault { event, address: pc }
            }
        }
        Event::Watchpoint => Outcome::Fault {
            event,
            address: far,
        },
        Event::Breakpoint => Outcome::Fault { event, address: pc },
    })
}

/// The events that set a thread's saved `SPSR.SS`, one per row of the
/// specification's step table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// A return to EL0 after any entry the rows below don't name: an
    /// interrupt, an abort, a fault reply, a system call that ended. The
    /// bit is kept as the entry saved it: 0 when the step's instruction
    /// ran, so the step exception is taken at once on the return; 1 when
    /// it didn't.
    Exit,
    /// `configure_single_stepping(n)` with `n` not 0, the thread stepping
    /// itself included: the next instruction is the first step.
    SteppingConfigured,
    /// `write_registers` or `write_fp_registers` on a stepping thread.
    /// For `write_registers` this is Linux's `user_regs_reset_single_step`.
    /// Linux doesn't reset the step on a floating-point write (`fpr_set`
    /// leaves `SPSR` alone); ASPIS does, as `aspis.kernel.thread` 1.1
    /// documents, so any register write starts a step from where the
    /// thread is, and a step pending before it is not reported.
    RegistersWritten,
    /// An `svc` whose PC goes back to it: a restart, a budget retry or a
    /// stall's rewind, as Linux's `user_rewind_single_step`, so the step
    /// covers the `svc` when it runs again.
    Rewound,
    /// A step exception counted down without a fault, or delivered as one.
    Stepped,
    /// A step exception a stall dropped before the entry counted it: kept
    /// at 0, so it is taken again rather than an instruction skipped.
    StepDropped,
}

/// The saved `SPSR.SS` after `case`, for a thread that is `stepping` and
/// whose saved bit is `saved` (module docs). A thread that isn't stepping
/// always returns with it clear.
pub const fn ss_after(case: Case, stepping: bool, saved: bool) -> bool {
    if !stepping {
        return false;
    }
    match case {
        Case::Exit | Case::StepDropped => saved,
        Case::SteppingConfigured | Case::RegistersWritten | Case::Rewound | Case::Stepped => true,
    }
}
