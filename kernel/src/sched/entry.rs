// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Kernel entry from EL0 (kernel specification, "Fault delivery"; ADR 0048,
//! rule 5; ADR 0056, rule 1; K70; K77).
//!
//! The EL0 vectors (`crate::exceptions`) save the thread's registers, FP
//! and SIMD included, into its object, switch to the core's entry stack, and
//! call [`aspis_user_entry`], which takes the kernel lock, dispatches on the
//! exception and ends in the exit path ([`super::run::exit`]), which never
//! returns here and releases the lock as it leaves the kernel.
//!
//! - **SVC.** First the budget check: a call goes ahead only if the
//!   thread's budget still holds, with at least the minimum left; otherwise
//!   the thread's time slice ends, and the call is made again once the
//!   context's refill comes, as seL4's `checkBudgetRestart` does (ADR 0051,
//!   rule 1). The turn-away first merges the context's refills into one of
//!   the whole budget, which seL4 doesn't, so the call is made again on
//!   the whole budget, not on whatever piece comes next
//!   ([`super::run::Stop::TurnedAway`]; ADR 0047, rule 3). That is a retry
//!   ([`retry`]), not a restart: nothing was made in the entry it turned
//!   away. The check reads the count at the trap, before the entry waits
//!   for the kernel lock, where seL4 reads it after; the wait is still
//!   charged to the thread, as in seL4 (ADR 0047, rule 3; kernel
//!   specification, "Scheduling contexts and budgets"). In test builds,
//!   `svc #0x7e57` is the test trap (`crate::testing::trap`), which skips
//!   the next check, and `svc #0x1f01` from one of the root server's
//!   threads reads the UART (`crate::testing::uart_read`; C19a), which
//!   skips it too. Then the call check: the `svc` must lie in the
//!   thread's mapping of the kernel interface library's code
//!   (`crate::library::called_from`). Then the dispatch: the SVC's
//!   immediate is the call's number (`crate::syscall::run`; C17a). A
//!   `svc` from outside the library, or with a number the kernel doesn't
//!   know, is an unknown-system-call fault carrying the immediate, before
//!   anything is dispatched (ADR 0059, rule 4). A call stopped at a
//!   preemption point is made again from its `svc` ([`restart`]).
//!
//!   **The restart mark** (C17a; K23-a). A `thread/configure_space` that a
//!   preemption point stopped leaves a mark on its caller, naming the
//!   target thread, and marks the target as half configured
//!   ([`restart_for`]). The caller's next `svc` that passes the budget
//!   check consumes the mark ([`take_mark`]), whatever the call, and hands
//!   it to the dispatch; only `thread/configure_space` reads it, and takes
//!   its restart path only when the mark names the thread it resolves and
//!   that thread is still marked half configured, by this caller: a mark
//!   left before another caller finished that configuration, and then
//!   left it half done again, gives a first attempt. An IRQ keeps the mark:
//!   it is taken at the `svc`, which the thread executes next. An entry a
//!   stall dropped keeps it too, since it never touches the thread. Any
//!   other synchronous entry clears it, as do a write of the thread's
//!   registers and a cancel (`crate::sched::thread`).
//! - **Aborts**, data or instruction, from EL0: the fault status code says
//!   which. A translation, access-flag or permission fault goes to the
//!   memory objects' fault path (C15; `crate::vm::fault`), which maps the
//!   page lazily, or raises an unmapped or a memory fault; an address size
//!   fault is an unmapped fault, with the address and the access. An
//!   alignment fault, a synchronous external abort, a parity or ECC error,
//!   or a TLB conflict is a user exception (kernel specification, "Fault
//!   delivery").
//! - **Debug exceptions** (C70; K70): `BRK` is a debug fault, with the PC.
//!   A hardware breakpoint, a software step and a watchpoint, which reach
//!   EL0 only for a thread a debugger set up, go to `crate::debug::hw`:
//!   a debug fault with its event, a step counted down, or, when the
//!   thread's state no longer matches the exception, a return to EL0 with
//!   no fault. Any other debug class from EL0 is a user exception.
//! - **Everything else** synchronous is a user exception: an undefined
//!   instruction, a PC or SP alignment fault, a trapped system register (as
//!   the physical count, K19), SVE and SME, which `CPACR_EL1` traps, WFI and
//!   WFE.
//! - **IRQ**: [`crate::irq::handle`], one interrupt per entry.
//! - **FIQ** can't happen, since EL0 runs with FIQs masked: a panic.
//! - **SError**: reported, then a panic (K77; C20 and C78 revisit an
//!   SError from EL0).

use super::fault::{self, Kind};
use super::object::{Tcb, flag};
use super::percore::{ENTERING_OTHER, ENTERING_SVC, this_core};
use core::sync::atomic::Ordering;

/// The vectors' exception kinds: the offset of the vector in its group.
const SYNC: u64 = 0;
const IRQ: u64 = 1;
const FIQ: u64 = 2;
const SERROR: u64 = 3;

/// Exception classes (`ESR_EL1.EC`).
mod ec {
    pub const SVC64: u64 = 0x15;
    pub const IABT_LOWER: u64 = 0x20;
    pub const PC_ALIGN: u64 = 0x22;
    pub const DABT_LOWER: u64 = 0x24;
    pub const BREAKPOINT_LOWER: u64 = aspis_kdebug::regs::ec::BREAKPOINT_LOWER;
    pub const SOFTWARE_STEP_LOWER: u64 = aspis_kdebug::regs::ec::SOFTWARE_STEP_LOWER;
    pub const WATCHPOINT_LOWER: u64 = aspis_kdebug::regs::ec::WATCHPOINT_LOWER;
    pub const BRK64: u64 = aspis_kdebug::regs::ec::BRK64;
}

/// The entry from EL0: `kind` is the vector (synchronous, IRQ, FIQ or
/// SError), `esr` and `far` the syndrome and fault address registers.
///
/// It takes the kernel lock first. While it waits, another core may have
/// stalled the thread that entered, to change it (`crate::smp::remote`):
/// then the thread is no longer this core's current one, and the entry is
/// dropped without touching the thread again, since it may be gone
/// (kernel specification, "Cross-core signals and TLB maintenance"). The
/// stall moved a system call's PC back to its `SVC`, so the call runs when
/// the thread next runs; a fault is raised again as its instruction
/// re-executes; an IRQ is still handled. An FIQ or SError is never dropped:
/// it panics before the lock is taken.
#[unsafe(no_mangle)]
extern "C" fn aspis_user_entry(kind: u64, esr: u64, far: u64) -> ! {
    let c = this_core();
    let entered = c.current;
    if entered == 0 {
        panic!("an exception from EL0 with no thread running: kind {kind}, ESR {esr:#x}");
    }
    // The asynchronous kinds first, before the lock: nothing raises an
    // SError again, so it must not be dropped as a stalled entry is (below).
    // No other core has touched the thread yet: one that changes a thread
    // running here stalls it first, which waits for this core's lock spin.
    if kind == FIQ {
        panic!("an FIQ from EL0, which runs with FIQs masked: thread {entered:#x}");
    }
    if kind == SERROR {
        let pc = Tcb(entered).with(|b| b.ctx.pc);
        panic!("SError from EL0: thread {entered:#x}, ESR {esr:#x}, ELR {pc:#x}");
    }
    let svc = kind == SYNC && (esr >> 26) & 0x3f == ec::SVC64;
    // The count at the trap, for a system call's budget check ([`svc`]).
    let trapped = crate::timer::now();
    #[cfg(aspis_test_build)]
    crate::testing::trap::entering(Tcb(entered), kind, esr);
    // The timing probes' count at a call made again (K94).
    #[cfg(aspis_test_build)]
    if svc {
        crate::testing::timing::trapped(Tcb(entered), trapped);
    }
    c.entering.store(
        if svc { ENTERING_SVC } else { ENTERING_OTHER },
        Ordering::Relaxed,
    );
    #[cfg(aspis_test_build)]
    let asked = crate::timer::now();
    crate::smp::lock::lock();
    let c = this_core();
    c.entering.store(0, Ordering::Relaxed);
    c.stats.entries += 1;
    if c.current != entered {
        #[cfg(aspis_test_build)]
        crate::testing::trap::dropped(Tcb(entered), kind, esr);
        if kind == IRQ {
            crate::irq::handle();
        }
        super::run::exit()
    }
    #[cfg(aspis_test_build)]
    crate::testing::timing::path_begins(kind == IRQ, esr, trapped, asked);
    let t = Tcb(entered);
    // C15: any entry but an abort may end the thread's fault attempt.
    if !(kind == SYNC && matches!((esr >> 26) & 0x3f, ec::DABT_LOWER | ec::IABT_LOWER)) {
        crate::vm::fault::entered(t, kind == IRQ);
    }
    #[cfg(aspis_test_build)]
    let restarts = c.stats.restarts;
    match kind {
        SYNC => sync(t, esr, far, trapped),
        IRQ => {
            crate::irq::handle();
            // An IRQ keeps the restart mark (module docs): K23-a's test
            // reads it here.
            #[cfg(aspis_test_build)]
            crate::testing::trap::irq_entered(t);
        }
        _ => unreachable!("an entry of kind {kind} from EL0"),
    }
    // What a preemption point left half done (C71; `crate::testing::audit`).
    #[cfg(aspis_test_build)]
    crate::testing::timing::leave_out(|| crate::testing::audit::after_call(t, restarts));
    super::run::exit()
}

fn sync(t: Tcb, esr: u64, far: u64, trapped: u64) {
    let far = far_valid(esr, far);
    // EC is bits 31:26, without ISS2's bits 55:32.
    let class = (esr >> 26) & 0x3f;
    if class != ec::SVC64 {
        // The thread did something other than make its call again: its
        // restart mark goes (module docs).
        clear_mark(t);
    }
    match class {
        ec::SVC64 => svc(t, esr, trapped),
        ec::DABT_LOWER | ec::IABT_LOWER => abort(t, esr, far),
        ec::BRK64 => fault::raise(t, Kind::Debug, esr, t.with(|b| b.ctx.pc)),
        ec::BREAKPOINT_LOWER | ec::SOFTWARE_STEP_LOWER | ec::WATCHPOINT_LOWER => {
            crate::debug::hw::exception(t, esr, far)
        }
        _ => fault::raise(t, Kind::UserException, esr, far),
    }
}

/// `far` when `FAR_EL1` holds this exception's address, and 0 otherwise.
///
/// The Arm ARM makes `FAR_EL1` UNKNOWN except on an instruction or data
/// abort, a PC alignment fault and a watchpoint, and on an abort only when
/// `ESR_EL1.ISS.FnV` (bit 10) is clear. Cores keep the last value written,
/// the address of the last abort taken on that core, which may be another
/// job's. The fault message carries the address to an EL0 handler, so a
/// stale one would leak one address space's layout to another.
pub const fn far_valid(esr: u64, far: u64) -> u64 {
    const FNV: u64 = 1 << 10;
    match (esr >> 26) & 0x3f {
        ec::DABT_LOWER | ec::IABT_LOWER if esr & FNV == 0 => far,
        ec::PC_ALIGN | ec::WATCHPOINT_LOWER => far,
        _ => 0,
    }
}

/// The system call `t` trapped with at `trapped`. Its budget check reads
/// the count at the trap, or at the thread's dispatch if a charge made
/// while the entry waited for the lock moved the dispatch later. seL4
/// reads the time after it takes the lock, and this departs from it (ADR
/// 0047, rule 3; ADR 0051, rule 1): checked after the wait, a thread whose
/// waits outlast its budget would end its slice at every call and never
/// make one. The wait is still charged as kernel time on the thread's
/// behalf, as in seL4. So a call that trapped with its budget holding goes
/// ahead however long the lock took to come, and a wait past the budget's
/// end is an overrun, which the next refills pay back; one charge is capped
/// at the whole budget (`ksched::refill`). Each time its budget runs out, a
/// thread gets at most one entry past it. Where every core keeps running,
/// that entry's wait is bounded by the other cores' holds of the lock (ADR
/// 0052, rule 2); a host that deschedules virtual CPUs can make it longer,
/// and time past the cap is charged to no context (kernel specification,
/// "Scheduling contexts and budgets").
fn svc(t: Tcb, esr: u64, trapped: u64) {
    let imm = esr & 0xffff;
    let at = trapped.max(this_core().dispatch);
    let held = super::run::budget_holds(t, at);
    if !held || forced_budget_end() {
        retry(t);
        #[cfg(aspis_test_build)]
        crate::testing::timing::turned_away(t, held);
        this_core().stats.budget_retries += 1;
        super::run::stop_current(super::run::Stop::TurnedAway);
        return;
    }
    // The restart mark is consumed by this call, whatever it is (module
    // docs).
    let cx = crate::syscall::Cx { mark: take_mark(t) };
    #[cfg(aspis_test_build)]
    if crate::testing::fuzz::takes(t, imm, &cx) {
        // The test trap's call, or a planted bug's (C71).
        return;
    }
    #[cfg(aspis_test_build)]
    if crate::testing::uart_read::takes(t, imm) {
        return;
    }
    // The call check comes before the dispatch: from outside the library,
    // every number is unknown (module docs; ADR 0059, rule 4).
    if crate::library::called_from(t) && crate::syscall::run(t, imm as u16, &cx) {
        return;
    }
    // The fault message carries the raw ESR_EL1, IL set as the CPU wrote
    // it (kernel specification, "The fault message"; K49).
    fault::raise(t, Kind::UnknownSyscall, esr, imm);
}

/// Whether a test made this budget check fail
/// ([`crate::testing::trap::FORCE_BUDGET_END`]), once.
#[cfg(aspis_test_build)]
fn forced_budget_end() -> bool {
    crate::testing::trap::FORCE_BUDGET_END.swap(false, Ordering::Relaxed)
}

/// In production, no test makes the budget check fail.
#[cfg(not(aspis_test_build))]
const fn forced_budget_end() -> bool {
    false
}

/// Makes the system call that `t` trapped with run again when `t` next
/// runs: its PC goes back to the `svc`, and its registers still hold the
/// call's arguments (kernel specification, "The kernel lock and long
/// operations"). A call stopped at a preemption point picks up the progress
/// it recorded in its objects; the pending interrupt is taken as the thread
/// returns to EL0, or by the idle loop. A send canceled under a released
/// badge is made again the same way (ADR 0049, rule 5). Each restart is
/// counted in the core's `restarts`.
pub fn restart(t: Tcb) {
    retry(t);
    this_core().stats.restarts += 1;
}

/// [`restart`], for a `thread/configure_space` on `target` that a
/// preemption point stopped: `t` is marked to make it again, naming
/// `target`, and `target` is marked half configured by `t` (module docs;
/// K23-a).
pub fn restart_for(t: Tcb, target: Tcb) {
    restart(t);
    t.update(|s| {
        s.flags |= flag::RESTART;
        s.mark = target.0;
    });
    target.update(|s| {
        s.flags |= flag::CONFIGURING;
        s.configuring_by = t.0;
    });
}

/// Takes `t`'s restart mark: the target it names, if it has one, and no
/// mark is left (module docs).
pub fn take_mark(t: Tcb) -> Option<u64> {
    let mut mark = None;
    t.update(|s| {
        if s.flags & flag::RESTART != 0 {
            mark = Some(s.mark);
        }
        s.flags &= !flag::RESTART;
        s.mark = 0;
    });
    mark
}

/// Clears `t`'s restart mark, if it has one (module docs).
pub fn clear_mark(t: Tcb) {
    let _ = take_mark(t);
    // Nor is its next `svc` a call made again (`crate::testing::timing`).
    #[cfg(aspis_test_build)]
    crate::testing::timing::forget(t);
}

/// Makes the system call that `t` trapped with run when `t` next runs, as
/// [`restart`] does, without counting a restart: for an entry the budget
/// check turned away, or one a stall caught entering (`crate::smp::remote`).
/// Nothing was made in that entry. It may be the entry of a call made
/// again, whose restart was counted when its preemption point stopped it;
/// it picks up the progress recorded in its objects. A stepping thread's
/// step covers the `svc` again, as Linux's `user_rewind_single_step` (C70;
/// K70).
pub fn retry(t: Tcb) {
    t.with(|b| b.ctx.pc -= 4);
    crate::debug::hw::rewound(t);
    #[cfg(aspis_test_build)]
    crate::testing::timing::retried(t);
}

/// Whether a data or instruction fault status code (`ESR_EL1.ISS[5:0]`) is
/// one of no mapping, or one without the right: an address size,
/// translation, access-flag or permission fault, at any level.
pub const fn is_unmapped(fsc: u64) -> bool {
    matches!(fsc, 0x00..=0x0f)
}

fn abort(t: Tcb, esr: u64, far: u64) {
    if is_unmapped(esr & 0x3f) {
        crate::vm::fault::abort(t, esr, far);
    } else {
        fault::raise(t, Kind::UserException, esr, far);
    }
}
