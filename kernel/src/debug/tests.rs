// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of hardware debug state (C70; ADR 0061, rule 3; kernel
//! specification K70, "Fault delivery" and "Debugger access to threads
//! and memory"): breakpoints, watchpoints and single steps of EL0
//! threads, through the calls' kernel functions (`super::hw`), with the
//! test programs of `crate::testing::user`.
//!
//! The slot counts are published once every core is up (K70), so the
//! tests that set slots run in the all-cores phase. Three run in the boot
//! core's: `no_debug_slots_before_every_core_is_up`, which checks the
//! counts are 0 there, and the stepping-only and memory-access tests,
//! `a_stepped_passive_server_keeps_its_callers_call` and
//! `debugger_access_refuses_what_it_must_not_touch`, which need no slot.
//! A test whose threads fault sends the faults to a [`Handler`], an idle
//! thread that receives them on an endpoint and replies to resume the
//! thread, and reads each fault from the thread's fault record: its kind,
//! its syndrome's class, its program counter and its address.

use super::hw;
use crate::cap;
use crate::cap::boot as cboot;
use crate::cap::testkit::Scratch;
use crate::ipc::endpoint;
use crate::ipc::testkit::{BUF_VA, caller_of, epc, idle_thread, reply_obj};
use crate::sched::fault::Kind;
use crate::sched::object::{FaultRecord, Tcb, Wait, flag};
use crate::sched::percore::{self, ENTERING_OTHER, this_core};
use crate::sched::testkit::{
    self, CODE_VA, STACK_VA, Spec, User, control_of, make_room, ms, space, spawn, spawn_in,
};
use crate::sched::{Error, context, thread};
use crate::syscall::testkit::{LIB_VA, Proc, abi, code_offset, function, map_library};
use crate::testing::driver::{run_until, run_until_running};
use crate::testing::report;
use crate::testing::trap;
use crate::testing::user::Program;
use crate::vm::KStore;
use crate::vm::testkit as vm;
use aspis_kdebug::compose::Refusal;
use aspis_kdebug::counts::{Counts, MAX_BREAKPOINTS, MAX_WATCHPOINTS};
use aspis_kdebug::regs::{OSLSR_OSLK, SPSR_SS, ec, mdscr};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use kabi::iface;
use kcap::SlotRef;
use kcap::cap::Binding;
use kcap::ops::MintData;
use kcap::rights::Rights;
use kipc::Outcome;
use kipc::msg::Status;
use kirq::MAX_CORES;
use kmem::PAGE_SIZE;
use kmem::untyped::ObjectType;
use ksched::donation::Reply;
use kvm::debug::Step;

/// Where a test maps its data page, read-write.
const DATA_VA: u64 = 0xc0_0000;

/// `brk #0`, little-endian.
const BRK0: [u8; 4] = 0xd420_0000u32.to_le_bytes();

/// `unset_breakpoint`'s kinds and `set_watchpoint`'s accesses
/// (`aspis.kernel.thread`'s `debug_kind` and `watch_access`).
const BREAKPOINT: u8 = 1;
const WATCHPOINT: u8 = 2;
const LOAD: u8 = 1;
const STORE: u8 = 2;
const BOTH: u8 = 3;

/// The thread a condition watches, and a count.
static T: AtomicU64 = AtomicU64::new(0);
static N: AtomicUsize = AtomicUsize::new(0);
/// The core [`current_on_k`] and [`idled_on_k`] watch.
static K: AtomicUsize = AtomicUsize::new(0);
/// Core K's idle count before the step [`idled_on_k`] waits after.
static IDLES: AtomicU64 = AtomicU64::new(0);

fn watch(t: Tcb) {
    T.store(t.0, Ordering::Relaxed);
}

fn t() -> Tcb {
    Tcb(T.load(Ordering::Relaxed))
}

fn sending() -> bool {
    t().wait() == Wait::FaultSend
}

fn done() -> bool {
    t().has(flag::DONE)
}

fn reported_n() -> bool {
    report::count_of(t().0) >= N.load(Ordering::Relaxed)
}

fn current_on_k() -> bool {
    percore::core(K.load(Ordering::Relaxed)).current == t().0
}

fn idled_on_k() -> bool {
    percore::core(K.load(Ordering::Relaxed)).stats.idles > IDLES.load(Ordering::Relaxed)
}

/// A scratch space, with room made on the boot core and the report log
/// cleared.
fn scratch() -> Scratch {
    make_room();
    report::clear();
    Scratch::new(20)
}

/// The published counts, which the all-cores phase always has.
fn counts() -> Counts {
    let c = hw::counts();
    assert!(
        c.breakpoints > 0 && c.watchpoints > 0,
        "no slots published: {c:?}"
    );
    c
}

/// `program`'s address in a test space.
fn at(program: Program) -> u64 {
    CODE_VA + program.offset()
}

/// The exception class of a fault record's syndrome.
fn class(f: &FaultRecord) -> u64 {
    ec::of(f.esr)
}

/// An idle thread that receives the faults of the threads it serves on
/// its endpoint, with one reply object (module docs).
struct Handler {
    ep: SlotRef,
    h: Tcb,
    r: Reply,
}

impl Handler {
    fn new(sc: &mut Scratch) -> Handler {
        let ep = testkit::endpoint(sc);
        let (_, h) = idle_thread(sc, 0);
        let (_, r) = reply_obj(sc);
        Handler { ep, h, r }
    }

    /// Makes it `u`'s fault handler.
    fn serve(&self, u: &User) {
        thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(self.ep)).unwrap();
    }

    /// Runs threads until `t` sends a fault, receives it, and returns its
    /// record. `t` waits for the reply until [`Handler::resume`].
    fn next(&self, t: Tcb) -> FaultRecord {
        watch(t);
        assert!(
            run_until(sending, ms(5_000)),
            "no fault from {:#x}: wait {:?}, pc {:#x}, done {}",
            t.0,
            t.wait(),
            t.with(|b| b.ctx.pc),
            t.has(flag::DONE)
        );
        assert_eq!(
            endpoint::recv(self.h, epc(self.ep), self.r, 0),
            Ok(Outcome::Done)
        );
        assert_eq!(caller_of(self.r), Some(t), "another thread's fault");
        t.state().fault
    }

    /// Replies to the fault received: the thread runs on from its program
    /// counter.
    fn resume(&self) {
        endpoint::reply(self.h, self.r, false, 0).unwrap();
    }
}

/// A suspended thread running `spec`, at its first instruction, served by
/// `h`: `spawn` resumes it, but it hasn't run, since this core holds the
/// kernel lock.
fn stopped_at_start(sc: &mut Scratch, h: &Handler, spec: Spec) -> User {
    let u = spawn(sc, spec);
    thread::suspend(u.thread).unwrap();
    h.serve(&u);
    u
}

/// Checks that `f` is a step fault at `pc`.
fn is_step(f: &FaultRecord, pc: u64) {
    assert_eq!(f.kind, Kind::Debug as u64, "not a debug fault: {f:x?}");
    assert_eq!(class(f), ec::SOFTWARE_STEP_LOWER, "not a step: {f:x?}");
    assert_eq!((f.pc, f.addr), (pc, pc), "a step's program counter: {f:x?}");
}

/// Waits for `u` to end, and checks it ended rather than faulted.
fn ends(u: &User) {
    watch(u.tcb);
    assert!(
        run_until(done, ms(5_000)),
        "it didn't end: wait {:?}, pc {:#x}, fault {:x?}",
        u.tcb.wait(),
        u.tcb.with(|b| b.ctx.pc),
        u.tcb.state().fault
    );
}

/// Deletes `u`'s thread and its context, whose share goes back to its
/// core.
fn gone(u: User) {
    cap::delete(u.thread);
    cap::delete(u.context);
}

/// A one-page data object mapped read-write at [`DATA_VA`] of `s`, faulted
/// in.
fn data_page(sc: &mut Scratch, s: SlotRef) {
    let d = vm::anonymous(sc, 1);
    vm::map(d, s, DATA_VA, 0, 1, vm::RW).unwrap();
    vm::fault_in(s, DATA_VA, kvm::fault::Access::Write);
}

crate::kernel_test!(no_debug_slots_before_every_core_is_up, {
    // K70: the counts are published once the bring-up settles, so the
    // boot core's phase sees none, and every slot number is past the
    // count: "invalid argument".
    assert_eq!(hw::counts(), Counts::NONE);
    let mut sc = Scratch::new(20);
    let th = sc.make(ObjectType::Thread);
    assert_eq!(
        hw::set_breakpoint(th, 0, CODE_VA),
        Err(hw::Error::Refused(Refusal::InvalidArgument))
    );
    assert_eq!(
        hw::set_watchpoint(th, 0, DATA_VA, 8, STORE),
        Err(hw::Error::Refused(Refusal::InvalidArgument))
    );
    sc.finish();
});

crate::kernel_smp_test!(debug_counts_are_the_cores_minimum, {
    // K70: once every core is up, each thread sees the smallest count any
    // online core implements, capped at 6 and 4.
    let mut min = Counts {
        breakpoints: MAX_BREAKPOINTS,
        watchpoints: MAX_WATCHPOINTS,
    };
    for k in (0..MAX_CORES).filter(|&k| crate::smp::is_online(k)) {
        let c = hw::counts_of(k);
        assert!(c.breakpoints >= 2 && c.watchpoints >= 2, "core {k}: {c:?}");
        min = min.min(c);
    }
    assert_eq!(hw::counts(), min);
});

crate::kernel_smp_test!(single_steps_count_instructions, {
    // K70, the step table: stepping turned on for a suspended thread
    // faults after its first instruction; a step every n faults every n
    // instructions; a register read never shows SPSR.SS; and a register
    // write on a stepping thread runs exactly one instruction before the
    // next step (Linux's `user_regs_reset_single_step`).
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let u = stopped_at_start(&mut sc, &h, Spec::of(Program::Straight));
    hw::configure_single_stepping(u.thread, 1).unwrap();
    let (d, _) = hw::read(u.thread).unwrap();
    assert!(d.stepping() && d.step_interval == 1);
    thread::resume(u.thread).unwrap();
    for k in 1..=4 {
        is_step(&h.next(u.tcb), start + 4 * k);
        let regs = thread::read_registers(u.thread).unwrap();
        assert_eq!(regs.pc, start + 4 * k);
        assert_eq!(regs.spsr & SPSR_SS, 0, "a read shows SPSR.SS");
        assert_eq!(regs.x[0], k, "not one add a step");
        h.resume();
    }
    // A register write while it waits: back to the start, and one step
    // from there.
    is_step(&h.next(u.tcb), start + 20);
    let mut regs = thread::read_registers(u.thread).unwrap();
    regs.pc = start;
    regs.x[0] = 100;
    thread::write_registers(u.thread, &regs).unwrap();
    h.resume();
    let f = h.next(u.tcb);
    is_step(&f, start + 4);
    assert_eq!(thread::read_registers(u.thread).unwrap().x[0], 101);
    // Every third instruction: faults at 12, 24, 36 and 48 octets past the
    // start, counting from the instruction it stopped at.
    hw::configure_single_stepping(u.thread, 3).unwrap();
    h.resume();
    for k in 1..=3 {
        is_step(&h.next(u.tcb), start + 4 + 12 * k);
        h.resume();
    }
    is_step(&h.next(u.tcb), start + 4 + 48);
    // Off: it runs to its end, and reports the twelve adds.
    hw::configure_single_stepping(u.thread, 0).unwrap();
    assert!(!thread::read_state(u.thread).unwrap().stepping);
    h.resume();
    ends(&u);
    assert!(report::values_of(u.tcb.0).eq([112]));
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_step_covers_a_call_a_sleep_and_a_page_fault, {
    // K70, the step table: a step across `svc` stops after the call, which
    // completed; across a call that blocks, after it returns; and an
    // instruction that takes a page fault, handled in the kernel, is one
    // step.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let mut spec = Spec::of(Program::Straight);
    spec.args[0] = 0;
    let u = stopped_at_start(&mut sc, &h, spec);
    hw::configure_single_stepping(u.thread, 1).unwrap();
    // Straight to its REPORT's `mov x8, #2`, then its `svc`.
    let mut regs = thread::read_registers(u.thread).unwrap();
    regs.pc = start + 44;
    thread::write_registers(u.thread, &regs).unwrap();
    thread::resume(u.thread).unwrap();
    is_step(&h.next(u.tcb), start + 48);
    h.resume();
    is_step(&h.next(u.tcb), start + 52);
    assert_eq!(report::count_of(u.tcb.0), 0, "the call ran early");
    h.resume();
    is_step(&h.next(u.tcb), start + 56);
    assert_eq!(report::count_of(u.tcb.0), 1, "the call didn't complete");
    hw::configure_single_stepping(u.thread, 0).unwrap();
    h.resume();
    ends(&u);

    // A sleep: the step after its `svc` comes once the deadline passed.
    let sleep = at(Program::SleepReport);
    let mut spec = Spec::of(Program::SleepReport);
    let deadline = crate::timer::now() + ms(20);
    spec.args[0] = deadline;
    let v = stopped_at_start(&mut sc, &h, spec);
    hw::configure_single_stepping(v.thread, 1).unwrap();
    thread::resume(v.thread).unwrap();
    is_step(&h.next(v.tcb), sleep + 4);
    h.resume();
    is_step(&h.next(v.tcb), sleep + 8);
    assert!(
        crate::timer::now() >= deadline,
        "the step came before the sleep ended"
    );
    assert_eq!(
        thread::read_registers(v.thread).unwrap().x[0],
        crate::sched::object::Ended::TimedOut as u64
    );
    hw::configure_single_stepping(v.thread, 0).unwrap();
    h.resume();
    ends(&v);

    // A load from the stack page, which faults in at its first access: one
    // step, after the load.
    let load = at(Program::Load);
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = STACK_VA;
    let w = stopped_at_start(&mut sc, &h, spec);
    hw::configure_single_stepping(w.thread, 1).unwrap();
    thread::resume(w.thread).unwrap();
    is_step(&h.next(w.tcb), load + 4);
    hw::configure_single_stepping(w.thread, 0).unwrap();
    h.resume();
    ends(&w);
    testkit::finish(sc);
});

/// The program counter `step_loop` reaches after `k` instructions, and
/// its count in x1 then (`crate::testing::user`'s `step_loop`: a `mov`,
/// then rounds of `add`, `subs`, `b.ne`).
fn step_loop_at(k: u64) -> (u64, u64) {
    let start = at(Program::StepLoop);
    let pc = start + 4 + 4 * ((k - 1) % 3);
    let adds = if k < 2 { 0 } else { (k - 2) / 3 + 1 };
    (pc, adds)
}

crate::kernel_smp_test!(a_step_covers_a_call_its_budget_turned_away, {
    // K70, the step table's rewind row: a stepping thread at its `svc`
    // whose call the budget check turns away (forced once) has its PC put
    // back on the `svc` (`crate::sched::entry::retry`), and the step
    // covers the `svc` again: the next step comes after the call ran, not
    // at the `svc` itself.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let mut spec = Spec::of(Program::Straight);
    spec.args[0] = 0;
    let u = stopped_at_start(&mut sc, &h, spec);
    hw::configure_single_stepping(u.thread, 1).unwrap();
    // Straight to its REPORT's `mov x8, #2`, then its `svc` at +52.
    let mut regs = thread::read_registers(u.thread).unwrap();
    regs.pc = start + 44;
    thread::write_registers(u.thread, &regs).unwrap();
    thread::resume(u.thread).unwrap();
    is_step(&h.next(u.tcb), start + 48);
    h.resume();
    is_step(&h.next(u.tcb), start + 52);
    let retries = this_core().stats.budget_retries;
    crate::testing::trap::FORCE_BUDGET_END.store(true, Ordering::Relaxed);
    h.resume();
    let f = h.next(u.tcb);
    assert!(
        !crate::testing::trap::FORCE_BUDGET_END.load(Ordering::Relaxed),
        "no call was turned away"
    );
    assert!(
        this_core().stats.budget_retries > retries,
        "its call wasn't turned away here"
    );
    is_step(&f, start + 56);
    assert_eq!(report::count_of(u.tcb.0), 1, "the call didn't run once");
    hw::configure_single_stepping(u.thread, 0).unwrap();
    h.resume();
    ends(&u);
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_step_exception_a_stall_dropped_is_taken_again, {
    // K70, the step table's last row: a stepping thread on another core
    // takes a step exception on every instruction, counted down in the
    // kernel. One caught entering while this core holds the kernel lock,
    // then stalled by a change to a slot the thread never reaches, is
    // dropped (`crate::smp::remote`), and taken again when the thread next
    // runs: the step fault still comes after exactly its count of
    // instructions, none skipped. A timer interrupt's entry may be the
    // one dropped instead; the count holds either way.
    let mut cores = (0..MAX_CORES).filter(|&k| k != this_core().index && crate::smp::is_online(k));
    let Some(k) = cores.next() else {
        crate::uart::write("  (one core: skipped)\n");
        return;
    };
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let mut spec = Spec::of(Program::StepLoop).on(k);
    spec.args[0] = 100_000;
    let u = stopped_at_start(&mut sc, &h, spec);
    let every = 3_000;
    hw::configure_single_stepping(u.thread, every).unwrap();
    // A slot the loop never reaches: setting it stalls the thread.
    let elsewhere = at(Program::Straight);
    watch(u.tcb);
    K.store(k, Ordering::Relaxed);
    thread::resume(u.thread).unwrap();
    let mut dropped = 0;
    for _ in 0..50 {
        if dropped >= 3 || u.tcb.wait() == Wait::FaultSend {
            break;
        }
        if !run_until_running(u.tcb, current_on_k, ms(2_000)) {
            break;
        }
        if !crate::irq::spin_until(|| percore::entering(k) != 0, ms(5_000)) {
            continue;
        }
        if percore::entering(k) == ENTERING_OTHER {
            hw::set_breakpoint(u.thread, 0, elsewhere).unwrap();
            if percore::core(k).current != u.tcb.0 {
                dropped += 1;
            }
        }
    }
    assert!(
        dropped > 0,
        "no step exception was caught entering on core {k}"
    );
    let f = h.next(u.tcb);
    let (pc, adds) = step_loop_at(every);
    is_step(&f, pc);
    assert_eq!(
        thread::read_registers(u.thread).unwrap().x[1],
        adds,
        "not {every} instructions: one was skipped or counted twice"
    );
    hw::configure_single_stepping(u.thread, 0).unwrap();
    hw::unset(u.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    ends(&u);
    testkit::finish(sc);
});

crate::kernel_smp_test!(steps_stay_one_instruction_under_preemption, {
    // K70: with a small budget, the timer ends the thread's slices and
    // interrupts it between its steps' entries; each fault still comes
    // after exactly its count of instructions.
    //
    // A slice must hold at least one step. The time from a dispatch to the
    // thread's next entry is charged to it, and on a slow host that alone
    // can take 40 us: then every slice ends before it has got anywhere,
    // period after period. So the budget doubles, up to 640 us, when no
    // fault comes in 250 ms; 97 steps at one a period take 97 ms. The
    // slices still end between the steps, which the test checks.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let mut spec = Spec::of(Program::StepLoop);
    spec.args[0] = 400;
    spec.budget_us = 40;
    spec.period_us = 1_000;
    let budget = |u: &User, us| {
        context::configure(control_of(this_core().index), u.context, us, 1_000, 0, 0).unwrap();
    };
    let mut us = spec.budget_us;
    let u = stopped_at_start(&mut sc, &h, spec);
    let every = 97;
    hw::configure_single_stepping(u.thread, every).unwrap();
    let st = this_core().stats;
    thread::resume(u.thread).unwrap();
    for n in 1..=12 {
        watch(u.tcb);
        while us < 640 && !run_until(sending, ms(250)) {
            us *= 2;
            budget(&u, us);
            crate::klog!(
                Warning,
                "test",
                "steps_stay_one_instruction_under_preemption: no step fault in 250 ms; trying a budget of {us} us"
            );
        }
        let f = h.next(u.tcb);
        let (pc, adds) = step_loop_at(n * every);
        is_step(&f, pc);
        assert_eq!(
            thread::read_registers(u.thread).unwrap().x[1],
            adds,
            "step {n}: not {} instructions",
            n * every
        );
        if n < 12 {
            h.resume();
        }
    }
    // Each instruction was a step exception, counted down in the kernel.
    assert!(this_core().stats.entries - st.entries > 12 * every);
    assert!(
        this_core().stats.budget_outs > st.budget_outs,
        "no slice ended between the steps"
    );
    hw::configure_single_stepping(u.thread, 0).unwrap();
    // The budget has done its part. The two calls left go ahead only with
    // the minimum left of their slice (5 us on QEMU; K94) at their trap
    // (ADR 0051, rule 1), so on a slow host they need a longer one.
    budget(&u, 900);
    h.resume();
    ends(&u);
    assert!(report::values_of(u.tcb.0).eq([400]));
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_step_onto_a_breakpoint_comes_first, {
    // K70: stepping onto a breakpoint's address stops there as a step;
    // run on, the breakpoint fires; the debugger steps over it by unsetting
    // it ("the step-over duty").
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let u = stopped_at_start(&mut sc, &h, Spec::of(Program::Straight));
    hw::set_breakpoint(u.thread, 0, start + 12).unwrap();
    hw::configure_single_stepping(u.thread, 1).unwrap();
    thread::resume(u.thread).unwrap();
    for k in 1..=3 {
        is_step(&h.next(u.tcb), start + 4 * k);
        h.resume();
    }
    let f = h.next(u.tcb);
    assert_eq!(class(&f), ec::BREAKPOINT_LOWER, "{f:x?}");
    assert_eq!((f.pc, f.addr), (start + 12, start + 12));
    hw::unset(u.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    is_step(&h.next(u.tcb), start + 16);
    hw::configure_single_stepping(u.thread, 0).unwrap();
    h.resume();
    ends(&u);
    testkit::finish(sc);
});

crate::kernel_smp_test!(every_slot_fires_with_its_event, {
    // K70: each breakpoint slot, at its own address, fires with the
    // breakpoint's class at that program counter; each watchpoint slot, on
    // its own doubleword, fires with the watchpoint's class and an address
    // in the access, for stores, loads or both, and not for the other: a
    // store watchpoint lets the loads before it pass, and a load
    // watchpoint lets a store pass. The handler unsets each slot to step
    // over it.
    let c = counts();
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let u = stopped_at_start(&mut sc, &h, Spec::of(Program::Straight));
    for n in 0..c.breakpoints {
        hw::set_breakpoint(u.thread, n, start + 4 * (u64::from(n) + 1)).unwrap();
    }
    thread::resume(u.thread).unwrap();
    for n in 0..c.breakpoints {
        let f = h.next(u.tcb);
        let pc = start + 4 * (u64::from(n) + 1);
        assert_eq!(f.kind, Kind::Debug as u64);
        assert_eq!(class(&f), ec::BREAKPOINT_LOWER, "slot {n}: {f:x?}");
        assert_eq!((f.pc, f.addr), (pc, pc), "slot {n}");
        hw::unset(u.thread, BREAKPOINT, n).unwrap();
        h.resume();
    }
    ends(&u);
    // Each thread's context goes once it ends, so its share goes back to
    // the core before the next is made.
    gone(u);

    // Stores: the loads come first and pass.
    let s = space(&mut sc);
    data_page(&mut sc, s);
    let words = at(Program::Words);
    let mut spec = Spec::of(Program::Words);
    spec.args = [DATA_VA, 0x55, 0];
    let v = spawn_in(&mut sc, s, spec);
    thread::suspend(v.thread).unwrap();
    h.serve(&v);
    for n in 0..c.watchpoints {
        hw::set_watchpoint(v.thread, n, DATA_VA + 8 * u64::from(n), 8, STORE).unwrap();
    }
    thread::resume(v.thread).unwrap();
    for n in 0..c.watchpoints {
        let f = h.next(v.tcb);
        let word = DATA_VA + 8 * u64::from(n);
        assert_eq!(class(&f), ec::WATCHPOINT_LOWER, "slot {n}: {f:x?}");
        // The fourth store is the program's sixth instruction past its
        // loads; the address lies in the doubleword stored.
        assert_eq!(f.pc, words + 16 + 4 * u64::from(n), "slot {n}");
        assert!((word..word + 8).contains(&f.addr), "slot {n}: {f:x?}");
        hw::unset(v.thread, WATCHPOINT, n).unwrap();
        h.resume();
    }
    ends(&v);
    gone(v);
    // Loads, and both: the first load fires.
    for access in [LOAD, BOTH] {
        let w = spawn_in(&mut sc, s, spec);
        thread::suspend(w.thread).unwrap();
        h.serve(&w);
        hw::set_watchpoint(w.thread, c.watchpoints - 1, DATA_VA + 8, 8, access).unwrap();
        thread::resume(w.thread).unwrap();
        let f = h.next(w.tcb);
        assert_eq!(class(&f), ec::WATCHPOINT_LOWER, "access {access}: {f:x?}");
        assert_eq!(f.pc, words + 4, "access {access}");
        assert!((DATA_VA + 8..DATA_VA + 16).contains(&f.addr));
        hw::unset(w.thread, WATCHPOINT, c.watchpoints - 1).unwrap();
        h.resume();
        ends(&w);
        gone(w);
    }
    // A load watchpoint on a doubleword a program only stores to: it ends
    // with no fault.
    let mut spec = Spec::of(Program::Store);
    spec.args = [DATA_VA + 8, 9, 0];
    let x = spawn_in(&mut sc, s, spec);
    thread::suspend(x.thread).unwrap();
    h.serve(&x);
    hw::set_watchpoint(x.thread, 0, DATA_VA + 8, 8, LOAD).unwrap();
    thread::resume(x.thread).unwrap();
    ends(&x);
    assert_eq!(
        x.tcb.state().fault.kind,
        0,
        "a load watchpoint fired on a store"
    );
    testkit::finish(sc);
});

crate::kernel_smp_test!(watchpoints_watch_exactly_their_bytes, {
    // K70 and the watchpoint encoding (ADR 0047, rule 3): a watchpoint of
    // 1, 2, 4 or 8 octets at any offset inside a doubleword watches its
    // octets and no others. Octet stores going up first hit its lowest
    // octet, and going down its highest.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let s = space(&mut sc);
    data_page(&mut sc, s);
    let (up, down) = (at(Program::BytesUp), at(Program::BytesDown));
    let mut spec = Spec::of(Program::BytesUp);
    spec.args = [DATA_VA, 0x77, 0];
    let u = spawn_in(&mut sc, s, spec);
    thread::suspend(u.thread).unwrap();
    h.serve(&u);
    let mut first = true;
    for size in [1u8, 2, 4, 8] {
        for off in 0..=8 - u64::from(size) {
            for (program, hits) in [(up, off), (down, off + u64::from(size) - 1)] {
                hw::set_watchpoint(u.thread, 0, DATA_VA + off, size, STORE).unwrap();
                let mut regs = thread::read_registers(u.thread).unwrap();
                regs.pc = program;
                regs.x[0] = DATA_VA;
                regs.x[1] = 0x77;
                thread::write_registers(u.thread, &regs).unwrap();
                if first {
                    thread::resume(u.thread).unwrap();
                    first = false;
                } else {
                    h.resume();
                }
                let f = h.next(u.tcb);
                assert_eq!(class(&f), ec::WATCHPOINT_LOWER, "{size} at {off}: {f:x?}");
                // The store to octet `hits` is the program's instruction
                // `hits` going up, `7 - hits` going down.
                let i = if program == up { hits } else { 7 - hits };
                assert_eq!(
                    f.pc,
                    program + 4 * i,
                    "{size} octets at {off}, {}",
                    if program == up { "up" } else { "down" }
                );
                assert!((DATA_VA..DATA_VA + 8).contains(&f.addr), "{f:x?}");
            }
        }
    }
    hw::unset(u.thread, WATCHPOINT, 0).unwrap();
    h.resume();
    ends(&u);
    testkit::finish(sc);
});

crate::kernel_smp_test!(debug_refusals_change_nothing, {
    // K70 and `aspis.kernel.thread` 1.1: every refusal is checked before
    // any change.
    let c = counts();
    let mut sc = scratch();
    let u = spawn(&mut sc, Spec::of(Program::Spin));
    thread::suspend(u.thread).unwrap();
    hw::set_breakpoint(u.thread, 1, CODE_VA).unwrap();
    let (before, _) = hw::read(u.thread).unwrap();
    let invalid = Err(hw::Error::Refused(Refusal::InvalidArgument));
    let misaligned = Err(hw::Error::Refused(Refusal::Misaligned));
    let kernel_half = 0xffff_8000_0000_0000;
    assert_eq!(hw::set_breakpoint(u.thread, 0, kernel_half), invalid);
    assert_eq!(hw::set_breakpoint(u.thread, 0, 1 << 48), invalid);
    assert_eq!(hw::set_breakpoint(u.thread, 0, CODE_VA + 2), misaligned);
    assert_eq!(
        hw::set_breakpoint(u.thread, c.breakpoints, CODE_VA),
        invalid
    );
    assert_eq!(
        hw::set_watchpoint(u.thread, 0, kernel_half, 8, STORE),
        invalid
    );
    assert_eq!(hw::set_watchpoint(u.thread, 0, 1 << 48, 8, STORE), invalid);
    assert_eq!(
        hw::set_watchpoint(u.thread, 0, DATA_VA + 6, 4, STORE),
        misaligned
    );
    assert_eq!(
        hw::set_watchpoint(u.thread, 0, DATA_VA + 1, 8, STORE),
        misaligned
    );
    for size in [0, 3, 5, 16] {
        assert_eq!(
            hw::set_watchpoint(u.thread, 0, DATA_VA, size, STORE),
            invalid
        );
    }
    for access in [0, 4] {
        assert_eq!(hw::set_watchpoint(u.thread, 0, DATA_VA, 8, access), invalid);
    }
    assert_eq!(
        hw::set_watchpoint(u.thread, c.watchpoints, DATA_VA, 8, STORE),
        invalid
    );
    assert_eq!(hw::unset(u.thread, 3, 0), invalid);
    assert_eq!(hw::unset(u.thread, BREAKPOINT, c.breakpoints), invalid);
    // A copy without the write right changes nothing either.
    let ro = sc.take();
    cap::mint(u.thread, ro, Rights::READ, MintData::None).unwrap();
    let missing = Err(hw::Error::Thread(Error::MissingRight));
    assert_eq!(hw::set_breakpoint(ro, 0, CODE_VA), missing);
    assert_eq!(hw::unset(ro, BREAKPOINT, 1), missing);
    assert_eq!(hw::configure_single_stepping(ro, 1), missing);
    assert_eq!(hw::read(u.thread).unwrap().0, before);
    // Unsetting a slot that isn't set succeeds.
    hw::unset(u.thread, WATCHPOINT, 0).unwrap();
    testkit::finish(sc);
});

crate::kernel_smp_test!(slots_follow_their_thread, {
    // K70: a thread's slots match only while it runs. Two threads at the
    // same text address on one core: only the one with the breakpoint
    // stops, across switches. A thread with
    // breakpoints in slots 0 to 3 runs, then one with only slot 0 set runs
    // through those addresses on that core and never stops: every load
    // writes every slot. And a core reloads only when the state it holds
    // isn't the returning thread's.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let report_at = at(Program::SpinReport) + 16;
    let mut spec = Spec::of(Program::SpinReport);
    spec.args = [1, 3_000, 0];
    let a = spawn(&mut sc, spec);
    h.serve(&a);
    hw::set_breakpoint(a.thread, 0, report_at).unwrap();
    spec.args[0] = 2;
    let b = spawn(&mut sc, spec);
    let f = h.next(a.tcb);
    assert_eq!(class(&f), ec::BREAKPOINT_LOWER);
    assert_eq!(f.pc, report_at);
    watch(b.tcb);
    N.store(report::count_of(b.tcb.0) + 20, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)), "the other thread stopped");
    assert_eq!(report::count_of(a.tcb.0), 0, "the stopped thread ran");
    // The handler gives the fault back before the thread goes, so its
    // reply object is free for the next.
    hw::unset(a.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    gone(a);
    gone(b);

    // B's four slots, then A's one, on the boot core.
    let start = at(Program::Straight);
    let mut spec = Spec::of(Program::SpinReport);
    spec.args = [3, 1_000, 0];
    let b = spawn(&mut sc, spec);
    for n in 0..4 {
        hw::set_breakpoint(b.thread, n, start + 4 * (u64::from(n) + 1)).unwrap();
    }
    watch(b.tcb);
    N.store(1, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    thread::suspend(b.thread).unwrap();
    let a = spawn(&mut sc, Spec::of(Program::Straight));
    h.serve(&a);
    hw::set_breakpoint(a.thread, 0, at(Program::Spin)).unwrap();
    ends(&a);
    assert!(report::values_of(a.tcb.0).eq([12]));
    gone(a);
    gone(b);

    // Lazy switching: two threads take turns on the boot core, one with a
    // slot it never reaches. The core loads it once, as it first returns
    // to it; the other thread clears only MDE.
    let me = this_core().index;
    let c = spawn(&mut sc, Spec::of(Program::YieldReport));
    let d = spawn(&mut sc, Spec::of(Program::YieldReport));
    h.serve(&d);
    hw::set_breakpoint(d.thread, 0, at(Program::Spin)).unwrap();
    watch(d.tcb);
    N.store(1, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    let loads = hw::loads(me);
    watch(c.tcb);
    N.store(report::count_of(c.tcb.0) + 50, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    assert!(report::count_of(d.tcb.0) > 20, "they didn't take turns");
    assert_eq!(hw::loads(me), loads, "the core reloaded an unchanged state");
    // A change is loaded once.
    hw::set_breakpoint(d.thread, 1, at(Program::Spin) + 4).unwrap();
    N.store(report::count_of(c.tcb.0) + 50, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    assert_eq!(hw::loads(me), loads + 1);
    assert_eq!(d.tcb.state().fault.kind, 0, "the slots fired");
    testkit::finish(sc);
});

crate::kernel_smp_test!(the_kernel_trips_no_user_watchpoint, {
    // K70: KDE is 0, so EL1 takes no debug exception, and the kernel
    // writes user memory through the direct map: a store watchpoint on a
    // thread's own IPC buffer word doesn't fire when `read_memory` writes
    // its octets there, though a store from EL0 does.
    // And a breakpoint in the kernel interface library's code fires with
    // the program counter in the library (test 11).
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let mut p = Proc::new(&mut sc);
    use abi::address_space_v1 as asp;
    let read = asp::read_memory::In {
        address: CODE_VA,
        length: 64,
    };
    let target = sc.addr_of(p.space);
    let i = p.push(
        iface::ADDRESS_SPACE,
        asp::read_memory::INDEX,
        target,
        &crate::syscall::testkit::words(&read),
    );
    let word = BUF_VA + kipc::msg::buffer::BUFFER_WORDS;
    let u = p.spawn(&mut sc, Spec::of(Program::LibraryCalls));
    thread::suspend(u.thread).unwrap();
    h.serve(&u);
    let entry = LIB_VA + function(iface::ADDRESS_SPACE, asp::read_memory::INDEX);
    hw::set_breakpoint(u.thread, 0, entry).unwrap();
    hw::set_watchpoint(u.thread, 0, word, 8, STORE).unwrap();
    thread::resume(u.thread).unwrap();
    let f = h.next(u.tcb);
    assert_eq!(class(&f), ec::BREAKPOINT_LOWER, "{f:x?}");
    assert_eq!(f.pc, entry);
    hw::unset(u.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    ends(&u);
    assert_eq!(p.ret(i), 0, "read_memory failed");
    // The octets read are the code page's first.
    let mut got = [0u8; 8];
    p.buffer_octets(kipc::msg::buffer::BUFFER_WORDS, &mut got);
    assert_eq!(&got, &crate::testing::user::blob()[..8]);
    // A store from EL0 to that word fires.
    let mut spec = Spec::of(Program::Store);
    spec.args = [word, 9, 0];
    let v = spawn_in(&mut sc, p.space, spec);
    thread::suspend(v.thread).unwrap();
    h.serve(&v);
    hw::set_watchpoint(v.thread, 0, word, 8, STORE).unwrap();
    thread::resume(v.thread).unwrap();
    let f = h.next(v.tcb);
    assert_eq!(class(&f), ec::WATCHPOINT_LOWER, "{f:x?}");
    assert!((word..word + 8).contains(&f.addr));
    hw::unset(v.thread, WATCHPOINT, 0).unwrap();
    h.resume();
    ends(&v);
    testkit::finish(sc);
});

crate::kernel_smp_test!(brk_and_the_debug_channel_from_el0, {
    // K70: `brk #0` is a breakpoint fault with its syndrome; `brk #0xe00`,
    // the runtime's exit, is one too, its immediate in the syndrome (K81);
    // and an EL0 read of MDCCSR_EL0 traps through MDSCR_EL1.TDCC, a user
    // exception of class 0x18.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    for (program, imm) in [(Program::Brk0, 0), (Program::BrkExit, 0xe00)] {
        let u = spawn(&mut sc, Spec::of(program));
        h.serve(&u);
        let f = h.next(u.tcb);
        assert_eq!(f.kind, Kind::Debug as u64);
        assert_eq!(class(&f), ec::BRK64, "{f:x?}");
        assert_eq!(f.esr & 0xffff, imm);
        assert_eq!(f.addr, at(program));
        // Given back, it faults again, queued; then it goes.
        h.resume();
        gone(u);
    }
    let u = spawn(&mut sc, Spec::of(Program::Mdccsr));
    h.serve(&u);
    let f = h.next(u.tcb);
    assert_eq!(f.kind, Kind::UserException as u64);
    assert_eq!(class(&f), 0x18, "not a trapped system register: {f:x?}");
    assert_eq!(f.pc, at(Program::Mdccsr));
    testkit::finish(sc);
});

/// Where `spin_report`, stopped at its program counter with its
/// registers, runs next (`crate::testing::user`'s `spin_report`: `mov`,
/// then the outer loop's `mov`, the inner loop's `subs` and `b.ne`, then
/// the report and the branch back).
fn spin_report_next(u: User) -> u64 {
    let start = at(Program::SpinReport);
    let regs = thread::read_registers(u.thread).unwrap();
    let off = match regs.pc - start {
        // `b.ne` after `subs`: back while x2 isn't 0.
        12 if regs.x[2] != 0 => 8,
        // The branch back to the outer loop.
        28 => 4,
        o @ (0 | 4 | 8 | 12 | 16 | 20 | 24) => o + 4,
        o => panic!("a step at {o:#x} of spin_report"),
    };
    start + off
}

crate::kernel_smp_test!(debugging_a_thread_on_another_core, {
    // K70 and the stall protocol: a breakpoint, a watchpoint and steps set
    // on a thread that runs on another core fire there, and a step goes on
    // after its context moves to a third core.
    let mut cores = (0..MAX_CORES).filter(|&k| k != this_core().index && crate::smp::is_online(k));
    let Some(k) = cores.next() else {
        crate::uart::write("  (one core: skipped)\n");
        return;
    };
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let report_at = at(Program::SpinReport) + 16;
    let mut spec = Spec::of(Program::SpinReport).on(k);
    spec.args = [1, 5_000, 0];
    let u = spawn(&mut sc, spec);
    h.serve(&u);
    watch(u.tcb);
    N.store(2, Ordering::Relaxed);
    assert!(
        run_until(reported_n, ms(5_000)),
        "it didn't run on core {k}"
    );
    // It runs on core k now; the change stalls it first.
    hw::set_breakpoint(u.thread, 0, report_at).unwrap();
    let f = h.next(u.tcb);
    assert_eq!(class(&f), ec::BREAKPOINT_LOWER, "{f:x?}");
    assert_eq!(f.pc, report_at);
    assert_eq!(usize::from(u.tcb.state().core), k);
    hw::unset(u.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    // Steps there, then on another core.
    N.store(report::count_of(u.tcb.0) + 1, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    hw::configure_single_stepping(u.thread, 1).unwrap();
    let f = h.next(u.tcb);
    assert_eq!(class(&f), ec::SOFTWARE_STEP_LOWER, "{f:x?}");
    let next = spin_report_next(u);
    h.resume();
    let f = h.next(u.tcb);
    is_step(&f, next);
    let next = spin_report_next(u);
    if let Some(m) = cores.next() {
        context::configure(control_of(m), u.context, 200, 1_000, 0, 0).unwrap();
    }
    h.resume();
    let f = h.next(u.tcb);
    is_step(&f, next);
    hw::configure_single_stepping(u.thread, 0).unwrap();
    h.resume();
    gone(u);

    // A watchpoint, set while the thread runs on core k.
    let s = space(&mut sc);
    data_page(&mut sc, s);
    let mut spec = Spec::of(Program::LoadLoop).on(k);
    spec.args = [DATA_VA, 5_000, 0];
    let v = spawn_in(&mut sc, s, spec);
    h.serve(&v);
    watch(v.tcb);
    N.store(2, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)));
    hw::set_watchpoint(v.thread, 0, DATA_VA, 8, LOAD).unwrap();
    let f = h.next(v.tcb);
    assert_eq!(class(&f), ec::WATCHPOINT_LOWER, "{f:x?}");
    assert!((DATA_VA..DATA_VA + 8).contains(&f.addr));
    hw::unset(v.thread, WATCHPOINT, 0).unwrap();
    h.resume();
    gone(v);

    // The idle path clears MDE and SS (K70, "Loading lazily"): a thread
    // with a breakpoint slot it never reaches runs on core k, so k loads
    // it and sets MDE; then a step, whose fault leaves k with nothing to
    // run. Core k then holds TDCC alone, and the OS lock stays unlocked.
    let mut spec = Spec::of(Program::SpinReport).on(k);
    spec.args = [1, 200_000, 0];
    let w = spawn(&mut sc, spec);
    h.serve(&w);
    let loads = hw::loads(k);
    hw::set_breakpoint(w.thread, 0, at(Program::Spin)).unwrap();
    watch(w.tcb);
    N.store(report::count_of(w.tcb.0) + 1, Ordering::Relaxed);
    assert!(
        run_until(reported_n, ms(5_000)),
        "it didn't run on core {k}"
    );
    assert!(hw::loads(k) > loads, "core {k} never loaded the slot");
    K.store(k, Ordering::Relaxed);
    IDLES.store(percore::core(k).stats.idles, Ordering::Relaxed);
    hw::configure_single_stepping(w.thread, 1).unwrap();
    let f = h.next(w.tcb);
    assert_eq!(class(&f), ec::SOFTWARE_STEP_LOWER, "{f:x?}");
    assert!(run_until(idled_on_k, ms(5_000)), "core {k} didn't idle");
    let p = crate::smp::remote::probe_core(k);
    assert!(p.done, "core {k} didn't serve the probe");
    assert_eq!(p.mdscr, mdscr::TDCC, "core {k}'s MDSCR_EL1 when idle");
    assert_eq!(p.oslsr & OSLSR_OSLK, 0, "core {k}'s OS lock");
    hw::configure_single_stepping(w.thread, 0).unwrap();
    hw::unset(w.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    gone(w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_breakpoint_unset_while_it_enters_is_dropped, {
    // K70 and the stall protocol: a breakpoint taken on another core while
    // this core holds the kernel lock, then unset before the entry gets
    // the lock, makes no fault. The unset stalls the thread first, which
    // takes it off core k as k spins for the lock, so k drops the entry
    // (`crate::sched::entry`), and the thread runs the instruction again,
    // through the address. The spurious check in `hw::exception` never
    // sees it; the next test reaches that check directly. Test-build hooks
    // (`trap::dropped` and `trap::spurious`) record the drop and any
    // spurious outcome, and the test checks both.
    //
    // The entry is made certain, not raced. Two breakpoints, on the spin
    // loop's `subs` and on the report's `svc`, leave no place the thread
    // can stop more than two instructions short of one, so it takes one as
    // soon as k returns to it. `run_until_running` catches the thread
    // as k returns to it, and k's entry then waits for the lock until this
    // core holds it (`hold_off`). So the speed of the host, or of the loop
    // (under QEMU an enabled slot runs its page one instruction at a time),
    // doesn't matter: a single breakpoint after the loop lost the race to
    // the thread's budget-end timer in every try on a slow host. The
    // entry's syndrome (`trap::entering`) tells a breakpoint from an
    // interrupt taken at the same address. Only an interrupt already
    // pending as k returns enters first; then it tries again, at least 5
    // times and for at least a second of the count, and says so in the log.
    let mut cores = (0..MAX_CORES).filter(|&k| k != this_core().index && crate::smp::is_online(k));
    let Some(k) = cores.next() else {
        crate::uart::write("  (one core: skipped)\n");
        return;
    };
    assert!(counts().breakpoints >= 2, "{:?}", counts());
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    // `subs x2, x2, #1`, after `mov x19, x0` and `mov x2, x1`; then the
    // report's `svc`, after `b.ne`, `mov x0, x19` and `mov x8, #2`.
    let bps = [8, 24].map(|o| at(Program::SpinReport) + o);
    let mut spec = Spec::of(Program::SpinReport).on(k);
    spec.args = [1, 200_000, 0];
    spec.budget_us = 950;
    let u = spawn(&mut sc, spec);
    h.serve(&u);
    watch(u.tcb);
    K.store(k, Ordering::Relaxed);
    // It runs first, so its first dispatch is behind it.
    N.store(1, Ordering::Relaxed);
    assert!(
        run_until(reported_n, ms(5_000)),
        "it didn't run on core {k}"
    );
    let unset_both = || {
        for n in 0..2 {
            hw::unset(u.thread, BREAKPOINT, n).unwrap();
        }
    };
    let seen = || trap::ENTRY_SEEN[0].load(Ordering::Acquire);
    trap::ENTRY_WATCH.store(u.tcb.0, Ordering::Relaxed);
    let until = crate::timer::now() + ms(1_000);
    let mut tries = 0;
    let caught = loop {
        tries += 1;
        for (n, &a) in (0..).zip(&bps) {
            hw::set_breakpoint(u.thread, n, a).unwrap();
        }
        trap::ENTRY_SEEN[0].store(0, Ordering::Relaxed);
        assert!(
            run_until_running(u.tcb, current_on_k, ms(2_000)),
            "it didn't run on core {k}"
        );
        assert!(
            crate::irq::spin_until(|| seen() != 0 && percore::entering(k) != 0, ms(5_000)),
            "core {k} didn't enter"
        );
        // The thread is in the kernel on core k, waiting for the lock, so
        // no other entry of its can overwrite what `trap::entering` saw.
        let (kind, esr) = (seen() - 1, trap::ENTRY_SEEN[1].load(Ordering::Relaxed));
        let entered_at = u.tcb.with(|b| b.ctx.pc);
        // Kind 0: a synchronous exception.
        if kind == 0 && ec::of(esr) == ec::BREAKPOINT_LOWER {
            assert_eq!(percore::entering(k), ENTERING_OTHER);
            assert!(bps.contains(&entered_at), "{entered_at:#x}");
            // Core k's entry can't drop before this core lets the lock go,
            // so the first drop recorded from here is that entry's.
            trap::ENTRY_DROPPED[0].store(0, Ordering::Relaxed);
            trap::SPURIOUS.store(0, Ordering::Relaxed);
            unset_both();
            // The stall took it off core k, which spins for the lock this
            // core holds, so k's entry finds another current and drops.
            assert_ne!(
                percore::core(k).current,
                u.tcb.0,
                "the unset didn't stall it"
            );
            assert_eq!(u.tcb.with(|b| b.ctx.pc), entered_at);
            break Some(esr);
        }
        unset_both();
        if kind == 0 {
            crate::klog!(
                Warning,
                "test",
                "a_breakpoint_unset_while_it_enters_is_dropped: core {k} entered first with ESR {esr:#x}, at {entered_at:#x}, in try {tries}; trying again"
            );
        } else {
            crate::klog!(
                Warning,
                "test",
                "a_breakpoint_unset_while_it_enters_is_dropped: core {k} entered first with kind {kind}, at {entered_at:#x}, in try {tries}; trying again"
            );
        }
        N.store(report::count_of(u.tcb.0) + 1, Ordering::Relaxed);
        assert!(run_until(reported_n, ms(5_000)));
        // At least 5 tries, and at least a second of the count, so the
        // bound doesn't depend on how fast the host runs.
        if tries >= 5 && crate::timer::now() >= until {
            break None;
        }
    };
    let Some(caught_esr) = caught else {
        panic!("core {k} never entered at a breakpoint, in {tries} tries");
    };
    if tries > 1 {
        crate::klog!(
            Info,
            "test",
            "a_breakpoint_unset_while_it_enters_is_dropped: caught in try {tries}"
        );
    }
    N.store(report::count_of(u.tcb.0) + 2, Ordering::Relaxed);
    assert!(run_until(reported_n, ms(5_000)), "it didn't run on");
    assert_eq!(
        u.tcb.state().fault.kind,
        0,
        "a fault: {:x?}",
        u.tcb.state().fault
    );
    assert_ne!(u.tcb.wait(), Wait::FaultSend);
    // Core k dropped the breakpoint's entry, and no debug exception of the
    // thread reached the spurious check.
    let dropped = (
        trap::ENTRY_DROPPED[0].load(Ordering::Acquire),
        trap::ENTRY_DROPPED[1].load(Ordering::Relaxed),
    );
    let spurious = trap::SPURIOUS.load(Ordering::Relaxed);
    trap::ENTRY_WATCH.store(0, Ordering::Relaxed);
    assert_eq!(
        (dropped, spurious),
        ((1, caught_esr), 0),
        "core {k}'s drop (kind plus one, ESR) and the spurious outcomes"
    );
    testkit::finish(sc);
});

crate::kernel_smp_test!(a_debug_exception_its_state_no_longer_matches_is_spurious, {
    // K70, "Debug exceptions": the spurious check, reached directly. Under
    // the stall protocol no change reaches a thread while its exception
    // enters (the test above), so the check is defense in depth; here
    // `hw::exception` gets syndromes no slot or step matches, on a
    // suspended thread, and raises no fault and changes no state.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let start = at(Program::Straight);
    let u = stopped_at_start(&mut sc, &h, Spec::of(Program::Straight));
    hw::set_breakpoint(u.thread, 0, start + 8).unwrap();
    let (before, _) = hw::read(u.thread).unwrap();
    let esr = |class: u64| class << 26 | 1 << 25;
    assert_eq!(u.tcb.with(|b| b.ctx.pc), start);
    // A breakpoint at a program counter no slot holds; a step while not
    // stepping; a watchpoint with none enabled.
    for (class, far) in [
        (ec::BREAKPOINT_LOWER, 0),
        (ec::SOFTWARE_STEP_LOWER, 0),
        (ec::WATCHPOINT_LOWER, DATA_VA),
    ] {
        hw::exception(u.tcb, esr(class), far);
        let f = u.tcb.state().fault;
        assert_eq!(f.kind, 0, "class {class:#x} raised a fault: {f:x?}");
        assert_ne!(u.tcb.wait(), Wait::FaultSend, "class {class:#x}");
        assert_eq!(hw::read(u.thread).unwrap().0, before, "class {class:#x}");
    }
    // It runs on, to the breakpoint it has.
    thread::resume(u.thread).unwrap();
    let f = h.next(u.tcb);
    assert_eq!(class(&f), ec::BREAKPOINT_LOWER, "{f:x?}");
    assert_eq!(f.pc, start + 8);
    hw::unset(u.thread, BREAKPOINT, 0).unwrap();
    h.resume();
    ends(&u);
    testkit::finish(sc);
});

crate::kernel_test!(a_stepped_passive_server_keeps_its_callers_call, {
    // ADR 0061, rule 3 and K70: a passive server stepped while it serves a
    // call on the caller's donated context. Each step fault is a fault
    // call to a passive handler, which donates the context on; the
    // handler's reply gives it back; the caller's call is never canceled,
    // and ends with the server's reply once stepping is off.
    //
    // A fault takes 1,000 steps, more than one budget holds, so a step count
    // also goes on over refills. A slow host delivers the timer's interrupt
    // tens of milliseconds late for each refill, so the budget is one that
    // needs few of them, and a wait for a fault is made again, up to ten
    // times, while steps are made: a wait of 5 s without one fails.
    let mut sc = scratch();
    let h = Handler::new(&mut sc);
    let s = space(&mut sc);
    let (r_slot, _) = crate::ipc::testkit::reply_obj(&mut sc);
    let sep = testkit::endpoint(&mut sc);
    let mut spec = Spec::of(Program::Serve);
    spec.args = [sc.addr_of(sep), 5_000, sc.addr_of(r_slot)];
    let srv = spawn_in(&mut sc, s, spec);
    h.serve(&srv);
    watch(srv.tcb);
    assert!(
        run_until(|| t().wait() == Wait::Receive, ms(2_000)),
        "the server didn't receive"
    );
    thread::unbind_context(srv.thread).unwrap();
    hw::configure_single_stepping(srv.thread, 1_000).unwrap();
    let mut spec = Spec::of(Program::CallReport);
    spec.args = [sc.addr_of(sep), 0, 41];
    (spec.budget_us, spec.period_us) = (5_000, 10_000);
    let cl = spawn_in(&mut sc, s, spec);
    let ctx = cl.tcb.sc().expect("the caller's context");
    for n in 0..3 {
        let mut left = srv.tcb.debug().steps_left;
        for _ in 0..10 {
            if run_until(sending, ms(5_000)) {
                break;
            }
            let now = srv.tcb.debug().steps_left;
            assert!(now < left, "step {n}: none made, with {now} left");
            left = now;
        }
        let f = h.next(srv.tcb);
        assert_eq!(class(&f), ec::SOFTWARE_STEP_LOWER, "step {n}: {f:x?}");
        assert_eq!(cl.tcb.wait(), Wait::Call, "step {n} canceled the call");
        assert_eq!(h.h.sc(), Some(ctx), "step {n}'s fault didn't donate");
        if n == 2 {
            hw::configure_single_stepping(srv.thread, 0).unwrap();
        }
        h.resume();
        assert_eq!(srv.tcb.sc(), Some(ctx), "the reply didn't give it back");
    }
    ends(&cl);
    assert!(report::values_of(srv.tcb.0).eq([41]));
    assert!(report::values_of(cl.tcb.0).eq([crate::sched::object::Ended::Done as u64, 42]));
    testkit::finish(sc);
});

/// A debugger's read of `out.len()` octets at `va` of the space in `s`,
/// through `kvm::debug`, made again while it helps.
fn debugger_read(s: SlotRef, va: u64, out: &mut [u8]) -> Result<(), Status> {
    let base = vm::space_of(s);
    loop {
        match kvm::debug::read(&mut KStore, base, va, out, &mut crate::syscall::budget()) {
            Ok(Step::Helped) => {}
            Ok(Step::Done) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

/// A debugger's write of `data` at `va` of the space in `s`, presenting
/// the capability in `presented`, made again while it helps.
fn debugger_write(
    s: SlotRef,
    va: u64,
    data: &[u8],
    presented: Option<SlotRef>,
) -> Result<(), Status> {
    let base = vm::space_of(s);
    let presented = presented.map(cap::cap);
    loop {
        match kvm::debug::write(
            &mut KStore,
            base,
            va,
            data,
            presented.as_ref(),
            &mut crate::syscall::budget(),
        ) {
            Ok(Step::Helped) => {}
            Ok(Step::Done) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

crate::kernel_test!(debugger_access_refuses_what_it_must_not_touch, {
    // ADR 0061, rule 3 and "Reading and writing memory", on the kernel's
    // real objects: a device object's mapping, the seed's page and the
    // framebuffer are "not RAM" for a read and a write; the kernel
    // interface library's code and data, and a read-only data mapping
    // with its object's write capability presented, are "missing right";
    // a page never touched is "not resident", and a write that reaches it
    // writes nothing; a read and a write across a page boundary work.
    const SEED_VA: u64 = 0x0a00_0000;
    const FB_VA: u64 = 0x0a10_0000;
    const DEV_VA: u64 = 0x0a20_0000;
    const KEY_VA: u64 = 0x0a50_0000;
    const SLOT_KEY_VA: u64 = 0x0a60_0000;
    const RO_VA: u64 = 0x0a30_0000;
    const RW_VA: u64 = 0x0a40_0000;
    make_room();
    report::clear();
    let mut sc = Scratch::with_device(20);
    let s = space(&mut sc);
    let mut buf = [0u8; 16];
    let not_ram = Err(Status::NotRam);
    // A device object.
    let dev = vm::device(&mut sc, 12);
    vm::map(dev, s, DEV_VA, 0, 1, vm::RW).unwrap();
    assert_eq!(debugger_read(s, DEV_VA, &mut buf[..8]), not_ram);
    assert_eq!(debugger_write(s, DEV_VA, &[1; 8], None), not_ram);
    // The seed's page, the framebuffer and the pages with keys (root slots 12,
    // 11, 38 and 39), where the boot gave them. So no crash dump and no
    // debugger reads a key there.
    for (slot, va) in [
        (cboot::SEED, SEED_VA),
        (cboot::FRAMEBUFFER, FB_VA),
        (cboot::DISK_KEY, KEY_VA),
        (cboot::SLOT_KEY, SLOT_KEY_VA),
    ] {
        let o = cboot::root_slot(slot);
        if cap::cap(o).is_null() {
            continue;
        }
        vm::map(o, s, va, 0, 1, vm::R).unwrap();
        assert_eq!(debugger_read(s, va, &mut buf[..8]), not_ram, "slot {slot}");
        assert_eq!(debugger_write(s, va, &[1; 8], None), not_ram, "slot {slot}");
    }
    // The library: its code reads, and neither its code nor its data
    // takes a write, even with its capability presented.
    let lib = map_library(&mut sc, s, LIB_VA);
    let code = LIB_VA + code_offset();
    debugger_read(s, code, &mut buf[..8]).unwrap();
    let before = buf;
    let missing = Err(Status::MissingRight);
    assert_eq!(debugger_write(s, code, &BRK0, Some(lib)), missing);
    assert_eq!(debugger_write(s, code, &BRK0, None), missing);
    assert_eq!(debugger_write(s, LIB_VA, &[0; 8], Some(lib)), missing);
    debugger_read(s, code, &mut buf[..8]).unwrap();
    assert_eq!(buf, before, "the library's code changed");
    // A read-only data mapping, its page resident, its object's capability
    // with every right presented.
    let ro = vm::anonymous(&mut sc, 1);
    vm::page(ro, 0);
    vm::map(ro, s, RO_VA, 0, 1, vm::R).unwrap();
    debugger_read(s, RO_VA, &mut buf[..8]).unwrap();
    assert_eq!(debugger_write(s, RO_VA, &[7; 8], Some(ro)), missing);
    assert_eq!(debugger_write(s, RO_VA, &[7; 8], None), missing);
    // Three writable pages, the first two resident: across their boundary
    // a write and a read; into the third, "not resident", with nothing
    // written in the second either.
    let rw = vm::anonymous(&mut sc, 3);
    vm::map(rw, s, RW_VA, 0, 3, vm::RW).unwrap();
    vm::fault_in(s, RW_VA, kvm::fault::Access::Write);
    vm::fault_in(s, RW_VA + PAGE_SIZE, kvm::fault::Access::Write);
    let across = RW_VA + PAGE_SIZE - 8;
    let data: [u8; 16] = core::array::from_fn(|i| 0xa0 + i as u8);
    debugger_write(s, across, &data, None).unwrap();
    debugger_read(s, across, &mut buf).unwrap();
    assert_eq!(buf, data, "across the boundary");
    let edge = RW_VA + 2 * PAGE_SIZE - 8;
    let mut old = [0u8; 8];
    debugger_read(s, edge, &mut old).unwrap();
    let not_resident = Err(Status::NotResident);
    assert_eq!(debugger_write(s, edge, &[0x55; 16], None), not_resident);
    assert_eq!(debugger_read(s, edge, &mut buf), not_resident);
    assert_eq!(
        debugger_write(s, RW_VA + 2 * PAGE_SIZE, &[1; 8], None),
        not_resident
    );
    let mut now = [0u8; 8];
    debugger_read(s, edge, &mut now).unwrap();
    assert_eq!(now, old, "a refused write wrote its first page");
    assert!(vm::frame(rw, 2).is_none(), "a debugger access made a page");
    vm::check(s);
    testkit::finish(sc);
});
