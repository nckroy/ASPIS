// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of threads and scheduling on the boot core (C12's stage 2;
//! ADR 0036, rule 5; ADR 0051, rules 1, 2 and 5; ADR 0056, rule 1; ADR
//! 0061, rule 3; K13, K15, K19, K20, K70). Each runs EL0 threads through
//! the driver, asserts from the threads' state and the report log, not
//! from elapsed time, and leaves the scheduler as it
//! found it ([`testkit::finish`]).

use super::context::{self, configure};
use super::fault::Kind;
use super::object::{Ended, Sc, Tcb, Wait, capacity, flag};
use super::percore::this_core;
use super::testkit::{
    self, Spec, UNMAPPED_VA, control, endpoint, first_context, first_thread, make_room, ms, run_ms,
    spawn,
};
use super::{Error, boot, thread};
use crate::cap::testkit::Scratch;
use crate::cap::{self, DirectSlots, boot as cboot};
use crate::ipc::testkit::answer_fault;
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::timing;
use crate::testing::trap::FORCE_BUDGET_END;
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use kcap::cap::{Binding, Cap};
use kcap::{mdb, ops};
use kmem::untyped::ObjectType;
use ksched::refill::Refill;
use ksched::share::Refused;
use ksched::time::{Invalid, Timing};

/// The threads a test's conditions watch, and a report count.
static T1: AtomicU64 = AtomicU64::new(0);
static T2: AtomicU64 = AtomicU64::new(0);
static N: AtomicUsize = AtomicUsize::new(0);

fn watch(a: Tcb, b: Option<Tcb>) {
    T1.store(a.0, Ordering::Relaxed);
    T2.store(b.map_or(0, |t| t.0), Ordering::Relaxed);
}

fn t1() -> Tcb {
    Tcb(T1.load(Ordering::Relaxed))
}

fn t2() -> Tcb {
    Tcb(T2.load(Ordering::Relaxed))
}

fn done1() -> bool {
    t1().has(flag::DONE)
}

fn done12() -> bool {
    t1().has(flag::DONE) && t2().has(flag::DONE)
}

fn waiting1() -> bool {
    t1().wait() != Wait::None
}

fn awake1() -> bool {
    t1().wait() == Wait::None
}

fn asleep_or_done1() -> bool {
    waiting1() || done1()
}

fn suspended1() -> bool {
    !t1().has(flag::RESUMED)
}

fn reports_of_1_n() -> bool {
    report::count_of(t1().0) >= N.load(Ordering::Relaxed)
}

/// The node's shortest budget, in microseconds (K94).
fn shortest_us() -> u64 {
    boot::timing().shortest_us(super::run::clock())
}

/// A scratch space with room made on the boot core.
fn scratch() -> Scratch {
    make_room();
    report::clear();
    Scratch::new(20)
}

/// The exception class of a fault record's syndrome.
fn ec(t: Tcb) -> u64 {
    t.state().fault.esr >> 26
}

crate::kernel_test!(first_thread_is_suspended_at_priority_255, {
    // The first thread is the authority for every priority.
    let t = Tcb(boot::first_thread());
    assert!(matches!(cap::cap(first_thread()), Cap::Thread { .. }));
    let s = t.state();
    assert_eq!((s.priority, s.mcp), (255, 255));
    assert!(!t.has(flag::RESUMED), "the first thread isn't suspended");
    // Its context is bound in its slot 5, from root slot 5: one page.
    let Cap::SchedContext { ptr, bits: 12, .. } = cap::cap(first_context()) else {
        panic!("root slot 5 holds {:x?}", cap::cap(first_context()));
    };
    assert_eq!(s.sc, ptr);
    assert_eq!(t.slot_cap(5).binding(), Some(Binding::Context));
    assert_eq!(Sc(ptr).header().home, t.0);
    assert!(Sc(ptr).is_configured());
    // C17b gave it the root CNode, the root server's address space in
    // root slot 3, and its IPC buffer; no endpoints: a fault
    // of the root server stops the node.
    assert_eq!(t.slot_cap(1), cboot::root());
    let space = cap::cap(cboot::root_slot(cboot::ROOT_SPACE));
    assert!(matches!(space, Cap::AddressSpace { .. }));
    assert_eq!(t.slot_cap(2), space);
    assert_eq!(t.slot_cap(7).binding(), Some(Binding::IpcBuffer));
    for i in [3, 4] {
        assert!(t.slot_cap(i).is_null(), "first thread slot {i}");
    }
    assert_eq!(capacity(12), 244);
    assert_eq!(capacity(8), 4);
});

crate::kernel_test!(scheduling_control_in_boot_space, {
    // Root slot 4 is the scheduling-control CNode; slot n holds core n's
    // control, for each online core: only the boot core in the tests'
    // first phase, before the other cores start.
    let me = this_core().index;
    let Cap::CNode { radix: 7, .. } = cap::cap(cboot::root_slot(cboot::SCHED_CONTROL)) else {
        panic!("root slot 4");
    };
    assert_eq!(cap::cap(control()), Cap::SchedControl { core: me as u8 });
    for i in 0..cboot::SLOTS as usize {
        if i != me {
            assert!(
                cap::cap(boot::control_slot(i)).is_null(),
                "control slot {i}"
            );
        }
    }
    // As in seL4, control copies: a copy is a child, which configures as
    // the original does, and revoking reaches it. It moves too.
    let mut sc = scratch();
    let (a, b, m) = (sc.take(), sc.take(), sc.take());
    cap::copy(control(), a).unwrap();
    cap::copy(a, b).unwrap();
    cap::move_cap(b, m).unwrap();
    let c = sc.make(ObjectType::SchedContext(8));
    configure(m, c, 100, 1_000, 0, 0).unwrap();
    cap::revoke(a);
    assert!(cap::cap(m).is_null(), "revoking a copy left its child");
    cap::delete(a);
    assert_eq!(cap::cap(control()), Cap::SchedControl { core: me as u8 });
    testkit::finish(sc);
});

crate::kernel_test!(el0_thread_runs_and_reports, {
    let mut sc = scratch();
    let mut spec = Spec::of(Program::ReportEnd);
    spec.args[0] = 0x1234_5678;
    let u = spawn(&mut sc, spec);
    watch(u.tcb, None);
    assert!(run_until(done1, ms(2_000)), "the thread didn't end");
    assert!(report::values_of(u.tcb.0).eq([0x1234_5678]));
    assert!(!u.tcb.has(flag::RESUMED), "END didn't suspend it");
    assert!(this_core().stats.entries > 0);
    testkit::finish(sc);
});

crate::kernel_test!(registers_and_tpidr_el0_round_trip, {
    // Two threads write their own TPIDR_EL0 and are preempted while they
    // spin; each reads back its own, and the registers the test wrote.
    let mut sc = scratch();
    let mut users = [None; 2];
    for (i, v) in [0xdead_beef_0000u64, 0xcafe_f00d_0000]
        .into_iter()
        .enumerate()
    {
        let mut spec = Spec::of(Program::Tpidr);
        spec.args = [v, 3_000_000, 0];
        spec.budget_us = 100;
        let u = spawn(&mut sc, spec);
        let mut r = thread::read_registers(u.thread).unwrap();
        r.x[19] = 0x1919 + i as u64;
        r.x[30] = 0x3030 + i as u64;
        // Every SPSR bit but the condition flags is the kernel's.
        r.spsr = u64::MAX;
        thread::write_registers(u.thread, &r).unwrap();
        let back = thread::read_registers(u.thread).unwrap();
        assert_eq!(back.spsr, 0xf000_0000);
        assert_eq!((back.x[19], back.x[30], back.pc), (r.x[19], r.x[30], r.pc));
        users[i] = Some((u, v));
    }
    let (a, va) = users[0].unwrap();
    let (b, vb) = users[1].unwrap();
    watch(a.tcb, Some(b.tcb));
    assert!(run_until(done12, ms(5_000)), "the threads didn't end");
    assert!(report::values_of(a.tcb.0).eq([va, 0x1919, 0x3030]));
    assert!(report::values_of(b.tcb.0).eq([vb, 0x191a, 0x3031]));
    // A read right alone reads, and can't write.
    let ro = sc.take();
    cap::mint(
        a.thread,
        ro,
        kcap::rights::Rights::READ,
        ops::MintData::None,
    )
    .unwrap();
    assert!(thread::read_registers(ro).is_ok());
    let r = thread::read_registers(ro).unwrap();
    assert_eq!(thread::write_registers(ro, &r), Err(Error::MissingRight));
    assert_eq!(thread::suspend(ro), Err(Error::MissingRight));
    testkit::finish(sc);
});

crate::kernel_test!(fp_simd_state_survives_preemption, {
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Fp);
    spec.budget_us = 100;
    spec.args = [0x1000, 20, 20_000];
    let a = spawn(&mut sc, spec);
    spec.args[0] = 0x2000;
    let b = spawn(&mut sc, spec);
    let switches = this_core().stats.switches;
    watch(a.tcb, Some(b.tcb));
    assert!(run_until(done12, ms(10_000)), "the threads didn't end");
    assert!(
        report::values_of(a.tcb.0).eq([1]),
        "thread A's registers changed"
    );
    assert!(
        report::values_of(b.tcb.0).eq([1]),
        "thread B's registers changed"
    );
    assert!(
        this_core().stats.switches - switches > 2,
        "the threads never took turns"
    );
    testkit::finish(sc);
});

crate::kernel_test!(timer_preempts_el0_in_priority_order, {
    // A low-priority spinner runs while a higher one sleeps. When the
    // higher one's deadline passes, the timer preempts the spinner and the
    // higher one runs (ADR 0051, rules 2 and 5).
    let mut sc = scratch();
    let mut low = Spec::of(Program::SpinReport);
    low.priority = 5;
    low.args = [1, 200_000, 0];
    let lo = spawn(&mut sc, low);
    let deadline = crate::timer::now() + ms(30);
    let mut high = Spec::of(Program::SleepReport);
    high.priority = 20;
    high.args[0] = deadline;
    let hi = spawn(&mut sc, high);
    watch(hi.tcb, None);
    assert!(run_until(done1, ms(5_000)), "the sleeper didn't end");
    // It timed out, at or after its deadline, and the spinner ran first.
    let h = report::all()
        .find(|r| r.thread == hi.tcb.0)
        .expect("the sleeper never reported");
    assert_eq!(h.value, Ended::TimedOut as u64);
    assert!(h.at >= deadline);
    assert!(
        report::all().any(|r| r.thread == lo.tcb.0 && r.at < h.at),
        "the spinner didn't run while the sleeper slept"
    );
    testkit::finish(sc);
});

/// A copy of the first reports in the log, that a test can index: at most
/// 256, 8 KiB of the boot stack.
mod heapless_reports {
    use crate::testing::report::{self, Report};

    const CAPACITY: usize = 256;

    pub struct Reports {
        r: [Report; CAPACITY],
        n: usize,
    }

    impl core::ops::Deref for Reports {
        type Target = [Report];
        fn deref(&self) -> &[Report] {
            &self.r[..self.n]
        }
    }

    pub fn collect() -> Reports {
        let mut out = Reports {
            r: [Report::default(); CAPACITY],
            n: 0,
        };
        for r in report::all().take(CAPACITY) {
            out.r[out.n] = r;
            out.n += 1;
        }
        out
    }
}

/// Whether a thread that was dispatched since `N` counted the switches has
/// stopped: it yielded, or its budget ran out. Two reports with no stop
/// between them end the wait as well, as a yield that does nothing makes them.
fn dispatched_and_stopped() -> bool {
    let c = this_core();
    report::count() > 1 || (c.stats.switches as usize > N.load(Ordering::Relaxed) && c.current == 0)
}

/// How often the thread that reports changed, in the log.
fn turns() -> usize {
    report::all()
        .zip(report::all().skip(1))
        .filter(|(a, b)| a.thread != b.thread)
        .count()
}

/// Whether two spinners have taken turns, and a budget ran out since `N`.
fn spinners_took_turns() -> bool {
    turns() >= 2 && this_core().stats.exhausted as usize > N.load(Ordering::Relaxed)
}

/// Whether `c`'s head refill and the one after it are both ready.
fn two_ready(c: Sc) -> bool {
    let now = crate::timer::now();
    c.refills(|r| r.count() >= 2 && r.get(1).time <= now)
}

/// Splits `c`'s whole budget into four refills, all ready: each comes 100 us
/// after the end of the one before it, so they don't merge.
fn four_ready(c: Sc) {
    let gap = super::run::clock().counts_ceil(100);
    let now = crate::timer::now();
    c.refills(|r| {
        assert_eq!(r.st.max, 4);
        let piece = r.st.budget / 4;
        let first = now.saturating_sub(4 * (piece + gap));
        r.st.head = 0;
        r.st.count = 4;
        for i in 0..4 {
            r.ring[i as usize] = Refill {
                time: first + i * (piece + gap),
                amount: piece,
            };
        }
        r.ring[3].amount = r.st.budget - 3 * piece;
        assert!(r.check(), "the refills are malformed");
    });
    assert!(two_ready(c));
}

crate::kernel_test!(equal_priorities_take_turns, {
    // With yield (ADR 0051, rule 2): a thread that yields goes behind the
    // other, even when it could go on. Reports alone don't show that. A
    // release that comes due during a turn charges the thread before the
    // batch and restarts its dispatch after it, so the turn's use comes back
    // as two refills, a batch apart (kernel specification, "Scheduling
    // contexts and budgets", Charging). A yield uses up only the first. So
    // the thread then has two turns in a period, with the other's between
    // them, or its budget runs out on a first refill as short as a turn:
    // threads that yield as they should don't always alternate over periods.
    //
    // So the test looks at the run queue at each yield. It splits each
    // context's budget into refills that are all ready, so that both threads
    // could run at every yield and neither waits for a refill. A host that
    // stalls for as long as a refill, 20 ms, can end a step otherwise than by
    // a yield within its budget. Such a step shows nothing, and another is
    // made, but only if the refill had really been used: a slice that ends
    // for its budget with a call's minimum left fails the test, and so does a
    // charge of more than the time that passed. The test logs how many steps
    // it threw away. A yield that keeps the turn fails at its first step with
    // no such stall.
    //
    // The refill a yield uses up comes back one period after the turn began,
    // or later where it merges into the last refill (ADR 0051, rule 1).
    let mut sc = scratch();
    let mut spec = Spec::of(Program::YieldReport);
    spec.budget_us = 80_000;
    spec.period_us = 200_000;
    spec.extra_refills = 2;
    let users = [(); 2].map(|()| spawn(&mut sc, spec));
    let context = |u: &testkit::User| Sc(cap::cap(u.context).object().unwrap().0);
    let (mut yields, mut stalls) = (0, 0);
    while yields < 24 {
        for u in &users {
            if !two_ready(context(u)) {
                four_ready(context(u));
            }
            // A step that ended in a stall may have left it waiting.
            super::run::place(u.tcb);
            assert!(u.tcb.has(flag::QUEUED), "a thread with budget isn't queued");
        }
        let front = this_core().runq.next_to_run().unwrap().1;
        let i = usize::from(users[1].tcb.0 == front);
        let (t, other) = (&users[i], &users[1 - i]);
        assert_eq!(t.tcb.0, front);
        let (head, second) = context(t).refills(|r| (r.head(), r.get(1)));
        let used = context(t).header().consumed;
        report::clear();
        N.store(this_core().stats.switches as usize, Ordering::Relaxed);
        let outs = this_core().stats.budget_outs;
        let before = crate::timer::now();
        // A wait that a stall uses up before the dispatch is made again.
        assert!(
            (0..10).any(|_| run_until(dispatched_and_stopped, ms(1_000))),
            "a queued thread with budget didn't run"
        );
        let passed = crate::timer::now() - before;
        let used = context(t).header().consumed - used;
        assert!(
            used <= passed,
            "charged {used} counts in a step of {passed}"
        );
        // A stall after the yield's trap overruns the head, with no budget
        // end: the yield then charges the next refill too.
        let ended = this_core().stats.budget_outs != outs;
        if ended || used > head.amount {
            let least = context(t).refills(|r| r.st.min_budget);
            assert!(
                used + least > head.amount,
                "a slice ended for its budget after {used} counts of {}",
                head.amount
            );
            stalls += 1;
            assert!(stalls < 100, "{yields} yields, and {stalls} steps without");
            continue;
        }
        // It reported once, or not at all if its budget ran out between its
        // last report and that report's yield.
        assert!(report::count() <= 1, "a yield didn't stop its thread");
        assert!(
            report::all().all(|r| r.thread == front),
            "the first in the queue didn't run"
        );
        // The rest of its head refill went, and only that, and it comes back
        // at the end of the last refill.
        let dispatch = this_core().dispatch - used;
        context(t).refills(|r| {
            assert!(r.check(), "the refills are malformed");
            assert_eq!(r.head(), second, "a yield didn't use up its head refill");
            let last = r.get(r.count() - 1);
            let back = last.time + last.amount - head.amount;
            assert!(
                back >= dispatch + r.st.period,
                "what a yield used up comes back {} counts after its turn began, in a period of {}",
                back.wrapping_sub(dispatch),
                r.st.period
            );
        });
        // It could go on, so it is queued, behind the other.
        assert!(t.tcb.has(flag::QUEUED), "a yield lost its thread");
        assert_eq!(
            this_core().runq.next_to_run().map(|(_, n)| n),
            Some(other.tcb.0),
            "a yield didn't pass the turn"
        );
        yields += 1;
    }
    testkit::finish(sc);
    crate::klog!(
        Info,
        "test",
        "equal_priorities_take_turns: saw {yields} yields; {stalls} steps thrown away, each with its refill used up"
    );
    // With budgets that run out: both spinners run, in turns. A wait that a
    // stalled host uses up is made again.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::SpinReport);
    spec.budget_us = 300;
    spec.args = [1, 100_000, 0];
    spawn(&mut sc, spec);
    spec.args[0] = 2;
    spawn(&mut sc, spec);
    N.store(this_core().stats.exhausted as usize, Ordering::Relaxed);
    assert!(
        (0..10).any(|_| run_until(spinners_took_turns, ms(1_000))),
        "the spinners didn't take turns"
    );
    testkit::finish(sc);
});

crate::kernel_test!(a_slice_ends_with_its_head_refill, {
    // Two threads of equal priority spin, each on a head refill of 300 us
    // with the rest of its budget ready behind it. A slice lasts as long as
    // the head refill: the timer is set for its end (kernel specification,
    // "The timer and deadlines", Tickless). Then the thread goes behind the
    // other, although it could go on (ADR 0051, rules 1 and 2).
    //
    // A slow host takes the timer's interrupt late, which looks like a slice
    // that the kernel lets run on. So the test compares the compare value the
    // kernel set with the thread's dispatch, both in the kernel's own counts,
    // and not the slice's length with the clock. Nothing else is due in a
    // slice, and the driver's own poll comes later than its end. The rest of
    // the budget is 100 s, so only a stall as long fails the test, and no
    // slice is thrown away.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Spin);
    (spec.budget_us, spec.period_us) = (100_000_000, 1_000_000_000);
    let users = [(); 2].map(|()| spawn(&mut sc, spec));
    let context = |u: &testkit::User| Sc(cap::cap(u.context).object().unwrap().0);
    let head = run_counts(300);
    for slice in 0..8 {
        let now = crate::timer::now();
        for u in &users {
            context(u).refills(|r| {
                (r.st.head, r.st.count) = (0, 2);
                r.ring[0] = Refill {
                    time: now - 2 * head,
                    amount: head,
                };
                r.ring[1] = Refill {
                    time: now,
                    amount: r.st.budget - head,
                };
                assert!(r.check(), "the refills are malformed");
            });
        }
        let front = this_core().runq.next_to_run().unwrap().1;
        let i = usize::from(users[1].tcb.0 == front);
        let (t, other) = (&users[i], &users[1 - i]);
        let used = context(t).header().consumed;
        let outs = this_core().stats.budget_outs;
        N.store(this_core().stats.switches as usize, Ordering::Relaxed);
        assert!(
            run_until(dispatched_and_stopped, ms(60_000)),
            "slice {slice} didn't end"
        );
        let c = this_core();
        let used = context(t).header().consumed - used;
        assert_eq!(
            c.stats.budget_outs,
            outs + 1,
            "it didn't end for its budget"
        );
        assert!(
            used >= head,
            "slice {slice} ended after {used} counts of {head}"
        );
        // Its stop left the count of its charge as the core's dispatch.
        let dispatch = c.dispatch - used;
        assert_eq!(
            c.cval.wrapping_sub(dispatch),
            head,
            "slice {slice}: the timer wasn't set for the head refill's end"
        );
        assert!(t.tcb.has(flag::QUEUED), "a thread with budget isn't queued");
        assert_eq!(
            c.runq.next_to_run().map(|(_, n)| n),
            Some(other.tcb.0),
            "slice {slice}: the end of a budget didn't pass the turn"
        );
    }
    testkit::finish(sc);
});

crate::kernel_test!(round_robin_context_raises_no_timeout_fault, {
    // A round-robin context needs a whole core (K13), so the test lends the
    // first thread's: 5 ms round-robin again, bound to a test thread with
    // a timeout endpoint. Its budget runs out many times, and it is
    // refilled whole each time, with no timeout fault.
    let mut sc = Scratch::new(20);
    report::clear();
    thread::unbind_context(first_thread()).unwrap();
    configure(control(), first_context(), 5_000, 5_000, 0, 0).unwrap();
    let s = testkit::space(&mut sc);
    let t = sc.make(ObjectType::Thread);
    thread::configure_space(t, cboot::root_slot(cboot::ROOT_SELF), s).unwrap();
    thread::set_priority(t, first_thread(), 10).unwrap();
    let ep = endpoint(&mut sc);
    thread::set_endpoint(t, Binding::TimeoutEndpoint, Some(ep)).unwrap();
    thread::bind_context(t, first_context()).unwrap();
    let mut regs = super::object::UserContext {
        pc: testkit::CODE_VA + Program::SpinReport.offset(),
        ..Default::default()
    };
    regs.x[..2].copy_from_slice(&[7, 100_000]);
    thread::write_registers(t, &regs).unwrap();
    thread::resume(t).unwrap();
    let tcb = Tcb::of(&cap::cap(t)).unwrap();
    let (ex, to) = (this_core().stats.exhausted, this_core().stats.timeouts);
    run_ms(40);
    assert!(
        this_core().stats.exhausted - ex >= 2,
        "the budget never ran out"
    );
    assert_eq!(
        this_core().stats.timeouts,
        to,
        "a round-robin context raised a timeout fault"
    );
    assert_eq!(tcb.wait(), Wait::None);
    assert!(report::count_of(tcb.0) > 0);
    // Give the context back.
    thread::unbind_context(t).unwrap();
    thread::bind_context(first_thread(), first_context()).unwrap();
    make_room();
    testkit::finish(sc);
});

crate::kernel_test!(budget_exhaustion_waits_for_refill, {
    // No timeout endpoint: the thread waits for its context's next refill,
    // over and over; the refills stay well formed, and their sum is the
    // budget.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Spin);
    spec.budget_us = 500;
    spec.period_us = 5_000;
    let u = spawn(&mut sc, spec);
    let c = Sc(cap::cap(u.context).object().unwrap().0);
    let (ex, rel, to) = (
        this_core().stats.exhausted,
        this_core().stats.releases,
        this_core().stats.timeouts,
    );
    run_ms(40);
    assert!(
        this_core().stats.exhausted - ex >= 2,
        "the budget never ran out"
    );
    assert!(
        this_core().stats.releases - rel >= 1,
        "no refill was released"
    );
    assert_eq!(this_core().stats.timeouts, to);
    assert_eq!(u.tcb.wait(), Wait::None);
    let budget = run_counts(500);
    c.refills(|r| {
        assert!(r.check(), "the refills are malformed");
        assert_eq!(r.sum(), budget);
    });
    assert!(c.header().consumed > 0);
    testkit::finish(sc);
});

/// A budget in counts, as configure rounds it.
fn run_counts(us: u64) -> u64 {
    super::run::clock().budget(us)
}

crate::kernel_test!(budget_exhaustion_sends_timeout_fault_with_badge, {
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Spin);
    spec.budget_us = 500;
    spec.period_us = 5_000;
    spec.badge = 0xbad6e;
    let u = spawn(&mut sc, spec);
    let ep = endpoint(&mut sc);
    thread::set_endpoint(u.thread, Binding::TimeoutEndpoint, Some(ep)).unwrap();
    watch(u.tcb, None);
    assert!(run_until(waiting1, ms(5_000)), "no timeout fault");
    assert_eq!(u.tcb.wait(), Wait::TimeoutSend);
    let f = u.tcb.state().fault;
    assert_eq!(f.kind, Kind::Timeout as u64);
    assert_eq!(f.addr, 0xbad6e, "the fault doesn't carry the badge");
    // The time used is read at delivery, as seL4's `setMRs_fault` reads
    // it: queued, the fault has read nothing yet.
    let ctx = u.tcb.sc().unwrap_or_else(|| panic!("no context"));
    assert!(ctx.header().consumed > 0, "no time was charged");
    assert_eq!(ctx.header().consumed_read, 0, "read before delivery");
    // It waits for its handler's reply, not for its refill: it donated
    // nothing, and its context stays its own.
    run_ms(20);
    assert_eq!(u.tcb.wait(), Wait::TimeoutSend);
    assert!(!u.tcb.has(flag::QUEUED));
    assert!(u.tcb.sc().is_some());
    // A handler's reply resumes it: the fault was delivered as a plain
    // call, which donated nothing. Its delivery read the time used, all
    // of it so far, and reset it, as `sched_context/consumed` does.
    assert_eq!(answer_fault(&mut sc, ep), u.tcb);
    let h = ctx.header();
    assert!(
        h.consumed_read > 0,
        "the delivery didn't read the time used"
    );
    assert!(h.consumed_read <= h.consumed);
    assert_eq!(u.tcb.wait(), Wait::None);
    // Removing the endpoint while a timeout fault is queued withdraws it,
    // and the thread waits for its refill instead (K50).
    assert!(run_until(waiting1, ms(5_000)), "no second timeout fault");
    thread::set_endpoint(u.thread, Binding::TimeoutEndpoint, None).unwrap();
    assert_eq!(u.tcb.wait(), Wait::None);
    assert!(u.tcb.has(flag::RESUMED));
    testkit::finish(sc);
});

/// The passes of the exit path that found the watched thread running past its
/// head refill of 300 us.
static PAST: AtomicUsize = AtomicUsize::new(0);

/// Whether a budget ran out since `N` counted them, or the watched thread ran
/// on past its head refill. One pass may read its count before the refill's
/// end and come here after it. The next pass reads a later count, so it stops
/// the thread, however long the host stalls.
fn budget_ran_out() -> bool {
    let c = this_core();
    if c.current == t1().0 && crate::timer::now() >= c.dispatch + run_counts(300) {
        PAST.fetch_add(1, Ordering::Relaxed);
    }
    c.stats.budget_outs as usize > N.load(Ordering::Relaxed) || PAST.load(Ordering::Relaxed) > 1
}

crate::kernel_test!(head_refill_end_ends_the_slice, {
    // A sporadic context whose head refill runs out while its next refill
    // is already ready: the time slice ends, as seL4 17.0.0's
    // `endTimeslice(true)`, so a thread with a timeout endpoint gets its
    // fault then, the ready refill unused, and doesn't run on (ADR 0051,
    // rule 1). a_slice_ends_with_its_head_refill has the same end without an
    // endpoint.
    //
    // As there, an interrupt taken late, as under a loaded host, uses up
    // part of the ready refill, which is 100 s, so that only a stall as long
    // fails the test. That the thread wasn't let run on is in the kernel's
    // own counts: the timer was set for the head refill's end, and the first
    // pass of the exit path after that end stopped the thread.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Spin);
    (spec.budget_us, spec.period_us) = (100_000_000, 1_000_000_000);
    spec.extra_refills = 2;
    let u = spawn(&mut sc, spec);
    let ep = endpoint(&mut sc);
    thread::set_endpoint(u.thread, Binding::TimeoutEndpoint, Some(ep)).unwrap();
    let c = Sc(cap::cap(u.context).object().unwrap().0);
    let clock = super::run::clock();
    let now = crate::timer::now();
    let head = run_counts(300);
    c.refills(|r| {
        // Two refills, both ready: a head of 300 µs, and the rest.
        (r.st.head, r.st.count) = (0, 2);
        r.ring[0] = Refill {
            time: now.saturating_sub(clock.counts_ceil(1_000)),
            amount: head,
        };
        r.ring[1] = Refill {
            time: now.saturating_sub(clock.counts_ceil(500)),
            amount: r.st.budget - head,
        };
        assert!(r.check());
    });
    let (to, used) = (this_core().stats.timeouts, c.header().consumed);
    N.store(this_core().stats.budget_outs as usize, Ordering::Relaxed);
    PAST.store(0, Ordering::Relaxed);
    watch(u.tcb, None);
    assert!(
        run_until(budget_ran_out, ms(60_000)),
        "the head refill didn't run out"
    );
    assert!(
        PAST.load(Ordering::Relaxed) <= 1,
        "the thread ran on past its head refill"
    );
    assert_eq!(u.tcb.wait(), Wait::TimeoutSend, "no timeout fault");
    assert_eq!(this_core().stats.timeouts, to + 1);
    let used = c.header().consumed - used;
    assert!(used >= head, "it ended after {used} counts of {head}");
    // Its stop left the count of its charge as the core's dispatch.
    assert_eq!(
        this_core().cval.wrapping_sub(this_core().dispatch - used),
        head,
        "the timer wasn't set for the head refill's end"
    );
    let now = crate::timer::now();
    c.refills(|r| {
        assert!(r.check(), "the refills are malformed");
        assert!(
            r.sufficient(now),
            "the fault came only once the ready refill was used too"
        );
    });
    // Its handler lends it budget: reconfiguring a context whose thread
    // waits gives the whole new budget from now, as seL4's `refill_new`.
    configure(control(), u.context, 20_000, 1_000_000, 2, 0).unwrap();
    let now = crate::timer::now();
    c.refills(|r| {
        assert!(r.check());
        assert_eq!(r.count(), 1, "the old refills were kept");
        assert!(r.ready(now));
        assert_eq!(r.head().amount, run_counts(20_000));
    });
    testkit::finish(sc);
});

/// The budget retries counted before a test forced a turn-away.
static RETRIES: AtomicU64 = AtomicU64::new(0);

fn turned_away() -> bool {
    this_core().stats.budget_retries > RETRIES.load(Ordering::Relaxed)
}

fn reported1() -> bool {
    report::count_of(t1().0) > 0
}

crate::kernel_test!(a_turned_away_call_merges_its_refills, {
    // ADR 0051, rule 1: a system call the budget check turns away (forced
    // once, `FORCE_BUDGET_END`) merges its context's refills into one of
    // the whole budget, at the last refill's time, and is made again on
    // that refill, not on the next piece. The context has three refills,
    // two of them ready: without the merge, the call would be made again
    // at once, on the second.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::CountReport);
    spec.args = [2, 1_000, 0];
    spec.budget_us = 3_000;
    spec.period_us = 20_000;
    spec.extra_refills = 2;
    let u = spawn(&mut sc, spec);
    let c = Sc(cap::cap(u.context).object().unwrap().0);
    // Its first call goes ahead unforced, on the context's one refill of
    // the whole budget. The forced turn-away is the second call's, on the
    // pieces below. Run first after boot under TCG, the program's first
    // dispatch, from its entry point to its first call, was seen to take
    // 0.93 to 1.01 ms on a72-v2: as long as a 1 ms piece. When it was
    // longer, the call trapped a few microseconds after the budget's
    // deadline, before the timer's interrupt was taken, and the check
    // turned it away by itself, with nothing left.
    watch(u.tcb, None);
    assert!(
        run_until(reported1, ms(5_000)),
        "the first call wasn't made"
    );
    let clock = super::run::clock();
    let budget = run_counts(3_000);
    let piece = budget / 3;
    let now = crate::timer::now();
    let first = now.saturating_sub(clock.counts_ceil(5_000));
    let last = now.saturating_add(clock.counts_ceil(5_000));
    c.refills(|r| {
        r.st.head = 0;
        r.st.count = 3;
        r.ring[0] = Refill {
            time: first,
            amount: piece,
        };
        r.ring[1] = Refill {
            time: first + piece + clock.counts_ceil(100),
            amount: piece,
        };
        r.ring[2] = Refill {
            time: last,
            amount: budget - 2 * piece,
        };
        assert!(r.check());
        assert!(r.ready(now) && r.get(1).time <= now);
    });
    let merges = this_core().stats.turn_away_merges;
    RETRIES.store(this_core().stats.budget_retries, Ordering::Relaxed);
    FORCE_BUDGET_END.store(true, Ordering::Relaxed);
    let away = run_until(turned_away, ms(5_000));
    let unused = FORCE_BUDGET_END.swap(false, Ordering::Relaxed);
    assert!(away, "no call was turned away");
    assert!(!unused, "the call wasn't turned away by the forced check");
    let at = crate::timer::now();
    assert_eq!(report::count_of(u.tcb.0), 1, "the call was made at once");
    assert_eq!(
        this_core().stats.turn_away_merges,
        merges + 1,
        "the turn-away didn't merge the refills"
    );
    c.refills(|r| {
        assert!(r.check(), "the refills are malformed");
        assert_eq!(r.count(), 1, "the refills weren't merged");
        assert_eq!(r.head().amount, budget);
        assert!(
            r.head().time >= last,
            "the merged refill comes before the last one did"
        );
        assert!(!r.ready(at), "the merged refill was ready at once");
    });
    // Made again once the merged refill comes, on the whole budget.
    assert!(run_until(done1, ms(5_000)), "the call wasn't made again");
    assert!(report::values_of(u.tcb.0).eq([1, 2]));
    testkit::finish(sc);
});

crate::kernel_test!(qemus_budget_minimums_are_unmeasured, {
    // ADR 0051, rule 1; K94: QEMU's `virt` has a row, which isn't measured
    // and keeps the values from before the table. `sched.scale`, if this
    // boot has it, multiplied both. The boot log's line about them is
    // checked by `cargo xtask test`'s production boot, since the tests
    // before this one may have wrapped the ring.
    let t = boot::timing();
    let by = t.left_us / Timing::UNMEASURED.left_us;
    assert_eq!(Timing::UNMEASURED.raised(by), Some(t));
    assert_eq!(shortest_us(), 10 * by);
});

crate::kernel_test!(the_timing_probes_see_a_call_made_again, {
    // C63's probes (`crate::testing::timing`), on a call the budget check
    // turned away (forced once): the dispatch that makes it again gives a
    // time to its trap and a time to its return, and the call a path. The
    // times are only the host's here, so none is compared with a limit.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::CountReport);
    spec.args = [2, 1_000, 0];
    spec.budget_us = 3_000;
    spec.period_us = 20_000;
    let seen = &timing::SEEN;
    let (_, again) = seen.to_trap.get();
    let (_, dispatches) = seen.to_return.get();
    let (_, trapped) = seen.paths[timing::TRAP].get();
    let u = spawn(&mut sc, spec);
    FORCE_BUDGET_END.store(true, Ordering::Relaxed);
    watch(u.tcb, None);
    let done = run_until(done1, ms(5_000));
    let unused = FORCE_BUDGET_END.swap(false, Ordering::Relaxed);
    assert!(done && !unused, "no call was turned away and made again");
    let (counts, calls) = seen.to_trap.get();
    assert!(calls > again && counts > 0, "no time to the trap");
    let (counts, all) = seen.to_return.get();
    assert!(all > dispatches && counts > 0, "no time to the return");
    let (counts, paths) = seen.paths[timing::TRAP].get();
    assert!(paths > trapped && counts > 0, "no path");
    assert_eq!(u.tcb.state().retry, 0, "its mark outlived the call");
    testkit::finish(sc);
});

/// Whether the thread reported twice, or waits, as after a timeout fault.
fn reported_twice_or_waits() -> bool {
    report::count() >= 2 || waiting1()
}

crate::kernel_test!(yield_raises_no_timeout_fault, {
    // A sporadic thread with a timeout endpoint yields with no other refill
    // ready: it waits for its refill, as seL4's `endTimeslice(false)`, and
    // runs again after it, with no timeout fault. A host that stalls for as
    // long as the budget, 20 ms, ends it before the yield, and that does
    // raise a timeout fault. So a fault fails the test only if the thread had
    // budget left when it stopped, with the minimum a call needs. A run in
    // which it had none shows nothing, and another is made.
    let mut shown = false;
    for _ in 0..20 {
        let mut sc = scratch();
        let mut spec = Spec::of(Program::YieldReport);
        spec.budget_us = 20_000;
        spec.period_us = 50_000;
        let u = spawn(&mut sc, spec);
        let ep = endpoint(&mut sc);
        thread::set_endpoint(u.thread, Binding::TimeoutEndpoint, Some(ep)).unwrap();
        watch(u.tcb, None);
        let c = Sc(cap::cap(u.context).object().unwrap().0);
        let enough = run_counts(20_000) - c.refills(|r| r.st.min_budget);
        let to = this_core().stats.timeouts;
        // Its first turn ends in a yield.
        N.store(this_core().stats.switches as usize, Ordering::Relaxed);
        let stopped = run_until(dispatched_and_stopped, ms(1_000));
        let used = c.header().consumed;
        if stopped && used < enough {
            assert!(report::count() <= 1, "a yield didn't stop its thread");
            assert_eq!(
                this_core().stats.timeouts,
                to,
                "a yield raised a timeout fault"
            );
            assert_eq!(u.tcb.wait(), Wait::None);
            // It runs again. A wait that a stall uses up is made again.
            assert!(
                (0..10).any(|_| run_until(reported_twice_or_waits, ms(1_000))),
                "the thread didn't run again after its refill"
            );
            shown = !waiting1();
            assert!(
                shown || c.header().consumed - used >= enough,
                "a timeout fault came with budget left"
            );
        }
        testkit::finish(sc);
        if shown {
            break;
        }
    }
    assert!(shown, "the budget ran out in each of 20 runs");
});

crate::kernel_test!(refills_over_several_periods, {
    // Five periods of 4 ms, with two extra refills: the refills stay at
    // most four, ordered, and sum to the budget; the exact window
    // property is ksched's host test.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::SpinReport);
    spec.budget_us = 1_000;
    spec.period_us = 4_000;
    spec.extra_refills = 2;
    spec.args = [1, 100_000, 0];
    let u = spawn(&mut sc, spec);
    let c = Sc(cap::cap(u.context).object().unwrap().0);
    let rel = this_core().stats.releases;
    for _ in 0..5 {
        run_ms(5);
        c.refills(|r| {
            assert!(r.check(), "the refills are malformed");
            assert!(r.count() <= 4, "{} refills, of 4", r.count());
            assert_eq!(r.sum(), run_counts(1_000));
        });
    }
    assert!(this_core().stats.releases - rel >= 2);
    assert!(report::count_of(u.tcb.0) > 0);
    testkit::finish(sc);
});

crate::kernel_test!(mcp_refuses_priority_above_authority, {
    let mut sc = scratch();
    let a = spawn(&mut sc, Spec::of(Program::Spin));
    let b = spawn(&mut sc, Spec::of(Program::Spin));
    thread::suspend(a.thread).unwrap();
    thread::suspend(b.thread).unwrap();
    // A retyped thread's MCP is 0: it can set nothing above 0.
    assert_eq!(
        thread::set_priority(b.thread, a.thread, 1),
        Err(Error::Priority)
    );
    thread::set_mcp(a.thread, first_thread(), 50).unwrap();
    assert_eq!(
        thread::set_priority(b.thread, a.thread, 51),
        Err(Error::Priority)
    );
    assert_eq!(
        thread::set_mcp(b.thread, a.thread, 51),
        Err(Error::Priority)
    );
    thread::set_priority(b.thread, a.thread, 50).unwrap();
    thread::set_mcp(b.thread, a.thread, 50).unwrap();
    assert_eq!((b.tcb.priority(), b.tcb.state().mcp), (50, 50));
    // The first thread's MCP is 255.
    thread::set_priority(b.thread, first_thread(), 255).unwrap();
    assert_eq!(b.tcb.priority(), 255);
    testkit::finish(sc);
});

crate::kernel_test!(share_check_refuses_past_share, {
    // K13: exact. With the first thread's tenth, nine tenths fit exactly;
    // the smallest context more is refused; a delete frees it.
    let mut sc = scratch();
    let me = this_core().index;
    let cs: [_; 3] = core::array::from_fn(|_| sc.make(ObjectType::SchedContext(8)));
    for &c in &cs {
        configure(control(), c, 300, 1_000, 0, 0).unwrap();
    }
    assert_eq!(context::used(me).fraction(), (1, 1));
    let x = sc.make(ObjectType::SchedContext(8));
    assert_eq!(
        configure(control(), x, shortest_us(), 3_600_000_000, 0, 0),
        Err(Error::Share(Refused::PastShare))
    );
    // Reconfiguring within the share is admitted; past it, refused, with
    // nothing changed.
    configure(control(), cs[0], 250, 1_000, 0, 0).unwrap();
    assert_eq!(
        configure(control(), cs[1], 400, 1_000, 0, 0),
        Err(Error::Share(Refused::PastShare))
    );
    assert_eq!(
        Sc(cap::cap(cs[1]).object().unwrap().0).header().budget_us,
        300
    );
    cap::delete(cs[2]);
    configure(control(), x, shortest_us(), 3_600_000_000, 0, 0).unwrap();
    testkit::finish(sc);
});

crate::kernel_test!(configure_rejects_bad_parameters, {
    let mut sc = scratch();
    let c = sc.make(ObjectType::SchedContext(8));
    let bad = |b, p, e| configure(control(), c, b, p, e, 0);
    // The node's shortest budget (K94): refused a microsecond below it.
    let shortest = shortest_us();
    assert_eq!(
        bad(shortest - 1, 1_000, 0),
        Err(Error::Limits(Invalid::BudgetTooShort))
    );
    assert_eq!(
        bad(1_001, 1_000, 0),
        Err(Error::Limits(Invalid::BudgetPastPeriod))
    );
    assert_eq!(
        bad(shortest, 3_600_000_001, 0),
        Err(Error::Limits(Invalid::PeriodTooLong))
    );
    // 2^8 bytes hold four refills: two plus two extra, not three (K15).
    assert_eq!(bad(100, 1_000, 3), Err(Error::TooManyRefills));
    assert_eq!(bad(100, 1_000, u32::MAX), Err(Error::TooManyRefills));
    assert!(!Sc(cap::cap(c).object().unwrap().0).is_configured());
    // The shortest budget is accepted. Its refills carry the minimum left,
    // which the budget check and the choice of thread both read, and the
    // whole budget covers it and the time to the trap.
    bad(shortest, 1_000, 0).unwrap();
    let (timing, clock) = (boot::timing(), super::run::clock());
    Sc(cap::cap(c).object().unwrap().0).refills(|r| {
        assert_eq!(r.st.min_budget, timing.left(clock));
        assert!(r.st.budget - r.st.min_budget >= clock.counts_floor(timing.to_trap_us));
    });
    bad(100, 1_000, 2).unwrap();
    // The wrong kinds, and a core that isn't online.
    assert_eq!(configure(c, c, 100, 1_000, 0, 0), Err(Error::WrongKind));
    assert_eq!(
        configure(control(), control(), 100, 1_000, 0, 0),
        Err(Error::WrongKind)
    );
    let off = sc.take();
    let core = (this_core().index + 1) as u8;
    mdb::insert_root(&mut DirectSlots, off, Cap::SchedControl { core });
    assert_eq!(configure(off, c, 100, 1_000, 0, 0), Err(Error::CoreOffline));
    cap::delete(off);
    testkit::finish(sc);
});

crate::kernel_test!(a_share_starts_a_thread_that_waits_for_it, {
    // How the root server shuts the node down (C72; ADR 0081, rule 4): a
    // thread that is bound and resumed with a context nobody configured
    // takes no share, and doesn't run. Its first share makes it run, once
    // another thread, which is suspended, has given that share up.
    let mut sc = scratch();
    let full = |sc: &mut Scratch| {
        // The rest of the core, so that nothing fits but what is given up.
        let c = sc.make(ObjectType::SchedContext(8));
        configure(control(), c, 7_500, 10_000, 0, 0).unwrap();
    };
    let mut spec = Spec::of(Program::SpinReport);
    spec.args = [1, 100_000, 0];
    (spec.budget_us, spec.period_us) = (3_000, 20_000);
    let boot = spawn(&mut sc, spec);
    full(&mut sc);
    spec.budget_us = 0;
    spec.priority = 255;
    let runner = spawn(&mut sc, spec);
    let context = Sc(cap::cap(runner.context).object().unwrap().0);
    assert!(runner.tcb.has(flag::RESUMED) && !context.is_configured());
    run_ms(10);
    assert_eq!(report::count_of(runner.tcb.0), 0, "it ran with no share");
    assert!(report::count_of(boot.tcb.0) > 0);

    // It is refused what the other hasn't given up, and nothing changes.
    let give = || configure(control(), runner.context, 2_800, 20_000, 0, 0);
    thread::suspend(boot.thread).unwrap();
    assert_eq!(give(), Err(Error::Share(Refused::PastShare)));
    assert!(!context.is_configured() && !runner.tcb.has(flag::QUEUED));

    configure(control(), boot.context, 1_000, 100_000, 0, 0).unwrap();
    give().unwrap();
    let before = report::count_of(boot.tcb.0);
    watch(runner.tcb, None);
    N.store(3, Ordering::Relaxed);
    assert!(
        run_until(reports_of_1_n, ms(5_000)),
        "its share didn't start it"
    );
    assert_eq!(
        report::count_of(boot.tcb.0),
        before,
        "a suspended thread ran"
    );
    testkit::finish(sc);
});

crate::kernel_test!(suspend_and_resume_running_and_ready_threads, {
    let mut sc = scratch();
    let mut spec = Spec::of(Program::SpinReport);
    spec.args = [1, 100_000, 0];
    let a = spawn(&mut sc, spec);
    spec.args[0] = 2;
    let b = spawn(&mut sc, spec);
    run_ms(10);
    thread::suspend(a.thread).unwrap();
    assert!(!a.tcb.has(flag::QUEUED));
    let (na, nb) = (report::count_of(a.tcb.0), report::count_of(b.tcb.0));
    run_ms(10);
    assert_eq!(report::count_of(a.tcb.0), na, "a suspended thread ran");
    assert!(report::count_of(b.tcb.0) > nb);
    thread::resume(a.thread).unwrap();
    watch(a.tcb, None);
    N.store(na + 1, Ordering::Relaxed);
    assert!(
        run_until(reports_of_1_n, ms(5_000)),
        "the resumed thread didn't run"
    );
    // Suspending twice, or resuming a resumed thread, changes nothing.
    thread::suspend(b.thread).unwrap();
    thread::suspend(b.thread).unwrap();
    thread::resume(a.thread).unwrap();
    assert!(!b.tcb.has(flag::RESUMED) && a.tcb.has(flag::RESUMED));
    testkit::finish(sc);
});

/// A thread of [`Program::SleepReport`] that sleeps, with its scratch space
/// and its deadline, which is 15 ms ahead when the thread is made.
///
/// A host that stops the virtual CPU for as long leaves it no time to sleep:
/// the deadline has passed at its call, which rightly ends at once (K19).
/// Only a thread whose deadline has passed is thrown away for that, and the
/// next one gets twice the time.
///
/// The thread still sleeps when this returns, however late that is: the
/// kernel ends a wait in its exit path, which a test body never enters by
/// itself.
fn sleeper() -> (Scratch, testkit::User, u64) {
    for n in 0..10 {
        let mut sc = scratch();
        let deadline = crate::timer::now() + (ms(15) << n);
        let mut spec = Spec::of(Program::SleepReport);
        spec.args[0] = deadline;
        let u = spawn(&mut sc, spec);
        watch(u.tcb, None);
        assert!(
            run_until(asleep_or_done1, ms(60_000)),
            "it neither slept nor ended"
        );
        if waiting1() {
            assert_eq!(u.tcb.wait(), Wait::TestSleep);
            return (sc, u, deadline);
        }
        assert!(crate::timer::now() >= deadline, "it never slept");
        assert!(report::values_of(u.tcb.0).eq([Ended::TimedOut as u64]));
        testkit::finish(sc);
    }
    panic!("it never slept, whatever its deadline");
}

/// Runs threads until the sleep of a suspended [`sleeper`] has ended, and 15
/// ms more, in which the thread would run if it were queued.
fn outlast(u: &testkit::User, deadline: u64) {
    assert!(
        run_until(awake1, ms(60_000)),
        "the deadline didn't keep running"
    );
    assert!(crate::timer::now() >= deadline, "the sleep ended early");
    assert!(!u.tcb.has(flag::QUEUED), "a suspended thread is queued");
    run_ms(15);
}

crate::kernel_test!(suspend_keeps_a_wait, {
    // ADR 0061, rule 3 and K20: a suspended thread's wait stays, its
    // deadline keeps running, and the result is held in its registers
    // until it resumes.
    let (mut sc, u, deadline) = sleeper();
    thread::suspend(u.thread).unwrap();
    assert_eq!(u.tcb.wait(), Wait::TestSleep, "suspend ended the wait");
    outlast(&u, deadline);
    assert_eq!(
        thread::read_registers(u.thread).unwrap().x[0],
        Ended::TimedOut as u64
    );
    assert_eq!(report::count_of(u.tcb.0), 0, "a suspended thread ran");
    thread::resume(u.thread).unwrap();
    assert!(run_until(done1, ms(2_000)), "it didn't end once resumed");
    assert!(report::values_of(u.tcb.0).eq([Ended::TimedOut as u64]));
    // A cancel ends a sleep with "canceled"; a deadline already passed
    // returns "timed out" at once (K19).
    let mut spec = Spec::of(Program::SleepReport);
    spec.args[0] = 0;
    let v = spawn(&mut sc, spec);
    watch(v.tcb, None);
    assert!(run_until(waiting1, ms(2_000)));
    thread::cancel(v.thread).unwrap();
    assert_eq!(thread::cancel(v.thread), Err(Error::NotWaiting));
    assert!(run_until(done1, ms(2_000)));
    assert!(report::values_of(v.tcb.0).eq([Ended::Canceled as u64]));
    let mut spec = Spec::of(Program::SleepReport);
    spec.args[0] = 1;
    let w = spawn(&mut sc, spec);
    watch(w.tcb, None);
    assert!(run_until(done1, ms(2_000)));
    assert!(report::values_of(w.tcb.0).eq([Ended::TimedOut as u64]));
    testkit::finish(sc);
});

crate::kernel_test!(a_held_result_and_a_register_write_the_later_wins, {
    // K20, settled with C70: a debugger's register write and a result
    // held for a suspended thread are two writes to its saved registers,
    // and the later wins. A write before the sleep's deadline passes is
    // overwritten by its "timed out"; a write after it replaces it. What
    // counts is when the kernel ends the wait, so the order holds on a host
    // that stops the virtual CPU past the deadline before the first write.
    for write_first in [true, false] {
        let (sc, u, deadline) = sleeper();
        thread::suspend(u.thread).unwrap();
        assert_eq!(u.tcb.wait(), Wait::TestSleep, "suspend ended the wait");
        let write = || {
            let mut regs = thread::read_registers(u.thread).unwrap();
            regs.x[0] = 0x5eed;
            thread::write_registers(u.thread, &regs).unwrap();
        };
        if write_first {
            write();
            assert_eq!(u.tcb.wait(), Wait::TestSleep, "a write ended the wait");
        }
        outlast(&u, deadline);
        if !write_first {
            write();
        }
        let want = if write_first {
            Ended::TimedOut as u64
        } else {
            0x5eed
        };
        assert_eq!(thread::read_registers(u.thread).unwrap().x[0], want);
        assert_eq!(report::count_of(u.tcb.0), 0, "a suspended thread ran");
        thread::resume(u.thread).unwrap();
        assert!(run_until(done1, ms(2_000)), "it didn't end once resumed");
        assert!(
            report::values_of(u.tcb.0).eq([want]),
            "write first: {write_first}"
        );
        testkit::finish(sc);
    }
});

crate::kernel_test!(unknown_svc_faults_or_suspends, {
    // Without a fault endpoint: suspended, and logged.
    let mut sc = scratch();
    let u = spawn(&mut sc, Spec::of(Program::SvcUnknown));
    watch(u.tcb, None);
    assert!(
        run_until(suspended1, ms(2_000)),
        "the thread wasn't suspended"
    );
    let f = u.tcb.state().fault;
    assert_eq!((f.kind, f.addr), (Kind::UnknownSyscall as u64, 1));
    // The raw ESR_EL1 (K49): EC 0x15, IL set, the immediate in the ISS.
    assert_eq!(f.esr >> 25, 0x2b, "not the raw syndrome: {:#x}", f.esr);
    assert_eq!(f.esr & 0xffff, 1);
    assert_eq!(u.tcb.wait(), Wait::None);
    // With one: it waits sending the fault; the reply resumes it after the
    // call.
    let v = spawn(&mut sc, Spec::of(Program::SvcUnknown));
    let ep = endpoint(&mut sc);
    thread::set_endpoint(v.thread, Binding::FaultEndpoint, Some(ep)).unwrap();
    watch(v.tcb, None);
    assert!(run_until(waiting1, ms(2_000)), "no fault");
    assert_eq!(v.tcb.wait(), Wait::FaultSend);
    assert_eq!(v.tcb.state().fault.kind, Kind::UnknownSyscall as u64);
    assert_eq!(answer_fault(&mut sc, ep), v.tcb);
    assert!(run_until(done1, ms(2_000)));
    assert!(report::values_of(v.tcb.0).eq([0x51]));
    // An endpoint without the write right, or without grant and
    // grant-reply, is refused as a fault endpoint (seL4's
    // `validFaultHandler`).
    let ro = sc.take();
    cap::mint(
        ep,
        ro,
        kcap::rights::Rights::READ.union(kcap::rights::Rights::GRANT),
        ops::MintData::None,
    )
    .unwrap();
    assert_eq!(
        thread::set_endpoint(v.thread, Binding::FaultEndpoint, Some(ro)),
        Err(Error::MissingRight)
    );
    testkit::finish(sc);
});

crate::kernel_test!(user_abort_is_an_unmapped_fault, {
    let mut sc = scratch();
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = UNMAPPED_VA;
    let u = spawn(&mut sc, spec);
    let ep = endpoint(&mut sc);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(ep)).unwrap();
    watch(u.tcb, None);
    assert!(run_until(waiting1, ms(2_000)), "no fault");
    let f = u.tcb.state().fault;
    assert_eq!(f.kind, Kind::Unmapped as u64);
    assert_eq!(f.addr, UNMAPPED_VA);
    assert_eq!(ec(u.tcb), 0x24, "not a data abort from EL0");
    assert_eq!(f.pc, testkit::CODE_VA + Program::Load.offset());
    // Withdrawing the endpoint with the fault queued suspends the thread
    // and logs the fault (K50).
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, None).unwrap();
    assert_eq!(u.tcb.wait(), Wait::None);
    assert!(!u.tcb.has(flag::RESUMED));
    testkit::finish(sc);
});

crate::kernel_test!(el0_reads_virtual_count_only, {
    // K19: EL0 reads CNTVCT_EL0 and CNTFRQ_EL0 directly; CNTPCT_EL0 traps,
    // a user exception.
    let mut sc = scratch();
    let u = spawn(&mut sc, Spec::of(Program::Counts));
    let ep = endpoint(&mut sc);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(ep)).unwrap();
    let before = crate::timer::now();
    watch(u.tcb, None);
    assert!(run_until(waiting1, ms(2_000)), "no fault");
    let after = crate::timer::now();
    let r = heapless_reports::collect();
    let mine: [u64; 2] = [r[0].value, r[1].value];
    assert!(
        (before..=after).contains(&mine[0]),
        "CNTVCT_EL0 read {:#x}",
        mine[0]
    );
    assert_eq!(mine[1], crate::timer::frequency());
    assert_eq!(report::count_of(u.tcb.0), 2);
    assert_eq!(u.tcb.state().fault.kind, Kind::UserException as u64);
    assert_eq!(ec(u.tcb), 0x18, "not a trapped system register");
    testkit::finish(sc);
});

crate::kernel_test!(brk_is_a_debug_fault_and_mdscr_is_tdcc_alone, {
    // K70: outside a thread with hardware debug state, MDSCR_EL1 holds
    // TDCC alone (C70's boot setup: no slot, step or EL1 debug enabled),
    // and PMUSERENR_EL0, where there is a PMU, is 0.
    let (mdscr, pmu) = boot::debug_controls();
    assert_eq!(mdscr, aspis_kdebug::regs::mdscr::TDCC);
    assert!(pmu.is_none_or(|p| p == 0));
    let mut sc = scratch();
    let u = spawn(&mut sc, Spec::of(Program::Brk));
    let ep = endpoint(&mut sc);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(ep)).unwrap();
    watch(u.tcb, None);
    assert!(run_until(waiting1, ms(2_000)), "no fault");
    assert_eq!(u.tcb.state().fault.kind, Kind::Debug as u64);
    assert_eq!(ec(u.tcb), 0x3c);
    testkit::finish(sc);
});

crate::kernel_test!(destroying_a_running_thread, {
    // The thread stops before its slots are cleared: it leaves its
    // queue, its context is unbound but stays configured, and it never
    // runs again.
    let mut sc = scratch();
    let mut spec = Spec::of(Program::SpinReport);
    spec.args = [1, 100_000, 0];
    let u = spawn(&mut sc, spec);
    // It has run once it has reported, however long a slow host takes.
    watch(u.tcb, None);
    N.store(1, Ordering::Relaxed);
    assert!(run_until(reports_of_1_n, ms(5_000)), "it never ran");
    let c = Sc(cap::cap(u.context).object().unwrap().0);
    let used = context::used(this_core().index);
    cap::delete(u.thread);
    assert!(cap::cap(u.thread).is_null());
    assert!(this_core().runq.is_empty());
    assert_eq!((c.header().home, c.header().holder), (0, 0));
    assert!(c.is_configured());
    assert_eq!(context::used(this_core().index), used);
    let n = report::count();
    run_ms(5);
    assert_eq!(report::count(), n, "a destroyed thread ran");
    testkit::finish(sc);
});
