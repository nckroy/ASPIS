// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of interrupt handlers for SPIs (C13b; ADR 0055, rules 1 to
//! 3 and 5; ADR 0053, rule 3; K24, K36; kernel specification, "Interrupt
//! handlers"), on both GIC configurations.
//!
//! **Raising interrupts.** The tests use SPIs 240 to 247, which QEMU
//! `virt`'s 256 SPIs leave unwired; [`test_spi`] checks that each is below
//! the lines, not reserved, and named by no node's `interrupts`. They are
//! raised deterministically, through `GICD_ISPENDR`, from the test body or
//! from an EL0 thread (the trap's SPI_PEND). Pending is a latch, so two
//! pends before the target core takes the first are one fire: between two
//! pends that must be two fires, a test waits until the count shows the
//! first.
//!
//! **Waiting for effects.** Every effect is waited for with a bound, never
//! read once: on the boot core, by taking interrupts in windows while the
//! test body holds the kernel lock ([`take_until`]); on another core, by
//! running the scheduler, which releases the lock while threads run or the
//! cores idle ([`run_until`]), with EL0 waiters whose waits have
//! deadlines.
//!
//! Each test deletes the handlers it made, so every entry is free and
//! interrupt control has no children when it ends ([`done`]), and ends with
//! the scheduler's baseline check.

use super::handler::{self, FORCE_TRIGGER_MISMATCH};
use super::{Irq, stats_of, window};
use crate::cap::testkit::Scratch;
use crate::cap::{self, DirectSlots, boot as cboot};
use crate::ipc::eventcount::{self, count, pending, set_count};
use crate::ipc::testkit::{
    copy_with, ec_obj, ecc, endpoint_obj, many, on_this_core, scratch, slots_of, status, tcb, x,
};
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::percore::this_core;
use crate::sched::testkit::{self, Spec, User, ms, space, spawn_in};
use crate::testing::audit::audit;
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::trap::{
    EC_WAIT, IRQ_ACK, IRQ_CLEAR, IRQ_GET, IRQ_SET_EC, ITS_TEST, REVOKE, SPI_PEND,
};
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::{Cap, Kind, ZombieKind};
use kcap::mdb;
use kcap::preempt::{Always, Budget};
use kcap::rights::Rights;
use kipc::Outcome::Blocked;
use kipc::msg::Status;
use kirq::abi::{self, GetArgs};
use kirq::handler::State;
use kirq::intid::Intid;
use kmem::untyped::ObjectType;

const ALL: Rights = Rights::ALL;

pub(super) fn irq() -> &'static Irq {
    super::get().expect("irq::init didn't run")
}

/// Interrupt control, in root slot 6.
pub(super) fn control() -> SlotRef {
    cboot::root_slot(cboot::IRQ_CONTROL)
}

/// The first of the tests' SPIs, and how many there are (module docs).
const FIRST_SPI: u32 = 240;
const TEST_SPIS: u32 = 8;

/// Whether some node of the device tree names `i` in its `interrupts`.
fn wired(i: Intid) -> bool {
    let Some(fdt) = crate::mm::device_tree() else {
        return false;
    };
    fdt.all_nodes().any(|n| {
        n.property("interrupts").is_some_and(|p| {
            (0..p.value.len() / 12)
                .any(|k| kirq::dt::gic_specifier(p.value, 3, k).is_ok_and(|s| s.intid == i))
        })
    })
}

/// The tests' SPI `n`, checked (module docs).
pub(super) fn test_spi(n: u32) -> Intid {
    assert!(n < TEST_SPIS);
    let i = Intid(FIRST_SPI + n);
    assert!(i.0 < irq().lines(), "SPI {} is past the lines", i.0);
    assert!(!irq().reserved().is_reserved(i), "SPI {} is reserved", i.0);
    assert!(!wired(i), "SPI {} is wired to a device", i.0);
    i
}

/// This core's index, as `get` takes it.
pub(super) fn here() -> u8 {
    this_core().index as u8
}

/// How many enabled children of the boot device tree's GIC node have
/// `compatible` and are marked `msi-controller`, read from the tree itself,
/// not from the kernel's layout: so a test that skips when the kernel uses
/// no such frame can tell a machine without one from a kernel that lost it.
pub(super) fn dt_msi_controllers(compatible: &str) -> usize {
    let fdt = crate::mm::device_tree().expect("no device tree");
    let gic = fdt
        .find_compatible(&["arm,cortex-a15-gic", "arm,gic-400", "arm,gic-v3"])
        .expect("no GIC");
    gic.children()
        .filter(|c| {
            c.compatible()
                .is_some_and(|cs| cs.all().any(|s| s == compatible))
                && c.property("msi-controller").is_some()
                && kirq::dt::is_enabled(c.property("status").map(|p| p.value))
        })
        .count()
}

pub(super) fn args(i: Intid, edge: bool, core: u8) -> GetArgs {
    GetArgs {
        intid: i,
        edge,
        core,
    }
}

/// Makes a handler for `i` into a free slot of the scratch CNode, and
/// returns its slot and its entry.
fn make(sc: &mut Scratch, i: Intid, edge: bool, core: u8) -> (SlotRef, u64) {
    let h = sc.take();
    assert_eq!(handler::get(control(), args(i, edge, core), h), Ok(()));
    let entry = handler::entry_of(&cap::cap(h)).unwrap();
    assert_eq!(Some(entry), handler::entry(i));
    let e = handler::state_of(entry);
    assert_eq!((e.state, e.edge, e.core), (State::Live, edge, core));
    (h, entry)
}

/// Binds the handler at `entry` to the eventcount in `ec`, run to the end.
pub(super) fn bind(entry: u64, ec: SlotRef) {
    loop {
        match handler::set_eventcount(entry, ec, &mut cap::budget()) {
            Ok(r) => return assert_eq!(r, Ok(())),
            Err(_) => continue,
        }
    }
}

fn pend(i: Intid) {
    irq().set_pending(i);
}

/// Takes interrupts in windows on this core, with the kernel lock held,
/// until `cond` holds, for at most 500 ms of the clock.
fn take_until(cond: impl FnMut() -> bool) -> bool {
    take_within(ms(500), cond)
}

/// [`take_until`], for at most `limit` of the clock.
fn take_within(limit: u64, mut cond: impl FnMut() -> bool) -> bool {
    let start = crate::timer::now();
    loop {
        window();
        if cond() {
            return true;
        }
        if crate::timer::now() - start > limit {
            return false;
        }
    }
}

/// This core's count of interrupts handlers took.
fn handled() -> u64 {
    stats_of(this_core().index).handled
}

/// Takes interrupts until this core's handlers have taken `n` more than
/// `before`, and checks they took exactly that many.
fn handled_after(before: u64, n: u64) {
    assert!(
        take_until(|| handled() >= before + n),
        "the handler didn't take the interrupt"
    );
    assert_eq!(handled(), before + n);
}

/// Takes interrupts for 50 ms and checks that no handler took one: an
/// interrupt pending at this core is taken at the first window.
fn none_taken(before: u64) {
    take_within(ms(50), || false);
    assert_eq!(handled(), before, "a masked interrupt was taken");
}

/// The log records at `level` whose text is `text`.
pub(super) fn logged(level: crate::log::Level, text: core::fmt::Arguments<'_>) -> usize {
    let mut want = crate::log::Line::new();
    let _ = core::fmt::write(&mut want, text);
    let mut n = 0;
    crate::log::for_each(|r| {
        if r.level == level && r.text == want.as_str() {
            n += 1;
        }
    });
    n
}

pub(super) fn unbound_logs(i: Intid) -> usize {
    logged(
        crate::log::Level::Warning,
        format_args!(
            "INTID {}'s handler has no eventcount; masked until acknowledged",
            i.0
        ),
    )
}

/// Checks that `i` is back as the distributor's setup leaves a free SPI:
/// disabled, not pending, level-triggered, routed to the boot core, and its
/// entry clear.
pub(super) fn is_reset(i: Intid) {
    let irq = irq();
    assert!(!irq.is_enabled(i), "SPI {} is still enabled", i.0);
    assert!(!irq.is_pending(i), "SPI {} is still pending", i.0);
    assert!(!irq.is_edge(i), "SPI {} is still edge-triggered", i.0);
    assert!(irq.targets(i, irq.cores().boot()));
    assert!(handler::is_clear(handler::entry(i).unwrap()));
}

/// Checks that every test SPI's entry is free and interrupt control has no
/// children, then the scheduler's baseline.
pub(super) fn done(sc: Scratch) {
    for n in 0..TEST_SPIS {
        let i = Intid(FIRST_SPI + n);
        assert!(
            handler::is_clear(handler::entry(i).unwrap()),
            "SPI {}'s entry isn't free",
            i.0
        );
    }
    assert!(!mdb::has_children(&DirectSlots, control()));
    testkit::finish(sc);
}

/// The threads a test's condition watches; 0 for none.
static W: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn watch(ts: &[Tcb]) {
    for (i, w) in W.iter().enumerate() {
        w.store(ts.get(i).map_or(0, |t| t.0), Ordering::Relaxed);
    }
}

fn watched() -> impl Iterator<Item = Tcb> {
    W.iter()
        .map(|w| w.load(Ordering::Relaxed))
        .filter(|&t| t != 0)
        .map(Tcb)
}

fn all_done() -> bool {
    watched().all(|t| t.has(flag::DONE))
}

fn all_waiting() -> bool {
    watched().all(|t| t.wait() == Wait::Eventcount)
}

fn work_done() -> bool {
    this_core().work.is_empty()
}

/// An EL0 thread making trap call `num` with `args` in x0 to x3 and
/// `deadline` in x7, which reports its x0 and x1, then ends.
pub(super) fn trap_call(num: u64, args: [u64; 4], deadline: u64) -> Spec {
    let mut spec = Spec::of(Program::TrapValueReport);
    spec.args.copy_from_slice(&args[..3]);
    spec.more = [args[3], 0, num, 0, deadline];
    spec
}

pub(super) fn reports(u: &User) -> impl Iterator<Item = u64> {
    report::values_of(u.tcb.0)
}

pub(super) fn reap(u: User) {
    cap::delete(u.thread);
    cap::delete(u.context);
}

/// [`trap_call`] through [`Program::TrapRegsReport`], which reports x0 to
/// x3; `args` are x0 to x4.
pub(super) fn trap_regs_call(num: u64, args: [u64; 5], deadline: u64) -> Spec {
    let mut spec = Spec::of(Program::TrapRegsReport);
    spec.args.copy_from_slice(&args[..3]);
    spec.more = [args[3], args[4], num, 0, deadline];
    spec
}

/// Runs `spec` in `s` to its end, and returns what it reported.
pub(super) fn run_call(sc: &mut Scratch, s: SlotRef, spec: Spec) -> [u64; 2] {
    run_call_for(sc, s, spec, ms(2_000))
}

/// [`run_call`], for `N` reports and with `limit` of the clock.
pub(super) fn run_call_for<const N: usize>(
    sc: &mut Scratch,
    s: SlotRef,
    spec: Spec,
    limit: u64,
) -> [u64; N] {
    let u = spawn_in(sc, s, spec);
    watch(&[u.tcb]);
    assert!(run_until(all_done, limit), "{spec:?} didn't end");
    let mut v = [u64::MAX; N];
    for (o, r) in v.iter_mut().zip(reports(&u)) {
        *o = r;
    }
    reap(u);
    v
}

/// `n` threads on this core, each waiting for the eventcount `e` to reach
/// `target`, in a CNode of the scratch space.
pub(super) fn waiters(sc: &mut Scratch, e: kipc::Ec, n: u64, target: u64) -> SlotRef {
    let ts = many(sc, ObjectType::Thread, n);
    for k in 0..n {
        let t = tcb(ts.offset(k));
        on_this_core(t);
        assert_eq!(eventcount::wait(t, e, ALL, target, 0), Ok(Blocked));
    }
    ts
}

/// Checks that each of the `n` threads from `ts` ended with `want`.
pub(super) fn ended(ts: SlotRef, n: u64, want: Status) {
    for k in 0..n {
        let t = tcb(ts.offset(k));
        assert_eq!(
            (t.wait(), status(t)),
            (Wait::None, (want, false)),
            "waiter {k}"
        );
    }
}

// ---------------------------------------------------------------------------
// Interrupt control.

crate::kernel_test!(irq_control_at_boot, {
    // ADR 0055, rule 1: root slot 6 holds interrupt control, a root of the
    // tree. It can't be copied, as seL4's `deriveCap` refuses it, but it
    // can be moved.
    let mut sc = scratch(16);
    assert_eq!(cap::cap(control()), Cap::IrqControl);
    assert_eq!(cap::identify(control()), (Kind::IrqControl, Rights::NONE));
    let d = sc.take();
    assert!(cap::copy(control(), d).is_err(), "interrupt control copied");
    assert!(cap::cap(d).is_null());
    assert_eq!(cap::move_cap(control(), d), Ok(()));
    assert!(cap::cap(control()).is_null());
    assert_eq!(cap::cap(d), Cap::IrqControl);
    // A handler made through the moved capability is its child.
    let i = test_spi(0);
    let h = sc.take();
    assert_eq!(handler::get(d, args(i, true, here()), h), Ok(()));
    assert_eq!(mdb::first_child(&DirectSlots, d), Some(h));
    cap::delete(h);
    assert_eq!(cap::move_cap(d, control()), Ok(()));
    assert_eq!(cap::cap(control()), Cap::IrqControl);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(handler_get_refusals, {
    // ADR 0055, rule 1; kernel specification, "Interrupt handlers": what
    // `get` refuses, before it changes anything.
    let mut sc = scratch(16);
    let irq = irq();
    let i = test_spi(0);
    let me = here();
    let d = sc.take();
    let inval = Err(Status::InvalidArgument);
    // Reserved: SGIs, PPIs (the timer's among them), past the lines,
    // special, extended SPIs, LPIs, and the kernel's UART's SPI.
    let mut reserved = [
        Intid(0),
        Intid(15),
        Intid(16),
        Intid(31),
        Intid(irq.lines()),
        Intid(1020),
        Intid(1023),
        Intid(4096),
        Intid(8192),
    ];
    if let Some(t) = crate::timer::intid() {
        reserved[2] = t;
    }
    for r in reserved {
        assert_eq!(
            handler::get(control(), args(r, true, me), d),
            inval,
            "{r:?}"
        );
    }
    // QEMU `virt`'s PL011 is `<0 1 4>`, SPI 1, INTID 33: the kernel's
    // lookup of it must find it, or `get` would hand the line out.
    assert_eq!(
        irq.reserved().uart,
        Some(Intid(33)),
        "the UART's SPI isn't reserved"
    );
    assert_eq!(
        handler::get(control(), args(Intid(33), false, me), d),
        inval
    );
    // A core that isn't in the core table, or hasn't started.
    let n = irq.cores().len();
    assert_eq!(handler::get(control(), args(i, true, n as u8), d), inval);
    assert_eq!(handler::get(control(), args(i, true, 200), d), inval);
    if let Some(off) = (0..n).find(|&k| !crate::smp::is_online(k)) {
        assert_eq!(handler::get(control(), args(i, true, off as u8), d), inval);
    }
    // Not interrupt control.
    let (es, _) = ec_obj(&mut sc);
    assert_eq!(
        handler::get(es, args(i, true, me), d),
        Err(Status::WrongKind)
    );
    // A full destination.
    assert_eq!(
        handler::get(control(), args(i, true, me), es),
        Err(Status::Busy)
    );
    assert!(cap::cap(d).is_null());
    assert!(handler::is_clear(handler::entry(i).unwrap()));
    // The trigger didn't take: refused, and ICFGR as before.
    FORCE_TRIGGER_MISMATCH.store(true, Ordering::Relaxed);
    assert_eq!(handler::get(control(), args(i, true, me), d), inval);
    assert!(!FORCE_TRIGGER_MISMATCH.load(Ordering::Relaxed));
    assert!(cap::cap(d).is_null());
    is_reset(i);
    // The route didn't take (`super::TARGET_FAILS`): refused, with the old
    // route written back and the trigger level again.
    super::TARGET_FAILS.set(1);
    assert_eq!(handler::get(control(), args(i, true, me), d), inval);
    assert!(!super::TARGET_FAILS.armed());
    assert!(cap::cap(d).is_null());
    is_reset(i);
    // A pend latched while the SPI had no handler is dropped when a
    // handler is made, before its SPI is enabled, so it never fires into
    // the new handler (kernel specification, "Interrupt handlers").
    pend(i);
    assert!(irq.is_pending(i), "the pend didn't latch");
    let (before, logs) = (handled(), unbound_logs(i));
    let (h, entry) = make(&mut sc, i, true, me);
    assert!(!irq.is_pending(i), "the stale pend survived");
    none_taken(before);
    assert_eq!(unbound_logs(i), logs);
    assert!(!handler::state_of(entry).masked);
    cap::delete(h);
    is_reset(i);
    // A second handler for one SPI.
    let (h, _) = make(&mut sc, i, true, me);
    let d2 = sc.take();
    assert_eq!(
        handler::get(control(), args(i, false, me), d2),
        Err(Status::Busy)
    );
    // Reserved bits in the packed arguments.
    assert_eq!(abi::decode_get(1 << 32 | i.0 as u64, 1), Err(abi::Invalid));
    assert_eq!(abi::decode_get(i.0 as u64, 1 << 1), Err(abi::Invalid));
    assert_eq!(abi::decode_get(i.0 as u64, 1 << 16), Err(abi::Invalid));
    cap::delete(h);
    is_reset(i);
    done(sc);
});

// ---------------------------------------------------------------------------
// Firing, masking and acknowledging.

crate::kernel_test!(spi_edge_counts_each_edge, {
    // ADR 0055, rule 2: each edge advances the bound eventcount by one, and
    // a bound edge-triggered SPI is never masked. A waiter on the
    // eventcount wakes.
    let mut sc = scratch(18);
    let s = space(&mut sc);
    let i = test_spi(1);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    assert!(irq().is_edge(i) && irq().is_enabled(i));
    bind(entry, es);
    for n in 1..=2 {
        let before = handled();
        pend(i);
        handled_after(before, 1);
        assert_eq!(count(e), n);
        assert!(irq().is_enabled(i), "an edge-triggered SPI was masked");
        assert!(!handler::state_of(entry).masked);
    }
    // A waiter for the third edge, with a deadline.
    let at = crate::timer::now() + ms(5_000);
    let spec = trap_call(EC_WAIT, [sc.addr_of(es), 3, 0, 0], at);
    let u = spawn_in(&mut sc, s, spec);
    watch(&[u.tcb]);
    assert!(run_until(all_waiting, ms(2_000)), "the waiter didn't wait");
    pend(i);
    assert!(run_until(all_done, ms(2_000)), "the waiter wasn't woken");
    assert!(reports(&u).eq([Status::Ok as u64, 3]));
    assert!(irq().is_enabled(i));
    reap(u);
    cap::delete(h);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(spi_level_masks_until_ack, {
    // ADR 0055, rule 3: a level-triggered SPI is masked when it fires, and
    // stays masked, pending, until the driver acknowledges it; the
    // acknowledge unmasks it, and it fires again.
    let mut sc = scratch(16);
    let i = test_spi(2);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, false, here());
    assert!(!irq().is_edge(i));
    bind(entry, es);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert_eq!(count(e), 1);
    assert!(
        !irq().is_enabled(i),
        "the level-triggered SPI wasn't masked"
    );
    assert!(handler::state_of(entry).masked);
    // Raised again while masked: it stays pending and isn't taken.
    pend(i);
    none_taken(before + 1);
    assert!(irq().is_pending(i));
    assert_eq!(count(e), 1);
    // The acknowledge unmasks it: it fires, and is masked again.
    assert_eq!(handler::ack(entry), Ok(()));
    handled_after(before + 1, 1);
    assert_eq!(count(e), 2);
    assert!(!irq().is_enabled(i) && handler::state_of(entry).masked);
    // Another acknowledge leaves it enabled, with nothing pending.
    assert_eq!(handler::ack(entry), Ok(()));
    assert!(irq().is_enabled(i) && !irq().is_pending(i));
    assert!(!handler::state_of(entry).masked);
    // An acknowledge of an unmasked handler does nothing.
    assert_eq!(handler::ack(entry), Ok(()));
    assert!(irq().is_enabled(i));
    cap::delete(h);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(spi_unbound_masks_and_logs_once, {
    // As seL4: an SPI that fires with no eventcount bound is masked and
    // logged once, whatever its trigger. Once bound and acknowledged, the
    // interrupt still pending fires and advances.
    let mut sc = scratch(16);
    let i = test_spi(3);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    let logs = unbound_logs(i);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert!(!irq().is_enabled(i), "the unbound SPI wasn't masked");
    assert!(handler::state_of(entry).masked);
    assert_eq!(unbound_logs(i), logs + 1);
    // Raised again: masked, so pending and not taken.
    pend(i);
    none_taken(before + 1);
    assert!(irq().is_pending(i));
    // Bound, then acknowledged: it fires, and advances.
    bind(entry, es);
    assert_eq!(handler::ack(entry), Ok(()));
    handled_after(before + 1, 1);
    assert_eq!(count(e), 1);
    assert!(irq().is_enabled(i));
    // Unbound again: the next fire masks it, and isn't logged again.
    loop {
        if let Ok(r) = handler::clear(entry, &mut cap::budget()) {
            assert_eq!(r, Ok(()));
            break;
        }
    }
    assert!(cap::cap(handler::eventcount_slot(entry)).is_null());
    pend(i);
    handled_after(before + 2, 1);
    assert!(!irq().is_enabled(i));
    assert_eq!(count(e), 1);
    assert_eq!(unbound_logs(i), logs + 1, "logged twice");
    cap::delete(h);
    is_reset(i);
    done(sc);
});

/// The core whose handled count the cross-core test waits on, and the
/// count it waits for.
static WAIT_CORE: AtomicU64 = AtomicU64::new(0);
static WAIT_HANDLED: AtomicU64 = AtomicU64::new(0);

fn core_handled() -> bool {
    stats_of(WAIT_CORE.load(Ordering::Relaxed) as usize).handled
        >= WAIT_HANDLED.load(Ordering::Relaxed)
}

fn done_and_handled() -> bool {
    all_done() && core_handled()
}

crate::kernel_smp_test!(spi_targets_each_core, {
    // K36: a handler names its core when it is made, and its SPI is routed
    // there (`GICD_ITARGETSR`, read back, or `GICD_IROUTER`): only that
    // core takes it, and that core's batch wakes the waiter.
    let mut sc = scratch(18);
    let s = space(&mut sc);
    let i = test_spi(4);
    let cores = (0..kirq::MAX_CORES).filter(|&k| crate::smp::is_online(k));
    for k in cores {
        let (es, e) = ec_obj(&mut sc);
        let (h, entry) = make(&mut sc, i, true, k as u8);
        assert!(irq().targets(i, k), "SPI {} isn't routed to core {k}", i.0);
        bind(entry, es);
        let at = crate::timer::now() + ms(5_000);
        let spec = trap_call(EC_WAIT, [sc.addr_of(es), 1, 0, 0], at).on(k);
        let u = spawn_in(&mut sc, s, spec);
        watch(&[u.tcb]);
        assert!(
            run_until(all_waiting, ms(5_000)),
            "core {k}'s waiter didn't wait"
        );
        let before: [u64; kirq::MAX_CORES] = core::array::from_fn(|j| stats_of(j).handled);
        WAIT_CORE.store(k as u64, Ordering::Relaxed);
        WAIT_HANDLED.store(before[k] + 1, Ordering::Relaxed);
        pend(i);
        assert!(
            run_until(done_and_handled, ms(5_000)),
            "core {k} didn't take its SPI"
        );
        assert!(reports(&u).eq([Status::Ok as u64, 1]));
        assert_eq!(count(e), 1);
        for (j, &b) in before.iter().enumerate() {
            let want = if j == k { b + 1 } else { b };
            assert_eq!(stats_of(j).handled, want, "core {j}'s handled count");
        }
        reap(u);
        cap::delete(h);
        is_reset(i);
    }
    done(sc);
});

// ---------------------------------------------------------------------------
// Binding.

crate::kernel_test!(set_eventcount_replaces_and_rights, {
    // ADR 0055, rule 2: binding needs an eventcount with the write right,
    // and binding again replaces it. A replacement that deletes the last
    // capability to an eventcount with waiters stops at preemption points,
    // and is made again until it ends, as without them.
    const N: u64 = 300;
    let mut sc = scratch(21);
    let i = test_spi(5);
    let (a, ea) = ec_obj(&mut sc);
    let (b, eb) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    let slot = handler::eventcount_slot(entry);
    // Refusals.
    let ro = copy_with(&mut sc, a, Rights::READ);
    let (ep, _) = endpoint_obj(&mut sc);
    let mut b0 = cap::budget();
    assert_eq!(
        handler::set_eventcount(entry, ro, &mut b0),
        Ok(Err(Status::MissingRight))
    );
    assert_eq!(
        handler::set_eventcount(entry, ep, &mut b0),
        Ok(Err(Status::WrongKind))
    );
    assert_eq!(
        handler::set_eventcount(entry, sc.take(), &mut b0),
        Ok(Err(Status::InvalidCapability))
    );
    assert!(cap::cap(slot).is_null());
    // A plain copy, a child of the capability presented.
    bind(entry, a);
    assert!(matches!(
        cap::cap(slot),
        Cap::Eventcount { binding: None, .. }
    ));
    assert_eq!(ecc(slot), ea);
    // Replaced by B: an edge advances B only.
    bind(entry, b);
    assert_eq!(ecc(slot), eb);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert_eq!((count(ea), count(eb)), (0, 1));
    // The copy of A is A's last capability, with N waiters: replacing it
    // drains them, a preemption point at every check. The edge that fires
    // at the first stop, while slot 1 holds A's queue zombie, finds the
    // entry replacing: it is recorded, neither masked nor logged, and the
    // finished rebind advances B once for it and leaves the SPI unmasked;
    // the next edge advances B again.
    bind(entry, a);
    let ts = waiters(&mut sc, ea, N, 1);
    cap::delete(a);
    cap::delete(ro);
    let logs = unbound_logs(i);
    let mut stops = 0;
    loop {
        match handler::set_eventcount(entry, b, &mut Budget::new(Always)) {
            Ok(r) => break assert_eq!(r, Ok(())),
            Err(_) => stops += 1,
        }
        audit();
        if stops == 1 {
            assert!(
                matches!(cap::cap(slot), Cap::Zombie { .. }),
                "slot 1 holds no queue zombie at the stop"
            );
            pend(i);
            handled_after(before + 1, 1);
            let st = handler::state_of(entry);
            assert!(!st.masked, "the window masked the SPI");
            assert!(
                st.replacing && st.replace_fired,
                "the window's fire wasn't recorded"
            );
            assert_eq!(count(eb), 1, "the window advanced B early");
        }
    }
    assert!(stops > 1, "the replacement never stopped");
    assert_eq!(
        unbound_logs(i),
        logs,
        "the window's fire was logged as unbound"
    );
    ended(ts, N, Status::ObjectDestroyed);
    assert!(eventcount::is_clear(ea));
    assert_eq!(ecc(slot), eb);
    assert_eq!(count(eb), 2, "the window's fire wasn't delivered once");
    let st = handler::state_of(entry);
    assert!(!st.replacing && !st.replace_fired && !st.masked);
    assert!(irq().is_enabled(i));
    pend(i);
    handled_after(before + 2, 1);
    assert_eq!(count(eb), 3);
    cap::delete(h);
    is_reset(i);
    done(sc);
});

pub(super) fn abandoned_logs(i: Intid) -> usize {
    logged(
        crate::log::Level::Warning,
        format_args!(
            "INTID {}'s handler has no eventcount; a fire during an abandoned rebind is dropped",
            i.0
        ),
    )
}

/// A handler for `i` bound to an eventcount A made from its own piece of
/// untyped memory, with `n` waiters, whose last capability is the
/// handler's copy; then a rebind to a copy of B, stopped at its first
/// preemption point, a check after every unit, with slot 1 holding A's
/// queue zombie, and the piece
/// revoked, which finishes that zombie from outside the rebind. Returns
/// the rebind's source, the copy of B, with slot 1 empty and the entry
/// still replacing.
pub(super) fn stopped_rebind_emptied(sc: &mut Scratch, entry: u64, b: SlotRef, n: u64) -> SlotRef {
    let ut = sc.make(ObjectType::Untyped(12));
    let a = sc.make_from(ut, ObjectType::Eventcount);
    let ea = ecc(a);
    bind(entry, a);
    let ts = waiters(sc, ea, n, 1);
    cap::delete(a);
    let src = sc.take();
    assert_eq!(cap::copy(b, src), Ok(()));
    let slot = handler::eventcount_slot(entry);
    assert!(
        handler::set_eventcount(entry, src, &mut Budget::with_threshold(Always, 1)).is_err(),
        "the rebind didn't stop"
    );
    assert!(
        matches!(cap::cap(slot), Cap::Zombie { .. }),
        "slot 1 holds no queue zombie at the stop"
    );
    assert!(handler::state_of(entry).replacing);
    // Anyone may step any zombie: the revocation reaches slot 1's through
    // the tree and finishes it, before the rebind is made again.
    cap::revoke(ut);
    assert!(
        cap::cap(slot).is_null(),
        "the revocation didn't finish slot 1's zombie"
    );
    ended(ts, n, Status::ObjectDestroyed);
    assert!(eventcount::is_clear(ea));
    let st = handler::state_of(entry);
    assert!(st.replacing && !st.replace_fired);
    src
}

crate::kernel_test!(rebind_window_emptied_from_outside, {
    // Kernel specification, "Interrupt handlers", Binding: a rebind marks
    // its entry replacing until the new copy is in slot 1, whatever else
    // empties slot 1 meanwhile. Here a revocation of the old eventcount's
    // memory finishes the old copy's zombie while the rebind is stopped.
    // An edge that fires then is neither masked nor logged, and the
    // finished rebind advances the new eventcount once for it. A
    // level-triggered one is masked, and recorded: the finished rebind
    // advances once, and it stays masked until the acknowledge. Rebind
    // calls refused through the trap, by the handler path's checks or by
    // the system call's lookup of the source, leave the mark and its
    // record, since the kernel can't tell a refused restart from another
    // holder's call: the rebind then made with a source it can copy
    // delivers the window's fires, as one advance. A clear through the
    // trap abandons the rebind: the fire is dropped, logged once, and the
    // next fire takes the unbound path, not logged again.
    const N: u64 = 8;
    let i = test_spi(5);
    for case in 0..4 {
        let edge = case != 1;
        let mut sc = scratch(21);
        let s = space(&mut sc);
        let (b, eb) = ec_obj(&mut sc);
        let (h, entry) = make(&mut sc, i, edge, here());
        let ha = sc.addr_of(h);
        let slot = handler::eventcount_slot(entry);
        let src = stopped_rebind_emptied(&mut sc, entry, b, N);
        let logs = (unbound_logs(i), abandoned_logs(i));
        let before = handled();
        pend(i);
        handled_after(before, 1);
        let st = handler::state_of(entry);
        assert!(
            st.replacing && st.replace_fired,
            "case {case}: not recorded"
        );
        assert_eq!(st.masked, !edge, "case {case}");
        assert_eq!(irq().is_enabled(i), edge, "case {case}");
        assert_eq!((unbound_logs(i), abandoned_logs(i)), logs, "case {case}");
        let set_ec = |sc: &mut Scratch, ec: u64| {
            run_call(sc, s, trap_call(IRQ_SET_EC, [ha, ec, 0, 0], 0))[0]
        };
        match case {
            0 | 1 => {
                // Made again with slot 1 empty: nothing to delete, so no
                // stop.
                assert_eq!(
                    handler::set_eventcount(entry, src, &mut Budget::new(Always)),
                    Ok(Ok(()))
                );
                assert_eq!(ecc(slot), eb);
                assert_eq!(count(eb), 1, "case {case}: not delivered once");
                let st = handler::state_of(entry);
                assert!(!st.replacing && !st.replace_fired);
                assert_eq!(st.masked, !edge, "case {case}");
                assert_eq!(irq().is_enabled(i), edge, "case {case}");
                if !edge {
                    assert_eq!(handler::ack(entry), Ok(()));
                    assert!(irq().is_enabled(i));
                }
                pend(i);
                handled_after(before + 1, 1);
                assert_eq!(count(eb), 2, "case {case}");
            }
            2 => {
                // A read-only copy of B, refused by the handler path, and
                // the deleted source, refused by the lookup before it.
                let ro = copy_with(&mut sc, b, Rights::READ);
                let ra = sc.addr_of(ro);
                assert_eq!(set_ec(&mut sc, ra), Status::MissingRight as u64);
                let sa = sc.addr_of(src);
                cap::delete(src);
                assert_eq!(set_ec(&mut sc, sa), Status::InvalidCapability as u64);
                let st = handler::state_of(entry);
                assert!(
                    st.replacing && st.replace_fired && !st.masked,
                    "a refused call abandoned the rebind"
                );
                assert!(cap::cap(slot).is_null());
                assert_eq!(count(eb), 0);
                assert!(irq().is_enabled(i));
                // Another edge in the window, recorded with the first.
                pend(i);
                handled_after(before + 1, 1);
                assert!(irq().is_enabled(i) && !handler::state_of(entry).masked);
                // The rebind made again, through the trap, with a source it
                // can copy.
                let ok = sc.take();
                assert_eq!(cap::copy(b, ok), Ok(()));
                let oa = sc.addr_of(ok);
                assert_eq!(set_ec(&mut sc, oa), 0);
                assert_eq!(ecc(slot), eb);
                assert_eq!(count(eb), 1, "the window's fires weren't one advance");
                let st = handler::state_of(entry);
                assert!(!st.replacing && !st.replace_fired && !st.masked);
                assert!(irq().is_enabled(i));
                pend(i);
                handled_after(before + 2, 1);
                assert_eq!(count(eb), 2);
                assert!(irq().is_enabled(i));
            }
            _ => {
                // A clear through the trap abandons the rebind.
                assert_eq!(
                    run_call(&mut sc, s, trap_call(IRQ_CLEAR, [ha, 0, 0, 0], 0))[0],
                    0
                );
                let st = handler::state_of(entry);
                assert!(!st.replacing && !st.replace_fired && !st.masked);
                assert!(cap::cap(slot).is_null());
                assert_eq!(count(eb), 0);
                assert_eq!(abandoned_logs(i), logs.1 + 1);
                assert!(irq().is_enabled(i));
                pend(i);
                handled_after(before + 1, 1);
                assert!(!irq().is_enabled(i) && handler::state_of(entry).masked);
                assert_eq!(unbound_logs(i), logs.0, "logged twice");
            }
        }
        if case != 3 {
            assert_eq!((unbound_logs(i), abandoned_logs(i)), logs, "case {case}");
        }
        cap::delete(h);
        is_reset(i);
        done(sc);
    }
});

crate::kernel_test!(revoke_unbinds, {
    // ADR 0055, rule 2; ADR 0049, rule 4: revoking the driver's eventcount
    // capability deletes the handler's copy, its child; the next fire masks
    // the SPI and logs, and the count stays.
    let mut sc = scratch(16);
    let i = test_spi(6);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    bind(entry, es);
    cap::revoke(es);
    assert!(cap::cap(handler::eventcount_slot(entry)).is_null());
    let logs = unbound_logs(i);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert_eq!(count(e), 0);
    assert!(!irq().is_enabled(i));
    assert_eq!(unbound_logs(i), logs + 1);
    cap::delete(h);
    is_reset(i);
    done(sc);
});

// ---------------------------------------------------------------------------
// Deletion.

crate::kernel_test!(delete_last_handler_frees, {
    // ADR 0055, rule 1: a copy of a handler can be deleted and the handler
    // goes on; deleting the last masks the SPI and frees it, back to the
    // boot defaults, so a new handler can be made. Revoking interrupt
    // control deletes every handler.
    let mut sc = scratch(16);
    let i = test_spi(7);
    let j = test_spi(6);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    bind(entry, es);
    let c = sc.take();
    assert_eq!(cap::copy(h, c), Ok(()));
    assert_eq!(cap::cap(c), cap::cap(h));
    cap::delete(h);
    assert_eq!(handler::state_of(entry).state, State::Live);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert_eq!(count(e), 1);
    // The last: pending first, so the finish's clear shows.
    pend(i);
    cap::delete(c);
    is_reset(i);
    assert_eq!(count(e), 1);
    // A new handler, level-triggered this time.
    let (h, _) = make(&mut sc, i, false, here());
    assert!(!irq().is_edge(i));
    // Revoking interrupt control deletes every handler, and leaves control.
    let (h2, _) = make(&mut sc, j, true, here());
    let c2 = sc.take();
    assert_eq!(cap::copy(h2, c2), Ok(()));
    cap::revoke(control());
    assert!(cap::cap(h).is_null() && cap::cap(h2).is_null() && cap::cap(c2).is_null());
    assert_eq!(cap::cap(control()), Cap::IrqControl);
    is_reset(i);
    is_reset(j);
    done(sc);
});

crate::kernel_test!(handler_zombie_preempted, {
    // ADR 0052, rule 2; K23: a handler whose slot 1 holds the last
    // capability to an eventcount with waiters becomes a zombie with two
    // slots when deleted, and drains them one a unit, stopping at
    // preemption points: directly, inside a CNode that is deleted, and
    // stopped part way, then finished by revoking interrupt control.
    const N: u64 = 300;
    let i = test_spi(0);
    for case in 0..3 {
        let mut sc = scratch(21);
        let (es, e) = ec_obj(&mut sc);
        let (cn, h) = if case == 1 {
            let cn = sc.make(ObjectType::CNode(2));
            let h = slots_of(cn);
            assert_eq!(handler::get(control(), args(i, true, here()), h), Ok(()));
            (Some(cn), h)
        } else {
            (None, make(&mut sc, i, true, here()).0)
        };
        let entry = handler::entry_of(&cap::cap(h)).unwrap();
        bind(entry, es);
        let ts = waiters(&mut sc, e, N, 1);
        cap::delete(es);
        let target = cn.unwrap_or(h);
        let mut stops = 0;
        if case == 2 {
            assert!(cap::delete_with(target, &mut Budget::new(Always)).is_err());
            audit();
            assert!(matches!(
                cap::cap(h),
                Cap::Zombie {
                    kind: ZombieKind::IrqHandler,
                    ..
                }
            ));
            assert_eq!(handler::state_of(entry).state, State::Dying);
            // One handler per interrupt (ADR 0055, rule 1): a handler for
            // an interrupt whose handler is still being deleted fails
            // "busy", and changes neither its slot nor the SPI.
            let again = sc.take();
            assert_eq!(
                handler::get(control(), args(i, false, here()), again),
                Err(Status::Busy)
            );
            assert!(cap::cap(again).is_null());
            assert!(irq().is_edge(i) && !irq().is_enabled(i));
            assert_eq!(handler::state_of(entry).state, State::Dying);
            cap::revoke(control());
            assert!(cap::cap(h).is_null());
        } else {
            while cap::delete_with(target, &mut Budget::new(Always)).is_err() {
                audit();
                stops += 1;
            }
            assert!(stops > 1, "case {case}: the deletion never stopped");
        }
        ended(ts, N, Status::ObjectDestroyed);
        assert!(eventcount::is_clear(e));
        is_reset(i);
        done(sc);
    }
});

crate::kernel_test!(fire_while_dying, {
    // Kernel specification, "Interrupt handlers": an interrupt that fires
    // while its handler's zombie is half done is masked, and advances
    // nothing.
    const N: u64 = 250;
    let mut sc = scratch(21);
    let i = test_spi(1);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    bind(entry, es);
    let ts = waiters(&mut sc, e, N, 1);
    cap::delete(es);
    assert!(cap::delete_with(h, &mut Budget::new(Always)).is_err());
    audit();
    assert_eq!(handler::state_of(entry).state, State::Dying);
    assert!(!irq().is_enabled(i), "the dying handler's SPI is enabled");
    // Enabled behind the kernel's back, as a disable that hadn't taken
    // yet would leave it: the fire masks it again.
    irq().enable(i);
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert!(!irq().is_enabled(i));
    assert_eq!(count(e), 0);
    cap::delete(h);
    ended(ts, N, Status::ObjectDestroyed);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(count_at_maximum, {
    // ADR 0053, rule 3: an interrupt that finds its eventcount at 2^64 - 1
    // changes nothing, and is logged once.
    let mut sc = scratch(16);
    let i = test_spi(2);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    bind(entry, es);
    set_count(e, u64::MAX);
    let text = || {
        logged(
            crate::log::Level::Warning,
            format_args!(
                "INTID {}'s eventcount is at its maximum; the interrupt is dropped",
                i.0
            ),
        )
    };
    let logs = text();
    let before = handled();
    for n in 1..=2 {
        pend(i);
        handled_after(before, n);
        assert_eq!(count(e), u64::MAX);
        assert!(irq().is_enabled(i));
    }
    assert!(handler::state_of(entry).max_logged);
    assert_eq!(text(), logs + 1, "not logged once");
    cap::delete(h);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(interrupt_wakes_batched_k24, {
    // K24: an interrupt adds one to its eventcount at once, before the end
    // of interrupt, and leaves every wake to this core's work list, whose
    // batches the exit path runs: 250 waiters, one fire.
    const N: u64 = 250;
    let mut sc = scratch(21);
    let i = test_spi(3);
    let (es, e) = ec_obj(&mut sc);
    let (h, entry) = make(&mut sc, i, true, here());
    bind(entry, es);
    let ts = waiters(&mut sc, e, N, 1);
    let me = this_core().index;
    let before = handled();
    pend(i);
    handled_after(before, 1);
    assert_eq!(count(e), 1);
    assert_eq!(pending(e), (true, Some(me)), "the wakes aren't on the list");
    for k in 0..N {
        assert_eq!(tcb(ts.offset(k)).wait(), Wait::Eventcount, "waiter {k}");
    }
    assert!(run_until(work_done, ms(5_000)), "the wakes didn't run");
    for k in 0..N {
        let t = tcb(ts.offset(k));
        assert_eq!(
            (t.wait(), status(t), x(t, 1)),
            (Wait::None, (Status::Ok, false), 1)
        );
    }
    assert_eq!(pending(e), (false, None));
    cap::delete(h);
    is_reset(i);
    done(sc);
});

// ---------------------------------------------------------------------------
// The test trap's calls, and the frames.

crate::kernel_test!(irq_trap_calls, {
    // The test trap's interrupt calls (64 to 68) from EL0: IRQ_GET with its
    // reserved bits refused, IRQ_SET_EC, SPI_PEND, IRQ_ACK, IRQ_CLEAR, and
    // REVOKE's count of kept ITS tables (K40), 0 here.
    let mut sc = scratch(18);
    let s = space(&mut sc);
    let i = test_spi(4);
    let (es, e) = ec_obj(&mut sc);
    let ctl = cboot::address(cboot::IRQ_CONTROL, 0);
    let ea = sc.addr_of(es);
    let h = sc.take();
    let ha = sc.addr_of(h);
    let get = |x1: u64, x2: u64| trap_call(IRQ_GET, [ctl, x1, x2, ha], 0);
    let inval = Status::InvalidArgument as u64;
    let me = (here() as u64) << 8;
    assert_eq!(
        run_call(&mut sc, s, get(1 << 32 | i.0 as u64, 1 | me))[0],
        inval
    );
    assert_eq!(run_call(&mut sc, s, get(i.0 as u64, 1 << 1 | me))[0], inval);
    assert_eq!(run_call(&mut sc, s, get(16, 1 | me))[0], inval);
    assert!(cap::cap(h).is_null());
    assert_eq!(run_call(&mut sc, s, get(i.0 as u64, 1 | me))[0], 0);
    let entry = handler::entry_of(&cap::cap(h)).unwrap();
    assert!(handler::state_of(entry).edge);
    assert_eq!(
        run_call(&mut sc, s, get(i.0 as u64, 1 | me))[0],
        Status::Busy as u64
    );
    assert_eq!(
        run_call(&mut sc, s, trap_call(IRQ_SET_EC, [ha, ea, 0, 0], 0))[0],
        0
    );
    assert_eq!(ecc(handler::eventcount_slot(entry)), e);
    // SPI_PEND refuses anything but an SPI below the lines.
    for bad in [16, irq().lines() as u64, 1 << 32 | i.0 as u64] {
        assert_eq!(
            run_call(&mut sc, s, trap_call(SPI_PEND, [bad, 0, 0, 0], 0))[0],
            inval
        );
    }
    let before = handled();
    assert_eq!(
        run_call(&mut sc, s, trap_call(SPI_PEND, [i.0 as u64, 0, 0, 0], 0))[0],
        0
    );
    handled_after(before, 1);
    assert_eq!(count(e), 1);
    assert_eq!(
        run_call(&mut sc, s, trap_call(IRQ_ACK, [ha, 0, 0, 0], 0))[0],
        0
    );
    assert_eq!(
        run_call(&mut sc, s, trap_call(IRQ_CLEAR, [ha, 0, 0, 0], 0))[0],
        0
    );
    assert!(cap::cap(handler::eventcount_slot(entry)).is_null());
    assert_eq!(
        run_call(&mut sc, s, trap_call(IRQ_ACK, [ea, 0, 0, 0], 0))[0],
        Status::WrongKind as u64
    );
    assert_eq!(
        run_call(&mut sc, s, trap_call(REVOKE, [ea, 0, 0, 0], 0)),
        [0, 0]
    );
    cap::delete(h);
    is_reset(i);
    // ITS_TEST 3 from EL0: the next IRQ_GET finds its trigger readback
    // different, fails "invalid argument" with the SPI put back, and takes
    // the hook, so the one after it succeeds. A refused call takes it too.
    let test3 = trap_call(ITS_TEST, [3, 0, 0, 0], 0);
    assert_eq!(run_call(&mut sc, s, test3)[0], 0);
    assert_eq!(run_call(&mut sc, s, get(i.0 as u64, 1 | me))[0], inval);
    assert!(!handler::FORCE_TRIGGER_MISMATCH.load(Ordering::Relaxed));
    assert!(cap::cap(h).is_null());
    is_reset(i);
    assert_eq!(run_call(&mut sc, s, test3)[0], 0);
    assert_eq!(run_call(&mut sc, s, get(16, 1 | me))[0], inval);
    assert!(!handler::FORCE_TRIGGER_MISMATCH.load(Ordering::Relaxed));
    assert_eq!(run_call(&mut sc, s, get(i.0 as u64, 1 | me))[0], 0);
    cap::delete(h);
    is_reset(i);
    done(sc);
});

crate::kernel_test!(gic_msi_frames_never_device_untyped, {
    // ADR 0055, rule 5: no device untyped piece holds a GICv2m frame or an
    // ITS, whether the kernel maps it or not. C13a's
    // `gic_frames_are_device_memory_and_withheld` checks that every leaf
    // over a frame of the GIC, its children's included, is device memory,
    // never executable.
    let fdt = crate::mm::device_tree().expect("no device tree");
    let gic = fdt
        .find_compatible(&["arm,cortex-a15-gic", "arm,gic-400", "arm,gic-v3"])
        .expect("no GIC");
    let mut frames = 0;
    for child in gic.children() {
        let msi = child.compatible().is_some_and(|cs| {
            cs.all()
                .any(|c| kirq::layout::MsiKind::from_compatible(c).is_some())
        });
        if !msi {
            continue;
        }
        for r in child.reg().into_iter().flatten() {
            let (b, e) = (
                r.starting_address as u64,
                r.starting_address as u64 + r.size.unwrap_or(4096) as u64,
            );
            frames += 1;
            cboot::for_each_untyped(|_, c| {
                if let Cap::Untyped {
                    base,
                    bits,
                    device: true,
                    ..
                } = c
                {
                    assert!(
                        base + (1 << bits) <= b || e <= base,
                        "device piece {base:#x} holds MSI frame {b:#x}"
                    );
                }
            });
        }
    }
    // QEMU's `virt` gives a GICv2m frame with a GICv2 and an ITS with a
    // GICv3.
    assert!(frames >= 1, "no MSI frame in the device tree");
    // The layout records them, and the kernel maps every one, used or not,
    // in the device window, so C13a's
    // `gic_frames_are_device_memory_and_withheld` checks their leaves.
    let layout = crate::mm::gic_layout().expect("no GIC layout");
    assert!(
        layout.msi_frames().next().is_some(),
        "no MSI frame recorded"
    );
    for m in layout.msi_frames() {
        assert!(
            crate::mm::device_va(m.frame.base, m.frame.size).is_some(),
            "MSI frame {:#x} isn't mapped",
            m.frame.base
        );
        assert!(
            m.phandle.is_some(),
            "MSI frame {:#x} has no phandle",
            m.frame.base
        );
    }
    // The kernel uses every GICv2m frame the tree marks msi-controller, with
    // the SPIs its MSI_TYPER gives (QEMU's nodes have no overrides), and
    // `get` refuses them. The count comes from the tree, so a kernel that
    // dropped QEMU's frame fails here rather than skipping the MSI tests.
    let v2m = dt_msi_controllers("arm,gic-v2m-frame");
    assert_eq!(irq().v2m_frames().count(), v2m, "a GICv2m frame is unused");
    for f in irq().v2m_frames() {
        let typer = super::map(
            kirq::layout::Frame {
                base: f.base,
                size: kirq::regs::v2m::SIZE,
            },
            "GICv2m frame",
        )
        .read32(kirq::regs::v2m::MSI_TYPER);
        let from_typer = (
            (typer >> kirq::regs::v2m::TYPER_BASE_SHIFT) & kirq::regs::v2m::TYPER_BASE_MASK,
            typer & kirq::regs::v2m::TYPER_NUMBER_MASK,
        );
        assert_eq!((f.first, f.count), from_typer, "MSI_TYPER {typer:#x}");
        assert!(irq().reserved().is_reserved(Intid(f.first)));
        assert!(irq().reserved().is_reserved(Intid(f.first + f.count - 1)));
    }
    // And the ITS the tree marks msi-controller, if any: one on QEMU.
    let its = dt_msi_controllers("arm,gic-v3-its");
    assert_eq!(
        layout.its().is_some(),
        its > 0,
        "the tree's ITS isn't recorded"
    );
});
