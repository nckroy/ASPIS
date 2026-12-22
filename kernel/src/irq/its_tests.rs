// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of MSIs through the GICv3 ITS (C13b; ADR 0055, rules 1 to
//! 4; K35 to K40; kernel specification, "MSI and the GICv3 ITS"): QEMU
//! `virt` with a GICv3 and `its=on`, `max-v3` and `a72-v3`. A
//! configuration with no ITS skips them.
//!
//! Setting the ITS up can't be undone, so the tests are one ordered test
//! with steps, the failure last and the test build's restore after it, so
//! later tests find a working ITS. The ITS's piece of untyped memory comes
//! from `free_piece` and is never returned: the one piece the test build
//! keeps, since its tables stay among its children until the node stops
//! (K40). Every test that checks every piece is free and has no children
//! is a boot-core test, so runs before this one.
//!
//! **The device ID of a CPU write.** QEMU's ITS takes a write's device ID
//! from the access's requester ID, which a CPU's store carries too. Step 0
//! finds which device ID that is, by mapping event 0 of devices 0 to 7 and
//! writing `GITS_TRANSLATER` once from the boot core, then once from each
//! other core; QEMU 11.1 gives device ID 0 from every core. The steps
//! after it raise that device's
//! MSIs through the doorbell, as a device would, and any other device's
//! through the ITS's `INT` command ([`raise`]).
//!
//! Every cross-core effect is waited for with a bound, by running the
//! scheduler, which releases the kernel lock while threads run or the cores
//! idle, so each target core takes its interrupt ([`wait_for`]).
//!
//! **What QEMU's ITS can't show.** It runs the whole command queue inside
//! the `GITS_CWRITER` write, so `GITS_CREADR` has passed a batch before the
//! kernel's wait reads it, and the queue's positions alone don't show that
//! the wait was taken: the test build counts the waits that completed
//! (`its::WAITS_DONE`). `its::FAIL_AT` fails a wait after that write, so
//! it shows the kernel's undoing, not its behavior on a stalled queue.
//!
//! **The test trap's ITS calls.** EL0 threads make ITS_SETUP (71), the
//! ITS form of MSI_ALLOC (69), ITS_TEST (72) and REVOKE's count of kept
//! tables (7) through `crate::irq::syscall`, which C17 inherits: with
//! their results in x1 to x3, and, for the two long calls, stopped at a
//! preemption point and made again from their `SVC`.

use super::handler;
use super::handler_tests::{
    bind, control, done, ended, here, irq, run_call, run_call_for, trap_call, trap_regs_call,
    waiters,
};
use super::its::{self, ItsState};
use super::msi::{self, Vectors};
use super::{redist_frame, stats_of};
use crate::cap::testkit::{Scratch, base, free_piece, watermark};
use crate::cap::{self, DirectSlots, boot as cboot};
use crate::ipc::eventcount::{count, is_clear};
use crate::ipc::testkit::{ec_obj, scratch};
use crate::mm::phys::{DirectMem, Window};
use crate::sched::percore::this_core;
use crate::sched::testkit::{Spec, ms, space};
use crate::testing::audit::audit;
use crate::testing::driver::run_until;
use crate::testing::trap::{FORCE_PREEMPT, ITS_SETUP, ITS_TEST, MSI_ALLOC, MSI_WRITE, REVOKE};
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::{Cap, ZombieKind};
use kcap::mdb;
use kcap::preempt::{Always, Budget};
use kipc::Ec;
use kipc::msg::Status;
use kirq::abi::MsiAllocArgs;
use kirq::handler::{EntryKind, State};
use kirq::intid::Intid;
use kirq::its::{Role, reg};
use kirq::msi::Rid;
use kirq::regs::gicr;
use kmem::untyped::ObjectType;

/// The device with device ID `id` under QEMU's identity `msi-map`: bus 0,
/// with the ID's bits as its device and function.
const fn rid(id: u16) -> Rid {
    Rid {
        segment: 0,
        bus: (id >> 8) as u8,
        device: ((id >> 3) & 0x1f) as u8,
        function: (id & 7) as u8,
    }
}

/// Every core that has started, as a request's core set.
fn online() -> u8 {
    (0..kirq::MAX_CORES)
        .filter(|&k| crate::smp::is_online(k))
        .fold(0, |m, k| m | 1 << k)
}

fn request(id: u16, count: u32, cores: u8) -> MsiAllocArgs {
    MsiAllocArgs {
        rid: rid(id),
        count,
        cores,
    }
}

/// A device's MSIs, as a request made them.
#[derive(Clone, Copy, Debug)]
struct Dev {
    /// The ITS device object's slot, then the handlers' slots after it.
    obj: SlotRef,
    v: Vectors,
}

impl Dev {
    fn handler(&self, e: u32) -> SlotRef {
        self.obj.offset(1 + e as u64)
    }

    fn entry(&self, e: u32) -> u64 {
        handler::entry_of(&cap::cap(self.handler(e))).unwrap()
    }

    fn lpi(&self, e: u32) -> Intid {
        handler::table().intid_of(self.entry(e))
    }

    /// Deletes the handlers, then the object.
    fn delete(&self) {
        for e in 0..self.v.handlers {
            cap::delete(self.handler(e));
        }
        cap::delete(self.obj);
    }
}

/// `n` consecutive free slots of the scratch CNode, and the first.
fn run_of(sc: &mut Scratch, n: u64) -> SlotRef {
    let first = sc.take();
    for _ in 1..n {
        sc.take();
    }
    first
}

/// The capability address of `s`, a slot of the untyped CNodes, as an EL0
/// thread of the boot space names it.
fn boot_addr(s: SlotRef) -> u64 {
    let first = cboot::FIRST_UNTYPED_CNODE;
    for r in first..first + cboot::UNTYPED_CNODES as u64 {
        let Cap::CNode { ptr, radix, .. } = cap::cap(cboot::root_slot(r)) else {
            continue;
        };
        let end = ptr + (kcap::SLOT_SIZE << radix);
        if (ptr..end).contains(&s.0) {
            return cboot::address(r, (s.0 - ptr) >> kcap::SLOT_BITS);
        }
    }
    panic!("slot {:#x} isn't in an untyped CNode", s.0)
}

/// The interrupt control capability's address.
const CONTROL: u64 = cboot::address(cboot::IRQ_CONTROL, 0);

/// Runs `spec`, a long call, with every preemption point finding an
/// interrupt pending (`FORCE_PREEMPT`), and checks that it was made again
/// from its `SVC` at least once.
fn run_restarted<const N: usize>(sc: &mut Scratch, s: SlotRef, spec: Spec) -> [u64; N] {
    let restarts = this_core().stats.restarts;
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let got = run_call_for(sc, s, spec, ms(10_000));
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert!(
        this_core().stats.restarts > restarts,
        "{spec:?} wasn't made again from its SVC"
    );
    got
}

/// Asks for `a`'s MSIs, the device object made from `ut`, into the next
/// free slots of the scratch CNode.
fn try_map(sc: &mut Scratch, ut: SlotRef, a: MsiAllocArgs) -> (SlotRef, Result<Vectors, Status>) {
    let room = a.count as u64 + 1;
    let first = run_of(sc, room);
    let dst = |k: u64| {
        if k < room {
            Ok(first.offset(k))
        } else {
            Err(Status::InvalidArgument)
        }
    };
    (first, msi::alloc(control(), a, Some(ut), &dst))
}

/// [`try_map`], which must succeed: checks the handlers and the doorbell.
fn map(sc: &mut Scratch, ut: SlotRef, a: MsiAllocArgs) -> Dev {
    let (obj, v) = try_map(sc, ut, a);
    let v = v.unwrap_or_else(|s| panic!("{a:?} failed: {s:?}"));
    let pa = crate::mm::gic_layout().unwrap().its().unwrap().frame.base;
    assert_eq!(
        (v.doorbell, v.data, v.handlers),
        (pa + reg::TRANSLATER as u64, 0, a.count)
    );
    assert!(matches!(cap::cap(obj), Cap::ItsDevice { .. }));
    let d = Dev { obj, v };
    for e in 0..a.count {
        let entry = d.entry(e);
        let st = handler::state_of(entry);
        let core = kirq::msi::nth_core(a.cores, e).unwrap();
        assert_eq!(
            (st.state, st.kind, st.edge, st.core, st.masked),
            (State::Live, EntryKind::Lpi, true, core, false)
        );
        assert!(its::property_enabled(d.lpi(e)));
        assert!(its::lpi_taken(d.lpi(e)));
    }
    assert!(its::is_mapped_for_tests(a.rid.rid16() as u32));
    d
}

/// The device ID a CPU's write to `GITS_TRANSLATER` carries on this
/// machine, found by step 0.
static CPU_DEVID: AtomicU64 = AtomicU64::new(u64::MAX);

/// Raises event `e` of `d`, whose device ID is `id`: through the doorbell,
/// as the device would, when a CPU's write carries that device ID, else
/// through `INT`.
fn raise(d: &Dev, id: u16, e: u32) {
    if CPU_DEVID.load(Ordering::Relaxed) == id as u64 {
        assert_eq!(its::write(d.entry(e)), Ok(()));
    } else {
        assert_eq!(its::int_for_tests(d.entry(e)), Ok(()));
    }
}

/// What [`wait_for`] waits for: an eventcount's count (0 for none) and a
/// core's handled count.
static WAIT_EC: AtomicU64 = AtomicU64::new(0);
static WAIT_COUNT: AtomicU64 = AtomicU64::new(0);
static WAIT_CORE: AtomicU64 = AtomicU64::new(0);
static WAIT_HANDLED: AtomicU64 = AtomicU64::new(0);

fn reached() -> bool {
    let ec = WAIT_EC.load(Ordering::Relaxed);
    (ec == 0 || count(Ec(ec)) >= WAIT_COUNT.load(Ordering::Relaxed))
        && stats_of(WAIT_CORE.load(Ordering::Relaxed) as usize).handled
            >= WAIT_HANDLED.load(Ordering::Relaxed)
}

/// Runs the cores until core `core` has taken one more interrupt through a
/// handler than `before`, and `ec`, if given, has reached `want`; or for
/// `limit` of the clock. Says whether it did.
fn wait_for(core: u8, before: u64, ec: Option<Ec>, want: u64, limit: u64) -> bool {
    WAIT_EC.store(ec.map_or(0, |e| e.0), Ordering::Relaxed);
    WAIT_COUNT.store(want, Ordering::Relaxed);
    WAIT_CORE.store(core as u64, Ordering::Relaxed);
    WAIT_HANDLED.store(before + 1, Ordering::Relaxed);
    run_until(reached, limit)
}

fn handled(core: u8) -> u64 {
    stats_of(core as usize).handled
}

/// Raises event `e` of `d` and waits until its core has taken it and, if
/// `ec` is given, its count is `want`.
fn raise_and_wait(d: &Dev, id: u16, e: u32, ec: Option<Ec>, want: u64) {
    let core = handler::state_of(d.entry(e)).core;
    let before = handled(core);
    raise(d, id, e);
    assert!(
        wait_for(core, before, ec, want, ms(5_000)),
        "core {core} didn't take event {e} of device {id}"
    );
}

/// Runs the cores for 50 ms and checks that no core's handlers took an
/// interrupt.
fn none_taken() {
    let before: [u64; kirq::MAX_CORES] = core::array::from_fn(|k| stats_of(k).handled);
    WAIT_EC.store(0, Ordering::Relaxed);
    WAIT_CORE.store(0, Ordering::Relaxed);
    WAIT_HANDLED.store(u64::MAX, Ordering::Relaxed);
    run_until(reached, ms(50));
    for (k, &b) in before.iter().enumerate() {
        assert_eq!(stats_of(k).handled, b, "core {k} took an interrupt");
    }
}

/// An eventcount bound to each handler of `d`.
fn bind_all(sc: &mut Scratch, d: &Dev) -> [Ec; 64] {
    let mut ecs = [Ec(0); 64];
    for (e, slot) in ecs.iter_mut().enumerate().take(d.v.handlers as usize) {
        let (s, ec) = ec_obj(sc);
        bind(d.entry(e as u32), s);
        *slot = ec;
    }
    ecs
}

crate::kernel_test!(its_setup_waits_for_every_core, {
    // K38: until every core of the core table has started or been given
    // up on, `its_setup` fails "busy" before it makes any table, so no core
    // that starts later is left without its collection. Boot-core tests
    // run before the other cores start. The refusal touches neither the
    // ITS nor the piece. A request through the ITS before its setup fails
    // "unavailable", with nothing made or sent (K30; kernel specification,
    // "MSI and the GICv3 ITS").
    let Some(layout) = crate::mm::gic_layout() else {
        return;
    };
    if layout.its().is_none() {
        assert_eq!(
            super::handler_tests::dt_msi_controllers("arm,gic-v3-its"),
            0,
            "the device tree has an ITS the kernel doesn't record"
        );
    }
    if layout.its().is_none() || its::state() != ItsState::Disabled {
        crate::uart::write("  (no usable ITS: skipped)\n");
        return;
    }
    assert!(!crate::smp::settled());
    let mut sc = scratch(16);
    let regs = its::regs_for_tests();
    let coherence = its::coherence_for_tests();
    let mark = watermark(sc.ram);
    let r = its::setup(control(), sc.ram, &mut cap::budget()).map(|r| r.map_err(|e| e.status));
    assert!(matches!(r, Ok(Err(Status::Busy))), "{r:?}");
    assert_eq!(its::state(), ItsState::Disabled);
    let (l, _) = its::layout_for_tests().expect("no ITS layout");
    for &(role, _) in l.tables() {
        assert!(cap::cap(its::slot_for_tests(role)).is_null());
    }
    assert_eq!(its::regs_for_tests(), regs, "the refusal wrote the ITS");
    assert_eq!(its::coherence_for_tests(), coherence);
    assert_eq!(regs.0 & kirq::its::CTLR_ENABLED, 0);
    assert_eq!(watermark(sc.ram), mark, "the refusal used the piece");
    // A request before the setup.
    let taken = lpis_taken();
    let ram = sc.ram;
    let (first, got) = try_map(&mut sc, ram, request(0, 1, 1 << here()));
    assert_eq!(got.map(|_| ()), Err(Status::Unavailable));
    for k in 0..2 {
        assert!(cap::cap(first.offset(k)).is_null(), "slot {k} was filled");
    }
    assert!(lpis_taken() == taken, "an LPI was taken");
    assert!(!its::is_mapped_for_tests(0));
    assert_eq!(its::regs_for_tests(), regs, "a command was sent");
    assert_eq!(watermark(sc.ram), mark, "the request used the piece");
    done(sc);
});

crate::kernel_smp_test!(its_sequence, {
    let Some(layout) = crate::mm::gic_layout() else {
        return;
    };
    if layout.its().is_none() {
        assert_eq!(
            super::handler_tests::dt_msi_controllers("arm,gic-v3-its"),
            0,
            "the device tree has an ITS the kernel doesn't record"
        );
        crate::uart::write("  (no ITS: skipped)\n");
        return;
    }
    // K37: QEMU's GICv3 takes LPIs, so its ITS is on and disabled.
    assert_eq!(its::state(), ItsState::Disabled, "the ITS isn't usable");
    assert_eq!(handler::table().geometry.lpis, kirq::lpi::LPI_COUNT);
    let mut sc = scratch(22);
    let s = space(&mut sc);
    let piece = step_setup(&mut sc, s);
    let id = step_cpu_devid(&mut sc, s);
    step_end_to_end(&mut sc, s, id);
    step_teardown(&mut sc, s, id);
    step_tables_kept(&mut sc, s, piece, id);
    step_unbound_masks_until_ack(&mut sc, id);
    done(sc);
    // The scratch CNode never frees a slot. Steps 15 to 19 take 101 of
    // its 128, and 2 more for each core but this one, since step 0 runs a
    // thread on each (115 at 8 cores); step 20 takes 19 more, so it gets
    // a scratch CNode of its own.
    let mut sc = scratch(22);
    let s = space(&mut sc);
    step_failure_and_restore(&mut sc, s, id);
    done(sc);
    let mut sc = scratch(22);
    let s = space(&mut sc);
    step_noncoherent(&mut sc, s, id);
    done(sc);
    let mut sc = scratch(22);
    step_largest(&mut sc, id);
    done(sc);
    let mut sc = scratch(22);
    step_rebind_window(&mut sc, id);
    done(sc);
    let mut sc = scratch(22);
    step_identify(&mut sc, id);
    done(sc);
});

/// Step 21: `cnode/identify` through the library (K75): an ITS device's
/// object is `aspis.kernel.its_device`, and its handler, an LPI's,
/// `aspis.kernel.interrupt_handler` (kcap's tags 23 and 21, through
/// `kinterface::kind::public`), each with its rights. The capabilities
/// are moved into a CNode of the test's for the call, and back after.
fn step_identify(sc: &mut Scratch, id: u16) {
    use crate::syscall::testkit::{Proc, abi::cnode_v1::identify as idf, words};
    let ram = sc.ram;
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let c = sc.make(ObjectType::CNode(2));
    let Cap::CNode { ptr, .. } = cap::cap(c) else {
        panic!("no CNode");
    };
    let at = SlotRef(ptr);
    let (obj, h) = (cap::cap(d.obj), cap::cap(d.handler(0)));
    cap::move_cap(d.obj, at).unwrap();
    cap::move_cap(d.handler(0), at.offset(1)).unwrap();
    let mut p = Proc::new(sc);
    let calls: [usize; 2] = core::array::from_fn(|k| {
        let w = words(&idf::In {
            index: k as u64,
            depth: 2,
        });
        p.push(kabi::iface::CNODE, idf::INDEX, sc.addr_of(c), &w)
    });
    p.run(sc);
    cap::move_cap(at, d.obj).unwrap();
    cap::move_cap(at.offset(1), d.handler(0)).unwrap();
    for (k, (kind, held)) in [
        (kabi::iface::ITS_DEVICE, obj),
        (kabi::iface::INTERRUPT_HANDLER, h),
    ]
    .into_iter()
    .enumerate()
    {
        let o = p.out::<idf::Out>(calls[k]);
        assert_eq!(p.ret(calls[k]), 0, "slot {k}: {held:x?}");
        assert_eq!(o.kind, u64::from(kind), "slot {k}: {held:x?}");
        assert_eq!(o.rights, u64::from(held.rights().bits()), "slot {k}");
    }
    d.delete();
}

/// Step 15: `its_setup` (K38, K40). Refusals first, two of them through
/// the test trap's ITS_SETUP; then a setup stopped at a preemption point,
/// which makes no table; retypes from the piece before the restart, which
/// make the restart's refusal come before any table is made; and the
/// piece's setup, through ITS_SETUP, stopped and made again from its
/// `SVC`; then the tables in the kernel's slots, LPIs on every core, and
/// the piece's watermark past exactly the tables.
fn step_setup(sc: &mut Scratch, s: SlotRef) -> SlotRef {
    let (l, _) = its::layout_for_tests().expect("no ITS layout");
    let need = l.need_bits();
    // QEMU: a 512 KiB device table and two 64 KiB tables need a 1 MiB
    // piece.
    assert_eq!(need, 20, "QEMU's tables don't need 2^20 bytes");
    let small = sc.make(ObjectType::Untyped(need - 1));
    let setup = |ut: SlotRef| loop {
        if let Ok(r) = its::setup(control(), ut, &mut cap::budget()) {
            return r;
        }
    };
    let call = |control: u64, ut: u64| trap_call(ITS_SETUP, [control, ut, 0, 0], 0);
    // SetupError's status alone, for the refusals below.
    let status = |ut: SlotRef| setup(ut).map_err(|e| e.status);
    // From EL0, x1 is the size in bits the tables need for a piece too
    // small, and 0 for any other refusal.
    let sa = sc.addr_of(small);
    assert_eq!(
        run_call(sc, s, call(CONTROL, sa)),
        [Status::InvalidArgument as u64, need as u64]
    );
    let e = setup(small).unwrap_err();
    assert_eq!((e.status, e.need_bits), (Status::InvalidArgument, need));
    let dev = free_piece(true, 12);
    assert_eq!(status(dev), Err(Status::InvalidArgument));
    let (es, _) = ec_obj(sc);
    let ea = sc.addr_of(es);
    assert_eq!(run_call(sc, s, call(ea, sa)), [Status::WrongKind as u64, 0]);
    let not_control = its::setup(es, small, &mut cap::budget()).map(|r| r.map_err(|e| e.status));
    assert!(matches!(not_control, Ok(Err(Status::WrongKind))));
    assert_eq!(status(es), Err(Status::WrongKind));
    assert_eq!(its::state(), ItsState::Disabled);
    // The ITS's piece: dirtied first, so the setup's retype resets it and
    // stops at its first preemption point.
    let piece = free_piece(false, need);
    let probe = sc.make_from(piece, ObjectType::Untyped(need - 1));
    cap::delete(probe);
    assert!(watermark(piece) > 0 && !mdb::has_children(&DirectSlots, piece));
    let first = its::setup(control(), piece, &mut Budget::new(Always));
    assert!(
        first.is_err(),
        "the setup of a dirtied piece didn't stop at its reset"
    );
    audit();
    // A stop comes before any table is made: the ITS is still disabled,
    // and any piece may be presented next.
    let none_made = || {
        l.tables()
            .iter()
            .all(|&(r, _)| cap::cap(its::slot_for_tests(r)).is_null())
    };
    assert_eq!(its::state(), ItsState::Disabled);
    assert!(none_made());
    // Retypes from the piece before the restart finish its reset and take
    // all of it but 2^(need - 1) bytes: the device table alone would fit
    // above them, the queue wouldn't. The smallest free piece may be
    // larger than the tables need, as the boot pieces depend on where the
    // image lies, so the retypes halve what is left down to that. The
    // restart is refused before it makes any table, with the size the
    // tables need.
    let bits = match cap::cap(piece) {
        Cap::Untyped { bits, .. } => bits,
        c => panic!("{c:x?} isn't untyped"),
    };
    // The scratch CNode never frees a slot, and the steps after this one
    // need nearly all of its 128, so they go in the root CNode's free
    // slots, which the test empties again below.
    let mut taken = [SlotRef(0); 16];
    for (t, b) in taken.iter_mut().zip((need - 1..bits).rev()) {
        let i = (cboot::FIRST_FREE..cboot::SLOTS)
            .find(|&i| cap::cap(cboot::root_slot(i)).is_null())
            .expect("no free root slot");
        cap::retype(
            piece,
            ObjectType::Untyped(b),
            cboot::root_slot(cboot::ROOT_SELF),
            i,
            1,
        )
        .unwrap_or_else(|e| panic!("can't take 2^{b} bytes of the piece: {e:?}"));
        *t = cboot::root_slot(i);
    }
    let e = setup(piece).unwrap_err();
    assert_eq!((e.status, e.need_bits), (Status::InvalidArgument, need));
    assert_eq!(its::state(), ItsState::Disabled);
    assert!(none_made(), "a refused setup made a table");
    // With them deleted, the piece has no children again, so the setup's
    // first retype resets it: through ITS_SETUP from EL0, stopped at its
    // preemption point and made again from its SVC.
    for t in taken.into_iter().filter(|t| t.0 != 0) {
        cap::delete(t);
    }
    let got: [u64; 2] = run_restarted(sc, s, call(CONTROL, boot_addr(piece)));
    assert_eq!(got, [Status::Ok as u64, 0]);
    assert_eq!(its::state(), ItsState::Enabled);
    // The tables are children of the piece, in slots no lookup reaches.
    let mut total = 0;
    for &(role, bits) in l.tables() {
        let s = its::slot_for_tests(role);
        let Cap::ItsTable { bits: b, .. } = cap::cap(s) else {
            panic!("the {role:?} isn't in its slot");
        };
        assert_eq!(b, bits);
        assert_eq!(cap::identify(s).0, kcap::cap::Kind::Null);
        total += 1u64 << bits;
    }
    assert!(its::table_for_tests(Role::CollectionTable).is_some());
    assert_eq!(
        watermark(piece),
        total,
        "the tables aren't all the piece holds"
    );
    assert_eq!(status(piece), Err(Status::Busy), "a second setup was taken");
    // Every core's redistributor has LPIs, with 14 ID bits.
    for c in (0..irq().cores().len()).filter(|&c| crate::smp::is_online(c)) {
        let (pa, _) = irq().redistributor(c);
        let rd = redist_frame(pa);
        assert!(
            rd.read32(gicr::CTLR) & gicr::CTLR_ENABLE_LPIS != 0,
            "core {c}"
        );
        assert_eq!(rd.read64(gicr::PROPBASER) & 0x1f, 13, "core {c}");
    }
    let (ctlr, creadr, cwriter) = its::regs_for_tests();
    assert!(ctlr & kirq::its::CTLR_ENABLED != 0);
    assert_eq!(creadr & kirq::its::OFFSET_MASK, cwriter);
    piece
}

/// Step 0: which device ID a CPU's write carries (module docs).
fn step_cpu_devid(sc: &mut Scratch, s: SlotRef) -> u16 {
    let ram = sc.ram;
    let me = 1 << here();
    let mut devs = [None; 8];
    let mut ecs = [Ec(0); 8];
    for id in 0..8u16 {
        let d = map(sc, ram, request(id, 1, me));
        ecs[id as usize] = bind_all(sc, &d)[0];
        devs[id as usize] = Some(d);
    }
    let before = handled(here());
    assert_eq!(its::write_event_for_tests(0), Ok(()));
    let took = wait_for(here(), before, None, 0, ms(2_000));
    let found = ecs.iter().position(|&e| count(e) > 0);
    let Some(id) = found.filter(|_| took) else {
        panic!("a CPU's write to GITS_TRANSLATER reached none of devices 0 to 7");
    };
    assert_eq!(ecs.iter().filter(|&&e| count(e) > 0).count(), 1);
    // Then the same write from an EL0 thread on each other core
    // (MSI_WRITE, through device `id`'s handler): the device ID must not
    // depend on the core, since the steps after this one make every
    // doorbell write from the boot core.
    let h = sc.addr_of(devs[id].unwrap().handler(0));
    for k in (0..kirq::MAX_CORES).filter(|&k| crate::smp::is_online(k) && k != here() as usize) {
        let counts: [u64; 8] = core::array::from_fn(|j| count(ecs[j]));
        let before = handled(here());
        let spec = trap_call(MSI_WRITE, [h, 0, 0, 0], 0).on(k);
        assert_eq!(run_call(sc, s, spec)[0], Status::Ok as u64);
        let took = wait_for(here(), before, None, 0, ms(2_000));
        let moved: [bool; 8] = core::array::from_fn(|j| count(ecs[j]) > counts[j]);
        assert!(
            took && moved.iter().filter(|&&m| m).count() == 1 && moved[id],
            "core {k}'s write to GITS_TRANSLATER didn't carry device ID {id}: {moved:?}"
        );
    }
    for d in devs.iter().flatten() {
        d.delete();
    }
    let mut line = crate::log::Line::new();
    let _ = core::fmt::write(
        &mut line,
        format_args!("  (a CPU's write carries device ID {id}, from every core)\n"),
    );
    crate::uart::write(line.as_str());
    CPU_DEVID.store(id as u64, Ordering::Relaxed);
    id as u16
}

/// Another device ID than `id`, which the identity map gives.
const fn other(id: u16) -> u16 {
    if id == 8 { 9 } else { 8 }
}

/// Step 16: a request for device `id`, 4 vectors over every core: each
/// write advances its own eventcount on its core; an event no request
/// mapped advances nothing; refusals; a second device's handlers stay
/// still when the first's events are raised; and a request through the
/// test trap's MSI_ALLOC.
fn step_end_to_end(sc: &mut Scratch, s: SlotRef, id: u16) {
    let ram = sc.ram;
    let cores = online();
    let d = map(sc, ram, request(id, 4, cores));
    let ecs = bind_all(sc, &d);
    for e in 0..4 {
        raise_and_wait(&d, id, e, Some(ecs[e as usize]), 1);
        for (j, &x) in ecs.iter().take(4).enumerate() {
            assert_eq!(count(x), u64::from(j as u32 <= e), "eventcount {j}");
        }
        assert!(!handler::state_of(d.entry(e)).masked);
    }
    if CPU_DEVID.load(Ordering::Relaxed) == id as u64 {
        // Event 5 isn't in the device's table.
        assert_eq!(its::write_event_for_tests(5), Ok(()));
        none_taken();
    }
    // Refusals: the device has MSIs; a segment no host bridge serves; no
    // untyped memory; more than 64.
    assert_eq!(try_map(sc, ram, request(id, 1, cores)).1, Err(Status::Busy));
    let mut far = request(other(id), 1, cores);
    far.rid.segment = 1;
    assert_eq!(try_map(sc, ram, far).1, Err(Status::InvalidArgument));
    let first = run_of(sc, 2);
    let dst = |k: u64| Ok(first.offset(k));
    assert_eq!(
        msi::alloc(control(), request(other(id), 1, cores), None, &dst),
        Err(Status::InvalidArgument)
    );
    // A second device: its handlers don't move when the first's fire.
    let o = map(sc, ram, request(other(id), 2, 1 << here()));
    let oecs = bind_all(sc, &o);
    raise_and_wait(&d, id, 0, Some(ecs[0]), 2);
    assert_eq!((count(oecs[0]), count(oecs[1])), (0, 0));
    raise_and_wait(&o, other(id), 1, Some(oecs[1]), 1);
    assert_eq!(count(ecs[1]), 1);
    let lpis: [Intid; 4] = core::array::from_fn(|e| d.lpi(e as u32));
    d.delete();
    o.delete();
    for i in lpis {
        assert!(!its::lpi_taken(i) && !its::property_enabled(i));
        assert!(handler::is_clear(handler::entry(i).unwrap()));
    }

    // MSI_ALLOC from EL0, through the ITS: x3 names the untyped capability
    // the device's object is made from. Its piece was used and nothing
    // derives from it, so the retype resets it first, and the call stops
    // at a preemption point and is made again from its SVC. The object
    // goes into the first destination slot and the handlers into the two
    // after it; x1 is the doorbell, x2 vector 0's data, x3 the count.
    let u = sc.make(ObjectType::Untyped(19));
    let used = sc.make_from(u, ObjectType::Untyped(19));
    cap::delete(used);
    let first = run_of(sc, 3);
    let (ua, fa) = (sc.addr_of(u), sc.addr_of(first));
    let x2 = 2 | (online() as u64) << 32;
    let spec = trap_regs_call(MSI_ALLOC, [CONTROL, rid(id).word() as u64, x2, ua, fa], 0);
    let got: [u64; 4] = crate::smmu::as_untranslated(|| run_restarted(sc, s, spec));
    let pa = crate::mm::gic_layout().unwrap().its().unwrap().frame.base;
    assert_eq!(got, [Status::Ok as u64, pa + reg::TRANSLATER as u64, 0, 2]);
    assert!(matches!(cap::cap(first), Cap::ItsDevice { .. }));
    let d = Dev {
        obj: first,
        v: Vectors {
            doorbell: got[1],
            data: 0,
            handlers: 2,
        },
    };
    for e in 0..2 {
        let st = handler::state_of(d.entry(e));
        assert_eq!((st.state, st.kind), (State::Live, EntryKind::Lpi));
    }
    assert!(its::is_mapped_for_tests(id as u32));
    d.delete();
    assert!(!its::is_mapped_for_tests(id as u32));
    cap::delete(u);
}

/// Step 17: a device's teardown (ADR 0055, rule 4; kernel specification,
/// "Deleting a device's table"): `DISCARD`s, `MAPD` with V clear and the
/// `SYNC`s done before the object is freed; its handlers dead; a stale
/// pending LPI dropped; a dying handler that loses its device; and a
/// revocation of the device's memory unmapping it.
fn step_teardown(sc: &mut Scratch, s: SlotRef, id: u16) {
    let ram = sc.ram;
    let cores = online();
    let d = map(sc, ram, request(id, 2, cores));
    let ecs = bind_all(sc, &d);
    raise_and_wait(&d, id, 0, Some(ecs[0]), 1);
    assert!(
        its::dte_for_tests(id as u32) & 1 != 0,
        "the DTE isn't valid"
    );
    let lpis = [d.lpi(0), d.lpi(1)];
    let entries = [d.entry(0), d.entry(1)];
    let waits = its::WAITS_DONE.load(Ordering::Relaxed);
    cap::delete(d.obj);
    // The teardown's own wait completed before the object's memory went
    // back, and the ITS had read past every command of it.
    assert_eq!(
        its::TEARDOWN_WAITS.load(Ordering::Relaxed),
        waits + 1,
        "the teardown didn't wait for the ITS"
    );
    let t = its::TEARDOWN.each_ref().map(|a| a.load(Ordering::Relaxed));
    assert_eq!(t[0] & kirq::its::OFFSET_MASK, t[2], "CREADR hadn't passed");
    assert_eq!(t[1], t[2]);
    // ITS_TEST 2 from EL0 reads the same positions into x1 to x3.
    let got: [u64; 4] = run_call_for(
        sc,
        s,
        trap_regs_call(ITS_TEST, [2, 0, 0, 0, 0], 0),
        ms(2_000),
    );
    assert_eq!(got, [Status::Ok as u64, t[0], t[1], t[2]]);
    assert!(
        its::dte_for_tests(id as u32) & 1 == 0,
        "the DTE is still valid"
    );
    assert!(!its::is_mapped_for_tests(id as u32));
    // Its handlers are dead, and keep their LPIs until they go.
    for (k, &entry) in entries.iter().enumerate() {
        let st = handler::state_of(entry);
        assert_eq!((st.state, st.device_gone), (State::Dead, true));
        assert_eq!(handler::ack(entry), Err(Status::ObjectDestroyed));
        assert!(its::lpi_taken(lpis[k]) && !its::property_enabled(lpis[k]));
    }
    if CPU_DEVID.load(Ordering::Relaxed) == id as u64 {
        assert_eq!(its::write_event_for_tests(0), Ok(()));
        none_taken();
    }
    for e in 0..2 {
        cap::delete(d.handler(e));
        assert!(handler::is_clear(entries[e as usize]));
        assert!(!its::lpi_taken(lpis[e as usize]));
    }
    assert_eq!(count(ecs[0]), 1);

    // A stale pending bit (ADR 0055, rule 4): an unbound LPI on core A
    // masks at its first fire, and a second sets its bit in A's pending
    // table. Deleting the handler first, its finish's DISCARD clears the
    // bit (`its::finish`); deleting the device's object first, while the
    // handler lives, the teardown's DISCARD does (`its::finish_device`).
    // Each is checked in A's pending table itself: QEMU's redistributor
    // looks for a pending LPI again only after an INV, INVALL or MOVALL to
    // it, which the next device's commands on core B never send to A.
    // Then, when the LPI is handed to another device on core B, neither
    // core takes it.
    let a = here();
    let b = (0..kirq::MAX_CORES as u8)
        .find(|&c| c != a && crate::smp::is_online(c as usize))
        .unwrap_or(a);
    for object_first in [false, true] {
        let d = map(sc, ram, request(id, 1, 1 << a));
        let lpi = d.lpi(0);
        raise_and_wait(&d, id, 0, None, 0);
        assert!(handler::state_of(d.entry(0)).masked);
        assert!(!its::property_enabled(lpi));
        raise(&d, id, 0);
        none_taken();
        assert!(
            its::pending_bit_for_tests(a, lpi),
            "the masked LPI isn't pending at core {a}"
        );
        if object_first {
            cap::delete(d.obj);
            assert!(
                !its::pending_bit_for_tests(a, lpi),
                "the device's teardown left the LPI pending"
            );
            assert_eq!(handler::state_of(d.entry(0)).state, State::Dead);
            cap::delete(d.handler(0));
        } else {
            cap::delete(d.handler(0));
            assert!(
                !its::pending_bit_for_tests(a, lpi),
                "the handler's deletion left the LPI pending"
            );
            cap::delete(d.obj);
        }
        // First fit hands the freed LPI out again
        // (`kirq::lpi::alloc`).
        let o = map(sc, ram, request(other(id), 1, 1 << b));
        let oecs = bind_all(sc, &o);
        assert_eq!(
            o.lpi(0),
            lpi,
            "first fit didn't hand the freed LPI out again"
        );
        none_taken();
        assert_eq!(count(oecs[0]), 0, "the stale pending LPI fired");
        raise_and_wait(&o, other(id), 0, Some(oecs[0]), 1);
        o.delete();
    }

    // A dying handler loses its device: its slot 1 holds the last
    // capability of an eventcount with waiters, so its deletion stops part
    // way; the device goes; the deletion is finished, and frees the LPI
    // without reading the freed object, which the test fills with 0xff.
    const N: u64 = 100;
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let (es, e) = ec_obj(sc);
    bind(d.entry(0), es);
    let ts = waiters(sc, e, N, 1);
    cap::delete(es);
    let entry = d.entry(0);
    let lpi = d.lpi(0);
    let h = d.handler(0);
    assert!(cap::delete_with(h, &mut Budget::new(Always)).is_err());
    audit();
    assert!(matches!(
        cap::cap(h),
        Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ..
        }
    ));
    assert_eq!(handler::state_of(entry).state, State::Dying);
    let Cap::ItsDevice { ptr, bits } = cap::cap(d.obj) else {
        panic!("no device object");
    };
    cap::delete(d.obj);
    let st = handler::state_of(entry);
    assert_eq!((st.state, st.device_gone), (State::Dying, true));
    let va = DirectMem.va(ptr);
    // SAFETY: the freed device object, RAM of the scratch piece in the
    // direct map, which nothing uses now.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0xff, 1 << bits) };
    let (_, _, cwriter) = its::regs_for_tests();
    cap::delete(h);
    assert_eq!(its::regs_for_tests().2, cwriter, "a command was sent");
    assert_eq!(its::state(), ItsState::Enabled);
    assert!(handler::is_clear(entry) && !its::lpi_taken(lpi));
    ended(ts, N, Status::ObjectDestroyed);
    assert!(is_clear(e));
    // SAFETY: as above; the piece's memory back to zero, as a retype
    // expects what it hasn't reset.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, 1 << bits) };

    // A new request for the device, on other cores, works; revoking the
    // memory its object came from unmaps it, as a job's end would.
    let u = sc.make(ObjectType::Untyped(16));
    let d = map(sc, u, request(id, 2, online()));
    let ecs = bind_all(sc, &d);
    raise_and_wait(&d, id, 1, Some(ecs[1]), 1);
    cap::revoke(u);
    assert!(cap::cap(d.obj).is_null());
    assert!(!its::is_mapped_for_tests(id as u32));
    for e in 0..2 {
        assert_eq!(handler::state_of(d.entry(e)).state, State::Dead);
        cap::delete(d.handler(e));
    }
    cap::delete(u);
}

/// Step 18 (K40): revoking the ITS's piece, with an endpoint and a CNode
/// made from it too, deletes those two, keeps the tables, and reports how
/// many it kept, in REVOKE's x1 from EL0; MSIs still work; and a retype
/// from the piece goes on above the tables, with no reset.
fn step_tables_kept(sc: &mut Scratch, s: SlotRef, piece: SlotRef, id: u16) {
    let ram = sc.ram;
    let (l, _) = its::layout_for_tests().unwrap();
    let ep = sc.make_from(piece, ObjectType::Endpoint);
    let cn = sc.make_from(piece, ObjectType::CNode(2));
    let mark = watermark(piece);
    // QEMU: the device table, the command queue and a collection table.
    assert_eq!(l.tables().len(), 3);
    let got = run_call(sc, s, trap_call(REVOKE, [boot_addr(piece), 0, 0, 0], 0));
    assert_eq!(got, [Status::Ok as u64, 3]);
    assert!(cap::cap(ep).is_null() && cap::cap(cn).is_null());
    assert_eq!(
        mdb::kept_children(&DirectSlots, piece),
        l.tables().len(),
        "the revocation didn't keep every table"
    );
    for &(role, _) in l.tables() {
        assert!(matches!(
            cap::cap(its::slot_for_tests(role)),
            Cap::ItsTable { .. }
        ));
    }
    assert_eq!(watermark(piece), mark, "the revocation moved the watermark");
    let again = sc.make_from(piece, ObjectType::Endpoint);
    assert!(
        base(again) >= base(piece) + l.total(),
        "the piece was reset"
    );
    cap::delete(again);
    let d = map(sc, ram, request(id, 1, online()));
    let ecs = bind_all(sc, &d);
    raise_and_wait(&d, id, 0, Some(ecs[0]), 1);
    d.delete();
}

/// Step 19: an unbound LPI masks at its first fire (its property byte
/// clear) and logs once; bound and acknowledged, the write that came while
/// it was masked is taken, and the next advances.
fn step_unbound_masks_until_ack(sc: &mut Scratch, id: u16) {
    let ram = sc.ram;
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let lpi = d.lpi(0);
    let logs = super::handler_tests::unbound_logs(lpi);
    raise_and_wait(&d, id, 0, None, 0);
    assert!(handler::state_of(d.entry(0)).masked);
    assert!(!its::property_enabled(lpi));
    assert_eq!(super::handler_tests::unbound_logs(lpi), logs + 1);
    let (es, e) = ec_obj(sc);
    bind(d.entry(0), es);
    raise(&d, id, 0);
    none_taken();
    assert_eq!(count(e), 0);
    let before = handled(here());
    assert_eq!(handler::ack(d.entry(0)), Ok(()));
    assert!(its::property_enabled(lpi));
    assert!(
        wait_for(here(), before, Some(e), 1, ms(5_000)),
        "the pending LPI wasn't taken"
    );
    raise_and_wait(&d, id, 0, Some(e), 2);
    assert_eq!(super::handler_tests::unbound_logs(lpi), logs + 1);
    d.delete();
}

/// The LPI bitmap, a bit for each LPI the kernel took: which are taken.
fn lpis_taken() -> [u64; kirq::lpi::BITMAP_WORDS] {
    core::array::from_fn(|w| {
        (0..64).fold(0, |m, b| {
            let i = Intid(kirq::intid::LPI_BASE + (w * 64 + b) as u32);
            m | u64::from(its::lpi_taken(i)) << b
        })
    })
}

/// A request for `other(id)`'s one MSI whose `wait`-th wait fails (K39):
/// it fails "unavailable", the ITS failed, disabled and quiescent; and the
/// request is undone, its LPI free with its entry clear and its property
/// byte disabled, and its device unmapped. Its object, left in the first
/// slot, is deleted with no command. Wait 1 is the batch of `MAPD`,
/// `MAPTI` and `CLEAR`; wait 2 the `INV`s, after the entries went live.
fn failed_request(sc: &mut Scratch, id: u16, wait: u32) {
    let ram = sc.ram;
    let before = lpis_taken();
    let mut free = before;
    let first = kirq::lpi::alloc(&mut free, kirq::lpi::LPI_COUNT as usize, 1).unwrap();
    let lpi = Intid(kirq::intid::LPI_BASE + first as u32);
    its::FAIL_AT.set(wait);
    let (left, r) = try_map(sc, ram, request(other(id), 1, 1 << here()));
    assert_eq!(r, Err(Status::Unavailable), "wait {wait}");
    assert!(!its::FAIL_AT.armed(), "wait {wait} wasn't reached");
    assert_eq!(its::state(), ItsState::Failed);
    let (ctlr, _, cwriter) = its::regs_for_tests();
    assert!(ctlr & kirq::its::CTLR_ENABLED == 0 && ctlr & kirq::its::CTLR_QUIESCENT != 0);
    assert!(lpis_taken() == before, "wait {wait}: an LPI stayed taken");
    assert!(
        handler::is_clear(handler::entry(lpi).unwrap()),
        "wait {wait}"
    );
    assert!(!its::property_enabled(lpi), "wait {wait}");
    assert!(!its::is_mapped_for_tests(other(id) as u32), "wait {wait}");
    assert!(matches!(cap::cap(left), Cap::ItsDevice { .. }));
    for k in 1..2 {
        assert!(
            cap::cap(left.offset(k)).is_null(),
            "wait {wait}: a handler was left"
        );
    }
    cap::delete(left);
    assert_eq!(its::regs_for_tests().2, cwriter, "a command was sent");
}

/// Step 20 (K39): with a live device and handlers, a wait that fails
/// fails the request "unavailable", undoes it, and leaves the ITS disabled
/// and quiescent; every later ITS operation fails at once; the LPI handler
/// stays live and delivers nothing; deleting the handlers and the device
/// sends no command. The test build's restore then brings it back, and a
/// request whose second wait fails, after its entries went live, is undone
/// too.
fn step_failure_and_restore(sc: &mut Scratch, s: SlotRef, id: u16) {
    let ram = sc.ram;
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let ecs = bind_all(sc, &d);
    // ITS_TEST 0 from EL0: the next wait fails.
    let test = |op: u64| trap_call(ITS_TEST, [op, 0, 0, 0], 0);
    assert_eq!(run_call(sc, s, test(0))[0], Status::Ok as u64);
    assert!(its::FAIL_AT.armed());
    its::FAIL_AT.set(0);
    failed_request(sc, id, 1);
    let (_, _, cwriter) = its::regs_for_tests();
    assert_eq!(
        try_map(sc, ram, request(other(id), 1, 1 << here())).1,
        Err(Status::Unavailable)
    );
    let small = sc.make(ObjectType::Untyped(12));
    let failed = its::setup(control(), small, &mut cap::budget()).map(|r| r.map_err(|e| e.status));
    assert!(matches!(failed, Ok(Err(Status::Unavailable))));
    // The LPI handler stays live, but no command can reach it.
    assert_eq!(handler::state_of(d.entry(0)).state, State::Live);
    assert_eq!(handler::ack(d.entry(0)), Err(Status::Unavailable));
    assert_eq!(handler::state_of(d.entry(0)).state, State::Live);
    if CPU_DEVID.load(Ordering::Relaxed) == id as u64 {
        assert_eq!(its::write(d.entry(0)), Ok(()));
        none_taken();
    }
    assert_eq!(count(ecs[0]), 0);
    d.delete();
    assert_eq!(its::regs_for_tests().2, cwriter, "a command was sent");
    assert!(!its::is_mapped_for_tests(id as u32));
    cap::delete(small);
    // Back: ITS_TEST 1 from EL0. An operation ITS_TEST doesn't have is
    // refused.
    assert_eq!(run_call(sc, s, test(4))[0], Status::InvalidArgument as u64);
    assert_eq!(run_call(sc, s, test(1))[0], Status::Ok as u64);
    assert_eq!(its::state(), ItsState::Enabled);
    // The second wait's failure, then back again for the tests after this
    // one.
    failed_request(sc, id, 2);
    assert_eq!(its::restore_for_tests(), Ok(()));
    let d = map(sc, ram, request(id, 1, online()));
    let ecs = bind_all(sc, &d);
    raise_and_wait(&d, id, 0, Some(ecs[0]), 1);
    d.delete();
}

/// Step 22: the largest request, 64 MSIs over every core that has started
/// (K38): `MAPD` with Size 5, the largest device object, the first batch
/// of 137 commands on 8 cores, the 72-command `INV` batch and a 64-event
/// teardown. Its first and last events reach their eventcounts. Deleting
/// the object while every handler lives discards every event and unmaps
/// the device, its wait done, before the memory goes back; the handlers
/// then give their LPIs back. Last, a teardown whose wait fails (K39)
/// fails the ITS, with its handler dead and its device unmapped all the
/// same, and the test build's restore brings the ITS back.
fn step_largest(sc: &mut Scratch, id: u16) {
    const N: u32 = kirq::its::MAX_MSIS;
    let ram = sc.ram;
    let d = map(sc, ram, request(id, N, online()));
    let mut ecs = [Ec(0); 2];
    for (k, e) in [0, N - 1].into_iter().enumerate() {
        let (s, ec) = ec_obj(sc);
        bind(d.entry(e), s);
        ecs[k] = ec;
    }
    raise_and_wait(&d, id, 0, Some(ecs[0]), 1);
    raise_and_wait(&d, id, N - 1, Some(ecs[1]), 1);
    assert_eq!((count(ecs[0]), count(ecs[1])), (1, 1));
    let lpis: [Intid; N as usize] = core::array::from_fn(|e| d.lpi(e as u32));
    let entries: [u64; N as usize] = core::array::from_fn(|e| d.entry(e as u32));
    let waits = its::WAITS_DONE.load(Ordering::Relaxed);
    cap::delete(d.obj);
    assert_eq!(
        its::TEARDOWN_WAITS.load(Ordering::Relaxed),
        waits + 1,
        "the teardown didn't wait for the ITS"
    );
    let t = its::TEARDOWN.each_ref().map(|a| a.load(Ordering::Relaxed));
    assert_eq!(t[0] & kirq::its::OFFSET_MASK, t[2], "CREADR hadn't passed");
    assert_eq!(t[1], t[2]);
    assert!(
        its::dte_for_tests(id as u32) & 1 == 0,
        "the DTE is still valid"
    );
    assert!(!its::is_mapped_for_tests(id as u32));
    for (e, &entry) in entries.iter().enumerate() {
        let st = handler::state_of(entry);
        assert_eq!((st.state, st.device_gone), (State::Dead, true), "event {e}");
        assert!(!its::property_enabled(lpis[e]));
    }
    for e in 0..N {
        cap::delete(d.handler(e));
        assert!(handler::is_clear(entries[e as usize]), "event {e}");
        assert!(!its::lpi_taken(lpis[e as usize]), "event {e}");
    }
    // A device's teardown takes a wait, and its failure fails the ITS: the
    // handler is dead and the device unmapped all the same.
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let (entry, lpi) = (d.entry(0), d.lpi(0));
    its::FAIL_AT.set(1);
    cap::delete(d.obj);
    assert!(!its::FAIL_AT.armed(), "the teardown took no wait");
    assert_eq!(its::state(), ItsState::Failed);
    let st = handler::state_of(entry);
    assert_eq!((st.state, st.device_gone), (State::Dead, true));
    assert!(!its::is_mapped_for_tests(id as u32));
    cap::delete(d.handler(0));
    assert!(handler::is_clear(entry) && !its::lpi_taken(lpi));
    assert_eq!(its::restore_for_tests(), Ok(()));
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let ecs = bind_all(sc, &d);
    raise_and_wait(&d, id, 0, Some(ecs[0]), 1);
    d.delete();
}

/// Fails the ITS on purpose, with no device mapped, and restores it with
/// [`its::FORCE_NONSHAREABLE`] as `nonshareable` says.
fn fail_and_restore(sc: &mut Scratch, id: u16, nonshareable: bool) {
    failed_request(sc, id, 1);
    its::FORCE_NONSHAREABLE.store(nonshareable, Ordering::Relaxed);
    let r = its::restore_for_tests();
    its::FORCE_NONSHAREABLE.store(false, Ordering::Relaxed);
    assert_eq!(r, Ok(()));
    assert_eq!(its::state(), ItsState::Enabled);
}

/// Step 23: an LPI's rebind stopped at a preemption point, with its old
/// eventcount's queue zombie in slot 1 finished from outside, by a
/// revocation of that eventcount's memory, so slot 1 is empty in the
/// window: an MSI then is recorded, neither masked nor logged, and the
/// finished rebind advances the new eventcount once for it (kernel
/// specification, "Interrupt handlers", Binding).
fn step_rebind_window(sc: &mut Scratch, id: u16) {
    let ram = sc.ram;
    let d = map(sc, ram, request(id, 1, 1 << here()));
    let entry = d.entry(0);
    let lpi = d.lpi(0);
    let (b, eb) = ec_obj(sc);
    let src = super::handler_tests::stopped_rebind_emptied(sc, entry, b, 8);
    let logs = super::handler_tests::unbound_logs(lpi);
    raise_and_wait(&d, id, 0, None, 0);
    let st = handler::state_of(entry);
    assert!(
        st.replacing && st.replace_fired && !st.masked,
        "the MSI in the window: {st:?}"
    );
    assert!(its::property_enabled(lpi), "the window masked the LPI");
    assert_eq!(super::handler_tests::unbound_logs(lpi), logs);
    assert_eq!(
        handler::set_eventcount(entry, src, &mut Budget::new(Always)),
        Ok(Ok(()))
    );
    assert_eq!(count(eb), 1, "the window's MSI wasn't delivered once");
    let st = handler::state_of(entry);
    assert!(!st.replacing && !st.replace_fired && !st.masked);
    raise_and_wait(&d, id, 0, Some(eb), 2);
    assert!(its::property_enabled(lpi));
    assert_eq!(super::handler_tests::unbound_logs(lpi), logs);
    d.delete();
}

/// Step 21: an ITS and redistributors that don't snoop the caches. The ITS
/// is set up again with every base register reading back non-shareable:
/// the command queue and the tables are rewritten non-cacheable, and each
/// command is cleaned to the point of coherency; and every property byte's
/// change is cleaned, as when a redistributor's `GICR_PROPBASER` read back
/// non-shareable (`kirq::lpi::program` decides both, and its host tests
/// cover each readback). Steps 16 and 17 then run again on that path.
/// QEMU reads back whatever was written, so without the switch no run
/// takes it.
fn step_noncoherent(sc: &mut Scratch, s: SlotRef, id: u16) {
    use kirq::lpi::{CACHE_NC, shareability};
    assert!(
        its::coherence_for_tests().0,
        "the queue started non-coherent"
    );
    fail_and_restore(sc, id, true);
    let (coherent, cbaser, baser) = its::coherence_for_tests();
    assert!(!coherent, "commands aren't cleaned");
    assert_eq!((shareability(cbaser), cbaser >> 59 & 7), (0, CACHE_NC));
    assert_eq!((shareability(baser), baser >> 59 & 7), (0, CACHE_NC));
    let was = its::RD_NONCOHERENT.swap(true, Ordering::Relaxed);
    step_end_to_end(sc, s, id);
    step_teardown(sc, s, id);
    assert!(its::RD_NONCOHERENT.load(Ordering::Relaxed));
    its::RD_NONCOHERENT.store(was, Ordering::Relaxed);
    fail_and_restore(sc, id, false);
    let (coherent, cbaser, _) = its::coherence_for_tests();
    assert!(coherent && shareability(cbaser) == 1);
}
