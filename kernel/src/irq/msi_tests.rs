// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of MSIs through GICv2m (C13b; ADR 0055, rules 1, 2 and 4;
//! K35, K36; kernel specification, "MSI and the GICv3 ITS"): QEMU `virt`'s
//! GICv2 configurations, `a72-v2` and `max-v2`, which give a GICv2m frame.
//! A configuration with no frame skips them.
//!
//! MSIs are raised as a device raises them: a 32-bit write of the vector's
//! data to its doorbell ([`super::msi::write`], or the trap's MSI_WRITE).
//! Every cross-core effect is waited for with a bound, by running the
//! scheduler, which releases the kernel lock while threads run or the cores
//! idle, so each target core takes its interrupt ([`run_until`]).

use super::handler;
use super::handler_tests::{
    args, bind, control, done, here, irq, is_reset, run_call, test_spi, trap_call, unbound_logs,
};
use super::msi::{self, Vectors};
use super::stats_of;
use super::v2m::Frame;
use crate::cap::testkit::Scratch;
use crate::cap::{self, DirectSlots, boot as cboot};
use crate::ipc::eventcount::count;
use crate::ipc::testkit::{ec_obj, scratch, slots_of};
use crate::sched::testkit::{ms, space};
use crate::testing::driver::run_until;
use crate::testing::dtb::Dtb;
use crate::testing::trap::{MSI_ALLOC, MSI_WRITE};
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::mdb;
use kipc::Ec;
use kipc::msg::Status;
use kirq::abi::{self, MsiAllocArgs};
use kirq::handler::{EntryKind, State};
use kirq::intid::Intid;
use kirq::msi::Rid;
use kmem::untyped::ObjectType;

/// The device the tests ask for: 0000:00:00.0, which QEMU's host bridge
/// maps to its MSI controller.
const DEVICE: Rid = Rid {
    segment: 0,
    bus: 0,
    device: 0,
    function: 0,
};

/// The first GICv2m frame, or `None`, after the skip line, if there is
/// none. A skip is decided by the device tree, not by the kernel's own
/// choice: a tree that has a frame marked `msi-controller` that the kernel
/// doesn't use fails the test.
fn frame() -> Option<Frame> {
    let f = irq().v2m_frames().next();
    if f.is_none() {
        assert_eq!(
            super::handler_tests::dt_msi_controllers("arm,gic-v2m-frame"),
            0,
            "the device tree has a GICv2m frame the kernel doesn't use"
        );
        crate::uart::write("  (no GICv2m frame: skipped)\n");
    }
    f
}

/// Every core that has started, as a request's core set.
fn online() -> u8 {
    (0..kirq::MAX_CORES)
        .filter(|&k| crate::smp::is_online(k))
        .fold(0, |m, k| m | 1 << k)
}

fn request(count: u32, cores: u8) -> MsiAllocArgs {
    MsiAllocArgs {
        rid: DEVICE,
        count,
        cores,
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

/// Asks for MSIs into the `room` slots from `first`.
fn alloc(a: MsiAllocArgs, first: SlotRef, room: u64) -> Result<Vectors, Status> {
    let dst = |k: u64| {
        if k < room {
            Ok(first.offset(k))
        } else {
            Err(Status::InvalidArgument)
        }
    };
    msi::alloc(control(), a, None, &dst)
}

/// The entry of the handler in `s`.
fn entry(s: SlotRef) -> u64 {
    handler::entry_of(&cap::cap(s)).unwrap()
}

/// What the scheduler waits for: an eventcount's count (0 for none) and a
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

/// Raises the MSI of the handler at `entry`, and waits until its target
/// core has taken it and, if `ec` is given, its count is `want`.
fn raise_and_wait(entry: u64, ec: Option<Ec>, want: u64) {
    let core = handler::state_of(entry).core as usize;
    WAIT_EC.store(ec.map_or(0, |e| e.0), Ordering::Relaxed);
    WAIT_COUNT.store(want, Ordering::Relaxed);
    WAIT_CORE.store(core as u64, Ordering::Relaxed);
    WAIT_HANDLED.store(stats_of(core).handled + 1, Ordering::Relaxed);
    assert_eq!(msi::write(entry), Ok(()));
    assert!(
        run_until(reached, ms(5_000)),
        "core {core} didn't take the MSI"
    );
}

/// Checks a block of `n` handlers from `first`: live MSI SPIs of the
/// frame, edge-triggered, enabled, routed round the core set `cores` (K36),
/// and refused to `get` into the free slot `free`.
fn check_block(f: Frame, v: Vectors, first: SlotRef, n: u32, cores: u8, free: SlotRef) {
    assert_eq!(v.handlers, n);
    assert_eq!(v.doorbell, f.base + kirq::regs::v2m::MSI_SETSPI_NS as u64);
    assert_eq!(v.data % n, 0, "the block isn't aligned to its size");
    assert!(f.holds(Intid(v.data)) && f.holds(Intid(v.data + n - 1)));
    for k in 0..n {
        let i = Intid(v.data + k);
        let s = first.offset(k as u64);
        let e = handler::state_of(entry(s));
        let core = kirq::msi::nth_core(cores, k).unwrap();
        assert_eq!(
            (e.state, e.kind, e.edge, e.core),
            (State::Live, EntryKind::V2mSpi, true, core)
        );
        assert_eq!(handler::entry(i), Some(entry(s)));
        assert!(irq().is_edge(i) && irq().is_enabled(i));
        assert!(irq().targets(i, core as usize), "SPI {} isn't routed", i.0);
        assert_eq!(
            handler::get(control(), args(i, true, core), free),
            Err(Status::InvalidArgument),
            "get took SPI {} of a GICv2m frame",
            i.0
        );
    }
    assert!(cap::cap(free).is_null());
    // Children of interrupt control, as `get`'s handlers are.
    assert!(mdb::has_children(&DirectSlots, control()));
}

crate::kernel_smp_test!(v2m_alloc_and_write, {
    // ADR 0055, rule 4; K35; K36: a request for 3 MSIs for 0000:00:00.0
    // over every core gets an aligned block of 4 SPIs of the GICv2m frame,
    // a handler for each, and the frame's MSI_SETSPI_NS as its doorbell.
    // Each vector's write advances its eventcount on its core, and is
    // never masked. The spare fourth vector is unbound: its write masks it
    // and logs, and advances nothing. A second request gets another
    // block; deleting the handlers frees theirs.
    let Some(f) = frame() else {
        return;
    };
    let mut sc = scratch(18);
    let cores = online();
    assert_eq!(
        kirq::msi::translate_among(irq().bridges.list(), irq().bridges.total(), DEVICE)
            .map(|(p, _)| p),
        Ok(f.phandle.expect("the GICv2m frame has no phandle")),
        "the host bridge doesn't map 0000:00:00.0 to the GICv2m frame"
    );
    // Refusals, before anything changes.
    let first = run_of(&mut sc, 4);
    let ut = sc.take();
    let dst = |k: u64| Ok(first.offset(k));
    assert_eq!(
        msi::alloc(control(), request(3, cores), Some(ut), &dst),
        Err(Status::InvalidArgument),
        "GICv2m took an untyped capability"
    );
    let other = MsiAllocArgs {
        rid: Rid {
            segment: 1,
            ..DEVICE
        },
        ..request(3, cores)
    };
    assert_eq!(alloc(other, first, 4), Err(Status::InvalidArgument));
    let n = irq().cores().len();
    if n < kirq::MAX_CORES {
        assert_eq!(
            alloc(request(1, 1 << n), first, 4),
            Err(Status::InvalidArgument)
        );
    }
    let (es, _) = ec_obj(&mut sc);
    assert_eq!(
        msi::alloc(es, request(3, cores), None, &dst),
        Err(Status::WrongKind)
    );
    assert_eq!(
        alloc(request(3, cores), first, 3),
        Err(Status::InvalidArgument)
    );
    // No aligned block of 64 inside QEMU's 64 SPIs from INTID 80.
    let base64 = f.first.next_multiple_of(64);
    if base64 + 64 > f.first + f.count {
        assert_eq!(
            alloc(request(64, cores), first, 4),
            Err(Status::Unavailable)
        );
    }
    assert_eq!(abi::decode_msi_alloc(0, 0), Err(abi::Invalid));
    assert_eq!(
        abi::decode_msi_alloc(1 << 32, 1 | 1 << 32),
        Err(abi::Invalid)
    );
    for k in 0..4 {
        assert!(cap::cap(first.offset(k)).is_null());
    }
    assert!(!mdb::has_children(&DirectSlots, control()));
    // A failure part way through a block is undone. A route that doesn't
    // take at vector 2 (`super::TARGET_FAILS`) puts SPIs 0 to 2 back; a
    // handler that can't be issued at vector 2 (`super::v2m::ISSUE_FAILS`)
    // deletes handlers 0 and 1, whose finishes put their SPIs back, and
    // puts 2 and 3 back. Either way each SPI is a free entry's again,
    // level-triggered and routed to the boot core, every destination is
    // empty, and the next request gets the same block.
    let uart = irq().reserved().uart;
    let is_free =
        |i: u32| uart != Some(Intid(i)) && handler::is_clear(handler::entry(Intid(i)).unwrap());
    let (block, _) =
        kirq::msi::v2m_block(f.first, f.count, 4, kirq::msi::Block::PowerOfTwo, is_free)
            .expect("no free block");
    for hook in [&super::TARGET_FAILS, &super::v2m::ISSUE_FAILS] {
        hook.set(3);
        assert_eq!(
            alloc(request(3, cores), first, 4),
            Err(Status::InvalidArgument)
        );
        assert!(!hook.armed(), "the failure wasn't reached");
        for k in 0..4 {
            assert!(cap::cap(first.offset(k)).is_null());
            is_reset(Intid(block + k as u32));
        }
        assert!(!mdb::has_children(&DirectSlots, control()));
    }

    // Three asked, four made.
    let v = alloc(request(3, cores), first, 4).expect("the request failed");
    assert_eq!(v.data, block, "an undone request kept its block");
    check_block(f, v, first, 4, cores, ut);
    let mut ecs = [Ec(0); 3];
    for (k, e) in ecs.iter_mut().enumerate() {
        let (s, ec) = ec_obj(&mut sc);
        bind(entry(first.offset(k as u64)), s);
        *e = ec;
    }
    for (k, &ec) in ecs.iter().enumerate() {
        let h = entry(first.offset(k as u64));
        raise_and_wait(h, Some(ec), 1);
        let i = Intid(v.data + k as u32);
        assert!(irq().is_enabled(i), "MSI SPI {} was masked", i.0);
        assert!(!handler::state_of(h).masked);
        for (j, &other) in ecs.iter().enumerate() {
            assert_eq!(count(other), u64::from(j <= k), "eventcount {j}");
        }
    }
    // Twice more on vector 0: each write is one more.
    let h0 = entry(first);
    raise_and_wait(h0, Some(ecs[0]), 2);
    raise_and_wait(h0, Some(ecs[0]), 3);
    // The spare vector: unbound, so masked and logged.
    let spare = Intid(v.data + 3);
    let logs = unbound_logs(spare);
    raise_and_wait(entry(first.offset(3)), None, 0);
    assert!(!irq().is_enabled(spare), "the spare vector wasn't masked");
    assert!(handler::state_of(entry(first.offset(3))).masked);
    assert_eq!(unbound_logs(spare), logs + 1);
    assert_eq!(ecs.map(count), [3, 1, 1]);

    // A second request: another aligned block.
    let second = run_of(&mut sc, 4);
    let w = alloc(request(4, cores), second, 4).expect("the second request failed");
    check_block(f, w, second, 4, cores, ut);
    assert!(
        w.data + 4 <= v.data || v.data + 4 <= w.data,
        "the blocks overlap"
    );
    // A full destination.
    assert_eq!(alloc(request(1, cores), first, 4), Err(Status::Busy));

    // Deleting the first block's handlers frees its SPIs, back to the boot
    // defaults, and the next request of 4 gets that block again.
    for k in 0..4 {
        cap::delete(first.offset(k));
        is_reset(Intid(v.data + k as u32));
    }
    let again = alloc(request(4, cores), first, 4).expect("the third request failed");
    assert_eq!(again.data, v.data, "the freed block wasn't reused");
    for k in 0..4 {
        cap::delete(first.offset(k));
        cap::delete(second.offset(k));
        is_reset(Intid(v.data + k as u32));
        is_reset(Intid(w.data + k as u32));
    }
    done(sc);
});

crate::kernel_smp_test!(v2m_trap_calls, {
    // The test trap's MSI calls from EL0 (69 and 70): MSI_ALLOC with its
    // results in x1 to x3 and its destinations consecutive slots of one
    // CNode, and MSI_WRITE, which refuses a handler that isn't an MSI's.
    let Some(f) = frame() else {
        return;
    };
    let mut sc = scratch(18);
    let s = space(&mut sc);
    let ctl = cboot::address(cboot::IRQ_CONTROL, 0);
    let me = here_mask();
    let first = run_of(&mut sc, 2);
    let fa = sc.addr_of(first);
    let x2 = 2 | (me as u64) << 32;
    let call = |dst: u64, x1: u64, x2: u64| {
        let mut spec = trap_call(MSI_ALLOC, [ctl, x1, x2, 0], 0);
        spec.more[1] = dst;
        spec
    };
    // Reserved bits refused.
    let bad = call(fa, 1 << 32, x2);
    assert_eq!(
        crate::smmu::as_untranslated(|| run_call(&mut sc, s, bad)),
        [Status::InvalidArgument as u64, 0]
    );
    // Destinations that run past the CNode's last slot.
    let last = sc.addr(cboot::SLOTS - 1);
    assert!(cap::cap(sc.slot(cboot::SLOTS - 1)).is_null());
    assert_eq!(
        crate::smmu::as_untranslated(|| run_call(&mut sc, s, call(last, DEVICE.word() as u64, x2))),
        [Status::InvalidArgument as u64, 0]
    );
    assert!(cap::cap(sc.slot(cboot::SLOTS - 1)).is_null());
    // Two CNodes retyped together lie back to back in memory, so the
    // address after A's last slot names B's first, which is also the next
    // slot in memory: a request from A's last slot is refused all the same,
    // since its run would pass A's last slot (`super::syscall::msi_alloc`).
    let r = (cboot::FIRST_FREE..cboot::SLOTS - 1)
        .find(|&r| {
            cap::cap(cboot::root_slot(r)).is_null() && cap::cap(cboot::root_slot(r + 1)).is_null()
        })
        .expect("no two free root slots");
    let root = cboot::root_slot(cboot::ROOT_SELF);
    cap::retype(sc.ram, ObjectType::CNode(cboot::RADIX), root, r, 2)
        .unwrap_or_else(|e| panic!("can't make two CNodes: {e:?}"));
    let (a, b) = (
        slots_of(cboot::root_slot(r)),
        slots_of(cboot::root_slot(r + 1)),
    );
    assert_eq!(b, a.offset(cboot::SLOTS), "the CNodes aren't adjacent");
    let end_of_a = cboot::address(r, cboot::SLOTS - 1);
    assert_eq!(
        crate::smmu::as_untranslated(|| run_call(
            &mut sc,
            s,
            call(end_of_a, DEVICE.word() as u64, x2)
        )),
        [Status::InvalidArgument as u64, 0]
    );
    assert!(cap::cap(a.offset(cboot::SLOTS - 1)).is_null() && cap::cap(b).is_null());
    cap::delete(cboot::root_slot(r));
    cap::delete(cboot::root_slot(r + 1));
    // Two vectors on this core.
    let got =
        crate::smmu::as_untranslated(|| run_call(&mut sc, s, call(fa, DEVICE.word() as u64, x2)));
    assert_eq!(got, [0, f.doorbell()]);
    let (h0, h1) = (entry(first), entry(first.offset(1)));
    assert_eq!(handler::state_of(h1).kind, EntryKind::V2mSpi);
    let (es, e) = ec_obj(&mut sc);
    bind(h0, es);
    // MSI_WRITE from EL0: the count goes up once the core takes it.
    let before = stats_of(handler::state_of(h0).core as usize).handled;
    assert_eq!(
        run_call(&mut sc, s, trap_call(MSI_WRITE, [fa, 0, 0, 0], 0))[0],
        0
    );
    WAIT_EC.store(e.0, Ordering::Relaxed);
    WAIT_COUNT.store(1, Ordering::Relaxed);
    WAIT_CORE.store(handler::state_of(h0).core as u64, Ordering::Relaxed);
    WAIT_HANDLED.store(before + 1, Ordering::Relaxed);
    assert!(run_until(reached, ms(5_000)), "the MSI wasn't taken");
    assert_eq!(count(e), 1);
    // MSI_WRITE refuses an SPI's handler, and anything but a handler.
    let i = test_spi(0);
    let plain = sc.take();
    let (pa, ea) = (sc.addr_of(plain), sc.addr_of(es));
    assert_eq!(
        handler::get(control(), args(i, true, here()), plain),
        Ok(())
    );
    assert_eq!(
        run_call(&mut sc, s, trap_call(MSI_WRITE, [pa, 0, 0, 0], 0))[0],
        Status::InvalidArgument as u64
    );
    assert_eq!(
        run_call(&mut sc, s, trap_call(MSI_WRITE, [ea, 0, 0, 0], 0))[0],
        Status::WrongKind as u64
    );
    cap::delete(plain);
    is_reset(i);
    let data = handler::table().intid_of(h0);
    cap::delete(first);
    cap::delete(first.offset(1));
    is_reset(data);
    is_reset(Intid(data.0 + 1));
    done(sc);
});

/// This core, as a request's core set.
fn here_mask() -> u8 {
    1 << here()
}

crate::kernel_test!(host_bridges_skip_nested_pci_nodes, {
    // K35: a host bridge is a "pci" node whose parent isn't one. The Pi 4's
    // upstream tree nests a root port, `pci@0,0`, with device_type "pci",
    // under its host bridge, and neither has linux,pci-domain: the root port
    // is no second bridge, so the one host bridge serves segment 0, and its
    // msi-parent, the BCM2711's own controller, isn't driven: "unavailable".
    // A disabled bridge isn't read.
    let mut d = Dtb::new();
    d.begin("");
    d.begin("scb");
    d.begin("pcie@7d500000");
    d.prop("device_type", b"pci\0");
    d.cells("bus-range", &[0, 1]);
    d.cells("msi-parent", &[0x42]);
    d.begin("pci@0,0");
    d.prop("device_type", b"pci\0");
    d.cells("reg", &[0, 0, 0, 0, 0]);
    d.begin("usb@0,0");
    d.end();
    d.end();
    d.end();
    d.end();
    d.begin("pcie@0");
    d.prop("device_type", b"pci\0");
    d.prop("status", b"disabled\0");
    d.end();
    d.end();
    let fdt = fdt::Fdt::new(d.finish()).expect("the test's device tree doesn't parse");
    let b = msi::Bridges::from_device_tree(&fdt);
    assert_eq!((b.list().len(), b.refused, b.total()), (1, 0, 1));
    assert_eq!(b.list()[0].parent, Some(0x42));
    let no = |_| false;
    let rid = Rid { bus: 1, ..DEVICE };
    assert_eq!(
        kirq::msi::route(b.list(), b.total(), rid, no, no),
        Err(kirq::msi::RouteError::NotDriven)
    );
    // Two undomained host bridges, one refused for its bus-range: the one
    // kept doesn't take segment 0, which may have been the other's.
    let mut d = Dtb::new();
    d.begin("");
    for (name, top) in [("pcie@10000000", 0xff), ("pcie@20000000", 0x100)] {
        d.begin(name);
        d.prop("device_type", b"pci\0");
        d.cells("bus-range", &[0, top]);
        d.cells("msi-parent", &[0x42]);
        d.end();
    }
    d.end();
    let fdt = fdt::Fdt::new(d.finish()).expect("the test's device tree doesn't parse");
    let b = msi::Bridges::from_device_tree(&fdt);
    assert_eq!((b.list().len(), b.refused, b.total()), (1, 1, 2));
    let driven = |p| p == 0x42;
    assert_eq!(
        kirq::msi::route(b.list(), b.total(), DEVICE, driven, no),
        Err(kirq::msi::RouteError::Unserved)
    );
});
