// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of `aspis.kernel.device`'s calls (C20a; ADR 0075, rules 2
//! and 3), each made from EL0 through the kernel interface library
//! (`crate::syscall::testkit`): what each argument and result register
//! means, the words refused for their width, and the refusals the interface
//! declares. The calls' work is tested in `super::device_tests`.
//!
//! `super::tests`'s sequence calls [`setup_refused`] while the SMMU is off
//! and [`devices`], [`long_calls`] and [`msis`] once it translates; the
//! control's own calls need no SMMU.

use super::device_tests::{BITS, RID};
use super::*;
use crate::cap::testkit::Scratch;
use crate::ipc::testkit::{ec_obj, scratch};
use crate::sched::object::flag;
use crate::sched::percore::this_core;
use crate::sched::testkit::Spec;
use crate::syscall::testkit::{Proc, abi, own, wait, words};
use crate::testing::trap::FORCE_PREEMPT;
use crate::testing::user::Program;
use crate::vm::testkit as vm;
use abi::device_v1 as dv;
use core::sync::atomic::Ordering;
use kabi::iface::{self, DEVICE};
use kcap::rights::Rights;
use kmem::PAGE_SIZE;
use kmem::untyped::ObjectType;
use kvm::dma::IO_BASE;

const OK: u64 = 0;
const INVALID_CAPABILITY: u64 = own(Status::InvalidCapability as u16);
const WRONG_KIND: u64 = own(Status::WrongKind as u16);
const MISSING_RIGHT: u64 = own(Status::MissingRight as u16);
const INVALID_ARGUMENT: u64 = own(Status::InvalidArgument as u16);
const BUSY: u64 = own(Status::Busy as u16);

/// Device control as the root server holds it: a copy of root slot 35.
fn root_control(sc: &mut Scratch) -> SlotRef {
    let s = sc.take();
    cap::copy(cboot::root_slot(cboot::DEVICE_CONTROL), s).unwrap();
    s
}

fn setup_words(memory: u64) -> [u64; 16] {
    words(&dv::setup::In { memory })
}

/// `setup` while the SMMU is off, from a piece too small for its tables: the
/// size they need, `need`, arrives in x1 and as `need_bits`, and any other
/// refusal has none.
pub fn setup_refused(sc: &mut Scratch, small: SlotRef, need: u8) {
    let c = root_control(sc);
    let (ec, _) = ec_obj(sc);
    let empty = sc.take();
    let (ca, sa) = (sc.addr_of(c), sc.addr_of(small));
    let mut p = Proc::new(sc);
    let calls = [
        (ca, sa, INVALID_ARGUMENT, u64::from(need)),
        (ca, sc.addr_of(ec), WRONG_KIND, 0),
        (ca, sc.addr_of(empty), INVALID_CAPABILITY, 0),
        (sc.addr_of(ec), sa, WRONG_KIND, 0),
        (sc.addr_of(empty), sa, INVALID_CAPABILITY, 0),
    ]
    .map(|(target, memory, want, bits)| {
        let i = p.push(DEVICE, dv::setup::INDEX, target, &setup_words(memory));
        (i, want, bits)
    });
    p.run(sc);
    for (i, want, bits) in calls {
        let o = p.out::<dv::setup::Out>(i);
        assert_eq!(
            (p.ret(i), o.invalid_argument_need_bits),
            (want, bits),
            "{i}"
        );
    }
}

crate::kernel_test!(device_control_calls, {
    // `narrow` and `info`, and every other kind's refusal. They need no
    // SMMU.
    let mut sc = scratch(20);
    let c = root_control(&mut sc);
    let (ec, _) = ec_obj(&mut sc);
    let (few, one, full) = (sc.take(), sc.take(), sc.take());
    cap::copy(ec, full).unwrap();
    let (ca, fa, oa) = (sc.addr_of(c), sc.addr_of(few), sc.addr_of(one));
    let mut p = Proc::new(&mut sc);
    let mut calls = [(0usize, 0u64); 24];
    let mut n = 0;
    let mut call = |p: &mut Proc, method, target, input: &[u64; 16], want| {
        calls[n] = (p.push(DEVICE, method, target, input), want);
        n += 1;
        calls[n - 1].0
    };
    let mut narrow = |p: &mut Proc, target, first, last, destination, want| {
        let w = words(&dv::narrow::In {
            first,
            last,
            destination,
        });
        call(p, dv::narrow::INDEX, target, &w, want);
    };
    let wide = 1 << 32;
    // A word past 32 bits isn't cut down to one that would do.
    narrow(&mut p, ca, wide | 8, 15, fa, INVALID_ARGUMENT);
    narrow(&mut p, ca, 8, wide | 15, fa, INVALID_ARGUMENT);
    narrow(&mut p, ca, 15, 8, fa, INVALID_ARGUMENT);
    narrow(&mut p, ca, 8, 15, sc.addr_of(full), BUSY);
    narrow(&mut p, ca, 8, 15, 1 << 63, INVALID_CAPABILITY);
    narrow(&mut p, sc.addr_of(ec), 8, 15, fa, WRONG_KIND);
    narrow(&mut p, fa, 8, 15, oa, INVALID_CAPABILITY);
    narrow(&mut p, ca, 8, 15, fa, OK);
    // From the narrower one, no wider, and one requester alone.
    narrow(&mut p, fa, 7, 15, oa, INVALID_ARGUMENT);
    narrow(&mut p, fa, 8, 16, oa, INVALID_ARGUMENT);
    narrow(&mut p, fa, 9, 9, oa, OK);
    let none = [0; 16];
    let infos = [(ca, 0, u64::from(u32::MAX)), (fa, 8, 15), (oa, 9, 9)].map(|(a, first, last)| {
        let i = call(&mut p, dv::info::INDEX, a, &none, OK);
        (i, first, last)
    });
    call(&mut p, dv::info::INDEX, sc.addr_of(ec), &none, WRONG_KIND);
    // A device's calls on device control.
    for m in [
        dv::map::INDEX,
        dv::unmap::INDEX,
        dv::resolve::INDEX,
        dv::faults::INDEX,
        dv::msi_alloc::INDEX,
    ] {
        // Map looks its memory up first, so it names the control for that.
        let w = [ca, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        call(&mut p, m, ca, &w, WRONG_KIND);
    }
    let calls = calls;
    p.run(&mut sc);
    for &(i, want) in &calls[..n] {
        assert_eq!(p.ret(i), want, "call {i}");
    }
    for (i, first, last) in infos {
        let o = p.out::<dv::info::Out>(i);
        assert_eq!(
            (o.control, o.first, o.last, o.translated),
            (1, first, last, 0)
        );
    }
    let device_control = |first, last| Cap::DeviceControl { first, last };
    assert_eq!(cap::cap(few), device_control(8, 15));
    assert_eq!(cap::cap(one), device_control(9, 9));
    // A revocation of the wider one takes back what was made from it.
    cap::revoke(c);
    assert!(cap::cap(few).is_null() && cap::cap(one).is_null());
    assert!(!cap::cap(cboot::root_slot(cboot::DEVICE_CONTROL)).is_null());
    crate::sched::testkit::finish(sc);
});

/// A device's life through its calls, on an SMMU that translates: made,
/// asked about, given memory and relieved of it, and refused where the
/// interface says so.
pub fn devices(sc: &mut Scratch) {
    let c = root_control(sc);
    let small = sc.make(ObjectType::Untyped(12));
    let (dev, full, spare) = (sc.take(), sc.take(), sc.take());
    let mo = vm::anonymous(sc, 4);
    cap::copy(mo, full).unwrap();
    let (ro, wo) = (sc.take(), sc.take());
    for (s, r) in [(ro, Rights::READ), (wo, Rights::WRITE)] {
        cap::mint(mo, s, r, kcap::ops::MintData::None).unwrap();
    }
    // The device's memory, and the piece `setup` is refused with.
    let ram = sc.make(ObjectType::Untyped(17));
    let addr = |s: SlotRef| sc.addr_of(s);
    let (ca, da, ma, ra) = (addr(c), addr(dev), addr(mo), addr(ram));
    let (sa, fa, xa) = (addr(small), addr(full), addr(spare));
    let (roa, woa) = (addr(ro), addr(wo));

    let mut p = Proc::new(sc);
    let mut calls = [(0usize, 0u64); 48];
    let mut n = 0;
    let mut call = |p: &mut Proc, method, target, input: &[u64; 16], want| {
        let i = p.push(DEVICE, method, target, input);
        calls[n] = (i, want);
        n += 1;
        i
    };
    // The SMMU is set up already.
    call(&mut p, dv::setup::INDEX, ca, &setup_words(ra), BUSY);

    let make = |requester, memory, bits, destination| {
        words(&dv::make_device::In {
            requester,
            memory,
            bits,
            destination,
        })
    };
    let (rid, bits) = (u64::from(RID), u64::from(BITS));
    let mk = dv::make_device::INDEX;
    for (w, want) in [
        (make(1 << 32 | rid, ra, bits, da), INVALID_ARGUMENT),
        (make(rid, ra, 1 << 8 | bits, da), INVALID_ARGUMENT),
        (make(rid, ra, 12, da), INVALID_ARGUMENT),
        (make(rid, ma, bits, da), WRONG_KIND),
        (make(rid, xa, bits, da), INVALID_CAPABILITY),
        (make(rid, sa, bits, da), own(Status::NoMemory as u16)),
        (make(rid, ra, bits, fa), BUSY),
        (make(rid, ra, bits, 1 << 63), INVALID_CAPABILITY),
        (make(rid, ra, bits, da), OK),
        (make(rid, ra, bits, xa), BUSY),
    ] {
        call(&mut p, mk, ca, &w, want);
    }
    // Device control's calls on a device.
    call(&mut p, mk, da, &make(rid, ra, bits, xa), WRONG_KIND);
    call(&mut p, dv::setup::INDEX, da, &setup_words(ra), WRONG_KIND);
    let nw = words(&dv::narrow::In {
        first: rid,
        last: rid,
        destination: xa,
    });
    call(&mut p, dv::narrow::INDEX, da, &nw, WRONG_KIND);
    let info = call(&mut p, dv::info::INDEX, da, &[0; 16], OK);

    let map = |memory, io_address, offset, pages, access| {
        words(&dv::map::In {
            memory,
            io_address,
            offset,
            pages,
            access,
        })
    };
    let m = dv::map::INDEX;
    let mapped = call(&mut p, m, da, &map(ma, IO_BASE, 1, 2, 3), OK);
    for (w, want) in [
        (map(ma, IO_BASE + PAGE_SIZE, 0, 1, 1), BUSY),
        (
            map(ma, IO_BASE + 4 * PAGE_SIZE + 8, 0, 1, 1),
            INVALID_ARGUMENT,
        ),
        (map(ma, IO_BASE - PAGE_SIZE, 0, 1, 1), INVALID_ARGUMENT),
        (map(ma, 1 << 48, 0, 1, 1), INVALID_ARGUMENT),
        (map(ma, 2 * IO_BASE, 3, 2, 1), INVALID_ARGUMENT),
        (map(ma, 2 * IO_BASE, 0, 0, 1), INVALID_ARGUMENT),
        // No access, writing alone, and a flag that isn't defined.
        (map(ma, 2 * IO_BASE, 0, 1, 0), INVALID_ARGUMENT),
        (map(ma, 2 * IO_BASE, 0, 1, 2), INVALID_ARGUMENT),
        (map(ma, 2 * IO_BASE, 0, 1, 1 << 8 | 1), INVALID_ARGUMENT),
        (map(roa, 2 * IO_BASE, 0, 1, 3), MISSING_RIGHT),
        (map(woa, 2 * IO_BASE, 0, 1, 1), MISSING_RIGHT),
        (map(ca, 2 * IO_BASE, 0, 1, 1), WRONG_KIND),
        (map(xa, 2 * IO_BASE, 0, 1, 1), INVALID_CAPABILITY),
        (map(roa, 2 * IO_BASE, 0, 1, 1), OK),
    ] {
        call(&mut p, m, da, &w, want);
    }
    let at = |io_address| words(&dv::resolve::In { io_address });
    let rs = dv::resolve::INDEX;
    let inside = call(&mut p, rs, da, &at(IO_BASE + PAGE_SIZE + 8), OK);
    call(
        &mut p,
        rs,
        da,
        &at(IO_BASE + 2 * PAGE_SIZE),
        INVALID_ARGUMENT,
    );
    let faults = call(&mut p, dv::faults::INDEX, da, &[0; 16], OK);
    let un = dv::unmap::INDEX;
    call(&mut p, un, da, &at(IO_BASE + PAGE_SIZE), INVALID_ARGUMENT);
    call(&mut p, un, da, &at(IO_BASE), OK);
    call(&mut p, un, da, &at(IO_BASE), INVALID_ARGUMENT);
    call(&mut p, rs, da, &at(IO_BASE), INVALID_ARGUMENT);
    let calls = calls;
    p.run(sc);
    for &(i, want) in &calls[..n] {
        assert_eq!(p.ret(i), want, "call {i}");
    }
    let o = p.out::<dv::info::Out>(info);
    assert_eq!((o.control, o.first, o.last, o.translated), (0, rid, rid, 1));
    let o = p.out::<dv::map::Out>(mapped);
    assert_eq!((o.device_address, o.contiguous), (IO_BASE, 2 * PAGE_SIZE));
    let o = p.out::<dv::resolve::Out>(inside);
    assert_eq!(
        (o.device_address, o.contiguous),
        (IO_BASE + PAGE_SIZE + 8, PAGE_SIZE - 8)
    );
    let o = p.out::<dv::faults::Out>(faults);
    assert_eq!((o.count, o.address, o.reason, o.write), (0, 0, 0, 0));
    assert!(matches!(cap::cap(dev), Cap::Device { .. }));
    // Identify names the interface for both kinds, with no rights.
    for s in [c, dev] {
        let k = kinterface::kind::public(u64::from(cap::cap(s).kind().code()));
        assert_eq!((k, cap::cap(s).rights()), (iface::DEVICE, Rights::NONE));
    }
    // Revoking device control leaves the device, and revoking its memory
    // ends it.
    cap::revoke(c);
    assert!(!cap::cap(dev).is_null());
    cap::revoke(ram);
    assert!(cap::cap(dev).is_null());
    assert_eq!(super::device::live_streams(), 0);
}

/// A device's MSIs (ADR 0075, rule 4): interrupt control may not ask for
/// them behind the SMMU, and the device gets exactly as many as it asks for,
/// at its doorbell's I/O address, from the kernel's own interrupt control.
/// Through GICv2m, and through the ITS where a test has set it up; until
/// then the device is refused too.
pub fn msis(sc: &mut Scratch) {
    use crate::irq::its;
    use crate::irq::its::ItsState;
    use abi::interrupt_control_v1 as ic;
    use kvm::dma::DOORBELL_IO;
    const UNAVAILABLE: u64 = own(Status::Unavailable as u16);
    let v2m = crate::irq::get().and_then(|i| i.v2m_frames().next());
    let on = v2m.is_some() || its::state() == ItsState::Enabled;
    let c = root_control(sc);
    let ram = sc.make(ObjectType::Untyped(17));
    let table = sc.make(ObjectType::Untyped(19));
    let dev = sc.take();
    // The ITS's object goes first, then three handlers; the fourth slot is
    // GICv2m's to leave alone, which rounds nothing up here.
    let slots: [SlotRef; 4] = core::array::from_fn(|_| sc.take());
    let (ca, da) = (sc.addr_of(c), sc.addr_of(dev));
    let (dst, full) = (sc.addr_of(slots[0]), da);
    let ut = if v2m.is_some() { 0 } else { sc.addr_of(table) };
    let control = cboot::address(cboot::IRQ_CONTROL, 0);
    let count = 3 | 1 << (32 + this_core().index);

    let mut p = Proc::new(sc);
    let refused = p.push(
        iface::INTERRUPT_CONTROL,
        ic::msi_alloc::INDEX,
        control,
        &words(&ic::msi_alloc::In {
            requester: u64::from(RID),
            count,
            table: ut,
            destination: dst,
        }),
    );
    let made = p.push(
        DEVICE,
        dv::make_device::INDEX,
        ca,
        &words(&dv::make_device::In {
            requester: u64::from(RID),
            memory: sc.addr_of(ram),
            bits: u64::from(BITS),
            destination: da,
        }),
    );
    let ask = |count, table, destination| {
        words(&dv::msi_alloc::In {
            count,
            table,
            destination,
        })
    };
    let m = dv::msi_alloc::INDEX;
    let cores = count & !0xff;
    let bad = [
        (ask(cores, ut, dst), INVALID_ARGUMENT),
        (ask(cores | 65, ut, dst), INVALID_ARGUMENT),
        (ask(3, ut, dst), INVALID_ARGUMENT),
        (ask(1 << 40 | count, ut, dst), INVALID_ARGUMENT),
        (ask(count, ut, 1 << 63), INVALID_CAPABILITY),
        (ask(count, ut, full), if on { BUSY } else { UNAVAILABLE }),
    ]
    .map(|(w, want)| (p.push(DEVICE, m, da, &w), want));
    let asked = p.push(DEVICE, m, da, &ask(count, ut, dst));
    let resolved = p.push(
        DEVICE,
        dv::resolve::INDEX,
        da,
        &words(&dv::resolve::In {
            io_address: DOORBELL_IO,
        }),
    );
    p.run(sc);
    assert_eq!(p.ret(refused), INVALID_ARGUMENT);
    assert_eq!(p.ret(made), OK);
    for (k, (i, want)) in bad.into_iter().enumerate() {
        assert_eq!(p.ret(i), want, "refusal {k}");
    }
    // The doorbell is no mapping of the driver's.
    assert_eq!(p.ret(resolved), INVALID_ARGUMENT);
    crate::testing::audit::full();
    if !on {
        assert_eq!(p.ret(asked), UNAVAILABLE);
        assert!(slots.iter().all(|&s| cap::cap(s).is_null()));
        cap::revoke(ram);
        return;
    }
    assert_eq!(p.ret(asked), OK);
    let o = p.out::<dv::msi_alloc::Out>(asked);
    let page = PAGE_SIZE - 1;
    let doorbell = v2m.map_or_else(its::doorbell, |f| f.doorbell());
    assert_eq!((o.doorbell, o.handlers), (DOORBELL_IO | doorbell & page, 3));
    let first = usize::from(v2m.is_none());
    let handlers = &slots[first..first + 3];
    let own = cboot::original(cboot::ORIGINAL_IRQ_CONTROL);
    for &h in handlers {
        assert!(matches!(cap::cap(h), Cap::IrqHandler { .. }));
        assert!(crate::root_tests::is_child(own, h));
        assert!(!crate::root_tests::is_child(
            cboot::root_slot(cboot::IRQ_CONTROL),
            h
        ));
    }
    assert_eq!(cap::cap(slots[3]).is_null(), v2m.is_some());
    // Revoking the device's memory ends the device, and its stream with
    // it; the handlers are no part of it, and go when they are deleted.
    cap::revoke(ram);
    assert!(cap::cap(dev).is_null());
    assert_eq!(super::device::live_streams(), 0);
    crate::testing::audit::full();
    for &h in handlers {
        assert!(!cap::cap(h).is_null());
        cap::delete(h);
    }
    if v2m.is_none() {
        cap::delete(slots[0]);
    }
}

/// The long calls, with every preemption point finding an interrupt
/// pending: each is made again from the stub's `SVC` with its registers as
/// they were, and ends as it would have.
pub fn long_calls(sc: &mut Scratch) {
    const PAGES: u64 = 240;
    let c = root_control(sc);
    let ram = sc.make(ObjectType::Untyped(17));
    let dev = sc.take();
    let mo = vm::anonymous(sc, PAGES);
    let (ca, da) = (sc.addr_of(c), sc.addr_of(dev));
    let make = words(&dv::make_device::In {
        requester: u64::from(RID),
        memory: sc.addr_of(ram),
        bits: u64::from(BITS),
        destination: da,
    });
    let map = words(&dv::map::In {
        memory: sc.addr_of(mo),
        io_address: IO_BASE,
        offset: 0,
        pages: PAGES,
        access: 3,
    });
    let unmap = words(&dv::unmap::In {
        io_address: IO_BASE,
    });
    for (method, target, input, stops) in [
        (dv::make_device::INDEX, ca, &make, false),
        (dv::map::INDEX, da, &map, true),
        (dv::unmap::INDEX, da, &unmap, true),
    ] {
        let mut p = Proc::new(sc);
        let i = p.push(DEVICE, method, target, input);
        let before = this_core().stats.restarts;
        FORCE_PREEMPT.store(true, Ordering::Relaxed);
        let u = p.spawn(sc, Spec::of(Program::LibraryCalls));
        wait(u.tcb);
        FORCE_PREEMPT.store(false, Ordering::Relaxed);
        assert!(u.tcb.has(flag::DONE), "fault {:x?}", u.tcb.state().fault);
        assert_eq!(p.ret(i), OK, "method {method}");
        // A clean piece's retype has nothing to stop at.
        assert!(
            !stops || this_core().stats.restarts > before,
            "method {method} was never made again"
        );
        if method == dv::map::INDEX {
            let o = p.out::<dv::map::Out>(i);
            assert_eq!(
                (o.device_address, o.contiguous),
                (IO_BASE, PAGES * PAGE_SIZE)
            );
        }
    }
    cap::revoke(ram);
}
