// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of devices and their DMA mappings (C20a; ADR 0075, rules 2
//! and 3; K86 to K88), from the kernel's side: `super::tests`'s sequence
//! calls [`steps`] once the SMMU translates. No device runs here, so what a
//! real one reaches is for the tests from EL0; these check the tables, the
//! stream table, the pins and the commands, with an audit wherever a long
//! operation stops.

use super::device::{self, event_for_tests, make_device, strays};
use super::*;
use crate::cap::testkit::{Scratch, base, watermark};
use crate::ipc::testkit::{ec_obj, scratch};
use crate::testing::audit::{audit, full};
use crate::testing::catch;
use crate::vm::KStore;
use crate::vm::testkit::{self as vm, RW};
use aspis_ksmmu::cmd::op;
use aspis_ksmmu::ste;
use kcap::mdb;
use kcap::preempt::Always;
use kcap::rights::Rights;
use kmem::PAGE_SIZE;
use kmem::untyped::ObjectType;
use kvm::dma::{self, Dev, IO_BASE, MapArgs};
use kvm::{Obj, PhysWords, object};

/// The size of the tests' devices: a level-0 table and five more pages.
pub const BITS: u8 = 15;
/// Requesters of QEMU's root complex: bus 0, a device each.
pub const RID: u32 = 0x18 << 3;
const RID2: u32 = 0x19 << 3;
const RID3: u32 = 0x1a << 3;
/// The access words.
const READ: u64 = 1;
const WRITE: u64 = 3;

fn every() -> Budget<Always> {
    Budget::with_threshold(Always, 1)
}

/// Runs a call that may stop at a preemption point to its end, with an
/// audit at each. Returns what it returned, and how often it stopped.
fn to_end<T>(mut f: impl FnMut() -> Result<T, Preempted>) -> (T, u32) {
    for n in 0..10_000 {
        let r = f();
        audit();
        if let Ok(v) = r {
            return (v, n);
        }
    }
    panic!("the call never ends");
}

/// Device control over the requesters `first` to `last`.
fn control(sc: &mut Scratch, first: u32, last: u32) -> SlotRef {
    let s = sc.take();
    mdb::insert_root(&mut DirectSlots, s, Cap::DeviceControl { first, last });
    s
}

/// [`make_device`] from the scratch's RAM, to its end: its slot.
fn try_make(sc: &mut Scratch, c: SlotRef, rid: u32, bits: u8) -> Result<SlotRef, Status> {
    let s = sc.take();
    to_end(|| make_device(c, rid, sc.ram, bits, s, &mut every()))
        .0
        .map(|()| s)
}

/// A device of `rid`, and its object.
fn device(sc: &mut Scratch, rid: u32) -> (SlotRef, Dev) {
    let c = control(sc, 0, u32::MAX);
    let s = try_make(sc, c, rid, BITS).unwrap_or_else(|e| panic!("can't make a device: {e:?}"));
    (s, Dev(base(s)))
}

fn map(dev: SlotRef, mo: SlotRef, io: u64, offset: u64, pages: u64, access: u64) -> Status {
    let a = MapArgs {
        io,
        offset,
        pages,
        access,
    };
    let (r, _) = to_end(|| device::map(&cap::cap(dev), mo, &a, &mut every()));
    match r {
        Ok(at) => {
            // Behind an SMMU a device uses the I/O address itself.
            assert_eq!((at.address, at.contiguous), (io, pages * PAGE_SIZE));
            assert_eq!(device::resolve(&cap::cap(dev), io), Ok(at));
            Status::Ok
        }
        Err(e) => e,
    }
}

/// The pages of the object in `mo` that are pinned, counted by pin.
fn pinned(mo: SlotRef) -> u64 {
    object::read(&KStore, Obj(base(mo)))
        .unwrap_or_else(|| panic!("no object"))
        .pinned
}

/// Word 0 of `rid`'s stream's entry: on QEMU the stream is the requester.
fn entry0(rid: u32) -> u64 {
    let at = table_pa(Role::StreamTable) + u64::from(rid) * ste::BYTES;
    KStore.read(at)
}

/// The commands sent since the command queue's producer was `before`, fewer
/// than the queue holds.
fn sent(before: u32) -> u32 {
    COMMANDS.used(with(|s| s.prod), before).expect("a position")
}

/// The opcodes of the last `N` commands sent, in order, each `CMD_SYNC`
/// among them.
fn last_sent<const N: usize>() -> [u8; N] {
    let base = table_pa(Role::CommandQueue);
    let end = with(|s| s.prod);
    core::array::from_fn(|i| {
        // As many entries back, going forward around the queue.
        let back = COMMANDS.entries() - (N - i) as u32;
        let at = COMMANDS.advance(end, back);
        KStore.read(base + COMMANDS.offset(at)) as u8
    })
}

/// A device's stop: its stream's entry is forgotten and that is waited for
/// before its translations are, since the SMMU may take two invalidations
/// with no `CMD_SYNC` between them in either order (IHI 0070 H.a, 4.7.3).
const STOP: [u8; 4] = [op::CFGI_STE, op::SYNC, op::TLBI_NH_ASID, op::SYNC];

/// How many log records of the SMMU's hold `text`.
fn logged(text: &str) -> u32 {
    let mut n = 0;
    crate::log::for_each(|r| n += u32::from(r.tag == "smmu" && r.text.contains(text)));
    n
}

/// Every device test, in order, on an SMMU that translates and has no
/// device. Each leaves none.
pub fn steps(f: Mmio) {
    assert_eq!(state(), SmmuState::Enabled);
    let mut sc = scratch(20);
    refusals(&mut sc);
    sc.finish();
    for step in [
        super::syscall_tests::devices,
        super::syscall_tests::long_calls,
        super::syscall_tests::msis,
        msi_shares,
        mint_end_and_mint_again,
        aliases,
        mappings,
        the_last_capability,
        revokes,
        a_job_ends,
        failed_waits,
        untranslated,
        the_audit_finds_broken_devices,
    ] {
        // Room for an ITS device's table, of 2^19 octets, beside the rest.
        let mut sc = scratch(21);
        step(&mut sc);
        sc.finish();
        full();
        assert_eq!(device::live_streams(), 0);
    }
    let mut sc = scratch(20);
    faults(&mut sc, f);
    sc.finish();
}

/// Refusals, none of which makes anything.
fn refusals(sc: &mut Scratch) {
    let all = control(sc, 0, u32::MAX);
    let few = control(sc, RID, RID + 7);
    let (ec, _) = ec_obj(sc);
    let empty = sc.take();
    let ram = sc.ram;
    let mark = watermark(ram);
    let dst = sc.take();
    let tried = |c, rid, ut, bits| {
        let (r, stops) = to_end(|| make_device(c, rid, ut, bits, dst, &mut every()));
        assert_eq!(stops, 0);
        assert!(cap::cap(dst).is_null());
        r
    };
    let bad = Err(Status::InvalidArgument);
    // The control, and its range.
    assert_eq!(tried(empty, RID, ram, BITS), Err(Status::InvalidCapability));
    assert_eq!(tried(ec, RID, ram, BITS), Err(Status::WrongKind));
    assert_eq!(tried(few, RID - 1, ram, BITS), bad);
    assert_eq!(tried(few, RID + 8, ram, BITS), bad);
    // A segment that no host bridge serves.
    assert_eq!(tried(all, 1 << 16 | RID, ram, BITS), bad);
    // The size: too small for tables, for anything, and too large.
    for bits in [0, 12, BITS - 1, 22, 63, 64, u8::MAX] {
        assert_eq!(tried(all, RID, ram, bits), bad, "{bits} bits");
    }
    // The untyped memory.
    assert_eq!(tried(all, RID, ec, BITS), Err(Status::WrongKind));
    assert_eq!(tried(all, RID, empty, BITS), Err(Status::InvalidCapability));
    let small = sc.make(ObjectType::Untyped(BITS - 1));
    assert_eq!(tried(all, RID, small, BITS), Err(Status::NoMemory));
    cap::delete(small);
    assert_eq!(entry0(RID), 0);
    // A slot in use, and a device's call on what isn't one.
    let r = make_device(all, RID, ram, BITS, ec, &mut every());
    assert_eq!(r, Ok(Err(Status::Busy)));
    let wrong = Err(Status::WrongKind);
    assert_eq!(
        device::faults(&cap::cap(all)),
        wrong.map(|()| dma::Faults::default())
    );
    assert_eq!(
        device::resolve(&Cap::Null, IO_BASE).err(),
        Some(Status::InvalidCapability)
    );
    assert!(watermark(ram) >= mark);
}

/// A device is made with its stream's entry naming it, a second for the
/// stream is refused, and once the first's capability goes the stream
/// aborts and has a new one at once.
fn mint_end_and_mint_again(sc: &mut Scratch) {
    // A dirtied piece: the retype's reset stops at preemption points,
    // before anything is made, and the object is zeroed.
    let ut = sc.make(ObjectType::Untyped(17));
    let probe = sc.make_from(ut, ObjectType::Untyped(16));
    let (pa, size) = (base(probe), 1usize << 16);
    // SAFETY: untyped memory only this test holds, RAM in the direct map.
    unsafe { core::ptr::write_bytes(DirectMem.va(pa) as *mut u8, 0xff, size) };
    cap::delete(probe);
    let c = control(sc, 0, u32::MAX);
    let s = sc.take();
    let (r, stops) = to_end(|| {
        assert!(cap::cap(s).is_null());
        make_device(c, RID, ut, BITS, s, &mut every())
    });
    assert_eq!(r, Ok(()));
    assert!(stops > 0, "the reset never stopped");
    let d = Dev(base(s));
    let h = dma::header(&KStore, d).expect("no header");
    assert_eq!((h.requester, h.stream), (RID, Some(RID as u16)));
    assert_eq!((h.stopped, h.bits), (false, BITS));
    assert_eq!(ste::context(entry0(RID)), Some(d.0 + dma::CONTEXT));
    assert_eq!(device::live_streams(), 1);
    // It is the untyped memory's child, not the control's: without the
    // control it goes on.
    cap::revoke(c);
    cap::delete(c);
    assert!(!cap::cap(s).is_null());
    let c = control(sc, 0, u32::MAX);
    // The stream is taken, whoever asks, and another's isn't.
    let mark = watermark(sc.ram);
    assert_eq!(try_make(sc, c, RID, BITS), Err(Status::Busy));
    assert_eq!(watermark(sc.ram), mark);
    let s2 = try_make(sc, c, RID2, BITS).expect("another device");
    assert_eq!(device::live_streams(), 2);
    // A copy keeps it. Its last capability's first step stops it.
    let copy = sc.take();
    cap::copy(s, copy).expect("copy");
    cap::delete(s);
    audit();
    assert!(ste::context(entry0(RID)).is_some());
    assert!(cap::delete_with(copy, &mut every()).is_err());
    audit();
    assert_eq!(entry0(RID), ste::ABORT0);
    assert!(dma::header(&KStore, d).is_some_and(|h| h.stopped));
    let s3 = try_make(sc, c, RID, BITS).expect("a new device for the stream");
    assert_ne!(base(s3), d.0);
    // The old one's end leaves the new one's stream alone.
    to_end(|| cap::delete_with(copy, &mut every()));
    assert_eq!(ste::context(entry0(RID)), Some(base(s3) + dma::CONTEXT));
    // Untyped memory's revocation ends the first of them, and the
    // scratch's end the others.
    cap::revoke(ut);
    cap::delete(s2);
    assert_eq!(entry0(RID2), ste::ABORT0);
}

/// Two requesters the host bridge maps to one stream share a device: the
/// second is refused.
fn aliases(sc: &mut Scratch) {
    let phandle = with(|s| s.phandle).to_be_bytes();
    let mut map = [0u8; 16];
    map[4..8].copy_from_slice(&phandle);
    map[12..].copy_from_slice(&0x1_0000u32.to_be_bytes());
    // The mask drops the function.
    let bridge = RootComplex::new(
        &Properties {
            domain: Some(&[0; 4]),
            bus_range: Some(&[0, 0, 0, 0, 0, 0, 0, 0xff]),
            iommu_map: Some(&map),
            iommu_map_mask: Some(&0xfff8u32.to_be_bytes()),
            dma_ranges: None,
        },
        2,
    );
    let was = with(|s| core::mem::replace(&mut s.bridges[0], bridge));
    let c = control(sc, 0, u32::MAX);
    let s = try_make(sc, c, RID + 3, BITS).expect("a device");
    let h = dma::header(&KStore, Dev(base(s))).expect("no header");
    assert_eq!((h.requester, h.stream), (RID + 3, Some(RID as u16)));
    assert_eq!(try_make(sc, c, RID, BITS), Err(Status::Busy));
    assert_eq!(try_make(sc, c, RID + 5, BITS), Err(Status::Busy));
    cap::delete(s);
    // One the kernel doesn't drive, and one it can't read.
    map[4..8].copy_from_slice(&0xdead_u32.to_be_bytes());
    let other = |iommu_map| {
        RootComplex::new(
            &Properties {
                domain: Some(&[0; 4]),
                iommu_map: Some(iommu_map),
                ..Properties::default()
            },
            2,
        )
    };
    for map in [&map[..], &map[..13]] {
        with(|s| s.bridges[0] = other(map));
        assert_eq!(try_make(sc, c, RID, BITS), Err(Status::Unavailable));
    }
    with(|s| s.bridges[0] = was);
}

/// Mapping and unmapping, stopped at every page.
fn mappings(sc: &mut Scratch) {
    let (s, d) = device(sc, RID);
    let mo = vm::anonymous(sc, 40);
    assert_eq!(map(s, mo, IO_BASE, 1, 37, WRITE), Status::Ok);
    assert_eq!(pinned(mo), 37);
    let r = dma::read(&KStore, d, 1);
    assert_eq!((r.state, r.filled, r.write), (dma::State::Live, 37, true));
    // Its own way, another's, the kernel's addresses, and a clone.
    assert_eq!(map(s, mo, IO_BASE, 1, 37, WRITE), Status::Busy);
    assert_eq!(map(s, mo, 0x1_0000, 0, 1, READ), Status::InvalidArgument);
    assert_eq!(
        map(s, mo, IO_BASE - PAGE_SIZE, 0, 2, READ),
        Status::InvalidArgument
    );
    assert_eq!(map(s, mo, 1 << 40, 0, 1, READ), Status::AtLimit);
    assert_eq!(map(s, s, 1 << 30, 0, 1, READ), Status::WrongKind);
    let ro = sc.take();
    cap::mint(mo, ro, Rights::READ, ops::MintData::None).expect("mint");
    assert_eq!(map(s, ro, 1 << 30, 0, 1, WRITE), Status::MissingRight);
    assert_eq!(map(s, ro, 1 << 30, 2, 2, READ), Status::Ok);
    assert_eq!(pinned(mo), 39);
    // Unmapped, in steps of 16 pages: a command for each page, and a wait
    // for each step.
    let c = cap::cap(s);
    let before = with(|s| s.prod);
    let (r, stops) = to_end(|| device::unmap(&c, IO_BASE, &mut every()));
    assert_eq!((r, stops), (Ok(()), 2));
    assert_eq!(sent(before), 37 + 3);
    assert_eq!(pinned(mo), 2);
    assert_eq!(
        device::unmap(&c, IO_BASE, &mut every()),
        Ok(Err(Status::InvalidArgument))
    );
    assert!(device::resolve(&c, IO_BASE).is_err());
    // A map stopped halfway, unmapped by another thread, starts over.
    let a = MapArgs {
        io: IO_BASE,
        offset: 0,
        pages: 20,
        access: READ,
    };
    for _ in 0..6 {
        assert!(device::map(&c, mo, &a, &mut every()).is_err());
        audit();
    }
    assert_eq!(pinned(mo), 8);
    assert_eq!(
        device::unmap(&c, IO_BASE, &mut Budget::new(Always)),
        Ok(Ok(()))
    );
    assert_eq!(pinned(mo), 2);
    assert_eq!(map(s, mo, IO_BASE, 0, 20, READ), Status::Ok);
    // The device goes with both mapped: its stop sends all there is.
    let before = with(|s| s.prod);
    to_end(|| cap::delete_with(s, &mut every()));
    assert_eq!(sent(before), 4);
    assert_eq!(last_sent(), STOP);
    assert_eq!(pinned(mo), 0);
}

/// Through GICv2m, whose vectors are every device's, one device's
/// capability gets a quarter of them at most, and no more while one of them
/// lives, whoever holds its handler; so another device still gets its own.
fn msi_shares(sc: &mut Scratch) {
    use crate::irq::handler;
    use kirq::abi::MsiAllocArgs;
    use kirq::msi::{Rid, v2m_share};
    let Some(frame) = crate::irq::get().and_then(|i| i.v2m_frames().next()) else {
        crate::uart::write("  (no GICv2m frame: skipped)\n");
        return;
    };
    let share = v2m_share(frame.count);
    // The slots of one request, from the first.
    const MOST: usize = 17;
    assert!(share < MOST as u32, "a frame of {} SPIs", frame.count);
    let slots: [[SlotRef; MOST]; 2] = core::array::from_fn(|_| core::array::from_fn(|_| sc.take()));
    let ask = |dev: SlotRef, rid: u32, count: u32, to: &[SlotRef]| {
        let args = MsiAllocArgs {
            rid: Rid::from_word(rid),
            count,
            cores: 1 << crate::sched::percore::this_core().index,
        };
        let dst = |k: u64| to.get(k as usize).copied().ok_or(Status::InvalidArgument);
        let (r, _) = to_end(|| device::msi_alloc(&cap::cap(dev), args, None, &dst, &mut every()));
        r.map(|v| v.handlers)
    };
    let entry = |s: SlotRef| match cap::cap(s) {
        Cap::IrqHandler { ptr } => ptr,
        c => panic!("{c:x?} is no handler"),
    };
    let ([a, b], n) = (&slots, share as usize);
    let (s, _) = device(sc, RID);
    let (s2, _) = device(sc, RID2);
    // More than a device's share, up to the whole frame.
    for count in [share + 1, 64] {
        assert_eq!(ask(s, RID, count, a), Err(Status::AtLimit), "{count}");
    }
    assert!(a.iter().all(|&h| cap::cap(h).is_null()));
    assert_eq!(ask(s, RID, share, a), Ok(share));
    // Its last one is as good as all of them, and the others are the other
    // device's to have.
    for &h in &a[1..n] {
        assert_eq!(ask(s, RID, 1, &a[n..]), Err(Status::Busy));
        let e = entry(h);
        cap::delete(h);
        assert!(handler::is_clear(e), "a freed vector keeps its requester");
    }
    assert_eq!(ask(s, RID, 1, &a[n..]), Err(Status::Busy));
    assert_eq!(ask(s2, RID2, share, b), Ok(share));
    // A new device of the same requester finds the old one's vector.
    cap::delete(s);
    let (s, _) = device(sc, RID);
    assert_eq!(ask(s, RID, 1, &a[n..]), Err(Status::Busy));
    cap::delete(a[0]);
    assert_eq!(ask(s, RID, 1, &a[n..]), Ok(1));
    for &h in b[..n].iter().chain(&a[n..=n]) {
        cap::delete(h);
    }
}

/// A device's mapping holds its memory object's last capability, so the
/// object lives until the unmap, or the device's end, destroys it.
fn the_last_capability(sc: &mut Scratch) {
    for end_device in [false, true] {
        let (s, _) = device(sc, RID);
        let before = vm::charges();
        let mo = vm::anonymous(sc, 20);
        assert_eq!(map(s, mo, IO_BASE, 0, 20, WRITE), Status::Ok);
        cap::delete(mo);
        audit();
        assert_eq!(vm::charges().frames, before.frames + 20);
        if end_device {
            to_end(|| cap::delete_with(s, &mut every()));
        } else {
            let c = cap::cap(s);
            let (r, _) = to_end(|| device::unmap(&c, IO_BASE, &mut every()));
            assert_eq!(r, Ok(()));
            assert_eq!(vm::charges(), before);
            cap::delete(s);
        }
        assert_eq!(vm::charges(), before);
    }
}

/// Revoking the memory, or the device's own capability, ends the mappings
/// before the call returns (ADR 0075, rule 2).
fn revokes(sc: &mut Scratch) {
    let (s, _) = device(sc, RID);
    let (s2, _) = device(sc, RID2);
    let mo = vm::anonymous(sc, 20);
    let given = sc.take();
    cap::copy(mo, given).expect("copy");
    // A thread's mapping of the same memory goes with them.
    let space = sc.make(ObjectType::AddressSpace);
    vm::map(given, space, 0x40_0000, 0, 20, RW).expect("map");
    vm::fault_in(space, 0x40_0000, kvm::fault::Access::Write);
    assert_eq!(map(s, given, IO_BASE, 0, 20, WRITE), Status::Ok);
    assert_eq!(map(s2, given, IO_BASE, 0, 18, READ), Status::Ok);
    assert_eq!(map(s2, mo, 1 << 30, 3, 5, WRITE), Status::Ok);
    assert_eq!(pinned(mo), 43);
    to_end(|| cap::revoke_with(mo, &mut every()));
    assert_eq!(pinned(mo), 0);
    assert!(cap::cap(given).is_null());
    assert!(device::resolve(&cap::cap(s), IO_BASE).is_err());
    // The device's: its copies go, then its mappings, and it stays.
    let copy = sc.take();
    cap::copy(s2, copy).expect("copy");
    for i in 0..4 {
        let io = IO_BASE + (i << 16);
        assert_eq!(map(copy, mo, io, 5 * i, 5, WRITE), Status::Ok);
    }
    assert_eq!(map(s, mo, IO_BASE, 0, 2, READ), Status::Ok);
    let (_, stops) = to_end(|| cap::revoke_with(s2, &mut every()));
    assert!(stops >= 4, "{stops} stops");
    assert!(cap::cap(copy).is_null());
    assert_eq!(pinned(mo), 2);
    assert_eq!(map(s2, mo, IO_BASE, 0, 5, WRITE), Status::Ok);
    // Decommit steps past what a device reaches.
    let c = cap::cap(mo);
    let (r, _) = to_end(|| kvm::clone::decommit(&mut KStore, &c, 0, 20, &mut every()));
    assert_eq!(r, Ok(()));
    let left = object::read(&KStore, Obj(base(mo))).map(|r| (r.resident, r.pinned));
    assert_eq!(left, Some((5, 7)));
}

/// A job ends with its device's mappings live, of its own memory and of its
/// parent's, and with its memory mapped by a device of its parent's.
fn a_job_ends(sc: &mut Scratch) {
    use crate::job::{KJobs, ops as jobs};
    use kjob::op::Want;
    let rc = cap::cap(cboot::root_slot(cboot::ROOT_JOB));
    let j = sc.take();
    let made = to_end(|| jobs::make_child(&rc, sc.ram, j, 1_000, &mut every())).0;
    made.expect("a job");
    let jc = cap::cap(j);
    jobs::lend(&rc, &jc, None, 30).expect("pages");
    let (g, p) = (sc.make(ObjectType::Untyped(17)), sc.take());
    jobs::lend(&rc, &jc, Some((g, p)), 0).expect("a piece");
    let ours = vm::anonymous(sc, 20);
    let theirs = sc.take();
    let made = to_end(|| {
        crate::vm::syscall::retype_into(p, ObjectType::MemoryObject, theirs, &mut every())
    });
    made.0.expect("an object");
    let job = kvm::Job(crate::job::of_untyped(&cap::cap(p)).0);
    let o = Obj(base(theirs));
    object::create(&mut KStore, o, object::Kind::Anonymous, 20, job);
    let c = control(sc, 0, u32::MAX);
    let s = sc.take();
    let r = to_end(|| make_device(c, RID, p, BITS, s, &mut every()));
    assert_eq!(r.0, Ok(()));
    let (root_s, _) = device(sc, RID2);
    assert_eq!(map(s, ours, IO_BASE, 0, 20, WRITE), Status::Ok);
    assert_eq!(map(s, theirs, 1 << 30, 0, 18, WRITE), Status::Ok);
    assert_eq!(map(root_s, theirs, IO_BASE, 2, 18, READ), Status::Ok);
    // No device is made from a piece being taken back, nor from a dying
    // job's memory: the first unit of each says so to every retype, or the
    // job could make work for its end without end.
    let Cap::Untyped { base: piece, .. } = cap::cap(p) else {
        panic!("no piece");
    };
    let (ends, none, mark) = (kjob::Job(job.0), sc.take(), watermark(p));
    let entry3 = entry0(RID3);
    for (want, status) in [
        (Want::TakeBack(piece), Status::Busy),
        (Want::End, Status::JobDying),
    ] {
        let unit = kjob::op::run(&mut KJobs, crate::job::root(), ends, want);
        assert_eq!(unit, Ok(kjob::Unit::More));
        let r = to_end(|| make_device(c, RID3, p, BITS, none, &mut every()));
        assert_eq!(r.0, Err(status), "{want:?}");
        assert!(cap::cap(none).is_null());
        assert_eq!((watermark(p), entry0(RID3)), (mark, entry3));
    }
    let (r, stops) = to_end(|| jobs::run(&jc, Want::End, &mut every()));
    assert_eq!(r, Ok(()));
    assert!(stops > 4, "{stops} stops");
    assert!(cap::cap(s).is_null() && cap::cap(theirs).is_null());
    assert_eq!(entry0(RID), ste::ABORT0);
    assert_eq!(pinned(ours), 0);
    // The parent's device lives, with nothing mapped.
    assert!(device::resolve(&cap::cap(root_s), IO_BASE).is_err());
    assert_eq!(map(root_s, ours, IO_BASE, 0, 1, READ), Status::Ok);
    // Nothing of its memory is charged any more.
    let i = kjob::accounts::accounts(&crate::job::KJobs, kjob::Job(job.0));
    assert_eq!((i.frames, i.tables, i.slab), (0, 0, 0));
}

/// A wait that fails once the SMMU is set up stops the kernel (K87): at an
/// invalidation, at a device's stop, and at each step of a stream's start.
/// QEMU has done the work by then, so the tests go on after the panic they
/// catch.
fn failed_waits(sc: &mut Scratch) {
    fn stops_the_kernel(run: fn()) {
        FAIL_AT.set(1);
        let m = catch::panics(run);
        assert!(!FAIL_AT.armed());
        let m = m.as_str();
        assert!(
            m.contains("didn't finish its commands (Injected)"),
            "\"{m}\" isn't the failed wait's"
        );
    }
    static SLOTS: [core::sync::atomic::AtomicU64; 3] =
        [const { core::sync::atomic::AtomicU64::new(0) }; 3];
    fn at(i: usize) -> SlotRef {
        SlotRef(SLOTS[i].load(Ordering::Relaxed))
    }
    // A device a real failure leaves is never used again. The test's goes,
    // its stream's entry first whole for its stop's check.
    let whole = |d: Dev| {
        let word = with(|s| s.caps)
            .and_then(|c| ste::translate(d.0 + dma::CONTEXT, &c))
            .expect("an entry");
        with(|s| s.write_entry(RID, 0, word[0]));
    };
    let (s, d) = device(sc, RID);
    let to = sc.take();
    let c = control(sc, 0, u32::MAX);
    for (at, slot) in SLOTS.iter().zip([s, c, to]) {
        at.store(slot.0, Ordering::Relaxed);
    }
    // An invalidation, with the commands an unbind step sends.
    stops_the_kernel(|| device::invalidate(RID as u16, &[IO_BASE]));
    audit();
    // The stop: the stream aborts, and the capability is still there.
    stops_the_kernel(|| {
        let _ = cap::delete_with(at(0), &mut every());
    });
    assert!(matches!(cap::cap(s), Cap::Device { .. }));
    assert_eq!(entry0(RID), ste::ABORT0);
    whole(d);
    cap::delete(s);
    assert_eq!(entry0(RID), ste::ABORT0);
    // The three steps of the start.
    let ram = sc.ram;
    SLOTS[0].store(ram.0, Ordering::Relaxed);
    for n in 1..=4 {
        FAIL_AT.set(n);
        if n == 4 {
            let r = make_device(c, RID, ram, BITS, to, &mut every());
            assert_eq!(r, Ok(Ok(())));
            assert!(FAIL_AT.armed(), "a start has a fourth wait");
            FAIL_AT.set(0);
            cap::delete(to);
            break;
        }
        let m = catch::panics(|| {
            let _ = make_device(at(1), RID, at(0), BITS, at(2), &mut every());
        });
        assert!(m.as_str().contains("(Injected)"), "wait {n}");
        // The stream translates only from the last step on.
        assert_eq!(ste::context(entry0(RID)).is_some(), n == 3, "wait {n}");
        whole(Dev(base(to)));
        cap::delete(to);
        audit();
    }
    // The SMMU itself was never stopped.
    assert_eq!(state(), SmmuState::Enabled);
    assert!(run_for_tests(&[Command::cfgi_ste(RID)]));
}

/// A device behind no SMMU: its mappings pin, its end sends nothing, and
/// its driver gets bus addresses.
fn untranslated(sc: &mut Scratch) {
    // A host bridge with no `iommu-map`, whose devices see RAM 4 GiB up.
    let mut ranges = [0u8; 28];
    for (at, cell) in [
        // 64-bit memory space, at 0x1_4000_0000 + the start of RAM's GiB.
        (0, 0x0300_0000u32),
        (4, 1),
        (8, 0),
        (12, 0),
        (16, 0),
        (20, 0x7f),
        (24, 0),
    ] {
        ranges[at..at + 4].copy_from_slice(&cell.to_be_bytes());
    }
    let bridge = RootComplex::new(
        &Properties {
            domain: Some(&[0; 4]),
            dma_ranges: Some(&ranges),
            ..Properties::default()
        },
        2,
    );
    assert!(!bridge.is_broken());
    let was = with(|s| core::mem::replace(&mut s.bridges[0], bridge));
    let c = control(sc, 0, u32::MAX);
    // It needs no tables, so it may be small.
    let s = try_make(sc, c, RID, 13).expect("a device");
    let d = Dev(base(s));
    assert_eq!(dma::header(&KStore, d).map(|h| h.stream), Some(None));
    assert_eq!(device::live_streams(), 0);
    let mo = vm::anonymous(sc, 4);
    let a = MapArgs {
        io: IO_BASE,
        offset: 1,
        pages: 3,
        access: WRITE,
    };
    let dc = cap::cap(s);
    let (r, _) = to_end(|| device::map(&dc, mo, &a, &mut every()));
    let r = r.expect("map");
    let frame = |i: u64| {
        let o = object::read(&KStore, Obj(base(mo))).expect("an object");
        object::resident_frame(&KStore, &o, i).expect("resident")
    };
    const UP: u64 = 1 << 32;
    assert_eq!(r.address, frame(1) + UP);
    let last = device::resolve(&dc, IO_BASE + 2 * PAGE_SIZE + 8).expect("resolve");
    assert_eq!(
        (last.address, last.contiguous),
        (frame(3) + UP + 8, PAGE_SIZE - 8)
    );
    assert_eq!(pinned(mo), 3);
    let before = with(|s| s.prod);
    let (r, _) = to_end(|| device::unmap(&dc, IO_BASE, &mut every()));
    assert_eq!((r, pinned(mo)), (Ok(()), 0));
    // Its pages lie past what the bridge reaches: refused, and undone.
    ranges[16..28].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0]);
    let near = RootComplex::new(
        &Properties {
            domain: Some(&[0; 4]),
            dma_ranges: Some(&ranges),
            ..Properties::default()
        },
        2,
    );
    with(|s| s.bridges[0] = near);
    let (r, _) = to_end(|| device::map(&dc, mo, &a, &mut every()));
    assert_eq!((r, pinned(mo)), (Err(Status::Unavailable), 0));
    to_end(|| cap::delete_with(s, &mut every()));
    assert_eq!(sent(before), 0, "an untranslated device sent commands");
    with(|s| s.bridges[0] = was);
}

/// The audit finds what it checks for (`crate::testing::audit_tests`).
fn the_audit_finds_broken_devices(sc: &mut Scratch) {
    use crate::testing::audit_tests::{finds, finds_with, with_word};
    let (s, d) = device(sc, RID);
    let mo = vm::anonymous(sc, 4);
    assert_eq!(map(s, mo, IO_BASE, 0, 4, READ), Status::Ok);
    let entry = table_pa(Role::StreamTable) + u64::from(RID) * ste::BYTES;
    // The stream aborts under a device that runs, reads another's context,
    // or has another word that isn't the device's.
    let word = KStore.read(entry);
    for (at, v) in [
        (entry, ste::ABORT0),
        (entry, word + PAGE_SIZE),
        (entry + 8, KStore.read(entry + 8) ^ 1),
    ] {
        with_word(at, v, || finds("devices", "stream"));
    }
    // A stream with no device translates. Only the full audit reads them all.
    let stray = table_pa(Role::StreamTable) + u64::from(RID2) * ste::BYTES;
    with_word(stray, word, || {
        audit();
        finds_with(full, "devices", "1 translated devices run, and 2 streams");
    });
    // The record holds fewer pages than the tables and the pins.
    let table = d.root();
    let top = KStore.read(table);
    with_word(table, 0, || finds("devices", ""));
    assert_eq!(KStore.read(table), top);
    // A pin that no device's page accounts for.
    let o = Obj(base(mo));
    let pin = |up: bool| {
        let root = object::index_root(&KStore, o);
        kvm::index::pin(&mut KStore, &root, 0, up).expect("resident");
        let mut r = object::read(&KStore, o).expect("an object");
        r.pinned = if up { r.pinned + 1 } else { r.pinned - 1 };
        object::write(&mut KStore, o, &r);
    };
    pin(true);
    finds("pins", "4 pages devices reach");
    pin(false);
    audit();
}

/// Faults: each to its device, counted, and logged once in the device's
/// life, however often it reads them; those of streams with no device, once a boot; and what the queue
/// holds, read at the next call (K88).
fn faults(sc: &mut Scratch, f: Mmio) {
    const TRANSLATION: u64 = 0x10;
    const PERMISSION: u64 = 0x13;
    const READS: u64 = 1 << 35;
    let event =
        |kind: u64, sid: u32, w1: u64, address: u64| [u64::from(sid) << 32 | kind, w1, address, 0];
    let (s, _) = device(sc, RID);
    let (s2, _) = device(sc, RID2);
    let (c, c2) = (cap::cap(s), cap::cap(s2));
    assert_eq!(device::faults(&c), Ok(dma::Faults::default()));
    let lines = logged("was refused");
    event_for_tests(event(TRANSLATION, RID, READS, 0x5000));
    for _ in 0..500 {
        event_for_tests(event(PERMISSION, RID, 0, IO_BASE));
    }
    assert_eq!(logged("was refused"), lines + 1);
    assert_eq!(device::faults(&c2).map(|f| f.count), Ok(0));
    let want = dma::Faults {
        count: 501,
        address: IO_BASE,
        reason: PERMISSION as u8,
        write: true,
    };
    assert_eq!(device::faults(&c), Ok(want));
    assert_eq!(device::faults(&c), Ok(dma::Faults::default()));
    // A driver that makes its device fault and reads that, over and over,
    // adds no line: it would push the kernel's other records out.
    for _ in 0..300 {
        event_for_tests(event(TRANSLATION, RID, READS, 0x7000));
        assert_eq!(
            device::faults(&c).map(|f| (f.count, f.write)),
            Ok((1, false))
        );
    }
    assert_eq!(logged("was refused"), lines + 1);
    // The other device's first is still logged.
    event_for_tests(event(TRANSLATION, RID2, READS, 0x7000));
    assert_eq!(logged("was refused"), lines + 2);
    assert_eq!(device::faults(&c2).map(|f| f.count), Ok(1));
    // Streams with no device, one of them past the table.
    let (n, lines) = (strays(), logged("has no device"));
    for sid in [RID + 1, u32::MAX, 1 << 16] {
        event_for_tests(event(TRANSLATION, sid, 0, 0));
    }
    assert_eq!(strays(), n + 3);
    assert_eq!(logged("has no device"), lines.max(1));
    // The queue itself, past its end twice over: records written as the
    // SMMU writes them, with EVENTQ_PROD moved past them, which QEMU lets
    // software do.
    let queue = table_pa(Role::EventQueue);
    let put = |sid: u32, address: u64, lost: u32| {
        let prod = f.read32(regs::EVENTQ_PROD);
        let at = queue + EVENTS.offset(prod);
        for (i, w) in event(TRANSLATION, sid, 0, address).into_iter().enumerate() {
            KStore.write(at + 8 * i as u64, w);
        }
        let next = EVENTS.advance(prod, 1) | prod & 1 << 31;
        f.write32(regs::EVENTQ_PROD, next ^ lost);
        assert_eq!(f.read32(regs::EVENTQ_PROD), next ^ lost);
    };
    for round in 0..4 {
        for i in 0..EVENTS.entries() - 1 {
            let sid = if i % 3 == 0 { RID2 } else { RID };
            // The last round loses some.
            let lost = if round == 3 && i == 0 { 1 << 31 } else { 0 };
            put(sid, 0x1000 * u64::from(i), lost);
        }
        let (a, b) = (device::faults(&c), device::faults(&c2));
        assert_eq!((a.map(|f| f.count), b.map(|f| f.count)), (Ok(84), Ok(43)));
        assert_eq!(b.map(|f| f.address), Ok(0x1000 * 126));
        // Read, and the loss acknowledged.
        assert_eq!(f.read32(regs::EVENTQ_PROD), f.read32(regs::EVENTQ_CONS));
    }
    assert_eq!(logged("so some DMA faults were lost"), 1);
    // What is queued for a stream when its device ends, or before a new
    // one is made, is no fault of the new one's.
    put(RID, 0x9000, 0);
    cap::delete(s);
    put(RID, 0xa000, 0);
    let (s, _) = device(sc, RID);
    assert_eq!(device::faults(&cap::cap(s)).map(|f| f.count), Ok(0));
}
