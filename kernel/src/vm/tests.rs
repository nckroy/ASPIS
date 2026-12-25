// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of memory objects, mappings and faults (ADR 0036, rule 5;
//! ADR 0057; ADR 0056, rule 3; ADR 0048, rules 1, 5 and 6): the logic is
//! tested on the host, in `kvm`; these check it on the kernel's real
//! records, tables, TLB and EL0 threads. Each works in a [`Scratch`] and
//! leaves the boot capability space, and the root job's pool, as it found
//! them.

use super::pool;
use super::store::KStore;
use super::syscall;
use super::testkit::{self as vm, R, RW, RX};
use crate::cap::testkit::{Scratch, base};
use crate::cap::{self, boot as cboot};
use crate::ipc::object;
use crate::ipc::testkit::{give_buffer, idle_thread, idle_thread_in, status};
use crate::mm::arch;
use crate::mm::space::{self, AddressSpace};
use crate::sched::fault::Kind as FaultKind;
use crate::sched::object::{Tcb, flag};
use crate::sched::testkit::{self, Spec, make_room, ms, space as test_space, spawn_in};
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::Cap;
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kmem::desc::{self, MAIR_DEVICE, MAIR_NC, MAIR_NORMAL};
use kmem::table::Walk;
use kmem::untyped::ObjectType;
use kvm::fault::{Access, Outcome};
use kvm::mapping::{MAX_LISTED, MapArgs};
use kvm::{Obj, PhysWords, object as kobject};

const VA: u64 = 0x0100_0000;

fn scratch(bits: u8) -> Scratch {
    make_room();
    report::clear();
    Scratch::with_device(bits)
}

/// The thread a test watches.
static WATCHED: AtomicU64 = AtomicU64::new(0);

fn watched() -> Tcb {
    Tcb(WATCHED.load(Ordering::Relaxed))
}

/// The watched thread is suspended: it ended, or faulted with no handler.
fn suspended() -> bool {
    !watched().has(flag::RESUMED)
}

/// The leaf that maps `va` in the space in `s`.
fn leaf(s: SlotRef, va: u64) -> Option<desc::Leaf> {
    match AddressSpace::from_object(vm::space_of(s)).tables().walk(va) {
        Walk::Leaf { leaf, .. } => Some(leaf),
        Walk::Invalid { .. } => None,
    }
}

crate::kernel_test!(vm_anonymous_zero_fill_charged, {
    // ADR 0057, rule 1: an anonymous object's pages start zero, from its
    // job's free memory, at the first access, which faults: Map wrote no
    // entry.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let mo = vm::anonymous(&mut sc, 4);
    vm::map(mo, s, VA, 0, 4, RW).unwrap();
    assert!(leaf(s, VA + PAGE_SIZE).is_none());
    let before = vm::charges();
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VA + PAGE_SIZE + 8;
    let u = spawn_in(&mut sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    assert!(run_until(suspended, ms(2_000)), "the load didn't end");
    assert_eq!(report::values_of(u.tcb.0).next(), Some(0));
    assert!(u.tcb.has(flag::DONE), "the thread faulted");
    // One frame, of the object's job, for the page touched; no other.
    assert_eq!(vm::charges().frames, before.frames + 1);
    let f = vm::frame(mo, 1).expect("the page touched is resident");
    assert_eq!(leaf(s, VA + PAGE_SIZE).map(|l| l.pa), Some(f));
    assert_eq!(vm::frame(mo, 0), None);
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_test!(vm_load_past_a_mapping_is_an_unmapped_fault, {
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let mo = vm::anonymous(&mut sc, 1);
    vm::map(mo, s, VA, 0, 1, R).unwrap();
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VA + PAGE_SIZE;
    let u = spawn_in(&mut sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    assert!(run_until(suspended, ms(2_000)), "no fault");
    let f = u.tcb.state().fault;
    assert_eq!(
        (f.kind, f.addr),
        (FaultKind::Unmapped as u64, VA + PAGE_SIZE)
    );
    testkit::finish(sc);
});

/// Takes every free page of the pool, threaded through their first words.
fn drain_pool() -> u64 {
    let root = pool::root_job();
    let mut head = 0;
    while let Some(p) = pool::take(root, kvm::job::Use::Frame) {
        KStore.write(p, head);
        head = p;
    }
    head
}

/// Gives back what [`drain_pool`] took.
fn refill_pool(mut head: u64) {
    let root = pool::root_job();
    while head != 0 {
        let next = KStore.read(head);
        pool::give(root, kvm::job::Use::Frame, head);
        head = next;
    }
}

crate::kernel_test!(vm_no_free_memory_is_a_memory_fault, {
    // K51: with no free memory in the job, a fault is a memory fault at
    // once, with the cause "no request", and takes nothing.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let mo = vm::anonymous(&mut sc, 1);
    vm::map(mo, s, VA, 0, 1, RW).unwrap();
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VA;
    let u = spawn_in(&mut sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    let taken = drain_pool();
    let ok = run_until(suspended, ms(2_000));
    refill_pool(taken);
    assert!(ok, "no fault");
    let f = u.tcb.state().fault;
    assert_eq!((f.kind, f.addr), (FaultKind::Memory as u64, VA));
    assert_eq!(f.extra, 1 | (kmsg::MemoryCause::NoRequest as u64) << 8);
    assert_eq!(vm::frame(mo, 0), None);
    testkit::finish(sc);
});

crate::kernel_test!(vm_device_object_maps_device_memory, {
    let mut sc = scratch(18);
    // A device piece of two pages at least: the smallest free one may be a
    // single page.
    sc.dev = Some(crate::cap::testkit::free_piece(true, 13));
    let s = sc.make(ObjectType::AddressSpace);
    let dev = vm::device(&mut sc, 13);
    assert_eq!(vm::map(dev, s, VA, 0, 2, RX), Err(Status::InvalidArgument));
    vm::map(dev, s, VA, 0, 2, RW).unwrap();
    vm::fault_in(s, VA + PAGE_SIZE, Access::Write);
    let l = leaf(s, VA + PAGE_SIZE).expect("mapped");
    assert_eq!(l.pa, base(dev) + PAGE_SIZE);
    assert_eq!(l.attr_index, MAIR_DEVICE);
    assert!(l.device_bit && l.uxn && l.pxn && !l.global);
    // The kernel never reaches it on a user's behalf.
    let t = AddressSpace::from_object(vm::space_of(s));
    assert_eq!(
        t.translate(VA + PAGE_SIZE, kmem::user::Access::Read),
        Err(kmem::user::UserError::NotRam)
    );
    vm::check(s);
    sc.finish();
});

crate::kernel_test!(vm_write_execute_refused_and_walk_finds_none, {
    // ADR 0048, rule 6: no mapping is writable and executable, and every
    // user leaf is PXN and non-global, whatever was asked.
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 8);
    assert_eq!(vm::map(mo, s, VA, 0, 1, 7), Err(Status::InvalidArgument));
    vm::map(mo, s, VA, 0, 2, RW).unwrap();
    vm::map(mo, s, VA + 0x10_0000, 2, 2, RX).unwrap();
    vm::map(mo, s, VA + 0x20_0000, 4, 4, R).unwrap();
    for va in [VA, VA + PAGE_SIZE] {
        vm::fault_in(s, va, Access::Write);
    }
    vm::fault_in(s, VA + 0x10_0000, Access::Exec);
    vm::fault_in(s, VA + 0x20_0000, Access::Read);
    // A write to the read-execute mapping, or an execute of the read-write
    // one, is an unmapped fault.
    assert_eq!(
        vm::touch(s, VA + 0x10_0000, Access::Write),
        Outcome::Unmapped
    );
    assert_eq!(vm::touch(s, VA, Access::Exec), Outcome::Unmapped);
    let mut leaves = 0;
    AddressSpace::from_object(vm::space_of(s))
        .tables()
        .for_each_leaf(&mut |va, l| {
            leaves += 1;
            assert!(!desc::violates_wx(l), "{va:#x} is W+X");
            assert!(l.pxn && !l.global && l.access_flag, "{va:#x}");
            assert_eq!(l.attr_index, MAIR_NORMAL);
        });
    assert_eq!(leaves, 4);
    vm::check(s);
    sc.finish();
});

crate::kernel_test!(vm_executable_fault_syncs_icache, {
    let syncs = || space::ICACHE_SYNCS.load(Ordering::Relaxed);
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 2);
    vm::map(mo, s, VA, 0, 1, RX).unwrap();
    vm::map(mo, s, VA + PAGE_SIZE, 1, 1, RW).unwrap();
    let before = syncs();
    vm::fault_in(s, VA + PAGE_SIZE, Access::Write);
    assert_eq!(syncs(), before);
    vm::fault_in(s, VA, Access::Exec);
    assert_eq!(syncs(), before + 1);
    // A spurious fault on the page syncs nothing again.
    assert_eq!(vm::touch(s, VA, Access::Exec), Outcome::Spurious);
    assert_eq!(syncs(), before + 1);
    sc.finish();
});

crate::kernel_test!(vm_unmap_invalidates_the_tlb, {
    // QEMU's TLB keeps a translation until a TLBI drops it, so a missing
    // invalidation reads the old page's pattern through the new mapping.
    const P1: u64 = 0x1111_2222_3333_4444;
    const P2: u64 = 0x5555_6666_7777_8888;
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let (f1, f2) = (vm::anonymous(&mut sc, 1), vm::anonymous(&mut sc, 1));
    for (f, v) in [(f1, P1), (f2, P2)] {
        let pa = vm::page(f, 0);
        KStore.write(pa, v);
    }
    vm::map(f1, s, VA, 0, 1, R).unwrap();
    vm::fault_in(s, VA, Access::Read);
    let a = AddressSpace::from_object(vm::space_of(s));
    a.activate();
    // SAFETY: mapped readable at EL0 in the active space. Test only: the
    // kernel never dereferences a user address (ADR 0048, rule 5).
    assert_eq!(unsafe { arch::ldtr_u64(VA) }, P1);
    assert_eq!(vm::unmap(s, VA, 1), Ok(()));
    vm::map(f2, s, VA, 0, 1, R).unwrap();
    vm::fault_in(s, VA, Access::Read);
    // SAFETY: as above.
    assert_eq!(
        unsafe { arch::ldtr_u64(VA) },
        P2,
        "a stale translation survived the unmap"
    );
    space::deactivate();
    sc.finish();
});

crate::kernel_test!(vm_ipc_buffer_on_a_memory_object, {
    // K29: the buffer's page is pinned in its object while registered, and
    // the kernel's writes into it mark it dirty.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let (ts, t) = idle_thread_in(&mut sc, s, 10);
    let (mo, pa) = give_buffer(&mut sc, s, ts, 0);
    let o = Obj(base(mo));
    let root = kobject::index_root(&KStore, o);
    let entry = || kvm::index::lookup(&KStore, &root, 0);
    assert!(matches!(
        entry(),
        kvm::index::Entry::Resident { pins: 1, .. }
    ));
    assert_eq!(
        kobject::read(&KStore, o).map(|r| (r.pinned, r.buffers.count)),
        Some((1, 1))
    );
    assert_eq!(object::ipc(t).buf_pa, pa);
    crate::ipc::buffer::written(t);
    assert!(matches!(
        entry(),
        kvm::index::Entry::Resident { dirty: true, .. }
    ));
    // Deleting the thread's copy unpins it.
    cap::delete(t.slot(7));
    assert!(matches!(
        entry(),
        kvm::index::Entry::Resident { pins: 0, .. }
    ));
    assert_eq!(
        kobject::read(&KStore, o).map(|r| (r.pinned, r.buffers.count)),
        Some((0, 0))
    );
    testkit::finish(sc);
});

crate::kernel_test!(vm_list_mappings_with_cursor_and_capability, {
    // K41, K42: a listing call writes what fits in one message into the
    // caller's buffer, with the next cursor, and with the write right on
    // the space yields a capability derived from the first mapping's copy.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let (ts, t) = idle_thread_in(&mut sc, s, 10);
    let (_, pa) = give_buffer(&mut sc, s, ts, 0);
    let mo = vm::anonymous(&mut sc, 1);
    let n = MAX_LISTED as u64 + 2;
    let other = sc.make(ObjectType::AddressSpace);
    for i in 0..n {
        vm::map(mo, other, VA + i * PAGE_SIZE, 0, 1, R).unwrap();
    }
    let dst = sc.take();
    syscall::list(t, sc.addr_of(other), 0, sc.addr_of(dst));
    assert_eq!(status(t).0, Status::Ok);
    let x = |i| t.with(|b| b.ctx.x[i]);
    assert_eq!(
        (x(1), x(2), x(3)),
        (MAX_LISTED as u64, VA + MAX_LISTED as u64 * PAGE_SIZE, 0)
    );
    let word = |i: u64| crate::ipc::testkit::buf(pa, kipc::msg::buffer::BUFFER_WORDS + 8 * i);
    assert_eq!((word(0), word(1), word(2), word(3) & 7), (VA, 1, 0, R));
    assert!(matches!(
        cap::cap(dst),
        Cap::MemoryObject { binding: None, rights, .. } if rights == kcap::rights::Rights::READ
    ));
    syscall::list(t, sc.addr_of(other), x(2), 0);
    assert_eq!((x(1), x(2)), (2, 0));
    // Destroying the space takes the listed capability with it.
    cap::delete(other);
    assert!(cap::cap(dst).is_null());
    testkit::finish(sc);
});

crate::kernel_test!(vm_boot_objects_are_resident_and_immutable, {
    // The boot memory objects (`vm::boot::OBJECTS`): resident, of no job;
    // the immutable ones never map writable; the seed's page, outside the
    // direct map, is never one the kernel touches.
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let image = cboot::root_slot(cboot::INITIAL_IMAGE);
    let info = cboot::root_slot(cboot::BOOT_INFO);
    let seed = cboot::root_slot(cboot::SEED);
    let info_obj = Obj(base(info));
    let rec = kobject::read(&KStore, info_obj).expect("the boot information's object");
    assert!(rec.flags.boot && rec.flags.immutable && rec.job == kvm::Job::NONE);
    // Every page is resident, as MO_INFO reports.
    assert_eq!(rec.resident, rec.size);
    assert_eq!(vm::map(info, s, VA, 0, 1, RW), Err(Status::MissingRight));
    vm::map(info, s, VA, 0, 1, R).unwrap();
    vm::fault_in(s, VA, Access::Read);
    assert_eq!(leaf(s, VA).map(|l| l.pa), Some(rec.param));
    if !cap::cap(image).is_null() {
        vm::map(image, s, VA + 0x10_0000, 0, 1, RX).unwrap();
        vm::fault_in(s, VA + 0x10_0000, Access::Exec);
    }
    if !cap::cap(seed).is_null() {
        // Mapped read-write, never executable, never an IPC buffer.
        assert_eq!(
            vm::map(seed, s, VA + 0x20_0000, 0, 1, RX),
            Err(Status::InvalidArgument)
        );
        vm::map(seed, s, VA + 0x20_0000, 0, 1, RW).unwrap();
        let (_, m) = idle_thread_in(&mut sc, s, 10);
        let r = crate::ipc::buffer::set(m, Some(seed), VA + 0x20_0000, &mut cap::budget());
        assert_eq!(r, Ok(Err(Status::NotRam)));
    }
    vm::check(s);
    sc.finish();
    // The boot objects' records outlive every scratch.
    assert!(kobject::read(&KStore, info_obj).is_some_and(|r| !r.flags.destroyed));
});

crate::kernel_test!(vm_panic_region_is_a_boot_object, {
    // The panic region's object (C73; ADR 0082, rule 8), in root slot 37 and
    // in the second page of records: four resident pages of no job, which a
    // user maps as the kernel does, non-cacheable, so no alias differs.
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let region = cboot::root_slot(cboot::PANIC_REGION);
    let Cap::MemoryObject { ptr, rights, .. } = cap::cap(region) else {
        panic!("root slot 37 has no memory object");
    };
    assert!(rights == kcap::rights::Rights::READ.union(kcap::rights::Rights::WRITE));
    let rec = kobject::read(&KStore, Obj(ptr)).expect("the panic region's object");
    assert!(rec.flags.boot && rec.flags.non_cacheable && rec.flags.outside_direct_map);
    assert!(!rec.flags.immutable && rec.job == kvm::Job::NONE);
    assert_eq!((rec.size, rec.resident, rec.param), (4, 4, 0x4800_0000));
    // Never code, and no more of the region than the kernel took.
    assert_eq!(
        vm::map(region, s, VA, 0, 1, RX),
        Err(Status::InvalidArgument)
    );
    assert!(vm::map(region, s, VA, 0, 5, RW).is_err());
    vm::map(region, s, VA, 0, 4, RW).unwrap();
    for i in 0..4 {
        let va = VA + i * PAGE_SIZE;
        vm::fault_in(s, va, Access::Write);
        let l = leaf(s, va).expect("mapped");
        assert_eq!((l.pa, l.attr_index), (rec.param + i * PAGE_SIZE, MAIR_NC));
    }
    // Never an IPC buffer: the kernel would reach it through the direct map.
    let (_, m) = idle_thread_in(&mut sc, s, 10);
    let r = crate::ipc::buffer::set(m, Some(region), VA, &mut cap::budget());
    assert_eq!(r, Ok(Err(Status::NotRam)));
    vm::check(s);
    sc.finish();
});

crate::kernel_test!(vm_disk_key_page_is_a_boot_object, {
    // The page with the disk's key (C22), in root slot 38 and record 9.
    key_page_is_a_boot_object(cboot::DISK_KEY, 39, crate::testing::disk_key());
});

crate::kernel_test!(vm_slot_key_page_is_a_boot_object, {
    // The page with the genesis slot's key (C25), in root slot 39 and record
    // 10: as the disk's.
    key_page_is_a_boot_object(cboot::SLOT_KEY, 40, crate::testing::slot_key());
});

/// The page with a key in root slot `root`, whose original is in slot
/// `original`: one resident page of no job, which every user maps
/// non-cacheable, and at which the kernel looks for nobody. If the boot has
/// none (`given`), both slots are empty.
fn key_page_is_a_boot_object(root: u64, original: u64, given: bool) {
    let page = cboot::root_slot(root);
    if !given {
        assert!(cap::cap(page).is_null(), "root slot {root} is full");
        assert!(cap::cap(cboot::original(original)).is_null());
        return;
    }
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let Cap::MemoryObject { ptr, rights, .. } = cap::cap(page) else {
        panic!("root slot {root} has no memory object");
    };
    assert!(rights == kcap::rights::Rights::READ.union(kcap::rights::Rights::WRITE));
    let rec = kobject::read(&KStore, Obj(ptr)).expect("the page's object");
    assert!(rec.flags.boot && rec.flags.non_cacheable && rec.flags.outside_direct_map);
    assert!(!rec.flags.immutable && rec.job == kvm::Job::NONE);
    assert_eq!((rec.size, rec.resident), (1, 1));
    assert_eq!(vm::map(page, s, VA, 0, 1, RX), Err(Status::InvalidArgument));
    assert!(vm::map(page, s, VA, 0, 2, RW).is_err());
    vm::map(page, s, VA, 0, 1, RW).unwrap();
    vm::fault_in(s, VA, Access::Write);
    let l = leaf(s, VA).expect("mapped");
    assert_eq!((l.pa, l.attr_index), (rec.param, MAIR_NC));
    // Never an IPC buffer: the kernel would reach it through the direct map.
    let (_, m) = idle_thread_in(&mut sc, s, 10);
    let r = crate::ipc::buffer::set(m, Some(page), VA, &mut cap::budget());
    assert_eq!(r, Ok(Err(Status::NotRam)));
    // Nor does the kernel read a word there for a wait or a wake. Whoever may
    // wait could otherwise ask it for the key, 32 bits at a time.
    let base = vm::space_of(s);
    let wait = kvm::wordwait::wait(&mut KStore, m.0, base, VA, 8, 0);
    assert_eq!(wait.err(), Some(Status::NotRam));
    let wake = kvm::wordwait::wake(&mut KStore, base, VA, 1, &mut cap::budget());
    assert_eq!(wake.err(), Some(Status::NotRam));
    vm::check(s);
    sc.finish();
}

crate::kernel_test!(vm_pool_accounts_for_every_page, {
    // The pool's free pages and its charges add up across a test's work,
    // and every page comes back (`Scratch::finish` checks the charges).
    let free = pool::free_pages();
    let c = vm::charges();
    let mut sc = scratch(18);
    let s = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 16);
    vm::map(mo, s, VA, 0, 16, RW).unwrap();
    for i in 0..16 {
        vm::fault_in(s, VA + i * PAGE_SIZE, Access::Write);
    }
    let d = vm::charges();
    let used = d.total() - c.total();
    assert_eq!(pool::free_pages() + used, free);
    sc.finish();
    assert_eq!(pool::free_pages(), free);
    assert_eq!(vm::charges(), c);
});

crate::kernel_test!(vm_calls_check_their_arguments_first, {
    // The decoded calls, as the test trap reaches them: every argument
    // before any lookup.
    let mut sc = scratch(18);
    let (_, t) = idle_thread(&mut sc, 10);
    let s = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 4);
    let map = |va, off, pages, rights, timeout| {
        let a = MapArgs {
            va,
            offset: off,
            pages,
            rights,
            timeout,
        };
        syscall::map(t, sc.addr_of(mo), sc.addr_of(s), &a);
        status(t).0
    };
    assert_eq!(map(VA + 1, 0, 1, R, 0), Status::InvalidArgument);
    assert_eq!(map(VA, 0, 0, R, 0), Status::InvalidArgument);
    assert_eq!(map(VA, 3, 2, R, 0), Status::InvalidArgument);
    assert_eq!(
        map(VA, 0, 1, R, kvm::MAX_TIMEOUT + 1),
        Status::InvalidArgument
    );
    assert_eq!(
        map(VA, 0, 1, R, kvm::args::DEFAULT_TIMEOUT),
        Status::InvalidArgument
    );
    assert_eq!(map(VA, 0, 1, R, 0), Status::Ok);
    assert_eq!(map(VA, 0, 1, R, 0), Status::Busy);
    let dst = sc.take();
    syscall::mo_create(
        t,
        vm::untyped_address(sc.ram),
        0,
        sc.addr_of(dst),
        &mut cap::budget(),
    )
    .unwrap();
    assert_eq!(status(t).0, Status::InvalidArgument);
    syscall::mo_create(
        t,
        vm::untyped_address(sc.ram),
        3,
        sc.addr_of(dst),
        &mut cap::budget(),
    )
    .unwrap();
    assert_eq!(status(t).0, Status::Ok);
    syscall::mo_info(t, sc.addr_of(dst));
    assert_eq!(status(t).0, Status::Ok);
    assert_eq!(t.with(|b| (b.ctx.x[1], b.ctx.x[3])), (3, 0));
    syscall::unmap(t, sc.addr_of(s), VA, 1, &mut cap::budget()).unwrap();
    assert_eq!(status(t).0, Status::Ok);
    // A piece with children can't feed the pool.
    syscall::pool_give(t, vm::untyped_address(sc.ram), &mut cap::budget()).unwrap();
    assert_eq!(status(t).0, Status::InvalidArgument);
    sc.finish();
});

crate::kernel_test!(vm_list_needs_the_read_right, {
    // ADR 0049's rights for address spaces: read lists descriptions, so a
    // capability without it lists nothing.
    let mut sc = scratch(18);
    let s = test_space(&mut sc);
    let (ts, t) = idle_thread_in(&mut sc, s, 10);
    let _ = give_buffer(&mut sc, s, ts, 0);
    let other = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 1);
    vm::map(mo, other, VA, 0, 1, R).unwrap();
    let wo = sc.take();
    kcap::ops::mint(
        &mut cap::DirectSlots,
        other,
        wo,
        kcap::rights::Rights::WRITE,
        kcap::ops::MintData::None,
    )
    .unwrap();
    syscall::list(t, sc.addr_of(wo), 0, 0);
    assert_eq!(status(t).0, Status::MissingRight);
    syscall::list(t, sc.addr_of(other), 0, 0);
    assert_eq!(status(t).0, Status::Ok);
    assert_eq!(t.with(|b| (b.ctx.x[1], b.ctx.x[2])), (1, 0));
    testkit::finish(sc);
});

crate::kernel_test!(vm_list_reports_a_yield_it_could_not_make, {
    // K41, K42: a mapping made from a capability one level above the
    // deepest holds its copy at the deepest level, which can have no child.
    // The listing still succeeds, and x3 says the yield was refused, so the
    // caller never takes an empty slot for a capability.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let (ts, t) = idle_thread_in(&mut sc, s, 10);
    let _ = give_buffer(&mut sc, s, ts, 0);
    let other = sc.make(ObjectType::AddressSpace);
    let mo = vm::anonymous(&mut sc, 1);
    // The capability stays at that depth: Map links its copy into the
    // slot, so an earlier copy of the slot can't be written back.
    let mut sl = kcap::slot::read(&cap::DirectSlots, mo);
    sl.depth = kcap::slot::MAX_DEPTH - 1;
    kcap::slot::write(&mut cap::DirectSlots, mo, &sl);
    vm::map(mo, other, VA, 0, 1, R).unwrap();
    let dst = sc.take();
    syscall::list(t, sc.addr_of(other), 0, sc.addr_of(dst));
    assert_eq!(status(t).0, Status::Ok);
    let x = |i| t.with(|b| b.ctx.x[i]);
    assert_eq!((x(1), x(2)), (1, 0));
    assert_eq!(x(3), Status::InvalidArgument as u64);
    assert!(cap::cap(dst).is_null(), "no capability was made");
    // Without a destination, there is nothing to refuse.
    syscall::list(t, sc.addr_of(other), 0, 0);
    assert_eq!((status(t).0, x(1), x(3)), (Status::Ok, 1, 0));
    testkit::finish(sc);
});

crate::kernel_test!(vm_pager_create_refuses_a_too_deep_endpoint, {
    // K30: an endpoint whose capability is at the deepest level can have no
    // copy in slot 1, so the call is refused at once, with nothing made.
    let mut sc = scratch(20);
    let (_, t) = idle_thread(&mut sc, 10);
    let ep = testkit::endpoint(&mut sc);
    let mut sl = kcap::slot::read(&cap::DirectSlots, ep);
    let was = sl.depth;
    sl.depth = kcap::slot::MAX_DEPTH;
    kcap::slot::write(&mut cap::DirectSlots, ep, &sl);
    let dst = sc.take();
    let create = |dst: SlotRef| {
        syscall::pager_create(
            t,
            vm::untyped_address(sc.ram),
            sc.addr_of(ep),
            4,
            100,
            0,
            sc.addr_of(dst),
            &mut cap::budget(),
        )
        .unwrap();
        status(t).0
    };
    let c = vm::charges();
    assert_eq!(create(dst), Status::InvalidArgument);
    assert!(cap::cap(dst).is_null(), "nothing made");
    assert_eq!(vm::charges(), c);
    sl.depth = was;
    kcap::slot::write(&mut cap::DirectSlots, ep, &sl);
    assert_eq!(create(dst), Status::Ok);
    assert!(matches!(cap::cap(dst), Cap::Pager { .. }));
    testkit::finish(sc);
});

crate::kernel_test!(vm_retype_calls_split_ram_and_device, {
    // K30; ADR 0048, rule 1; ADR 0057, rule 1. MO_CREATE and PAGER_CREATE
    // take RAM untyped memory and DEVICE_CREATE device untyped memory, and
    // each refuses the other kind with "not RAM". The capability calls'
    // retype makes neither kind of memory object. DEVICE_CREATE checks the
    // size only: the retype resets a piece whose objects were all deleted,
    // so it makes the piece's full size again, and a piece without room is
    // "no memory".
    let mut sc = scratch(20);
    sc.dev = Some(crate::cap::testkit::free_piece(true, 13));
    let (_, t) = idle_thread(&mut sc, 10);
    let (ram, dev) = (sc.ram, sc.dev());
    let Cap::Untyped { bits: ub, .. } = cap::cap(dev) else {
        panic!("the device piece isn't untyped")
    };
    for ty in [ObjectType::MemoryObject, ObjectType::PagerObject] {
        assert!(matches!(
            sc.try_make(ram, ty, 1),
            Err(kcap::ops::Error::BadType)
        ));
    }
    let ep = testkit::endpoint(&mut sc);
    let (one, two) = (sc.take(), sc.take());
    let (ra, da) = (vm::untyped_address(ram), vm::untyped_address(dev));
    let mo_create = |ut, dst: SlotRef| {
        syscall::mo_create(t, ut, 1, sc.addr_of(dst), &mut cap::budget()).unwrap();
        status(t).0
    };
    let pager_create = |ut, dst: SlotRef| {
        syscall::pager_create(
            t,
            ut,
            sc.addr_of(ep),
            1,
            100,
            0,
            sc.addr_of(dst),
            &mut cap::budget(),
        )
        .unwrap();
        status(t).0
    };
    let device_create = |ut, bits, dst: SlotRef| {
        syscall::device_create(t, ut, bits, sc.addr_of(dst), &mut cap::budget()).unwrap();
        status(t).0
    };
    assert_eq!(mo_create(da, one), Status::NotRam);
    assert_eq!(pager_create(da, one), Status::NotRam);
    assert_eq!(device_create(ra, 12, one), Status::NotRam);
    assert_eq!(device_create(sc.addr_of(ep), 12, one), Status::WrongKind);
    for bits in [0, 11, 48, u64::from(ub) + 1] {
        assert_eq!(
            device_create(da, bits, one),
            Status::InvalidArgument,
            "{bits}"
        );
    }
    assert!(cap::cap(one).is_null(), "nothing made");
    for _ in 0..2 {
        // The whole piece.
        assert_eq!(device_create(da, u64::from(ub), one), Status::Ok);
        assert!(matches!(cap::cap(one), Cap::DeviceMemory { .. }));
        assert_eq!(base(one), base(dev));
        // No room left.
        assert_eq!(device_create(da, 12, two), Status::NoMemory);
        assert!(cap::cap(two).is_null());
        // Deleted, the piece has no children, and its watermark is still
        // its top: the next retype resets it first.
        cap::delete(one);
        assert_eq!(crate::cap::testkit::watermark(dev), 1 << ub);
    }
    assert_eq!(device_create(da, 12, one), Status::Ok);
    testkit::finish(sc);
});

crate::kernel_test!(vm_pager_create_immutable_drops_write, {
    // ADR 0057, rule 1: PAGER_CREATE's immutable flag (bit 0) marks the
    // record, and leaves the pager capability with read alone, so no
    // memory-object capability derived from it can write, and no mapping
    // of the object can be writable.
    let mut sc = scratch(20);
    let s = test_space(&mut sc);
    let (_, t) = idle_thread(&mut sc, 10);
    let ep = testkit::endpoint(&mut sc);
    let pc = sc.take();
    syscall::pager_create(
        t,
        vm::untyped_address(sc.ram),
        sc.addr_of(ep),
        4,
        100,
        1,
        sc.addr_of(pc),
        &mut cap::budget(),
    )
    .unwrap();
    assert_eq!(status(t).0, Status::Ok);
    assert_eq!(cap::identify(pc).1, kcap::rights::Rights::READ);
    let rec = kobject::read(&KStore, vm::obj(pc)).expect("made");
    assert!(rec.flags.immutable);
    let mo = sc.take();
    syscall::mo_derive(t, sc.addr_of(pc), sc.addr_of(mo), 3);
    assert_eq!(status(t).0, Status::Ok);
    assert!(!cap::identify(mo).1.contains(kcap::rights::Rights::WRITE));
    let map = |rights| {
        let a = MapArgs {
            va: VA,
            offset: 0,
            pages: 1,
            rights,
            timeout: 0,
        };
        syscall::map(t, sc.addr_of(mo), sc.addr_of(s), &a);
        status(t).0
    };
    assert_eq!(map(RW), Status::MissingRight);
    assert_eq!(map(R), Status::Ok);
    testkit::finish(sc);
});

/// Makes trap call `num` from an EL0 thread of the space in `s`, with x0 to
/// x7 `regs`, through the test trap's decode: its x0 to x3. The thread and
/// its context go at once, so the boot core's share has room for the next.
fn trap_all(sc: &mut Scratch, s: SlotRef, num: u64, regs: [u64; 8]) -> [u64; 4] {
    let mut spec = Spec::of(Program::TrapAll);
    spec.args.copy_from_slice(&regs[..3]);
    spec.more.copy_from_slice(&regs[3..]);
    spec.call = num;
    let u = spawn_in(sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    assert!(run_until(suspended, ms(5_000)), "call {num} didn't end");
    assert!(u.tcb.has(flag::DONE), "call {num} faulted");
    let mut out = [0; 4];
    for (o, v) in out.iter_mut().zip(report::values_of(u.tcb.0)) {
        *o = v;
    }
    assert_eq!(report::count_of(u.tcb.0), 4, "call {num}'s reports");
    cap::delete(u.thread);
    cap::delete(u.context);
    out
}

/// The status in a result's x0.
fn st(w: u64) -> Status {
    Status::from_word(w)
        .unwrap_or_else(|| panic!("x0 holds {w:#x}, no status"))
        .0
}

crate::kernel_test!(vm_trap_decodes_every_c15_call, {
    // The test trap (kernel specification, "The test trap";
    // `crate::testing::trap`'s table): each C15 call made from EL0, its
    // argument registers set to distinct values, reaches
    // `crate::vm::syscall` with each argument where the table says, and
    // its results come back in x0 to x3. SUPPLY, WORD_WAIT and WORD_WAKE
    // are the pager's and the word waits' EL0 tests.
    use crate::testing::trap as tr;
    let mut sc = scratch(20);
    sc.dev = Some(crate::cap::testkit::free_piece(true, 12));
    let s = test_space(&mut sc);
    let a_s = sc.addr_of(s);
    let (ra, da) = (vm::untyped_address(sc.ram), vm::untyped_address(sc.dev()));
    // POOL_GIVE, x0: a piece with children can't feed the pool.
    let r = trap_all(&mut sc, s, tr::POOL_GIVE, [ra, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::InvalidArgument);
    // POOL_INFO: x1 to x3.
    let r = trap_all(&mut sc, s, tr::POOL_INFO, [0; 8]);
    let c = vm::charges();
    assert_eq!(st(r[0]), Status::Ok);
    assert_eq!(r[1..], [pool::free_pages(), c.frames, c.slab_pages]);
    // MO_CREATE, x0 to x2; MO_INFO, x0, and x1 to x3.
    let mo = sc.take();
    let a_mo = sc.addr_of(mo);
    let r = trap_all(&mut sc, s, tr::MO_CREATE, [ra, 3, a_mo, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    let rec = kobject::read(&KStore, vm::obj(mo)).expect("made");
    assert_eq!((rec.size, rec.flags.kind), (3, kobject::Kind::Anonymous));
    let r = trap_all(&mut sc, s, tr::MO_INFO, [a_mo, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(r, [Status::Ok as u64, 3, rec.flags.encode(), 0]);
    // DEVICE_CREATE, x0 to x2.
    let dev = sc.take();
    let a_dev = sc.addr_of(dev);
    let r = trap_all(
        &mut sc,
        s,
        tr::DEVICE_CREATE,
        [da, 12, a_dev, 0, 0, 0, 0, 0],
    );
    assert_eq!(st(r[0]), Status::Ok);
    assert!(matches!(cap::cap(dev), Cap::DeviceMemory { bits: 12, .. }));
    // PAGER_CREATE, x0 to x5; MO_DERIVE, x0 to x2.
    let ep = testkit::endpoint(&mut sc);
    let a_ep = sc.addr_of(ep);
    let pc = sc.take();
    let a_pc = sc.addr_of(pc);
    let r = trap_all(
        &mut sc,
        s,
        tr::PAGER_CREATE,
        [ra, a_ep, 2, 100, 1, a_pc, 0, 0],
    );
    assert_eq!(st(r[0]), Status::Ok);
    let prec = kobject::read(&KStore, vm::obj(pc)).expect("made");
    assert_eq!(
        (prec.size, prec.param, prec.flags.immutable),
        (2, 100, true)
    );
    assert_eq!(cap::identify(pc).1, kcap::rights::Rights::READ);
    let md = sc.take();
    let a_md = sc.addr_of(md);
    let r = trap_all(&mut sc, s, tr::MO_DERIVE, [a_pc, a_md, 1, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    assert_eq!(cap::identify(md).1, kcap::rights::Rights::READ);
    // MAP, x0 to x6: pages 1 and 2 of the anonymous object.
    let r = trap_all(&mut sc, s, tr::MAP, [a_mo, a_s, VA, 1, 2, RW, 7, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    let (_, m) = kvm::space::find(&KStore, vm::space_of(s), VA).expect("mapped");
    assert_eq!((m.va, m.offset, m.pages, m.timeout), (VA, 1, 2, 7));
    assert!(m.flags.write && !m.flags.exec);
    // DECOMMIT, x0 to x2: page 2, written through the mapping.
    vm::fault_in(s, VA + PAGE_SIZE, Access::Write);
    assert!(vm::frame(mo, 2).is_some());
    let r = trap_all(&mut sc, s, tr::DECOMMIT, [a_mo, 2, 1, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    assert_eq!(vm::frame(mo, 2), None);
    // LIST, x0 to x2: this thread has no IPC buffer.
    let r = trap_all(&mut sc, s, tr::LIST, [a_s, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::InvalidArgument);
    // UNMAP, x0 to x2.
    let before = vm::mappings(s);
    let r = trap_all(&mut sc, s, tr::UNMAP, [a_s, VA, 2, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    assert_eq!(vm::mappings(s), before - 1);
    // CLONE, x0 to x4: pages 1 and 2.
    let cl = sc.take();
    let a_cl = sc.addr_of(cl);
    let r = trap_all(&mut sc, s, tr::CLONE, [a_mo, ra, 1, 2, a_cl, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    assert!(kvm::clone::is_clone_of(
        &KStore,
        vm::obj(cl),
        vm::obj(mo),
        1,
        2
    ));
    // The pager calls, on the immutable object: READ_AHEAD, x0 to x2, and
    // x1 and x2; QUERY, x0 to x3, and x1 to x3.
    let pa = a_pc;
    let r = trap_all(&mut sc, s, tr::READ_AHEAD, [pa, 0, 2, 0, 0, 0, 0, 0]);
    assert_eq!(r[..3], [Status::Ok as u64, 0b11, 0]);
    let r = trap_all(&mut sc, s, tr::QUERY, [pa, 0, 2, 2, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::InvalidArgument, "flags in x3");
    let r = trap_all(&mut sc, s, tr::QUERY, [pa, 0, 2, 1, 0, 0, 0, 0]);
    assert_eq!(r, [Status::Ok as u64, 0, 0, 0]);
    // FAIL, x0 to x2 and the key in x3 to x7: its last four octets must
    // be zero, so x7 is read.
    let key = [0x1111_1111_1111_1111u64; 4];
    let tail = 1u64 << 48 | 9 << 32;
    let r = trap_all(
        &mut sc,
        s,
        tr::FAIL,
        [pa, 0, 1, key[0], key[1], key[2], key[3], tail | 1],
    );
    assert_eq!(st(r[0]), Status::InvalidArgument, "x7");
    let r = trap_all(
        &mut sc,
        s,
        tr::FAIL,
        [pa, 0, 1, key[0], key[1], key[2], key[3], tail],
    );
    assert_eq!(r[..3], [Status::Ok as u64, 1, 0]);
    // CLEAN and EVICT, x0 to x2: Evict drops page 1, still pending.
    let r = trap_all(&mut sc, s, tr::CLEAN, [pa, 0, 2, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    let r = trap_all(&mut sc, s, tr::EVICT, [pa, 1, 1, 0, 0, 0, 0, 0]);
    assert_eq!(st(r[0]), Status::Ok);
    let r = trap_all(&mut sc, s, tr::READ_AHEAD, [pa, 0, 2, 0, 0, 0, 0, 0]);
    assert_eq!(r[..3], [Status::Ok as u64, 0b11, 0], "both absent again");
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_test!(vm_trap_clone_made_again_under_force_preempt, {
    // K23: an EL0 CLONE stopped at every preemption point is made again
    // from its SVC, finds its destination holding the clone it made, and
    // goes on (`crate::vm::syscall::clone`).
    use crate::testing::trap::{CLONE, FORCE_PREEMPT};
    const PAGES: u64 = 160;
    let mut sc = scratch(21);
    let s = test_space(&mut sc);
    let mo = vm::anonymous(&mut sc, PAGES);
    vm::map(mo, s, VA, 0, PAGES, RW).unwrap();
    for p in 0..PAGES {
        vm::fault_in(s, VA + p * PAGE_SIZE, Access::Write);
    }
    let cl = sc.take();
    let regs = [
        sc.addr_of(mo),
        vm::untyped_address(sc.ram),
        0,
        PAGES,
        sc.addr_of(cl),
        0,
        0,
        0,
    ];
    let restarts = crate::sched::percore::this_core().stats.restarts;
    FORCE_PREEMPT.store(true, Ordering::Relaxed);
    let r = trap_all(&mut sc, s, CLONE, regs);
    FORCE_PREEMPT.store(false, Ordering::Relaxed);
    assert_eq!(st(r[0]), Status::Ok);
    assert!(
        crate::sched::percore::this_core().stats.restarts > restarts,
        "never made again"
    );
    assert!(kvm::clone::is_clone_of(
        &KStore,
        vm::obj(cl),
        vm::obj(mo),
        0,
        PAGES
    ));
    for p in [0, PAGES / 2, PAGES - 1] {
        assert!(matches!(
            kvm::index::lookup(&KStore, &kobject::index_root(&KStore, vm::obj(cl)), p),
            kvm::index::Entry::Shared(_)
        ));
    }
    kvm::check::object(&KStore, vm::obj(cl)).unwrap();
    vm::check(s);
    testkit::finish(sc);
});
