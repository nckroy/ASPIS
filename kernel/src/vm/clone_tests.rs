// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of copy-on-write clones, decommit and destruction (ADR
//! 0057, rules 4 and 8; kernel specification, "Copy-on-write clones",
//! "Decommit", K29, K46, K47): the logic is tested on the host, in `kvm`;
//! these check it on the kernel's records, tables and TLB, with EL0
//! threads that read what each mapping shows.
//!
//! Every step is ordered by handshakes (a thread's end or fault), never by
//! elapsed time. Every object here is the root job's: the tests of two
//! jobs are the host's, and the job module's (`crate::job::tests`).

use super::store::KStore;
use super::testkit::{self as vm, RW};
use crate::cap::testkit::{Scratch, base};
use crate::cap::{self, budget};
use crate::ipc::object as ipc_object;
use crate::ipc::testkit::idle_thread_in;
use crate::sched::fault::Kind as FaultKind;
use crate::sched::object::{Tcb, flag};
use crate::sched::testkit::{self, Spec, make_room, ms, space as test_space, spawn_in};
use crate::testing::audit::audit;
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::preempt::{Always, Budget, Preempted};
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kmem::table::Walk;
use kmem::untyped::ObjectType;
use kvm::fault::Access;
use kvm::index::Entry;
use kvm::{Obj, PhysWords, object};

const VA: u64 = 0x0100_0000;
const VB: u64 = 0x0200_0000;

fn scratch() -> Scratch {
    make_room();
    report::clear();
    Scratch::new(20)
}

/// The thread a test watches.
static WATCHED: AtomicU64 = AtomicU64::new(0);

fn w_suspended() -> bool {
    !Tcb(WATCHED.load(Ordering::Relaxed)).has(flag::RESUMED)
}

/// What an EL0 load at `va` of the space in `s` sees: the word, or the
/// kind of fault it took.
fn load(sc: &mut Scratch, s: SlotRef, va: u64) -> Result<u64, u64> {
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = va;
    let u = spawn_in(sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    report::clear();
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    let seen = if u.tcb.has(flag::DONE) {
        Ok(report::values_of(u.tcb.0).next().expect("a report"))
    } else {
        Err(u.tcb.state().fault.kind)
    };
    // The thread and its context go at once, so the boot core's share
    // (C12's check, 0051 rule 5) has room for the next load.
    cap::delete(u.thread);
    cap::delete(u.context);
    seen
}

/// What an EL0 store of `v` at `va` of the space in `s` came to: done, or
/// the kind of fault it took. Unlike [`store`], it goes through the boot
/// core's TLB, which every EL0 thread of the space shares.
fn el0_store(sc: &mut Scratch, s: SlotRef, va: u64, v: u64) -> Result<(), u64> {
    let mut spec = Spec::of(Program::Store);
    spec.args[0] = va;
    spec.args[1] = v;
    let u = spawn_in(sc, s, spec);
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    assert!(run_until(w_suspended, ms(5_000)), "the store didn't end");
    let seen = if u.tcb.has(flag::DONE) {
        Ok(())
    } else {
        Err(u.tcb.state().fault.kind)
    };
    cap::delete(u.thread);
    cap::delete(u.context);
    seen
}

/// The frame the entry for `va` of the space in `s` maps, if any.
fn mapped_frame(s: SlotRef, va: u64) -> Option<(u64, bool)> {
    let sp = crate::mm::space::AddressSpace::from_object(vm::space_of(s));
    match sp.tables().walk(va) {
        Walk::Leaf { leaf, .. } => Some((leaf.pa, leaf.el0_write)),
        Walk::Invalid { .. } => None,
    }
}

/// Faults `va` of the space in `s` in for writing from the kernel's side,
/// then writes `v` into its first word through the direct map, as a
/// thread's store would.
fn store(s: SlotRef, va: u64, v: u64) {
    for _ in 0..4 {
        if let Some((pa, true)) = mapped_frame(s, va) {
            KStore.write(pa, v);
            return;
        }
        vm::fault_in(s, va, Access::Write);
    }
    panic!("the store at {va:#x} never mapped");
}

/// An anonymous object of `pages` pages mapped read-write at [`VA`] of a
/// new space, with page i holding `base + i` in its first word: the
/// object's and the space's capabilities.
fn filled(sc: &mut Scratch, pages: u64, base_value: u64) -> (SlotRef, SlotRef) {
    let s = test_space(sc);
    let mo = vm::anonymous(sc, pages);
    vm::map(mo, s, VA, 0, pages, RW).unwrap();
    for i in 0..pages {
        store(s, VA + i * PAGE_SIZE, base_value + i);
    }
    (mo, s)
}

/// Clones `pages` pages from `offset` of the object in `src` into a new
/// clone of the root job, made from the scratch's RAM, as CLONE does,
/// made again after each preemption under `budget`.
fn clone_with<P: kcap::preempt::Pending>(
    sc: &mut Scratch,
    src: SlotRef,
    offset: u64,
    pages: u64,
    mut budget: impl FnMut() -> Budget<P>,
) -> (Status, SlotRef) {
    let root = super::pool::root_job();
    let plan = kvm::clone::check(&KStore, src, root, offset, pages)
        .unwrap_or_else(|e| panic!("can't clone: {e:?}"));
    let d = sc.take();
    loop {
        match super::syscall::retype_into(sc.ram, ObjectType::MemoryObject, d, &mut budget()) {
            Ok(r) => {
                r.unwrap_or_else(|e| panic!("can't make the clone's record: {e:?}"));
                break;
            }
            Err(Preempted) => continue,
        }
    }
    let x = Obj(base(d));
    let mut r = kvm::clone::start(&mut KStore, x, &plan, root, offset, pages, &mut budget());
    while r.is_err() {
        let plan = kvm::clone::check(&KStore, src, root, offset, pages)
            .unwrap_or_else(|e| panic!("a check failed when made again: {e:?}"));
        assert!(kvm::clone::is_clone_of(
            &KStore,
            x,
            plan.source,
            offset,
            pages
        ));
        r = kvm::clone::continue_clone(&mut KStore, plan.source, x, offset, pages, &mut budget());
    }
    (r.unwrap_or(Status::Busy), d)
}

fn clone(sc: &mut Scratch, src: SlotRef, offset: u64, pages: u64) -> SlotRef {
    let (st, d) = clone_with(sc, src, offset, pages, budget);
    assert_eq!(st, Status::Ok);
    d
}

fn entry(mo: SlotRef, page: u64) -> Entry {
    let o = Obj(base(mo));
    kvm::index::lookup(&KStore, &object::index_root(&KStore, o), page)
}

fn check(spaces: &[SlotRef], objects: &[SlotRef]) {
    for &s in spaces {
        vm::check(s);
    }
    let objs: [Obj; 8] = core::array::from_fn(|i| objects.get(i).map_or(Obj(0), |&m| vm::obj(m)));
    for &o in objs.iter().take(objects.len()) {
        kvm::check::object(&KStore, o).unwrap_or_else(|e| panic!("{:#x}: {e:?}", o.0));
    }
    kvm::check::shares(&KStore, &objs[..objects.len()], &mut [(0, 0); 256])
        .unwrap_or_else(|e| panic!("{e:?}"));
}

/// Deletes the object whose capability is in `mo`: its mappings, then it.
fn destroy(mo: SlotRef) {
    cap::revoke(mo);
    cap::delete(mo);
}

crate::kernel_test!(vm_snapshot_clone_diverges, {
    // ADR 0057, rule 4: a fork in miniature. The clone shares the
    // original's frames through share records; a write on either side
    // copies the page into the writer's object, and neither sees the
    // other's later writes.
    let mut sc = scratch();
    let (mo, s1) = filled(&mut sc, 3, 0x100);
    let c = clone(&mut sc, mo, 0, 3);
    assert!(matches!(entry(c, 1), Entry::Shared(_)));
    assert_eq!(
        mapped_frame(s1, VA).map(|(_, w)| w),
        Some(false),
        "write-protected"
    );
    let s2 = test_space(&mut sc);
    vm::map(c, s2, VB, 0, 3, RW).unwrap();
    assert_eq!(load(&mut sc, s2, VB + PAGE_SIZE), Ok(0x101));
    let before = vm::charges().frames;
    store(s2, VB + PAGE_SIZE, 0x201);
    assert_eq!(vm::charges().frames, before + 1, "one copy, in the writer");
    store(s1, VA + 2 * PAGE_SIZE, 0x302);
    assert_eq!(load(&mut sc, s1, VA + PAGE_SIZE), Ok(0x101));
    assert_eq!(load(&mut sc, s2, VB + PAGE_SIZE), Ok(0x201));
    assert_eq!(load(&mut sc, s2, VB + 2 * PAGE_SIZE), Ok(0x102));
    assert_eq!(load(&mut sc, s1, VA + 2 * PAGE_SIZE), Ok(0x302));
    check(&[s1, s2], &[mo, c]);
    testkit::finish(sc);
});

crate::kernel_test!(vm_snapshot_clone_invalidates_el0_entries, {
    // ADR 0057, rule 4, through the TLB: an EL0 store leaves a writable
    // translation in the core's TLB; the snapshot write-protects the
    // original's entry and must invalidate it, so the next EL0 store
    // faults and copies, and the clone keeps what it saw.
    let mut sc = scratch();
    let (mo, s1) = filled(&mut sc, 1, 0x100);
    assert_eq!(el0_store(&mut sc, s1, VA, 0x111), Ok(()));
    let c = clone(&mut sc, mo, 0, 1);
    assert_eq!(el0_store(&mut sc, s1, VA, 0x222), Ok(()));
    let s2 = test_space(&mut sc);
    vm::map(c, s2, VB, 0, 1, RW).unwrap();
    assert_eq!(
        load(&mut sc, s2, VB),
        Ok(0x111),
        "the clone kept its snapshot"
    );
    assert_eq!(load(&mut sc, s1, VA), Ok(0x222));
    check(&[s1, s2], &[mo, c]);
    testkit::finish(sc);
});

crate::kernel_test!(vm_cow_break_reaches_every_mapping, {
    // K47: a write to a shared page of an object mapped in three spaces
    // replaces the old frame in all of them before the new one is mapped
    // writable, under forced preemption: no space reads a stale page.
    let mut sc = scratch();
    let (mo, s1) = filled(&mut sc, 1, 0x10);
    let c = clone(&mut sc, mo, 0, 1);
    let spaces = [
        test_space(&mut sc),
        test_space(&mut sc),
        test_space(&mut sc),
    ];
    for &s in &spaces {
        vm::map(c, s, VB, 0, 1, RW).unwrap();
        assert_eq!(load(&mut sc, s, VB), Ok(0x10));
    }
    let sp = vm::space_of(spaces[0]);
    let every = || Budget::with_threshold(Always, 1);
    // The write starts the break and stops at its first preemption point;
    // the access, taken again, helps the break to its end, one unit a
    // time, as a fault's help does, then maps the new frame.
    let first = kvm::fault::resolve_with(&mut KStore, sp, VB, Access::Write, &mut every());
    assert!(first.is_err(), "the break took no preemption point");
    let c_obj = vm::obj(c);
    let mut n = 0;
    while kvm::range::run(&mut KStore, c_obj, &mut every()).is_err() {
        audit();
        check(&[s1, spaces[0], spaces[1], spaces[2]], &[mo, c]);
        n += 1;
        assert!(n < 64, "the break never ended");
    }
    for &s in &spaces {
        assert!(
            mapped_frame(s, VB).is_none(),
            "an entry of the old frame stayed"
        );
    }
    store(spaces[0], VB, 0x20);
    for &s in &spaces {
        assert_eq!(load(&mut sc, s, VB), Ok(0x20));
    }
    assert_eq!(load(&mut sc, s1, VA), Ok(0x10));
    check(&[s1, spaces[0], spaces[1], spaces[2]], &[mo, c]);
    testkit::finish(sc);
});

crate::kernel_test!(vm_read_through_clone_sees_supply, {
    // ADR 0057, rule 4: a clone of a pager-backed object reads through to
    // it: until the clone writes a page, it sees the original's page as it
    // is now; a write copies it into the clone.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 2, ep, vm::TIMEOUT);
    let rmo = vm::derive(&mut sc, pc);
    let r = vm::obj(pc);
    let f = put_page(r, 0, 0xa0);
    let c = clone(&mut sc, rmo, 0, 2);
    let s = test_space(&mut sc);
    vm::map(c, s, VB, 0, 2, RW).unwrap();
    assert_eq!(load(&mut sc, s, VB), Ok(0xa0));
    assert_eq!(
        mapped_frame(s, VB),
        Some((f, false)),
        "the root's frame, read-only"
    );
    KStore.write(f, 0xa1);
    assert_eq!(load(&mut sc, s, VB), Ok(0xa1), "newer contents");
    store(s, VB, 0xc0);
    assert_eq!(KStore.read(f), 0xa1, "the original is untouched");
    assert_eq!(load(&mut sc, s, VB), Ok(0xc0));
    check(&[s], &[pc, c]);
    testkit::finish(sc);
});

/// Makes page `page` of the pager-backed object `o` resident in a frame of
/// the root job holding `v`, as a Supply would: the frame.
fn put_page(o: Obj, page: u64, v: u64) -> u64 {
    let root = super::pool::root_job();
    let f = super::pool::take(root, kvm::job::Use::Frame).expect("a frame");
    KStore.write(f, v);
    let mut ix = object::index_root(&KStore, o);
    kvm::index::set(
        &mut KStore,
        root,
        &mut ix,
        page,
        Entry::Resident {
            frame: f,
            dirty: false,
            accessed: false,
            pins: 0,
        },
    )
    .expect("an index node");
    object::set_index_root(&mut KStore, o, &ix);
    let mut r = object::read(&KStore, o).expect("an object");
    r.resident += 1;
    object::write(&mut KStore, o, &r);
    f
}

crate::kernel_test!(vm_destroying_the_original_kills_clones, {
    // ADR 0057, rule 4: destroying an anonymous original destroys its
    // snapshot clones and removes their mappings, so the range maps again.
    let mut sc = scratch();
    let (mo, s1) = filled(&mut sc, 2, 0x40);
    let c = clone(&mut sc, mo, 0, 2);
    let c2 = clone(&mut sc, c, 0, 1);
    let s2 = test_space(&mut sc);
    // The test programs' code and stack mappings stay.
    let kept = vm::mappings(s2);
    vm::map(c, s2, VB, 0, 2, RW).unwrap();
    vm::map(c2, s2, VB + 0x10_0000, 0, 1, RW).unwrap();
    store(s2, VB, 0x50);
    assert_eq!(load(&mut sc, s2, VB + 0x10_0000), Ok(0x40));
    let before = vm::charges().frames;
    destroy(mo);
    for k in [c, c2] {
        let f = object::flags(&KStore, vm::obj(k)).expect("a record");
        assert!(f.destroyed && f.killed);
    }
    assert_eq!(vm::mappings(s2), kept, "the clones' mappings are gone");
    assert!(vm::charges().frames + 3 <= before, "their frames are back");
    assert_eq!(load(&mut sc, s2, VB), Err(FaultKind::Unmapped as u64));
    let other = vm::anonymous(&mut sc, 1);
    vm::map(other, s2, VB, 0, 1, RW).unwrap();
    assert_eq!(load(&mut sc, s2, VB), Ok(0));
    vm::check(s1);
    vm::check(s2);
    testkit::finish(sc);
});

crate::kernel_test!(vm_kill_clone_with_ipc_buffer, {
    // K29: a thread's IPC buffer in a snapshot clone is unregistered when
    // the original's destruction kills the clone, before its frame is
    // freed; the thread then has no buffer.
    let mut sc = scratch();
    let (mo, _s1) = filled(&mut sc, 1, 0x60);
    let c = clone(&mut sc, mo, 0, 1);
    let s2 = test_space(&mut sc);
    vm::map(c, s2, VB, 0, 1, RW).unwrap();
    let (_ts, t) = idle_thread_in(&mut sc, s2, 10);
    while crate::ipc::buffer::set(t, Some(c), VB, &mut budget()).is_err() {}
    // Registering copied the shared page into the clone, pinned.
    assert!(matches!(entry(c, 0), Entry::Resident { pins: 1, .. }));
    assert_ne!(ipc_object::ipc(t).buf_pa, 0);
    destroy(mo);
    assert_eq!(ipc_object::ipc(t).buf_pa, 0, "unregistered");
    let r = object::read(&KStore, vm::obj(c)).expect("c");
    assert_eq!((r.pinned, r.resident, r.buffers.count), (0, 0, 0));
    vm::check(s2);
    testkit::finish(sc);
});

crate::kernel_test!(vm_original_destroyed_fault, {
    // K46: a read-through clone keeps the pages it has written when its
    // pager-backed original is destroyed, and faults page-unavailable on
    // the rest.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 2, ep, vm::TIMEOUT);
    let rmo = vm::derive(&mut sc, pc);
    let r = vm::obj(pc);
    put_page(r, 0, 0x70);
    put_page(r, 1, 0x71);
    let c = clone(&mut sc, rmo, 0, 2);
    let s = test_space(&mut sc);
    vm::map(c, s, VB, 0, 2, RW).unwrap();
    store(s, VB, 0x80);
    assert_eq!(load(&mut sc, s, VB + PAGE_SIZE), Ok(0x71));
    destroy(pc);
    assert!(
        object::flags(&KStore, vm::obj(c))
            .expect("c")
            .root_destroyed
    );
    assert_eq!(load(&mut sc, s, VB), Ok(0x80));
    assert_eq!(
        load(&mut sc, s, VB + PAGE_SIZE),
        Err(FaultKind::PageUnavailable as u64)
    );
    // The fault's message carries `aspis.kernel.fault/1!original_destroyed`
    // as its key, as the IDL defines it (K46).
    let e = testkit::endpoint(&mut sc);
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VB + PAGE_SIZE;
    let u = spawn_in(&mut sc, s, spec);
    crate::sched::thread::set_endpoint(u.thread, kcap::cap::Binding::FaultEndpoint, Some(e))
        .unwrap();
    WATCHED.store(u.tcb.0, Ordering::Relaxed);
    fn w_fault_queued() -> bool {
        Tcb(WATCHED.load(Ordering::Relaxed)).wait() == crate::sched::object::Wait::FaultSend
    }
    assert!(run_until(w_fault_queued, ms(5_000)), "no fault was sent");
    let (hs, h) = idle_thread_in(&mut sc, s, 10);
    let (_, pa) = crate::ipc::testkit::give_buffer(&mut sc, s, hs, 3);
    let (_, rep) = crate::ipc::testkit::reply_obj(&mut sc);
    assert_eq!(
        crate::ipc::endpoint::recv(h, crate::ipc::testkit::epc(e), rep, 0),
        Ok(kipc::Outcome::Done)
    );
    match crate::ipc::testkit::fault_received(h, Some(pa)) {
        Some((_, kmsg::Fault::PageUnavailable { address, key, .. })) => {
            assert_eq!(address, VB + PAGE_SIZE);
            assert_eq!(key, kmsg::Key::ORIGINAL_DESTROYED);
        }
        f => panic!("{f:?}"),
    }
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_test!(vm_kernel_keys_follow_the_idl, {
    // `kvm` writes the kernel's own keys without the IDL's binding; they
    // must be `kmsg`'s, which its host tests check against
    // `aspis.kernel.fault/1` (K46, K74).
    for code in [
        kvm::pager::ORIGINAL_DESTROYED_CODE,
        kvm::pager::NO_PAGER_CODE,
    ] {
        assert_eq!(
            kvm::pager::kernel_key(&kmsg::FAULT_INTERFACE, code),
            kmsg::Key::kernel(code).to_octets()
        );
    }
});

crate::kernel_test!(vm_decommit_reads_zero, {
    // ADR 0057, rule 8: a decommitted page is unmapped everywhere, its
    // frame goes back to its job, and the next touch reads zeros.
    let mut sc = scratch();
    let (mo, s) = filled(&mut sc, 2, 0x90);
    let before = vm::charges().frames;
    let cap = cap::cap(mo);
    while kvm::clone::decommit(&mut KStore, &cap, 1, 1, &mut budget()).is_err() {}
    assert_eq!(vm::charges().frames, before - 1);
    assert!(mapped_frame(s, VA + PAGE_SIZE).is_none());
    assert_eq!(load(&mut sc, s, VA + PAGE_SIZE), Ok(0));
    assert_eq!(load(&mut sc, s, VA), Ok(0x90));
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_test!(vm_long_clone_ops_restart_under_force_preempt, {
    // K23: Clone and Decommit made again after every unit end as they do
    // without preemption.
    let mut sc = scratch();
    let (mo, s1) = filled(&mut sc, 6, 0xb0);
    let every = || Budget::with_threshold(Always, 1);
    let (st, c) = clone_with(&mut sc, mo, 1, 5, every);
    assert_eq!(st, Status::Ok);
    let cap = cap::cap(c);
    let mut calls = 0;
    while kvm::clone::decommit(&mut KStore, &cap, 0, 2, &mut every()).is_err() {
        audit();
        calls += 1;
    }
    assert!(calls > 0, "no preemption point");
    let s2 = test_space(&mut sc);
    vm::map(c, s2, VB, 0, 5, RW).unwrap();
    for i in 0..5 {
        let want = if i < 2 { 0 } else { 0xb1 + i };
        assert_eq!(load(&mut sc, s2, VB + i * PAGE_SIZE), Ok(want));
    }
    check(&[s1, s2], &[mo, c]);
    testkit::finish(sc);
});

crate::kernel_test!(vm_forked_childs_first_write_takes_the_frame_back, {
    // K47, the fork case: the parent writes after the clone, so it copies,
    // and the child becomes the share's last holder, in the frame's own
    // job, without having touched the page. Its first access, a write from
    // EL0, takes the frame back and maps it writable, with no copy: never
    // an unmapped fault.
    let mut sc = scratch();
    let (mo, s) = filled(&mut sc, 1, 7);
    let x = clone(&mut sc, mo, 0, 1);
    let cs = test_space(&mut sc);
    vm::map(x, cs, VB, 0, 1, RW).unwrap();
    store(s, VA, 8);
    let Entry::Shared(sh) = entry(x, 0) else {
        panic!("the child's page isn't shared: {:?}", entry(x, 0))
    };
    let frame = kvm::share::read(&KStore, kvm::Share(sh)).frame;
    assert!(mapped_frame(cs, VB).is_none(), "the child touched it");
    assert_eq!(el0_store(&mut sc, cs, VB, 9), Ok(()));
    assert!(
        matches!(entry(x, 0), Entry::Resident { frame: f, dirty: true, .. } if f == frame),
        "not taken back: {:?}",
        entry(x, 0)
    );
    assert_eq!(mapped_frame(cs, VB), Some((frame, true)));
    assert_eq!(load(&mut sc, cs, VB), Ok(9));
    assert_eq!(load(&mut sc, s, VA), Ok(8));
    vm::check(s);
    vm::check(cs);
    testkit::finish(sc);
});
