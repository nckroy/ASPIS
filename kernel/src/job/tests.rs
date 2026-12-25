// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of jobs (ADR 0036, rule 5; ADR 0058; ADR 0047, rule 6; ADR
//! 0054, rule 3; kernel specification, "Job memory", "Job capabilities",
//! "Ending a job", "Memory requests and reclaim", "Suspending a thread"):
//! the logic is tested on the host, in `kjob` and `kvm::memreq`, and
//! `specs/Job.tla` and `specs/MemoryRequest.tla` model it; these check it
//! on the kernel's records, threads, endpoints, faults and work lists.
//!
//! Each works in a [`Scratch`], whose RAM piece is the root job's untyped
//! memory: a test's jobs are made from it, and so are the givers of their
//! pieces' untyped memory, as the root server's and the memory server's
//! would be (ADR 0058, rules 3 and 4); the scratch's revoke at the end
//! deletes their capabilities, which ends any job still live and unbinds
//! any piece still out, so every test leaves the root job's accounts as it
//! found them. Every step is
//! ordered by handshakes (a thread's wait, a report), never by elapsed
//! time, and a mapping a memory request needs has the largest fetch
//! timeout; a near deadline is armed only once the thread is seen waiting.

use super::ops::{self, Need};
use super::{KJobs, root};
use crate::cap::testkit::{Scratch, base, watermark};
use crate::cap::{self, DirectSlots, boot as cboot, budget};
use crate::ipc::endpoint;
use crate::ipc::testkit::{
    badged, endpoint_obj, epc, give_buffer, idle_thread_in, info, queue_len, received, reply_obj,
    set_buf, slots_of, x,
};
use crate::sched::fault::Kind as FaultKind;
use crate::sched::object::{Tcb, UserContext, Wait, flag};
use crate::sched::run;
use crate::sched::testkit::{self, Spec, make_room, ms, space as test_space, spawn_from, spawn_in};
use crate::sched::thread;
use crate::testing::audit::audit;
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::user::Program;
use crate::vm::KStore;
use crate::vm::testkit::{self as vm, RW};
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Always, Budget, Preempted};
use kcap::rights::Rights;
use kcap::transfer::Send;
use kipc::Outcome;
use kipc::msg::{Info, Status, buffer};
use kjob::Job;
use kjob::accounts::Accounts;
use kjob::op::Want;
use kmem::PAGE_SIZE;
use kmem::untyped::{ObjectType, RetypeError};
use kvm::memreq::{self as mr, RState};
use kvm::{Obj, PhysWords};

const VA: u64 = 0x0100_0000;
const VB: u64 = 0x0300_0000;
/// The badge of a test job's memory endpoint.
const BADGE: u64 = 0x77;

/// The smallest RAM piece a job test's scratch takes: room for the
/// givers of its jobs' pieces, of up to 64 KiB each, beside its CNode and
/// its jobs' records.
const SCRATCH_BITS: u8 = 20;

fn scratch(bits: u8) -> Scratch {
    make_room();
    report::clear();
    vm::ensure_pool();
    Scratch::with_device(bits.max(SCRATCH_BITS))
}

/// The thread a test watches.
static WATCHED: AtomicU64 = AtomicU64::new(0);

fn watch(t: Tcb) {
    WATCHED.store(t.0, Ordering::Relaxed);
}

fn watched() -> Tcb {
    Tcb(WATCHED.load(Ordering::Relaxed))
}

fn w_suspended() -> bool {
    !watched().has(flag::RESUMED)
}

fn w_memory_wait() -> bool {
    watched().wait() == Wait::Memory
}

fn w_no_wait() -> bool {
    watched().wait() == Wait::None
}

fn c(s: SlotRef) -> Cap {
    cap::cap(s)
}

/// A copy of the root job's capability, from root slot 7, in the scratch.
fn root_cap(sc: &mut Scratch) -> SlotRef {
    let s = sc.take();
    cap::copy(cboot::root_slot(cboot::ROOT_JOB), s).unwrap();
    s
}

/// The job a job capability in `s` names.
fn job(s: SlotRef) -> Job {
    ops::job_of(&c(s), Need::Accounts).unwrap_or_else(|e| panic!("slot {:#x}: {e:?}", s.0))
}

fn acc(s: SlotRef) -> Accounts {
    kjob::accounts::accounts(&KJobs, job(s))
}

fn root_acc() -> Accounts {
    kjob::accounts::accounts(&KJobs, root())
}

/// Runs a call that may stop at a preemption point to its end.
fn to_end<T>(mut f: impl FnMut() -> Result<T, Preempted>) -> T {
    loop {
        if let Ok(v) = f() {
            return v;
        }
    }
}

/// A child of the job in `parent`, with `limit`, its record made from the
/// untyped memory in `ut`, which is the parent's.
fn child_from(sc: &mut Scratch, parent: SlotRef, ut: SlotRef, limit: u64) -> SlotRef {
    let d = sc.take();
    to_end(|| ops::make_child(&c(parent), ut, d, limit, &mut budget()))
        .unwrap_or_else(|e| panic!("can't make a child: {e:?}"));
    d
}

/// A child of the root job, with `limit`, made from the scratch's RAM.
fn child(sc: &mut Scratch, rc: SlotRef, limit: u64) -> SlotRef {
    let ram = sc.ram;
    child_from(sc, rc, ram, limit)
}

/// Root-job untyped memory of `2^bits` bytes, from the scratch's RAM: a
/// giver for a piece of a child of the root job, or for a lend from the
/// pool (ADR 0058, rules 3 and 4).
fn giver(sc: &mut Scratch, bits: u8) -> SlotRef {
    sc.make(ObjectType::Untyped(bits))
}

/// An object piece carved into the job in `j` by its parent, in `parent`,
/// made from the giver's untyped capability in `g`: the slot of the
/// process's untyped capability.
fn carve_from(sc: &mut Scratch, parent: SlotRef, j: SlotRef, g: SlotRef) -> SlotRef {
    let d = sc.take();
    ops::carve(&c(parent), &c(j), Some((g, d)), 0)
        .unwrap_or_else(|e| panic!("can't carve a piece: {e:?}"));
    d
}

/// An object piece of `2^bits` bytes carved into the job in `j`, a child
/// of the root job, whose capability is in `parent`, from root-job untyped
/// memory: the slot of the process's untyped capability.
fn carve_piece(sc: &mut Scratch, parent: SlotRef, j: SlotRef, bits: u8) -> SlotRef {
    assert_eq!(job(parent), root(), "a piece below a child names its giver");
    let g = giver(sc, bits);
    carve_from(sc, parent, j, g)
}

/// An object piece of `2^bits` bytes lent to the job in `j` from the pool's
/// untyped memory.
fn lend_piece(sc: &mut Scratch, rc: SlotRef, j: SlotRef, bits: u8) -> SlotRef {
    let g = giver(sc, bits);
    lend_from(sc, rc, j, g)
}

/// An object piece lent to the job in `j` from the pool's untyped memory in
/// `g`, the giver: the slot of the process's untyped capability.
fn lend_from(sc: &mut Scratch, rc: SlotRef, j: SlotRef, g: SlotRef) -> SlotRef {
    let d = sc.take();
    ops::lend(&c(rc), &c(j), Some((g, d)), 0)
        .unwrap_or_else(|e| panic!("can't lend a piece: {e:?}"));
    d
}

/// Runs `want` on the job in `j` to its end.
fn op(j: SlotRef, want: Want) -> Result<(), Status> {
    to_end(|| ops::run(&c(j), want, &mut budget()))
}

/// An anonymous memory object of `pages` pages, made from the untyped
/// memory in `ut`, of its job, as MO_CREATE makes one.
fn anonymous_in(sc: &mut Scratch, ut: SlotRef, pages: u64) -> SlotRef {
    let s = sc.take();
    to_end(|| crate::vm::syscall::retype_into(ut, ObjectType::MemoryObject, s, &mut budget()))
        .unwrap_or_else(|e| panic!("can't make a memory object: {e:?}"));
    let j = super::of_untyped(&c(ut));
    kvm::object::create(
        &mut KStore,
        Obj(base(s)),
        kvm::object::Kind::Anonymous,
        pages,
        kvm::Job(j.0),
    );
    s
}

/// Sets the job in `j`'s memory endpoint: a copy of the endpoint in `ep`
/// badged [`BADGE`].
fn set_endpoint(sc: &mut Scratch, j: SlotRef, ep: SlotRef) {
    let b = badged(sc, ep, BADGE, Rights::ALL);
    to_end(|| ops::set_memory_endpoint(&c(j), Some(b), &mut budget())).unwrap();
}

/// The memory-request record of the job in `j`.
fn record(j: SlotRef) -> mr::ReqRec {
    mr::read(&KStore, job(j).0 + kjob::object::REQUEST)
}

/// Checks the jobs' invariants over the live jobs in `jobs`.
fn check(jobs: &[SlotRef]) {
    let mut js = [Job::NONE; 40];
    for (i, &s) in jobs.iter().enumerate() {
        js[i] = job(s);
    }
    super::check(&js[..jobs.len()]);
}

/// The memory fault's cause in a fault record's extra word.
fn cause(t: Tcb) -> u64 {
    let f = t.state().fault;
    assert_eq!(f.kind, FaultKind::Memory as u64, "not a memory fault");
    (f.extra >> 8) & 0xff
}

// ---------------------------------------------------------------------------
// The root job.

crate::kernel_test!(job_root_job_at_boot, {
    // ADR 0058, rule 1: the root job is a boot object whose original is in
    // the originals page and whose copy is in root slot 7, so deleting the
    // copy destroys nothing; its accounts are the node's pool.
    let mut sc = scratch(16);
    let r7 = cboot::root_slot(cboot::ROOT_JOB);
    let rc = c(r7);
    assert_eq!(
        rc,
        Cap::Job {
            ptr: root().0,
            rights: Rights::ALL
        }
    );
    assert!(c(cboot::original(cboot::ORIGINAL_ROOT_JOB)).same_object(&rc));
    let fin = crate::cap::FINISHED.load(Ordering::Relaxed);
    cap::delete(r7);
    assert!(c(r7).is_null());
    assert_eq!(
        crate::cap::FINISHED.load(Ordering::Relaxed),
        fin,
        "deleting root slot 7's copy finished the root job"
    );
    assert!(kjob::object::is_live(&KJobs, root()), "the root job died");
    cap::copy(cboot::original(cboot::ORIGINAL_ROOT_JOB), r7).unwrap();
    // Its free pages are the pool's, and POOL_INFO's.
    let a = root_acc();
    assert_eq!(a.free, crate::vm::pool::free_pages());
    assert_eq!(a.limit, u64::MAX);
    assert_eq!(a.borrowed, 0);
    // Ending, stopping, resuming it and setting its limit or share are
    // refused.
    let rcs = root_cap(&mut sc);
    for want in [Want::Stop, Want::Resume, Want::End] {
        assert_eq!(op(rcs, want), Err(Status::InvalidArgument));
    }
    // The root job is no job's child.
    assert_eq!(
        ops::set_limit(&c(rcs), &c(rcs), 10),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        ops::set_share(&c(rcs), &c(rcs), 0, 100, 1_000),
        Err(Status::InvalidArgument)
    );
    // The first thread is the root job's.
    let first = crate::sched::boot::first_thread();
    assert_eq!(kjob::object::thread_job(&KJobs, first), root());
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_trap_reads_the_root_job, {
    // The test trap's JOB_INFO, from EL0, reads what POOL_INFO reads, and
    // the same counts again in the caller's IPC buffer. The buffer words
    // are part of the result (`aspis.kernel.job/1`'s `info`), so a caller
    // with no registered buffer is refused "invalid argument".
    let mut sc = scratch(16);
    let rcs = root_cap(&mut sc);
    let s = test_space(&mut sc);
    let regs = [sc.addr_of(rcs), 0, 0, 0, 0, 0, 0, 0];
    let (r, _) = trap_job(&mut sc, s, crate::testing::trap::JOB_INFO, regs, false);
    assert_eq!(r[0], Status::InvalidArgument as u64, "with no buffer");
    let free = crate::vm::pool::free_pages();
    let (v, pa) = trap_job(&mut sc, s, crate::testing::trap::JOB_INFO, regs, true);
    assert_eq!(v[0], Status::Ok as u64);
    // Spawning took pages for the thread before the call read it.
    assert!(v[1] <= free && v[1] > 0, "free pages {}", v[1]);
    assert_eq!(v[2], root_acc().reserved);
    assert_eq!(v[3], 0);
    // The buffer's free, reserved and borrowed words match the registers.
    let word = |i: u64| crate::ipc::testkit::buf(pa, buffer::BUFFER_WORDS + 8 * i);
    assert_eq!((word(0), word(6), word(7)), (v[1], v[2], v[3]));
    testkit::finish(sc);
});

/// Makes trap call `num` from an EL0 thread of the root job in the space
/// in `s`, with x0 to x7 `regs`, through the test trap's decode, and
/// returns its x0 to x3. With `buffer`, the thread is given an IPC buffer,
/// at the space's first buffer page, before it runs, and its frame is
/// returned too, else 0. The thread and its context go at once.
fn trap_job(
    sc: &mut Scratch,
    s: SlotRef,
    num: u64,
    regs: [u64; 8],
    buffer: bool,
) -> ([u64; 4], u64) {
    trap_job_with(sc, s, num, regs, buffer.then_some((0, &[][..])))
}

/// [`trap_job`], with an IPC buffer at the space's buffer page `page`, if
/// `buffer` names one, and its words written to the buffer words before
/// the thread runs. Each call in a space takes a page of its own: the
/// buffer stays mapped after the thread goes.
fn trap_job_with(
    sc: &mut Scratch,
    s: SlotRef,
    num: u64,
    regs: [u64; 8],
    buffer: Option<(u64, &[u64])>,
) -> ([u64; 4], u64) {
    let (ts, t) = crate::ipc::testkit::idle_thread_in(sc, s, 10);
    let pa = match buffer {
        Some((page, w)) => {
            let pa = give_buffer(sc, s, ts, page).1;
            for (i, &v) in w.iter().enumerate() {
                set_buf(pa, buffer::BUFFER_WORDS + 8 * i as u64, v);
            }
            pa
        }
        None => 0,
    };
    let ctx = sc.make(ObjectType::SchedContext(8));
    crate::sched::context::configure(testkit::control(), ctx, 200, 1_000, 0, 0)
        .unwrap_or_else(|e| panic!("can't configure the context: {e:?}"));
    thread::bind_context(ts, ctx).unwrap();
    let mut r = UserContext {
        pc: testkit::CODE_VA + Program::TrapAll.offset(),
        sp: testkit::STACK_VA + 4096,
        ..UserContext::default()
    };
    r.x[..8].copy_from_slice(&regs);
    r.x[8] = num;
    thread::write_registers(ts, &r).unwrap();
    thread::resume(ts).unwrap();
    watch(t);
    assert!(run_until(w_suspended, ms(5_000)), "call {num} didn't end");
    assert!(t.has(flag::DONE), "call {num} faulted");
    let mut out = [0xbad; 4];
    for (o, v) in out.iter_mut().zip(report::values_of(t.0)) {
        *o = v;
    }
    assert_eq!(report::count_of(t.0), 4, "call {num}'s reports");
    cap::delete(ts);
    cap::delete(ctx);
    (out, pa)
}

/// A free RAM boot original of at least 1 MiB, but not the scratch's, used:
/// two objects of half a MiB made from its start, with a word written in
/// every other page. Returns its slot and the objects'.
fn used_original(sc: &mut Scratch) -> (SlotRef, SlotRef) {
    let ut = cap::testkit::free_piece(false, 20);
    let made = sc
        .try_make(ut, ObjectType::Untyped(19), 2)
        .unwrap_or_else(|e| panic!("can't use the original: {e:?}"));
    for i in 0..128 {
        KStore.write(base(ut) + 2 * i * PAGE_SIZE + 8, 0xdead_0000 + i);
    }
    (ut, made)
}

/// Checks that the store's last piece is the one that began at `pa`, that
/// its slot `ut` is empty, that it gave the root job all its pages, and
/// that its first MiB is zero, with `pieces` and `was` the store's count
/// and the root job's accounts before.
fn given(ut: SlotRef, pa: u64, pieces: u64, was: Accounts) {
    use crate::vm::pool;
    assert!(c(ut).is_null(), "the capability stayed: {:x?}", c(ut));
    assert_eq!(pool::pieces(), pieces + 1);
    let last = kjob::store::boot_slot(&KJobs, root(), pieces).expect("the piece");
    let Cap::Untyped { base, bits, .. } = c(last) else {
        panic!("the store holds {:x?}", c(last));
    };
    assert_eq!(base, pa);
    let pages = 1u64 << (bits - 12);
    let now = root_acc();
    assert_eq!(
        now.free + now.frames + now.slab + now.tables,
        was.free + was.frames + was.slab + was.tables + pages
    );
    assert_eq!(now.reserved, was.reserved + pages);
    for at in (0..1 << 20).step_by(8) {
        assert_eq!(KStore.read(pa + at), 0, "{:#x} isn't zero", pa + at);
    }
}

crate::kernel_test!(job_give_root_resets_a_used_original, {
    // Reset-on-give (C19a; ADR 0074, rule 1): JOB_GIVE_ROOT takes a boot
    // original with a raised watermark once nothing derives from it, and
    // resets it first, stopping at each preemption point with the progress
    // in the watermark. Every restart checks again.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let (ut, made) = used_original(&mut sc);
    let pa = base(ut);
    let (pieces, was) = (crate::vm::pool::pieces(), root_acc());
    let give = |by: SlotRef, ut: SlotRef| ops::give_root(&c(by), ut, &mut Budget::new(Always));
    let refused = |by: SlotRef, ut: SlotRef, why: Status| {
        let before = c(ut);
        assert_eq!(give(by, ut), Ok(Err(why)));
        assert_eq!(c(ut), before);
        assert_eq!(crate::vm::pool::pieces(), pieces);
    };
    // While something derives from it, a piece below another, a device
    // piece, no untyped memory, an empty slot, and another job's or no
    // write right.
    refused(rc, ut, Status::InvalidArgument);
    refused(rc, made, Status::InvalidArgument);
    refused(rc, sc.dev(), Status::InvalidArgument);
    refused(rc, j, Status::WrongKind);
    let empty = sc.take();
    refused(rc, empty, Status::InvalidCapability);
    cap::revoke(ut);
    let used = watermark(ut);
    assert_eq!(used, 1 << 20, "a revoke resets nothing");
    refused(j, ut, Status::InvalidArgument);
    // Another job's memory is no more than another job's capability.
    let jm = sc.take();
    assert_eq!(ops::derive_memory(j, jm), Ok(()));
    refused(jm, ut, Status::InvalidArgument);
    let ro = sc.take();
    cap::mint(rc, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
    refused(ro, ut, Status::MissingRight);

    // Stopped once, and used by another thread before the call is made
    // again: that retype finishes the reset, and the give is refused.
    assert_eq!(give(rc, ut), Err(Preempted));
    let left = watermark(ut);
    assert!(left > 0 && left < used, "{left:#x} after one step");
    audit();
    let other = sc.make_from(ut, ObjectType::Untyped(19));
    refused(rc, ut, Status::InvalidArgument);
    let d = sc.take();
    cap::copy(other, d).unwrap();
    cap::revoke(ut);
    assert!(c(other).is_null() && c(d).is_null());
    assert_eq!(watermark(ut), 1 << 19);

    // To the end, stopping on the way.
    let mut stops = 0;
    let r = loop {
        match give(rc, ut) {
            Ok(r) => break r,
            Err(Preempted) => {
                stops += 1;
                assert_eq!(crate::vm::pool::pieces(), pieces);
                audit();
            }
        }
    };
    assert_eq!(r, Ok(()));
    assert!(stops > 0, "the reset never stopped");
    given(ut, pa, pieces, was);
    // Gone from its slot, so it can't be given twice.
    assert_eq!(give(rc, ut), Ok(Err(Status::InvalidCapability)));
    check(&[j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_give_root_made_again_under_force_preempt, {
    // K23: a JOB_GIVE_ROOT from EL0 that resets, stopped at every
    // preemption point, is made again from its SVC until the piece is in
    // the store (C19a).
    use crate::testing::trap::{FORCE_PREEMPT, JOB_GIVE_ROOT, POOL_GIVE};
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let s = test_space(&mut sc);
    // POOL_GIVE is the same without the root job's capability.
    for num in [JOB_GIVE_ROOT, POOL_GIVE] {
        let (ut, _) = used_original(&mut sc);
        cap::revoke(ut);
        let pa = base(ut);
        let a_ut = crate::vm::testkit::untyped_address(ut);
        let regs = if num == JOB_GIVE_ROOT {
            [sc.addr_of(rc), a_ut, 0, 0, 0, 0, 0, 0]
        } else {
            [a_ut, 0, 0, 0, 0, 0, 0, 0]
        };
        let (pieces, was) = (crate::vm::pool::pieces(), root_acc());
        let restarts = crate::sched::percore::this_core().stats.restarts;
        FORCE_PREEMPT.store(true, Ordering::Relaxed);
        let (r, _) = trap_job(&mut sc, s, num, regs, false);
        FORCE_PREEMPT.store(false, Ordering::Relaxed);
        assert_eq!(r[0], Status::Ok as u64, "call {num}");
        assert!(
            crate::sched::percore::this_core().stats.restarts > restarts,
            "call {num} was never made again"
        );
        given(ut, pa, pieces, was);
    }
    testkit::finish(sc);
});

crate::kernel_test!(job_trap_decodes_pieces_and_child_listing, {
    // The test trap's table (`crate::testing::trap`), made from EL0:
    // JOB_LEND and JOB_CARVE take a piece's giver in x3 and its
    // destination in x4, and JOB_LIST_CHILDREN a run of 8 destination
    // slots in x2 and returns the yields' status in x3 (K41).
    use crate::testing::trap as tr;
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let s = test_space(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let (a_rc, a_j) = (sc.addr_of(rc), sc.addr_of(j));
    // JOB_LEND of a one-page piece from the pool's untyped memory.
    let g = giver(&mut sc, 12);
    let d = sc.take();
    let (a_g, a_d) = (sc.addr_of(g), sc.addr_of(d));
    let (r, _) = trap_job(
        &mut sc,
        s,
        tr::JOB_LEND,
        [a_rc, a_j, 1, a_g, a_d, 0, 0, 0],
        false,
    );
    assert_eq!((r[0], r[1]), (Status::Ok as u64, 1), "JOB_LEND");
    assert!(
        matches!(c(d), Cap::Untyped { base: b, job: o, piece: None, .. }
            if b == base(g) && o == job(j).0),
        "the lent piece's copy isn't in x4's slot: {:x?}",
        c(d)
    );
    assert_eq!(acc(j).piece_borrowed, 1);
    // JOB_CARVE of a one-page piece from root-job untyped memory.
    let g2 = giver(&mut sc, 12);
    let d2 = sc.take();
    let (a_g2, a_d2) = (sc.addr_of(g2), sc.addr_of(d2));
    let (r, _) = trap_job(
        &mut sc,
        s,
        tr::JOB_CARVE,
        [a_rc, a_j, 1, a_g2, a_d2, 0, 0, 0],
        false,
    );
    assert_eq!((r[0], r[1]), (Status::Ok as u64, 1), "JOB_CARVE");
    assert!(
        matches!(c(d2), Cap::Untyped { base: b, job: o, piece: None, .. }
            if b == base(g2) && o == job(j).0),
        "the carved piece's copy isn't in x4's slot: {:x?}",
        c(d2)
    );
    assert_eq!(acc(j).piece_reserved, 1);
    // J's one child, K, its record made from the lent piece.
    let k = child_from(&mut sc, j, d, 100);
    let kj = job(k);
    // JOB_LIST_CHILDREN of J's children, with an empty path and a run of 8
    // empty slots: one child, its job capability in the first slot.
    let run: [SlotRef; 8] = core::array::from_fn(|_| sc.take());
    let a_run = sc.addr_of(run[0]);
    let (r, pa) = trap_job(
        &mut sc,
        s,
        tr::JOB_LIST_CHILDREN,
        [a_j, 0, a_run, 0, 0, 0, 0, 0],
        true,
    );
    assert_eq!(
        r,
        [Status::Ok as u64, 1, 0, Status::Ok as u64],
        "JOB_LIST_CHILDREN"
    );
    assert_eq!(
        crate::ipc::testkit::buf(pa, buffer::BUFFER_WORDS),
        kjob::object::get(&KJobs, kj, kjob::object::JOIN),
        "the child's join number"
    );
    assert!(
        matches!(c(run[0]), Cap::Job { ptr, .. } if ptr == kj.0),
        "no job capability in x2's slot: {:x?}",
        c(run[0])
    );
    assert_eq!(kcap::mdb::job_anchor(&DirectSlots, kj.0), Some(run[0]));
    assert!(run[1..].iter().all(|&x| c(x).is_null()));
    // JOB_LIST_THREADS refuses a thread run and an address-space run that
    // overlap, before it lists anything.
    let (r, _) = trap_job_with(
        &mut sc,
        s,
        tr::JOB_LIST_THREADS,
        [a_j, 0, a_run + 1, a_run + 2, 0, 0, 0, 0],
        Some((1, &[])),
    );
    assert_eq!(r[0], Status::InvalidArgument as u64, "overlapping runs");
    assert!(run[1..].iter().all(|&x| c(x).is_null()));
    check(&[j, k]);
    testkit::finish(sc);
});

// ---------------------------------------------------------------------------
// Making children, carving, lending and limits.

crate::kernel_test!(job_children_nest_to_depth_32, {
    // ADR 0058, rule 1; kernel specification, "Job capabilities": jobs
    // nest, each made from its parent's untyped memory, to depth 32 and no
    // deeper; ending the top one ends all of them, deepest first, and
    // every page goes back.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let before = root_acc();
    let mut chain = [SlotRef(0); 32];
    chain[0] = child(&mut sc, rc, 1_000);
    ops::carve(&c(rc), &c(chain[0]), None, 100).unwrap();
    // Job 0's one-page reserved piece, from root-job untyped memory.
    let mut copy = carve_piece(&mut sc, rc, chain[0], 12);
    // Each level takes four slots, more than the scratch CNode's 128 hold
    // over 32 levels, so the lends' givers go in a second CNode, made from
    // the scratch's RAM; revoking the RAM at the end deletes it.
    let givers = sc.make(ObjectType::CNode(cboot::RADIX));
    let giver_slot = |i: u64| match c(givers) {
        Cap::CNode { ptr, .. } => SlotRef(ptr).offset(i),
        x => panic!("the givers' CNode is gone: {x:x?}"),
    };
    for i in 0..31 {
        // Job i borrows a one-page piece and makes job i + 1's record from
        // it; gives its whole reserved copy, with nothing made from it, as
        // job i + 1's reserved piece, so the pieces nest along the chain;
        // and carves its free pages but one into job i + 1.
        cap::retype(sc.ram, ObjectType::Untyped(12), givers, i as u64, 1)
            .unwrap_or_else(|e| panic!("can't make a giver: {e:?}"));
        let b = lend_from(&mut sc, rc, chain[i], giver_slot(i as u64));
        chain[i + 1] = child_from(&mut sc, chain[i], b, 1_000);
        copy = carve_from(&mut sc, chain[i], chain[i + 1], copy);
        let free = acc(chain[i]).free;
        ops::carve(&c(chain[i]), &c(chain[i + 1]), None, free - 1).unwrap();
    }
    assert_eq!(
        kjob::object::get(&KJobs, job(chain[31]), kjob::object::DEPTH),
        32
    );
    assert_eq!(acc(chain[31]).piece_reserved, 1);
    assert_eq!(acc(chain[0]).piece_reserved, 0, "its piece is job 1's");
    check(&chain);
    // The listing calls' path in the IPC buffer, through the test trap's
    // decode (`super::syscall`): from the root job's capability, 32 joins
    // reach the deepest job, a wrong 32nd join is "invalid argument", and
    // a count of 33 is refused before any join is read.
    use crate::testing::trap as tr;
    // The space, its buffers and their tables take the root job's pages
    // and keep them until the scratch goes, so the end's check below
    // allows for them.
    let listing = root_acc().free;
    let s = test_space(&mut sc);
    let mut path = [0u64; 34];
    path[0] = 32;
    for (w, j) in path[1..33].iter_mut().zip(&chain) {
        *w = kjob::object::get(&KJobs, job(*j), kjob::object::JOIN);
    }
    let a_rc = sc.addr_of(rc);
    let list = |sc: &mut Scratch, page: u64, path: &[u64]| {
        trap_job_with(
            sc,
            s,
            tr::JOB_LIST_CHILDREN,
            [a_rc, 0, 0, 0, 0, 0, 0, 0],
            Some((page, path)),
        )
        .0
    };
    let r = list(&mut sc, 0, &path);
    assert_eq!((r[0], r[1]), (Status::Ok as u64, 0), "32 joins");
    path[32] += 7;
    assert_eq!(
        list(&mut sc, 1, &path)[0],
        Status::InvalidArgument as u64,
        "a wrong join"
    );
    path[32] -= 7;
    path[0] = 33;
    assert_eq!(
        list(&mut sc, 2, &path)[0],
        Status::InvalidArgument as u64,
        "33 joins"
    );
    let listing = listing - root_acc().free;
    // A 33rd level is too deep.
    let p = lend_piece(&mut sc, rc, chain[31], 12);
    let d = sc.take();
    assert_eq!(
        to_end(|| ops::make_child(&c(chain[31]), p, d, 10, &mut budget())),
        Err(Status::TooDeep)
    );
    // The same through the call, JOB_CHILD, the test trap's alias of
    // `job/make_child`: status 21, `too_deep`, which make_child declares,
    // so the test build's status check, which sees every status the
    // dispatch returns, passes it (K30; `crate::testing::status`).
    let regs = [
        sc.addr_of(chain[31]),
        sc.addr_of(p),
        sc.addr_of(d),
        10,
        0,
        0,
        0,
        0,
    ];
    let r = trap_job_with(&mut sc, s, tr::JOB_CHILD, regs, None).0;
    assert_eq!(r[0], Status::TooDeep as u64, "JOB_CHILD at depth 32");
    assert!(c(d).is_null(), "a 33rd level was made");
    // Untyped memory of another job makes no child.
    let ram = sc.ram;
    assert_eq!(
        to_end(|| ops::make_child(&c(chain[31]), ram, d, 10, &mut budget())),
        Err(Status::InvalidArgument)
    );
    // The end, from the top.
    assert_eq!(op(chain[0], Want::End), Ok(()));
    for s in &chain[1..] {
        assert!(
            c(*s).is_null(),
            "a descendant's capability outlived the end"
        );
    }
    let a = acc(chain[0]);
    assert_eq!((a.free, a.reserved, a.borrowed, a.subtree), (0, 0, 0, 0));
    let after = root_acc();
    assert_eq!(
        (after.free + listing, after.reserved),
        (before.free, before.reserved)
    );
    assert_eq!(
        (after.bound_reserved, after.bound_borrowed),
        (before.bound_reserved, before.bound_borrowed),
        "a piece didn't go back to its giver"
    );
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_carve_lend_and_limits, {
    // ADR 0058, rules 3 and 4: reservations are carved from the parent's,
    // borrowing comes from the pool within every limit up the tree, limits
    // nest, and taking back never touches a reservation (K05, K56).
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let before = root_acc();
    let j = child(&mut sc, rc, 50);
    assert_eq!(ops::carve(&c(rc), &c(j), None, 10), Ok(10));
    // Only with the parent's capability: the child's own carves nothing
    // from its parent (ADR 0058, rules 3 and 9).
    assert_eq!(
        ops::carve(&c(j), &c(j), None, 10),
        Err(Status::InvalidArgument)
    );
    assert_eq!(ops::lend(&c(rc), &c(j), None, 20), Ok(20));
    let a = acc(j);
    assert_eq!(
        (a.free, a.reserved, a.borrowed, a.subtree),
        (30, 10, 20, 30)
    );
    // Past its own limit.
    assert_eq!(ops::lend(&c(rc), &c(j), None, 25), Err(Status::AtLimit));
    // Below what its subtree holds.
    assert_eq!(
        ops::set_limit(&c(rc), &c(j), 20),
        Err(Status::InvalidArgument)
    );
    // A child of j, from a piece carved into j.
    let p = carve_piece(&mut sc, rc, j, 12);
    let k = child_from(&mut sc, j, p, 40);
    assert_eq!(
        ops::set_limit(&c(j), &c(k), 60),
        Err(Status::InvalidArgument)
    );
    // The child's own capability sets no limit, nor a grandparent's.
    assert_eq!(
        ops::set_limit(&c(k), &c(k), 30),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        ops::set_limit(&c(rc), &c(k), 30),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        ops::set_limit(&c(rc), &c(j), 39),
        Err(Status::InvalidArgument)
    );
    assert_eq!(ops::set_limit(&c(rc), &c(j), 45), Ok(()));
    // Carving, a child's limit and share, and making a child need the
    // parent's write right; the child's capability only names it, with any
    // rights (kernel specification, "Job capabilities"; ADR 0058, rule 9).
    let (ro, jr, d) = (sc.take(), sc.take(), sc.take());
    cap::mint(rc, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
    cap::mint(j, jr, Rights::READ, kcap::ops::MintData::None).unwrap();
    let missing = Err(Status::MissingRight);
    assert_eq!(ops::carve(&c(ro), &c(j), None, 1), missing.map(|()| 0));
    assert_eq!(ops::set_limit(&c(ro), &c(j), 45), missing);
    assert_eq!(ops::set_share(&c(ro), &c(j), 0, 100, 1_000), missing);
    let ram = sc.ram;
    let made = to_end(|| ops::make_child(&c(ro), ram, d, 10, &mut budget()));
    assert_eq!(made.err(), Some(Status::MissingRight));
    assert!(c(d).is_null());
    assert_eq!(ops::set_limit(&c(rc), &c(jr), 45), Ok(()));
    assert_eq!(ops::set_share(&c(rc), &c(jr), 0, 0, 0), Ok(()));
    cap::delete(ro);
    cap::delete(jr);
    // An ancestor's limit binds a lend to k.
    assert_eq!(ops::lend(&c(rc), &c(k), None, 20), Err(Status::AtLimit));
    // A carve past the parent's reservation outside its pieces.
    assert_eq!(
        ops::carve(&c(j), &c(k), None, 100),
        Err(Status::InvalidArgument)
    );
    assert_eq!(ops::carve(&c(j), &c(k), None, 5), Ok(5));
    check(&[j, k]);
    // Taking back moves only free borrowed pages.
    assert_eq!(ops::take_back_pages(&c(j), 100), Ok(20));
    // Its reservation: the 10 pages carved, and k's piece, less the 5
    // pages carved on into k.
    let a = acc(j);
    assert_eq!((a.reserved, a.borrowed), (6, 0));
    assert_eq!(ops::take_back_pages(&c(j), 100), Ok(0));
    assert_eq!(
        ops::take_back_pages(&c(rc), 1),
        Err(Status::InvalidArgument)
    );
    check(&[j, k]);
    // Nine pieces: the ninth's record takes a page more, from the giver.
    let slab = acc(j).slab;
    let reserved = acc(j).reserved;
    // k's piece is one; eight more fill the inline slots, and the last
    // needs a record.
    for _ in 0..8 {
        let _ = lend_piece(&mut sc, rc, j, 12);
    }
    let a = acc(j);
    assert_eq!(a.reserved, reserved);
    assert_eq!(a.slab, slab + 1, "the ninth piece's record took no page");
    assert_eq!(a.borrowed, 9);
    check(&[j, k]);
    // The end gives every page back, to the pool and to the root's
    // reservation.
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(k).is_null());
    let after = root_acc();
    assert_eq!((after.free, after.reserved), (before.free, before.reserved));
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_take_back_a_piece, {
    // K06: a borrowed piece goes back only when empty; while an object
    // lives in it, "busy" and nothing deleted; once taken, the process's
    // capability to it is gone.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let p = lend_piece(&mut sc, rc, j, 13);
    let base = match c(p) {
        Cap::Untyped { base, .. } => base,
        x => panic!("{x:x?}"),
    };
    let mut out = [[0u64; 2]; 4];
    assert_eq!(ops::list_pieces(&c(j), 0, &mut out), Ok((1, 0)));
    assert_eq!(out[0][0], base);
    assert_eq!(out[0][1], 13 | 2 << 8 | 1 << 16, "borrowed and empty");
    // An endpoint in it: busy.
    let e = sc.make_from(p, ObjectType::Endpoint);
    assert_eq!(
        to_end(|| ops::take_back_piece(&c(j), base, &mut budget())),
        Err(Status::Busy)
    );
    assert!(!c(e).is_null(), "the take-back deleted something");
    // Emptied, it goes: the process's copy keeps its watermark, but
    // nothing made from it is left (K06), so no reset is needed. It goes
    // back to the pool's untyped memory, its giver, not to the store.
    cap::delete(e);
    let before = root_acc();
    assert_eq!(
        to_end(|| ops::take_back_piece(&c(j), base, &mut budget())),
        Ok(())
    );
    assert!(c(p).is_null(), "the process kept its capability");
    assert_eq!(root_acc().free, before.free);
    assert_eq!(root_acc().bound_borrowed, before.bound_borrowed - 2);
    assert_eq!(acc(j).borrowed, 0);
    // A reserved piece isn't taken back.
    let q = carve_piece(&mut sc, rc, j, 12);
    let qb = match c(q) {
        Cap::Untyped { base, .. } => base,
        x => panic!("{x:x?}"),
    };
    assert_eq!(
        to_end(|| ops::take_back_piece(&c(j), qb, &mut budget())),
        Err(Status::InvalidArgument)
    );
    check(&[j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_giver_is_locked_while_its_piece_is_out, {
    // ADR 0047, rule 3; ADR 0058, rule 4; kernel specification, "Job
    // memory": a piece's binding is its giver's only child and marks it
    // full, as seL4's setUntypedCapAsFull does. While the piece is out the
    // giver is neither copied, minted nor transferred, and makes nothing
    // for want of room; a move keeps the binding below it. Once the piece
    // is back, the giver's next retype resets it and makes objects again.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let g = giver(&mut sc, 13);
    let p = sc.take();
    assert_eq!(ops::lend(&c(rc), &c(j), Some((g, p)), 0), Ok(2));
    let pbase = base(p);
    assert_eq!(watermark(g), 1 << 13, "the giver isn't full");
    let binding = kcap::mdb::first_child(&DirectSlots, g).expect("no binding");
    assert!(
        matches!(c(binding), Cap::Untyped { piece: Some(kcap::cap::Piece::Borrowed), base, .. } if base == pbase),
        "the giver's child isn't the piece's binding"
    );
    // Not copied, minted nor transferred.
    let d = sc.take();
    let refused = Err(kcap::ops::Error::NotDerivable);
    assert_eq!(cap::copy(g, d), refused);
    assert_eq!(
        cap::mint(g, d, Rights::READ, kcap::ops::MintData::None),
        refused
    );
    let send = Send {
        root: cboot::root(),
        addrs: &[sc.addr_of(g)],
        grant: true,
        endpoint: 0,
    };
    assert_eq!(cap::transfer(&send, &[d]).count, 0);
    assert!(c(d).is_null(), "the giver was derived");
    // No room.
    assert!(
        matches!(
            sc.try_make(g, ObjectType::Endpoint, 1),
            Err(kcap::ops::Error::Retype(RetypeError::NoRoom))
        ),
        "the giver made an object while its piece was out"
    );
    // Moved, the binding stays its child.
    assert_eq!(cap::move_cap(g, d), Ok(()));
    let g = d;
    assert_eq!(kcap::mdb::first_child(&DirectSlots, g), Some(binding));
    // The job's copy makes objects; once they are gone the piece goes
    // back, and the giver has no child but stays full.
    let e = sc.make_from(p, ObjectType::Endpoint);
    cap::delete(e);
    assert_eq!(
        to_end(|| ops::take_back_piece(&c(j), pbase, &mut budget())),
        Ok(())
    );
    assert!(c(p).is_null());
    assert!(!kcap::mdb::has_children(&DirectSlots, g));
    assert_eq!(watermark(g), 1 << 13);
    // Its next retype resets it from the full watermark, and makes one.
    let e = sc.make_from(g, ObjectType::Endpoint);
    assert!(watermark(g) < 1 << 13, "the giver wasn't reset");
    cap::delete(e);
    check(&[j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_raw_revoke_of_a_lent_piece_returns_it_to_the_pool, {
    // ADR 0058, rules 3 and 4; kernel specification, "Job memory": a
    // revoke of a lent piece's giver, by the memory server that holds it,
    // deletes everything made from the piece and then the piece's
    // binding, whose unbind returns its pages to the pool's untyped
    // memory. The job runs on, and its next retype through the piece's
    // copy finds no capability, as after a take-back (K06).
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    // The pool's bound memory before any piece of the job.
    let bound = root_acc().bound_borrowed;
    let keep = lend_piece(&mut sc, rc, j, 15);
    let a = spinner(&mut sc, keep);
    let before = (acc(j), root_acc());
    let g = giver(&mut sc, 14);
    let p = sc.take();
    assert_eq!(ops::lend(&c(rc), &c(j), Some((g, p)), 0), Ok(4));
    let e = sc.make_from(p, ObjectType::Endpoint);
    let mo = anonymous_in(&mut sc, p, 1);
    assert_eq!(acc(j).piece_borrowed, before.0.piece_borrowed + 4);
    assert_eq!(root_acc().bound_borrowed, before.1.bound_borrowed + 4);
    check(&[j]);
    cap::revoke(g);
    for s in [p, e, mo] {
        assert!(c(s).is_null(), "slot {:#x} outlived the revoke", s.0);
    }
    let (ja, ra) = (acc(j), root_acc());
    assert_eq!(
        (ja.borrowed, ja.piece_borrowed, ja.free),
        (before.0.borrowed, before.0.piece_borrowed, before.0.free)
    );
    assert_eq!(ra.bound_borrowed, before.1.bound_borrowed);
    let mut out = [[0u64; 2]; 2];
    assert_eq!(ops::list_pieces(&c(j), 0, &mut out), Ok((1, 0)));
    assert_eq!(out[0][0], base(keep));
    check(&[j]);
    // The job runs on.
    assert!(!super::dying(job(j)));
    testkit::run_ms(5);
    assert!(run::eligible(a.tcb), "the job's thread stopped");
    let d = sc.take();
    assert_eq!(
        to_end(|| crate::vm::syscall::retype_into(p, ObjectType::Endpoint, d, &mut budget())),
        Err(Status::InvalidCapability)
    );
    // The giver is the pool's again, and is lent anew.
    assert_eq!(ops::lend(&c(rc), &c(j), Some((g, p)), 0), Ok(4));
    check(&[j]);
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(p).is_null() && c(a.thread).is_null());
    // The end unbinds both pieces, `keep` included.
    assert_eq!(root_acc().bound_borrowed, bound);
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_revoke_above_nested_pieces_returns_every_page, {
    // ADR 0047, rule 3; ADR 0058, rule 3; kernel specification, "Job
    // memory": pieces nest along the job tree, a grandchild's reserved
    // piece made from untyped memory inside its parent's. A revoke of the
    // outer piece's giver deletes the inner binding before the outer one,
    // so each piece's pages go back to its giver's job, and the accounts
    // hold after every unit. Both jobs run on, with no reserved piece.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let before = root_acc();
    let j1 = child(&mut sc, rc, 1_000);
    let g = giver(&mut sc, 14);
    let c1 = carve_from(&mut sc, rc, j1, g);
    // j2's record from a page j1 borrows, outside the revoke's reach.
    let b1 = lend_piece(&mut sc, rc, j1, 12);
    let j2 = child_from(&mut sc, j1, b1, 100);
    // j2's reserved piece: half of j1's.
    let u = sc.make_from(c1, ObjectType::Untyped(13));
    let c2 = carve_from(&mut sc, j1, j2, u);
    let e2 = sc.make_from(c2, ObjectType::Endpoint);
    let e1 = sc.make_from(c1, ObjectType::Endpoint);
    let (a1, a2) = (acc(j1), acc(j2));
    assert_eq!((a1.piece_reserved, a2.piece_reserved), (2, 2));
    assert_eq!((a1.reserved, a2.reserved), (2, 2));
    assert_eq!(root_acc().bound_reserved, before.bound_reserved + 4);
    check(&[j1, j2]);
    // Unit by unit, the accounts checked between units.
    let mut units = 0;
    while cap::revoke_with(g, &mut Budget::with_threshold(Always, 1)).is_err() {
        units += 1;
        check(&[j1, j2]);
        audit();
    }
    assert!(units > 0, "the revoke took one unit");
    for s in [c1, u, c2, e1, e2] {
        assert!(c(s).is_null(), "slot {:#x} outlived the revoke", s.0);
    }
    let (a1, a2) = (acc(j1), acc(j2));
    assert_eq!((a1.piece_reserved, a1.reserved), (0, 0));
    assert_eq!((a2.piece_reserved, a2.reserved), (0, 0));
    assert_eq!(root_acc().bound_reserved, before.bound_reserved);
    assert!(!super::dying(job(j1)) && !super::dying(job(j2)));
    check(&[j1, j2]);
    assert_eq!(op(j1, Want::End), Ok(()));
    assert!(c(j2).is_null());
    let after = root_acc();
    assert_eq!(
        (
            after.free,
            after.reserved,
            after.bound_reserved,
            after.bound_borrowed
        ),
        (
            before.free,
            before.reserved,
            before.bound_reserved,
            before.bound_borrowed
        )
    );
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_info_reports_bound_root_memory, {
    // Kernel specification, "Job memory": the root job's accounts count the
    // store's pages; root-job untyped memory enters them only while it is
    // bound as another job's piece, which JOB_INFO reports as two counts,
    // 0 for every other job.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let before = ops::info(&c(rc)).unwrap().accounts;
    let _ = carve_piece(&mut sc, rc, j, 14);
    let _ = lend_piece(&mut sc, rc, j, 13);
    let a = ops::info(&c(rc)).unwrap().accounts;
    assert_eq!(
        (
            a.bound_reserved - before.bound_reserved,
            a.bound_borrowed - before.bound_borrowed
        ),
        (4, 2)
    );
    assert_eq!(
        (a.free, a.reserved),
        (before.free, before.reserved),
        "a piece moved the store's pages"
    );
    let ja = ops::info(&c(j)).unwrap().accounts;
    assert_eq!((ja.bound_reserved, ja.bound_borrowed), (0, 0));
    assert_eq!((ja.piece_reserved, ja.piece_borrowed), (4, 2));
    assert_eq!((ja.reserved, ja.borrowed), (4, 2));
    // The pool's job-memory capability reads the same.
    let rm = sc.take();
    assert_eq!(ops::derive_memory(rc, rm), Ok(()));
    assert_eq!(ops::info(&c(rm)).unwrap().accounts, a);
    check(&[j]);
    // The end unbinds both pieces.
    assert_eq!(op(j, Want::End), Ok(()));
    let after = ops::info(&c(rc)).unwrap().accounts;
    assert_eq!(
        (after.bound_reserved, after.bound_borrowed),
        (before.bound_reserved, before.bound_borrowed)
    );
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_retype_into_a_dying_job_is_refused, {
    // Kernel specification, "Ending a job": once the end has begun, the
    // job's untyped memory makes nothing, so the end's work stays bounded.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let p = lend_piece(&mut sc, rc, j, 13);
    // The end's first unit marks it dying.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), job(j), Want::End),
        Ok(kjob::Unit::More)
    );
    let d = sc.take();
    assert_eq!(
        to_end(|| crate::vm::syscall::retype_into(p, ObjectType::Endpoint, d, &mut budget())),
        Err(Status::JobDying)
    );
    assert_eq!(ops::lend(&c(rc), &c(j), None, 1), Err(Status::JobDying));
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(p).is_null());
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_untyped_being_taken_or_dying_stays_put, {
    // Kernel specification, "Job memory": an untyped capability inside a
    // piece being taken back, or of a dying job, is neither copied, minted,
    // moved nor transferred by IPC, so no untyped capability appears below
    // the piece while a take-back walks it or an end revokes it. The
    // kernel's own callers see "in use" for a piece being taken back and
    // "bad region" for a dying job; a send that grants such a capability
    // transfers nothing; and listing yields nothing from a dying job.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let p = lend_piece(&mut sc, rc, j, 13);
    let base = match c(p) {
        Cap::Untyped { base, .. } => base,
        x => panic!("{x:x?}"),
    };
    // A sender and a receiver, in a space of the root job's.
    let s = test_space(&mut sc);
    let (e, _) = endpoint_obj(&mut sc);
    let (ss, st) = idle_thread_in(&mut sc, s, 10);
    let (rs, rt) = idle_thread_in(&mut sc, s, 10);
    let (_, spa) = give_buffer(&mut sc, s, ss, 0);
    let (_, rpa) = give_buffer(&mut sc, s, rs, 1);
    let (_, r) = reply_obj(&mut sc);
    let cn = sc.make(ObjectType::CNode(4));
    let cna = sc.addr_of(cn);
    for i in 0..3u64 {
        let (a, idx, d) = if i == 0 { (cna, 0, 4) } else { (0, 0, 0) };
        set_buf(rpa, buffer::RECV_SLOTS + 24 * i, a);
        set_buf(rpa, buffer::RECV_SLOTS + 24 * i + 8, idx);
        set_buf(rpa, buffer::RECV_SLOTS + 24 * i + 16, d);
    }
    let got = slots_of(cn);
    set_buf(spa, buffer::CAPS, sc.addr_of(p));
    // Sends the piece's capability; how many capabilities went.
    let send = || {
        assert_eq!(endpoint::recv(rt, epc(e), r, 0), Ok(Outcome::Blocked));
        assert_eq!(
            endpoint::send(st, epc(e), info(0, 0, 1), true, 0),
            Ok(Outcome::Done)
        );
        Info::decode(x(rt, 1)).caps
    };
    // Before: the send transfers it.
    assert_eq!(send(), 1);
    assert!(c(got).same_object(&c(p)));
    cap::delete(got);
    // A take-back's first unit marks the piece: in use.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), job(j), Want::TakeBack(base)),
        Ok(kjob::Unit::More)
    );
    let d = sc.take();
    let busy = Err(kcap::ops::Error::InUse);
    assert_eq!(cap::copy(p, d), busy);
    assert_eq!(
        cap::mint(p, d, Rights::READ, kcap::ops::MintData::None),
        busy
    );
    assert_eq!(cap::move_cap(p, d), busy);
    assert!(c(d).is_null() && !c(p).is_null(), "the capability moved");
    assert_eq!(send(), 0);
    assert!(c(got).is_null(), "a send transferred it");
    // The end's first unit drops the take-back and marks the job dying:
    // bad region.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), job(j), Want::End),
        Ok(kjob::Unit::More)
    );
    let dying = Err(kcap::ops::Error::BadRegion);
    assert_eq!(cap::copy(p, d), dying);
    assert_eq!(
        cap::mint(p, d, Rights::READ, kcap::ops::MintData::None),
        dying
    );
    assert_eq!(cap::move_cap(p, d), dying);
    assert!(c(d).is_null() && !c(p).is_null(), "the capability moved");
    assert_eq!(send(), 0);
    assert!(c(got).is_null(), "a send transferred it");
    let mut out = [[0u64; 2]; 1];
    let dst = [sc.take()];
    assert_eq!(
        ops::list_threads(&c(j), &[], 0, &mut out, Some(&dst), None),
        Err(Status::JobDying)
    );
    assert_eq!(
        ops::list_threads(&c(j), &[], 0, &mut out, None, Some(&dst)),
        Err(Status::JobDying)
    );
    let mut kids = [[0u64; 7]; 1];
    assert_eq!(
        ops::list_children(&c(j), &[], 0, &mut kids, Some(&dst)),
        Err(Status::JobDying)
    );
    assert!(c(dst[0]).is_null());
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(p).is_null());
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_device_piece_ends_with_its_job, {
    // Kernel specification, "Job memory": a device piece counts against
    // nothing, and the job's device memory objects end with it.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let dev = sc.dev();
    let region = sc.make_from(dev, ObjectType::Untyped(12));
    let copy = sc.take();
    let before = acc(j);
    assert_eq!(ops::give_device(&c(j), region, copy), Ok(()));
    assert_eq!(acc(j), before, "a device piece changed a count");
    let d = sc.take();
    to_end(|| {
        crate::vm::syscall::retype_into(copy, ObjectType::DeviceMemory(12), d, &mut budget())
    })
    .unwrap();
    assert!(matches!(c(d), Cap::DeviceMemory { .. }));
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(d).is_null(), "the device memory object outlived its job");
    assert!(c(copy).is_null());
    check(&[]);
    testkit::finish(sc);
});

// ---------------------------------------------------------------------------
// Memory requests (K51, K54).

/// A world for memory requests: a job with a borrowed piece of 64 KiB and no
/// free page, an endpoint whose badged copy is its memory endpoint, a
/// memory object of 4 pages of the job's, and a root-job address space
/// that maps it at [`VA`].
struct World {
    rc: SlotRef,
    j: SlotRef,
    /// The job's piece, its process capability.
    p: SlotRef,
    ep: SlotRef,
    mo: SlotRef,
    space: SlotRef,
}

fn world(sc: &mut Scratch, limit: u64) -> World {
    let rc = root_cap(sc);
    let j = child(sc, rc, limit);
    let p = lend_piece(sc, rc, j, 16);
    let ep = testkit::endpoint(sc);
    set_endpoint(sc, j, ep);
    let mo = anonymous_in(sc, p, 4);
    let space = test_space(sc);
    vm::map(mo, space, VA, 0, 4, RW).unwrap();
    assert_eq!(acc(j).free, 0);
    World {
        rc,
        j,
        p,
        ep,
        mo,
        space,
    }
}

/// A thread of the root job that loads from `va` and reports the word.
fn reader(sc: &mut Scratch, w: &World, va: u64) -> testkit::User {
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = va;
    spawn_in(sc, w.space, spec)
}

/// A memory server: an idle thread with a buffer receives on the world's
/// endpoint, and must get a request at once. Returns it, and its badge.
fn receive(sc: &mut Scratch, w: &World) -> (kmsg::MemoryRequest, u64) {
    let (hs, h) = idle_thread_in(sc, w.space, 10);
    let (_, pa) = give_buffer(sc, w.space, hs, 3);
    let (_, r) = reply_obj(sc);
    assert_eq!(endpoint::recv(h, epc(w.ep), r, 0), Ok(Outcome::Done));
    let (m, len) = received(h, Some(pa));
    let req = kmsg::decode_memory_request(&m[..len]).expect("a memory request");
    (req, x(h, kipc::msg::regs::BADGE))
}

crate::kernel_test!(job_memory_request_lent, {
    // ADR 0058, rule 6: a fault with no free page in its paying job, the
    // object's, sends one request to the job's memory endpoint, without
    // waiting; the server lends, answers "lent", and the access completes.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    let r = record(w.j);
    assert_eq!(
        (r.state, r.carrier, r.waiters),
        (RState::Queued, u.tcb.0, 1)
    );
    assert_eq!(queue_len(w.ep), 1);
    let (req, badge) = receive(&mut sc, &w);
    assert_eq!(badge, BADGE);
    assert_eq!(req.seq, r.seq);
    assert!(req.pages >= 1);
    assert_eq!((req.limit_badge, req.limit_up), (0, kmsg::NO_LIMIT));
    assert_eq!(record(w.j).state, RState::Received);
    // A stale answer is refused, and changes nothing.
    assert_eq!(
        ops::answer(&c(w.j), u64::from(req.seq) + 1, 1),
        Err(Status::InvalidArgument)
    );
    ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
    assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 1), Ok(()));
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(u.tcb.has(flag::DONE), "the reader faulted");
    assert_eq!(report::values_of(u.tcb.0).next(), Some(0));
    assert_eq!(record(w.j).state, RState::Idle);
    assert!(vm::frame(w.mo, 0).is_some());
    check(&[w.j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_a_load_that_may_not_wait_asks_for_no_memory, {
    // ADR 0056, rule 4: a mapping's fetch timeout covers the wait for memory
    // too. With 0, as a server maps pages that another job pays for and that
    // it loads from (`aspis_rt::window::Theirs`), the load takes a memory
    // fault at once, and no request goes to the paying job's endpoint.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    vm::map_t(w.mo, w.space, VB, 0, 4, vm::R, 0).unwrap();
    let u = reader(&mut sc, &w, VB);
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(!u.tcb.has(flag::DONE), "the page was there");
    assert_eq!(cause(u.tcb), kmsg::MemoryCause::TimedOut as u64);
    assert_eq!(u.tcb.state().fault.addr, VB);
    assert_eq!((queue_len(w.ep), record(w.j).state), (0, RState::Idle));
    assert!(vm::frame(w.mo, 0).is_none());
    // Where the job has a free page, nobody has to wait.
    ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
    let u = reader(&mut sc, &w, VB);
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(u.tcb.has(flag::DONE), "the reader faulted");
    check(&[w.j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_memory_request_refused, {
    // A refusal gives the waiter a memory fault: "refused" when only the
    // pool was short, "at limit" when a limit bound (K54).
    for limit in [1_000, 16] {
        let mut sc = scratch(16);
        let w = world(&mut sc, limit);
        let u = reader(&mut sc, &w, VA);
        watch(u.tcb);
        assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
        let (req, _) = receive(&mut sc, &w);
        if limit == 16 {
            assert_eq!((req.limit_badge, req.limit_up), (BADGE, 0));
        } else {
            assert_eq!(req.limit_up, kmsg::NO_LIMIT);
        }
        assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 3), Ok(()));
        assert!(run_until(w_suspended, ms(5_000)), "no fault");
        let want = if limit == 16 {
            kmsg::MemoryCause::AtLimit
        } else {
            kmsg::MemoryCause::Refused
        };
        assert_eq!(cause(u.tcb), want as u64);
        assert_eq!(u.tcb.state().fault.addr, VA);
        testkit::finish(sc);
    }
});

crate::kernel_test!(job_memory_requests_coalesce_and_pass_on, {
    // K51: two faults on one job make one request; the carrier's fetch
    // timeout passes it to the other waiter, and the carrier takes a
    // "timed out" memory fault; a server that never answers delays only
    // its waiters.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    vm::map(w.mo, w.space, VB, 0, 4, RW).unwrap();
    let carrier = reader(&mut sc, &w, VA);
    watch(carrier.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    let joiner = reader(&mut sc, &w, VB + PAGE_SIZE);
    watch(joiner.tcb);
    assert!(
        run_until(w_memory_wait, ms(5_000)),
        "the joiner didn't wait"
    );
    let r = record(w.j);
    assert_eq!((r.carrier, r.waiters), (carrier.tcb.0, 2));
    assert_eq!(queue_len(w.ep), 1, "two requests were sent");
    // Only now is the carrier's deadline brought near.
    let a = kvm::fault::attempt(&KStore, carrier.tcb.0);
    kvm::fault::clear(&mut KStore, carrier.tcb.0);
    let d = kvm::fault::arm(
        &mut KStore,
        carrier.tcb.0,
        a.pc,
        a.far,
        crate::timer::now(),
        ms(20),
    );
    run::deadline_insert(carrier.tcb, d);
    watch(carrier.tcb);
    assert!(
        run_until(w_suspended, ms(5_000)),
        "the carrier didn't time out"
    );
    assert_eq!(cause(carrier.tcb), kmsg::MemoryCause::TimedOut as u64);
    let r = record(w.j);
    assert_eq!(
        (r.state, r.carrier, r.waiters),
        (RState::Queued, joiner.tcb.0, 1)
    );
    assert_eq!(queue_len(w.ep), 1, "the request didn't stay");
    let (req, _) = receive(&mut sc, &w);
    ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
    assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 1), Ok(()));
    watch(joiner.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the joiner didn't end");
    assert!(joiner.tcb.has(flag::DONE), "the joiner faulted");
    testkit::finish(sc);
});

crate::kernel_test!(job_suspended_memory_wait_stays_and_repeats_once_resumed, {
    // K20, settled with C70: a suspended thread's wait for memory stays
    // attached; an answer made meanwhile puts the request on the core's
    // work list, whose unit ends the wait and makes the thread ready to
    // repeat its access, which it does only once resumed.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    thread::suspend(u.thread).unwrap();
    assert_eq!(u.tcb.wait(), Wait::Memory, "the suspend ended the wait");
    assert_eq!(record(w.j).waiters, 1);
    let (req, _) = receive(&mut sc, &w);
    ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
    assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 1), Ok(()));
    watch(u.tcb);
    assert!(
        run_until(w_no_wait, ms(5_000)),
        "the answer left it waiting"
    );
    assert!(!u.tcb.has(flag::RESUMED), "the answer resumed it");
    testkit::run_ms(20);
    assert!(!u.tcb.has(flag::DONE), "a suspended thread ran");
    assert_eq!(report::count_of(u.tcb.0), 0, "a suspended thread ran");
    thread::resume(u.thread).unwrap();
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(u.tcb.has(flag::DONE), "the reader faulted");
    assert_eq!(report::values_of(u.tcb.0).next(), Some(0));
    assert!(vm::frame(w.mo, 0).is_some());
    check(&[w.j]);
    testkit::finish(sc);
});

crate::kernel_test!(job_memory_wait_canceled, {
    // ADR 0056, rule 4: a canceled memory wait takes a "canceled" memory
    // fault, and the request it carried is withdrawn.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    thread::cancel(u.thread).unwrap();
    assert!(run_until(w_suspended, ms(5_000)), "no fault");
    assert_eq!(cause(u.tcb), kmsg::MemoryCause::Canceled as u64);
    assert_eq!(record(w.j).state, RState::Idle);
    assert_eq!(queue_len(w.ep), 0);
    testkit::finish(sc);
});

crate::kernel_test!(job_memory_endpoint_unset_after_receipt, {
    // Kernel specification, "Memory requests and reclaim": unsetting the
    // memory endpoint ends a received request, and its waiters repeat
    // their access, which, with no endpoint, is a "no request" fault.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    let (req, _) = receive(&mut sc, &w);
    assert_eq!(
        to_end(|| ops::set_memory_endpoint(&c(w.j), None, &mut budget())),
        Ok(())
    );
    assert!(run_until(w_suspended, ms(5_000)), "no fault");
    assert_eq!(cause(u.tcb), kmsg::MemoryCause::NoRequest as u64);
    // A late answer is stale.
    assert_eq!(
        ops::answer(&c(w.j), u64::from(req.seq), 1),
        Err(Status::InvalidArgument)
    );
    testkit::finish(sc);
});

crate::kernel_test!(job_memory_request_freed_by_the_cache, {
    // ADR 0058, rule 6, the cache rule: a reader in another job touches a
    // page of a cache job's object; the cache's job pays, so its request
    // goes to the cache's memory endpoint, whose server frees one of the
    // cache's own pages and answers "freed", and the reader's access
    // completes.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
    for page in 0..3 {
        vm::fault_in(w.space, VA + page * PAGE_SIZE, kvm::fault::Access::Write);
    }
    ops::take_back_pages(&c(w.j), 100).unwrap();
    assert_eq!(acc(w.j).free, 0);
    let u = reader(&mut sc, &w, VA + 3 * PAGE_SIZE);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    let (req, badge) = receive(&mut sc, &w);
    assert_eq!(badge, BADGE, "the request went elsewhere than the cache's");
    to_end(|| kvm::clone::decommit(&mut KStore, &c(w.mo), 0, 1, &mut budget())).unwrap();
    crate::vm::reap();
    assert!(acc(w.j).free >= 1, "the decommit freed no page");
    assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 2), Ok(()));
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(u.tcb.has(flag::DONE), "the reader faulted");
    testkit::finish(sc);
});

/// A pager-backed memory object of `pages` pages made from the job's
/// untyped memory in `ut`, so its job pays for its frames, backed by the
/// endpoint in `ep`: the slot of its pager capability (ADR 0057, rule 5).
fn pager_in(sc: &mut Scratch, ut: SlotRef, pages: u64, ep: SlotRef) -> SlotRef {
    let s = sc.take();
    to_end(|| crate::vm::syscall::retype_into(ut, ObjectType::PagerObject, s, &mut budget()))
        .unwrap_or_else(|e| panic!("can't make a pager-backed object: {e:?}"));
    let o = Obj(base(s));
    let j = super::of_untyped(&c(ut));
    kvm::object::create(
        &mut KStore,
        o,
        kvm::object::Kind::PagerBacked,
        pages,
        kvm::Job(j.0),
    );
    kcap::ops::bind_copy(
        &mut crate::cap::DirectSlots,
        ep,
        SlotRef(o.0 + 0x20),
        kcap::cap::Binding::PagerEndpoint,
    )
    .unwrap_or_else(|e| panic!("can't bind the pager endpoint: {e:?}"));
    s
}

crate::kernel_test!(job_memory_request_freed_by_pager_eviction, {
    // ADR 0057, rule 4; ADR 0058, rule 6, the cache rule, with a
    // pager-backed cache: the cache job holds clean pages of a
    // pager-backed object and no free page. A reader's fault in the cache
    // job's memory sends its request to the cache's memory endpoint; the
    // memory server evicts a clean page through the pager capability,
    // which frees it to the cache job, answers "freed", and the access
    // completes: an eviction in that job, not a failed fault. Both at the
    // cache's limit, where the request says the limit binds, and below it,
    // where only the pool is short; the kernel's side is the same there,
    // and a server whose pool is used up evicts rather than lends.
    for at_limit in [true, false] {
        let mut sc = scratch(16);
        let w = world(&mut sc, 1_000);
        ops::lend(&c(w.rc), &c(w.j), None, 8).unwrap();
        // The cache's clean pages: read ahead into its frames, supplied
        // from a source page of a root-job space.
        let pep = testkit::endpoint(&mut sc);
        let pc = pager_in(&mut sc, w.p, 4, pep);
        let ps = test_space(&mut sc);
        let src = vm::anonymous(&mut sc, 1);
        vm::map(src, ps, VB, 0, 1, RW).unwrap();
        // Supply copies from a resident page of the source.
        let _ = vm::page(src, 0);
        let pcap = c(pc);
        for page in 0..3 {
            let r = to_end(|| kvm::pager::read_ahead(&mut KStore, &pcap, page, 1, &mut budget()));
            assert_eq!(r.map(|m| m.1.done), Ok(1), "read-ahead of page {page}");
            let r = to_end(|| {
                kvm::pager::supply(
                    &mut KStore,
                    &pcap,
                    vm::space_of(ps),
                    page,
                    1,
                    VB,
                    &mut budget(),
                )
            });
            assert_eq!(
                r,
                Ok((Status::Ok, kvm::pager::Masks { done: 1, other: 0 })),
                "supply of page {page}"
            );
            assert!(
                kvm::object::resident_frame(
                    &KStore,
                    &kvm::object::read(&KStore, Obj(base(pc))).unwrap(),
                    page
                )
                .is_some(),
                "page {page} isn't resident"
            );
        }
        ops::take_back_pages(&c(w.j), 100).unwrap();
        assert_eq!(acc(w.j).free, 0);
        if at_limit {
            let held = acc(w.j).subtree;
            assert_eq!(ops::set_limit(&c(w.rc), &c(w.j), held), Ok(()));
        }
        let u = reader(&mut sc, &w, VA);
        watch(u.tcb);
        assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
        let (req, badge) = receive(&mut sc, &w);
        assert_eq!(badge, BADGE, "the request went elsewhere than the cache's");
        if at_limit {
            assert_eq!((req.limit_badge, req.limit_up), (BADGE, 0));
        } else {
            assert_eq!(req.limit_up, kmsg::NO_LIMIT);
        }
        // The memory server evicts one clean page of the cache, through
        // the pager capability.
        let free = acc(w.j).free;
        to_end(|| kvm::pager::evict(&mut KStore, &pcap, 0, 1, &mut budget())).unwrap();
        crate::vm::reap();
        assert_eq!(acc(w.j).free, free + 1, "the eviction freed no page");
        assert_eq!(ops::answer(&c(w.j), u64::from(req.seq), 2), Ok(()));
        assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
        assert!(u.tcb.has(flag::DONE), "the reader faulted");
        check(&[w.j]);
        testkit::finish(sc);
    }
});

crate::kernel_smp_test!(job_silent_memory_server_delays_only_its_waiters, {
    // Kernel specification, "Invariants the prototype checks": a memory
    // server that never answers delays only the threads waiting on it.
    // While a reader waits on a request nobody receives, a thread on
    // another core makes its system call, which completes; then the
    // reader's fetch timeout ends its wait "timed out".
    let Some(mut others) = crate::ipc::testkit::others(1) else {
        return;
    };
    let k = others.next().unwrap();
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    assert_eq!(queue_len(w.ep), 1);
    let mut spec = Spec::of(Program::TrapAll).on(k);
    spec.call = crate::testing::trap::POOL_INFO;
    let other = testkit::spawn(&mut sc, spec);
    watch(other.tcb);
    assert!(
        run_until(w_suspended, ms(5_000)),
        "a system call on another core didn't end"
    );
    assert!(other.tcb.has(flag::DONE), "the other thread faulted");
    assert_eq!(
        report::values_of(other.tcb.0).next(),
        Some(Status::Ok as u64)
    );
    // The reader still waits, and its request is still queued.
    assert_eq!(u.tcb.wait(), Wait::Memory);
    assert_eq!(queue_len(w.ep), 1);
    // Its deadline, brought near, ends the wait.
    let a = kvm::fault::attempt(&KStore, u.tcb.0);
    kvm::fault::clear(&mut KStore, u.tcb.0);
    let d = kvm::fault::arm(
        &mut KStore,
        u.tcb.0,
        a.pc,
        a.far,
        crate::timer::now(),
        ms(20),
    );
    run::deadline_insert(u.tcb, d);
    watch(u.tcb);
    assert!(
        run_until(w_suspended, ms(5_000)),
        "the wait didn't time out"
    );
    assert_eq!(cause(u.tcb), kmsg::MemoryCause::TimedOut as u64);
    testkit::finish(sc);
});

crate::kernel_test!(job_its_tables_take_no_jobs_memory, {
    // C16: the ITS's shared tables are made only from the root job's
    // untyped memory (kernel specification, "MSI and the GICv3 ITS"), so
    // no job's end or take-back ever meets them: a job's piece is refused
    // before anything else is checked, ITS or not.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let p = lend_piece(&mut sc, rc, j, 13);
    let control = cboot::root_slot(cboot::IRQ_CONTROL);
    let r = to_end(|| crate::irq::its::setup(control, p, &mut budget()));
    assert_eq!(r.map_err(|e| e.status), Err(Status::InvalidArgument));
    assert!(!kcap::mdb::has_children(&crate::cap::DirectSlots, p));
    assert_eq!(op(j, Want::End), Ok(()));
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_msi_allocation_checks_the_untyped_memorys_job, {
    // C16: an ITS MSI allocation retypes its device object from the
    // caller's untyped memory, so it checks the job as every retype does
    // (kernel specification, "Job memory", "Retype and copy check the
    // job"): "busy" inside a piece being taken back, "job dying" from a
    // dying job's memory, with every destination left empty. `its::alloc`
    // checks the job before it asks whether the ITS is set up, so every
    // configuration calls it directly; where the GIC has an ITS, the
    // request goes through `msi::alloc`'s routing too.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let p = lend_piece(&mut sc, rc, j, 13);
    let base = match c(p) {
        Cap::Untyped { base, .. } => base,
        x => panic!("{x:x?}"),
    };
    let control = cboot::root_slot(cboot::IRQ_CONTROL);
    let slots = [sc.take(), sc.take()];
    let dst = |k: u64| {
        slots
            .get(k as usize)
            .copied()
            .ok_or(Status::InvalidArgument)
    };
    let args = kirq::abi::MsiAllocArgs {
        rid: kirq::msi::Rid::default(),
        count: 1,
        cores: 1,
    };
    let has_its = crate::mm::gic_layout().is_some_and(|l| l.its().is_some());
    let refused = |want: Status| {
        let r = to_end(|| crate::irq::its::alloc(control, args, 0, Some(p), &dst, &mut budget()));
        assert_eq!(r.err(), Some(want));
        if has_its {
            let r = crate::irq::msi::alloc(control, args, Some(p), &dst);
            assert_eq!(r.err(), Some(want));
        }
        assert!(
            slots.iter().all(|&s| c(s).is_null()),
            "a destination was filled"
        );
        assert!(
            !kcap::mdb::has_children(&DirectSlots, p),
            "something was retyped"
        );
    };
    // A take-back's first unit marks the piece: busy.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), job(j), Want::TakeBack(base)),
        Ok(kjob::Unit::More)
    );
    refused(Status::Busy);
    // The end's first unit drops the take-back and marks the job dying.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), job(j), Want::End),
        Ok(kjob::Unit::More)
    );
    refused(Status::JobDying);
    // The same through the call, MSI_ALLOC, the test trap's alias of
    // `interrupt_control/msi_alloc`, which only the ITS's routing makes
    // from untyped memory: status 19, `job_dying`, which msi_alloc
    // declares, so the test build's status check passes it (K30;
    // `crate::testing::status`). x2 is the count, 1, and the core set,
    // core 0.
    if has_its {
        let s = test_space(&mut sc);
        let regs = [
            cboot::address(cboot::IRQ_CONTROL, 0),
            0,
            1 | 1 << 32,
            sc.addr_of(p),
            sc.addr_of(slots[0]),
            0,
            0,
            0,
        ];
        let r = crate::smmu::as_untranslated(|| {
            trap_job_with(&mut sc, s, crate::testing::trap::MSI_ALLOC, regs, None).0
        });
        assert_eq!(r[0], Status::JobDying as u64, "MSI_ALLOC from a dying job");
        assert!(
            slots.iter().all(|&s| c(s).is_null()),
            "a destination was filled"
        );
    }
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(p).is_null());
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_end_releases_other_jobs_waiters, {
    // Kernel specification, "Ending a job", step a: a thread of another
    // job waiting on the ending job's memory request is released, repeats
    // its access, and finds the object gone.
    let mut sc = scratch(16);
    let w = world(&mut sc, 1_000);
    let u = reader(&mut sc, &w, VA);
    watch(u.tcb);
    assert!(run_until(w_memory_wait, ms(5_000)), "no memory wait");
    assert_eq!(op(w.j, Want::End), Ok(()));
    assert!(c(w.mo).is_null(), "the object outlived its job");
    assert!(run_until(w_suspended, ms(5_000)), "no fault");
    assert_eq!(u.tcb.state().fault.kind, FaultKind::Unmapped as u64);
    check(&[]);
    testkit::finish(sc);
});

// ---------------------------------------------------------------------------
// Shares, stopping, listing and the end.

crate::kernel_test!(job_shares_carve_from_the_parent, {
    // ADR 0058, rule 8; K13: a child's share of a core is carved from its
    // parent's, its contexts count against it, and its end releases it.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 100);
    let p = lend_piece(&mut sc, rc, j, 14);
    let core = crate::sched::percore::this_core().index as u64;
    let root_used = crate::sched::context::used(core as usize).fraction();
    // Only with the parent's capability.
    assert_eq!(
        ops::set_share(&c(j), &c(j), core, 100, 1_000),
        Err(Status::InvalidArgument)
    );
    assert_eq!(ops::set_share(&c(rc), &c(j), core, 100, 1_000), Ok(()));
    assert_ne!(
        crate::sched::context::used(core as usize).fraction(),
        root_used
    );
    // A whole core is past the root's room.
    assert_eq!(
        ops::set_share(&c(rc), &c(j), core, 1_000, 1_000),
        Err(Status::AtLimit)
    );
    let ctx = sc.make_from(p, ObjectType::SchedContext(8));
    let ctl = testkit::control();
    assert!(crate::sched::context::configure(ctl, ctx, 200, 1_000, 0, 0).is_err());
    assert_eq!(
        crate::sched::context::configure(ctl, ctx, 50, 1_000, 0, 0),
        Ok(())
    );
    // Not below what its contexts use.
    assert_eq!(
        ops::set_share(&c(rc), &c(j), core, 20, 1_000),
        Err(Status::AtLimit)
    );
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(ctx).is_null());
    assert_eq!(
        crate::sched::context::used(core as usize).fraction(),
        root_used
    );
    testkit::finish(sc);
});

/// A spinning thread of the job whose untyped memory is in `ut`.
fn spinner(sc: &mut Scratch, ut: SlotRef) -> testkit::User {
    let s = test_space(sc);
    spawn_from(sc, ut, s, Spec::of(Program::Spin))
}

crate::kernel_test!(job_stop_and_resume, {
    // Kernel specification, "Suspending a thread": a job's stop takes its
    // threads, and its descendants', off the cores; its resume puts back
    // only those nothing else stops: a debugger's suspend stays (ADR 0061,
    // rule 3), and so does a stopped child job's.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let p = lend_piece(&mut sc, rc, j, 15);
    let a = spinner(&mut sc, p);
    let b = spinner(&mut sc, p);
    testkit::run_ms(5);
    assert!(run::eligible(a.tcb));
    assert_eq!(op(j, Want::Stop), Ok(()));
    assert!(a.tcb.job_stopped() && !run::eligible(a.tcb) && !a.tcb.has(flag::QUEUED));
    assert!(b.tcb.job_stopped() && !run::eligible(b.tcb));
    testkit::run_ms(5);
    assert!(!a.tcb.has(flag::QUEUED));
    // A thread made in a stopped job starts stopped.
    let t = sc.make_from(p, ObjectType::Thread);
    assert!(Tcb::of(&c(t)).unwrap().job_stopped());
    // A debugger's suspend outlasts the job's resume.
    thread::suspend(b.thread).unwrap();
    assert_eq!(op(j, Want::Resume), Ok(()));
    assert!(!a.tcb.job_stopped() && run::eligible(a.tcb));
    assert!(!b.tcb.job_stopped() && !run::eligible(b.tcb));
    thread::resume(b.thread).unwrap();
    assert!(run::eligible(b.tcb));
    // Nested: j and its child k stopped, j resumed: k's thread stays.
    let q = carve_piece(&mut sc, rc, j, 12);
    let k = child_from(&mut sc, j, q, 100);
    let kp = lend_piece(&mut sc, rc, k, 15);
    let kt = spinner(&mut sc, kp);
    assert_eq!(op(j, Want::Stop), Ok(()));
    assert_eq!(op(k, Want::Stop), Ok(()));
    assert_eq!(op(j, Want::Resume), Ok(()));
    assert!(kt.tcb.job_stopped(), "a stopped child's thread ran");
    assert!(!a.tcb.job_stopped());
    assert_eq!(op(k, Want::Resume), Ok(()));
    assert!(!kt.tcb.job_stopped() && run::eligible(kt.tcb));
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(a.thread).is_null() && c(kt.thread).is_null());
    testkit::finish(sc);
});

crate::kernel_smp_test!(job_stop_reaches_another_core, {
    // A job's stop takes its thread off another core, as a suspend does.
    let Some(mut others) = crate::ipc::testkit::others(1) else {
        return;
    };
    let k = others.next().unwrap();
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let p = lend_piece(&mut sc, rc, j, 15);
    let s = test_space(&mut sc);
    let a = spawn_from(&mut sc, p, s, Spec::of(Program::Spin).on(k));
    watch(a.tcb);
    fn running() -> bool {
        (0..kirq::MAX_CORES).any(|k| {
            crate::smp::is_online(k) && crate::sched::percore::core(k).current == watched().0
        })
    }
    assert!(run_until(running, ms(5_000)), "the thread didn't run");
    assert_eq!(op(j, Want::Stop), Ok(()));
    fn stopped() -> bool {
        !running() && !watched().has(flag::QUEUED)
    }
    assert!(run_until(stopped, ms(5_000)), "the thread kept running");
    testkit::run_ms(5);
    assert!(!running());
    assert_eq!(op(j, Want::Resume), Ok(()));
    assert!(run_until(running, ms(5_000)), "the thread didn't run again");
    assert_eq!(op(j, Want::End), Ok(()));
    testkit::finish(sc);
});

crate::kernel_test!(job_lists_threads_and_children, {
    // ADR 0058, rule 9; K41: one job capability lists every thread of its
    // subtree, by a path; with the write right it yields each thread's
    // capability, a sibling before its anchor, which outlives the process's
    // own; with the read right, children are listed as descriptions.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let p = lend_piece(&mut sc, rc, j, 15);
    let t: [SlotRef; 3] = core::array::from_fn(|_| sc.make_from(p, ObjectType::Thread));
    let mut out = [[0u64; 2]; 2];
    let l = ops::list_threads(&c(j), &[], 0, &mut out, None, None).unwrap();
    assert_eq!((l.count, l.next), (2, 3));
    assert_eq!((out[0][0], out[1][0]), (1, 2));
    assert_eq!(out[0][1] & 2, 2, "not listed as suspended");
    // A removal leaves the cursor good.
    cap::delete(t[1]);
    let l = ops::list_threads(&c(j), &[], 2, &mut out, None, None).unwrap();
    assert_eq!((l.count, l.next, out[0][0]), (1, 0, 3));
    // A grandchild, by path.
    let q = carve_piece(&mut sc, rc, j, 12);
    let k = child_from(&mut sc, j, q, 100);
    // Room for a thread and an 8 KiB address space.
    let kp = lend_piece(&mut sc, rc, k, 15);
    let kt = sc.make_from(kp, ObjectType::Thread);
    let kjoin = kjob::object::get(&KJobs, job(k), kjob::object::JOIN);
    let l = ops::list_threads(&c(j), &[kjoin], 0, &mut out, None, None).unwrap();
    assert_eq!((l.count, out[0][0]), (1, 1));
    assert_eq!(
        ops::list_threads(&c(j), &[kjoin + 7], 0, &mut out, None, None),
        Err(Status::InvalidArgument)
    );
    // Yielding needs the write right.
    let ro = sc.take();
    cap::mint(j, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
    let dst: [SlotRef; 2] = core::array::from_fn(|_| sc.take());
    assert_eq!(
        ops::list_threads(&c(ro), &[kjoin], 0, &mut out, Some(&dst), None),
        Err(Status::MissingRight)
    );
    // And the read right, for the descriptions it writes as well: a
    // capability with the write right alone lists nothing.
    let wo = sc.take();
    cap::mint(j, wo, Rights::WRITE, kcap::ops::MintData::None).unwrap();
    assert_eq!(
        ops::list_threads(&c(wo), &[kjoin], 0, &mut out, Some(&dst), None).map(|l| l.count),
        Err(Status::MissingRight)
    );
    let mut kids = [[0u64; 7]; 1];
    let kd: [SlotRef; 1] = [sc.take()];
    assert_eq!(
        ops::list_children(&c(wo), &[], 0, &mut kids, Some(&kd)).map(|l| l.count),
        Err(Status::MissingRight)
    );
    assert!(c(dst[0]).is_null() && c(kd[0]).is_null());
    cap::delete(wo);
    // With its address space too (ADR 0058, rule 9): a child of the
    // thread's own copy, so revoking the space reaches it (K42).
    let ks = sc.make_from(kp, ObjectType::AddressSpace);
    thread::configure_space(kt, cboot::root_slot(cboot::ROOT_SELF), ks).unwrap();
    let sp: [SlotRef; 1] = [sc.take()];
    assert_eq!(
        ops::list_threads(&c(ro), &[kjoin], 0, &mut out[..1], None, Some(&sp)),
        Err(Status::MissingRight)
    );
    let l = ops::list_threads(&c(j), &[kjoin], 0, &mut out[..1], Some(&dst), Some(&sp)).unwrap();
    assert_eq!((l.count, l.yielded), (1, Status::Ok));
    assert_eq!(out[0][1] & 4, 4, "listed without its address space");
    assert!(c(dst[0]).same_object(&c(kt)));
    assert!(
        c(sp[0]).same_object(&c(ks)),
        "the address space wasn't yielded"
    );
    cap::revoke(ks);
    assert!(
        c(sp[0]).is_null(),
        "revoking the space missed the yielded copy"
    );
    // The process deletes its own: the listed one keeps the thread.
    let kt_tcb = Tcb::of(&c(kt)).unwrap();
    cap::delete(kt);
    assert!(
        !kt_tcb.has(flag::DEAD),
        "the thread died with the process's capability"
    );
    cap::delete(dst[0]);
    assert!(kt_tcb.has(flag::DEAD));
    // Children, as descriptions, with the read right; their capabilities
    // are `job_lists_child_job_capabilities`'.
    let mut kids = [[0u64; 7]; 2];
    let l = ops::list_children(&c(ro), &[], 0, &mut kids, None).unwrap();
    assert_eq!((l.count, l.next, l.yielded), (1, 0, Status::Ok));
    assert_eq!((kids[0][0], kids[0][1], kids[0][5]), (kjoin, 2, 100));
    let _ = t;
    check(&[j, k]);
    testkit::finish(sc);
});

crate::kernel_test!(job_lists_child_job_capabilities, {
    // ADR 0058, rule 9; ADR 0049, rule 4; ADR 0047, rule 3; K41: with the
    // write right, a listing of a job's children yields each child's job
    // capability: a sibling just before the child's anchor, at its depth,
    // under the untyped memory its record came from, with the listing
    // capability's rights masked by the anchor's; it becomes the anchor.
    // Revoking the listing capability doesn't reach it, nor does the
    // child's own end, after which it names an ended job; revoking the
    // untyped memory the record came from does, and so does the parent's
    // end. A child whose end has begun, or whose anchor is a job-memory
    // capability, yields none.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let q = carve_piece(&mut sc, rc, j, 14);
    // k1's record from untyped memory of j's that only the test holds;
    // k2's and k3's from j's piece itself.
    let u = sc.make_from(q, ObjectType::Untyped(12));
    let k1 = child_from(&mut sc, j, u, 100);
    let k2 = child_from(&mut sc, j, q, 100);
    let k3 = child_from(&mut sc, j, q, 100);
    let (j1, j2, j3) = (job(k1), job(k2), job(k3));
    // k3's anchor becomes its job-memory capability.
    let m3 = sc.take();
    assert_eq!(ops::derive_memory(k3, m3), Ok(()));
    cap::delete(k3);
    assert_eq!(kcap::mdb::job_anchor(&DirectSlots, j3.0), Some(m3));
    // The manager's capabilities: one that reads and writes, one that
    // only reads.
    let rw = Rights::READ.union(Rights::WRITE);
    let (lw, ro) = (sc.take(), sc.take());
    cap::mint(j, lw, rw, kcap::ops::MintData::None).unwrap();
    cap::mint(j, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
    let mut kids = [[0u64; 7]; 3];
    let dst: [SlotRef; 3] = core::array::from_fn(|_| sc.take());
    assert_eq!(
        ops::list_children(&c(ro), &[], 0, &mut kids, Some(&dst)),
        Err(Status::MissingRight)
    );
    let l = ops::list_children(&c(lw), &[], 0, &mut kids, Some(&dst)).unwrap();
    assert_eq!((l.count, l.next, l.yielded), (3, 0, Status::WrongKind));
    for (i, (k, kj)) in [(k1, j1), (k2, j2)].into_iter().enumerate() {
        assert_eq!(
            kids[i][0],
            kjob::object::get(&KJobs, kj, kjob::object::JOIN)
        );
        assert_eq!(
            c(dst[i]),
            Cap::Job {
                ptr: kj.0,
                rights: rw
            }
        );
        assert_eq!(kcap::mdb::job_anchor(&DirectSlots, kj.0), Some(dst[i]));
        let (y, a) = (
            kcap::slot::read(&DirectSlots, dst[i]),
            kcap::slot::read(&DirectSlots, k),
        );
        assert_eq!(
            (y.next, y.depth),
            (Some(k), a.depth),
            "not the anchor's sibling"
        );
    }
    assert!(
        c(dst[2]).is_null(),
        "a job-memory anchor yielded a job capability"
    );
    // k3's slot is empty: its job is named directly.
    super::check(&[job(j), j1, j2, j3]);
    // Revoking the capability that listed them doesn't reach them.
    cap::revoke(j);
    assert!(c(lw).is_null() && c(ro).is_null());
    assert!(!c(dst[0]).is_null() && !c(dst[1]).is_null());
    // k2's end has begun: it yields none; k1 yields again, masked by its
    // new anchor.
    assert_eq!(
        kjob::op::run(&mut KJobs, root(), j2, Want::End),
        Ok(kjob::Unit::More)
    );
    let more: [SlotRef; 3] = core::array::from_fn(|_| sc.take());
    let l = ops::list_children(&c(j), &[], 0, &mut kids, Some(&more)).unwrap();
    assert_eq!((l.count, l.yielded), (3, Status::JobDying));
    assert_eq!(
        c(more[0]),
        Cap::Job {
            ptr: j1.0,
            rights: rw
        }
    );
    assert!(c(more[1]).is_null() && c(more[2]).is_null());
    // k2's end: its listed capability survives, naming an ended job.
    assert_eq!(op(k2, Want::End), Ok(()));
    assert_eq!(
        c(dst[1]),
        Cap::Job {
            ptr: j2.0,
            rights: rw
        }
    );
    assert!(kjob::object::flags(&KJobs, j2) & kjob::object::ENDED != 0);
    let a = ops::info(&c(dst[1])).unwrap().accounts;
    assert_eq!((a.free, a.reserved, a.borrowed), (0, 0, 0));
    // Revoking the untyped memory k1's record came from deletes every
    // capability to it, and the last one's deletion ends it.
    cap::revoke(u);
    assert!(c(k1).is_null() && c(dst[0]).is_null() && c(more[0]).is_null());
    let l = ops::list_children(&c(j), &[], 0, &mut kids, None).unwrap();
    assert_eq!(l.count, 1, "k1 or k2 is still j's child");
    assert_eq!(
        kids[0][0],
        kjob::object::get(&KJobs, j3, kjob::object::JOIN)
    );
    super::check(&[job(j), j3]);
    // The parent's end reaches k2's listed capability, whose record lies
    // in j's piece.
    assert_eq!(op(j, Want::End), Ok(()));
    assert!(c(dst[1]).is_null() && c(k2).is_null() && c(m3).is_null());
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_end_destroys_everything_it_made, {
    // ADR 0058, rule 1; ADR 0047, rule 6: ending a job destroys everything
    // made from its memory, its child jobs included, and every page goes
    // back where it came from.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let before = root_acc();
    let j = child(&mut sc, rc, 1_000);
    ops::carve(&c(rc), &c(j), None, 20).unwrap();
    ops::lend(&c(rc), &c(j), None, 20).unwrap();
    let p = lend_piece(&mut sc, rc, j, 16);
    let mo = anonymous_in(&mut sc, p, 4);
    let space = sc.make_from(p, ObjectType::AddressSpace);
    vm::map(mo, space, VA, 0, 4, RW).unwrap();
    vm::fault_in(space, VA, kvm::fault::Access::Write);
    let s = test_space(&mut sc);
    let u = spawn_from(&mut sc, p, s, Spec::of(Program::Spin));
    let q = carve_piece(&mut sc, rc, j, 12);
    let k = child_from(&mut sc, j, q, 100);
    ops::carve(&c(j), &c(k), None, 3).unwrap();
    check(&[j, k]);
    assert!(acc(j).frames > 0 && acc(j).tables > 0);
    assert_eq!(op(j, Want::End), Ok(()));
    for s in [mo, space, u.thread, k, p, q] {
        assert!(c(s).is_null(), "slot {:#x} outlived the end", s.0);
    }
    let a = acc(j);
    assert_eq!(
        (a.free, a.frames, a.slab, a.tables, a.reserved, a.borrowed),
        (0, 0, 0, 0, 0, 0)
    );
    assert!(kjob::object::flags(&KJobs, job(j)) & kjob::object::ENDED != 0);
    // Kernel specification, "Job capabilities": an ended job refuses "job
    // dying" every operation that would give it memory, a limit, a share
    // or a memory endpoint, stop or resume it, or yield capabilities from
    // its listings.
    let dying = Some(Status::JobDying);
    assert_eq!(ops::lend(&c(rc), &c(j), None, 1).err(), dying);
    assert_eq!(ops::carve(&c(rc), &c(j), None, 1).err(), dying);
    assert_eq!(ops::set_limit(&c(rc), &c(j), 10).err(), dying);
    assert_eq!(ops::set_share(&c(rc), &c(j), 0, 100, 1_000).err(), dying);
    let unset = to_end(|| ops::set_memory_endpoint(&c(j), None, &mut budget()));
    assert_eq!(unset.err(), dying);
    assert_eq!(op(j, Want::Stop).err(), dying);
    assert_eq!(op(j, Want::Resume).err(), dying);
    let mut threads = [[0u64; 2]; 1];
    let mut kids = [[0u64; 7]; 1];
    let dst = [sc.take()];
    let l = ops::list_threads(&c(j), &[], 0, &mut threads, Some(&dst), None);
    assert_eq!(l.err(), dying);
    let l = ops::list_children(&c(j), &[], 0, &mut kids, Some(&dst));
    assert_eq!(l.err(), dying);
    assert!(c(dst[0]).is_null());
    // Its end succeeds again, and so does a take-back of a page-aligned
    // base, since it holds no piece.
    assert_eq!(op(j, Want::End), Ok(()));
    assert_eq!(op(j, Want::TakeBack(16 * PAGE_SIZE)), Ok(()));
    // Reads describe an empty job, its flags saying it has ended; a
    // take-back of pages moves none; its job memory can still be derived;
    // and an answer through it finds no request.
    let i = ops::info(&c(j)).unwrap();
    assert!(i.flags & kjob::object::ENDED != 0);
    let mut pieces = [[0u64; 2]; 1];
    assert_eq!(ops::list_pieces(&c(j), 0, &mut pieces), Ok((0, 0)));
    let l = ops::list_threads(&c(j), &[], 0, &mut threads, None, None);
    assert_eq!(l.map(|l| l.count), Ok(0));
    let l = ops::list_children(&c(j), &[], 0, &mut kids, None);
    assert_eq!(l.map(|l| l.count), Ok(0));
    let g = giver(&mut sc, 12);
    assert_eq!(ops::owns(&c(j), &c(g)), Ok(false));
    assert_eq!(ops::take_back_pages(&c(j), 1), Ok(0));
    let jm = sc.take();
    assert_eq!(ops::derive_memory(j, jm), Ok(()));
    assert_eq!(ops::answer(&c(jm), 0, 1), Err(Status::InvalidArgument));
    cap::delete(jm);
    // The root job's own objects, the space `s` and the thread's pages in
    // it, still hold pages charged to it until the scratch is finished,
    // which checks they come back: so the root's free and charged pages
    // together are back where they were.
    let held = |a: Accounts| a.free + a.frames + a.slab + a.tables;
    let after = root_acc();
    assert_eq!(
        (held(after), after.reserved),
        (held(before), before.reserved)
    );
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_last_capability_ends_the_job, {
    // Deleting a job's last capability makes its zombie, whose drain is
    // its end.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let before = root_acc();
    let j = child(&mut sc, rc, 1_000);
    ops::lend(&c(rc), &c(j), None, 10).unwrap();
    let p = lend_piece(&mut sc, rc, j, 13);
    let e = sc.make_from(p, ObjectType::Endpoint);
    cap::delete(j);
    assert!(c(e).is_null() && c(p).is_null());
    let after = root_acc();
    assert_eq!((after.free, after.reserved), (before.free, before.reserved));
    check(&[]);
    testkit::finish(sc);
});

crate::kernel_test!(job_ipc_buffer_job_check, {
    // ADR 0054, rule 3: a thread registers its IPC buffer only in an object
    // of its own job or an ancestor's, never a sibling's.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j1 = child(&mut sc, rc, 1_000);
    let j2 = child(&mut sc, rc, 1_000);
    let p1 = lend_piece(&mut sc, rc, j1, 15);
    let p2 = lend_piece(&mut sc, rc, j2, 15);
    ops::lend(&c(rc), &c(j1), None, 4).unwrap();
    ops::lend(&c(rc), &c(j2), None, 4).unwrap();
    let s = test_space(&mut sc);
    let ts = sc.make_from(p1, ObjectType::Thread);
    thread::configure_space(ts, cboot::root_slot(cboot::ROOT_SELF), s).unwrap();
    let t = Tcb::of(&c(ts)).unwrap();
    let mut try_in = |ut: Option<SlotRef>, i: u64| {
        let mo = match ut {
            Some(u) => anonymous_in(&mut sc, u, 1),
            None => vm::anonymous(&mut sc, 1),
        };
        let va = 0x0400_0000 + i * PAGE_SIZE;
        vm::map(mo, s, va, 0, 1, RW).unwrap();
        vm::fault_in(s, va, kvm::fault::Access::Write);
        to_end(|| crate::ipc::buffer::set(t, Some(mo), va, &mut budget()))
    };
    assert_eq!(try_in(Some(p2), 0), Err(Status::InvalidArgument));
    assert_eq!(try_in(Some(p1), 1), Ok(()));
    assert_eq!(try_in(None, 2), Ok(()));
    testkit::finish(sc);
});

crate::kernel_test!(job_memory_capability_is_narrow, {
    // K53: the memory server's job-memory capability lends, takes back,
    // reads accounts, lists pieces, answers and, to the root job, gives the
    // store an original (C19a), and nothing else; revoking the manager's
    // job capability revokes it.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let jm = sc.take();
    assert_eq!(ops::derive_memory(j, jm), Ok(()));
    assert!(matches!(c(jm), Cap::JobMemory { .. }));
    let rm = sc.take();
    assert_eq!(ops::derive_memory(rc, rm), Ok(()));
    // The pool's job memory lends to the target's.
    assert_eq!(ops::lend(&c(rm), &c(jm), None, 5), Ok(5));
    assert_eq!(ops::take_back_pages(&c(jm), 2), Ok(2));
    assert_eq!(ops::info(&c(jm)).map(|i| i.accounts.borrowed), Ok(3));
    let mut out = [[0u64; 2]; 1];
    assert_eq!(ops::list_pieces(&c(jm), 0, &mut out), Ok((0, 0)));
    // The pool's job memory gives, like the root job's capability: it is
    // the piece that is refused here, untyped memory below the scratch's.
    let below = giver(&mut sc, 12);
    let give = |by: SlotRef| ops::give_root(&c(by), below, &mut Budget::new(Always));
    assert_eq!(give(rm), Ok(Err(Status::InvalidArgument)));
    assert_eq!(give(rc), Ok(Err(Status::InvalidArgument)));
    // Nothing else.
    assert_eq!(ops::set_limit(&c(jm), &c(j), 10), Err(Status::WrongKind));
    assert_eq!(ops::carve(&c(jm), &c(j), None, 1), Err(Status::WrongKind));
    assert_eq!(op(jm, Want::End), Err(Status::WrongKind));
    assert_eq!(
        ops::list_threads(&c(jm), &[], 0, &mut out, None, None),
        Err(Status::WrongKind)
    );
    let d = sc.take();
    assert_eq!(ops::derive_memory(jm, d), Err(Status::WrongKind));
    // Made from a read-only job capability: refused.
    let ro = sc.take();
    cap::mint(j, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
    assert_eq!(ops::derive_memory(ro, d), Err(Status::MissingRight));
    cap::revoke(j);
    assert!(c(jm).is_null() && c(ro).is_null());
    testkit::finish(sc);
});

crate::kernel_test!(job_owns_its_untyped_memory, {
    // K62: whether untyped memory is a job's or a descendant's.
    let mut sc = scratch(16);
    let rc = root_cap(&mut sc);
    let j = child(&mut sc, rc, 1_000);
    let p = lend_piece(&mut sc, rc, j, 13);
    let ram = sc.ram;
    assert_eq!(ops::owns(&c(j), &c(p)), Ok(true));
    assert_eq!(ops::owns(&c(j), &c(ram)), Ok(false));
    assert_eq!(ops::owns(&c(rc), &c(p)), Ok(true));
    assert_eq!(ops::owns(&c(j), &c(j)), Err(Status::WrongKind));
    testkit::finish(sc);
});
