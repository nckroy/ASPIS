// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of the pager protocol (ADR 0057, rules 5 to 8; ADR 0056,
//! rules 3 and 4; kernel specification, "The pager protocol", "Waiting for
//! a page", K45, K48, K74): the logic is tested on the host, in `kvm`, and
//! `specs/Pager.tla` models it; these check it on the kernel's threads,
//! endpoints, deadlines, work lists and tables, with an EL0 test pager.
//!
//! Every step is ordered by handshakes (a thread's wait, a report), never
//! by elapsed time, and a test that expects a Supply maps with the largest
//! fetch timeout. The pager runs on core 1 and its clients on core 2 when
//! there are three cores or more, else everything on the boot core.

use super::store::KStore;
use super::testkit::{self as vm, R, RW, TIMEOUT};
use crate::cap::testkit::Scratch;
use crate::cap::{self, budget};
use crate::ipc::endpoint;
use crate::ipc::testkit::{epc, fault_received, give_buffer, idle_thread_in, reply_obj};
use crate::sched::donation;
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::testkit::{self, Spec, make_room, ms, space as test_space, spawn_in};
use crate::sched::thread;
use crate::testing::audit::audit;
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::cap::Binding;
use kipc::Outcome;
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kvm::PhysWords;
use kvm::fault::Access;
use kvm::index::Entry;

const VA: u64 = 0x0100_0000;
const SRC: u64 = 0x0200_0000;
const PATTERN: u64 = 0x5a5a_0000_0000_0002;

fn scratch() -> Scratch {
    make_room();
    report::clear();
    Scratch::new(20)
}

/// The cores the pager and its clients run on.
fn cores() -> (Option<usize>, Option<usize>) {
    let n = (0..kirq::MAX_CORES)
        .filter(|&k| crate::smp::is_online(k))
        .count();
    if n >= 3 {
        (Some(1), Some(2))
    } else {
        (None, None)
    }
}

fn on(spec: Spec, core: Option<usize>) -> Spec {
    match core {
        Some(k) => spec.on(k),
        None => spec,
    }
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

fn w_page_wait() -> bool {
    watched().wait() == Wait::Page
}

fn w_fault_queued() -> bool {
    watched().wait() == Wait::FaultSend
}

/// The endpoint a test watches.
static EP: AtomicU64 = AtomicU64::new(0);

fn w_requested() -> bool {
    watched().wait() == Wait::Page
        && crate::ipc::testkit::queue_len(kcap::SlotRef(EP.load(Ordering::Relaxed))) == 1
}

/// A pager world: an endpoint, a pager-backed object of 4 pages backed by
/// it, a memory-object capability derived from its pager capability, and a
/// client space mapping all of it read-only with `timeout`.
struct World {
    ep: kcap::SlotRef,
    pc: kcap::SlotRef,
    client_space: kcap::SlotRef,
}

fn world(sc: &mut Scratch, timeout: u64) -> World {
    let ep = testkit::endpoint(sc);
    let pc = vm::pager_object(sc, 4, ep, TIMEOUT);
    let mo = vm::derive(sc, pc);
    let client_space = test_space(sc);
    vm::map_t(mo, client_space, VA, 0, 4, R, timeout).unwrap();
    World {
        ep,
        pc,
        client_space,
    }
}

/// A client that loads from page `page` of the world's mapping, reports
/// the word, and ends.
fn client(sc: &mut Scratch, w: &World, page: u64) -> testkit::User {
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VA + page * PAGE_SIZE;
    spawn_in(sc, w.client_space, on(spec, cores().1))
}

/// A source page in a new pager space, filled with [`PATTERN`]: the space.
fn source(sc: &mut Scratch) -> kcap::SlotRef {
    let ps = test_space(sc);
    let src = vm::anonymous(sc, 1);
    vm::map(src, ps, SRC, 0, 1, RW).unwrap();
    let f = vm::page(src, 0);
    for off in (0..PAGE_SIZE).step_by(8) {
        KStore.write(f + off, PATTERN);
    }
    ps
}

fn check(w: &World) {
    kvm::check::object(&KStore, vm::obj(w.pc)).unwrap();
    vm::check(w.client_space);
}

crate::kernel_smp_test!(vm_test_pager_supplies, {
    // An EL0 pager receives the request a client's fault carried, supplies
    // the page from its own address space, and the client, resumed,
    // repeats its load and reads the pattern (ADR 0057, rules 6 and 7).
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let ps = source(&mut sc);
    let (rs, _) = reply_obj(&mut sc);
    let mut spec = Spec::of(Program::Pager);
    spec.args = [sc.addr_of(w.ep), sc.addr_of(w.pc), sc.addr_of(rs)];
    spec.more[0] = 2;
    spec.more[1] = SRC;
    let p = spawn_in(&mut sc, ps, on(spec, cores().0));
    let u = client(&mut sc, &w, 2);
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the load didn't end");
    assert!(u.tcb.has(flag::DONE), "the client faulted");
    assert_eq!(report::values_of(u.tcb.0).next(), Some(PATTERN));
    // The pager, on another core, reports Supply's status once its call
    // returns, which may be after the client, resumed, has ended.
    fn pager_reported() -> bool {
        report::count_of(watched().0) >= 2
    }
    watch(p.tcb);
    assert!(
        run_until(pager_reported, ms(5_000)),
        "the pager didn't report"
    );
    let mut pv = report::values_of(p.tcb.0);
    assert_eq!(pv.next(), Some(kmsg::word0(1)), "a page request came");
    assert_eq!(pv.next(), Some(0), "Supply's status");
    assert!(matches!(
        kvm::index::lookup(&KStore, &kvm::object::index_root(&KStore, vm::obj(w.pc)), 2),
        Entry::Resident { .. }
    ));
    check(&w);
    testkit::finish(sc);
});

/// A handler with a buffer, idle in the client's space, receives on `e`:
/// the fault it got.
fn handle(sc: &mut Scratch, w: &World, e: kcap::SlotRef) -> (kmsg::Site, kmsg::Fault) {
    let (hs, h) = idle_thread_in(sc, w.client_space, 10);
    let (_, pa) = give_buffer(sc, w.client_space, hs, 3);
    let (_, r) = reply_obj(sc);
    assert_eq!(endpoint::recv(h, epc(e), r, 0), Ok(Outcome::Done));
    fault_received(h, Some(pa)).expect("a fault message")
}

crate::kernel_smp_test!(vm_test_pager_fails_with_a_key, {
    // K74: Fail decides; the work list gives the waiting client its
    // page-unavailable fault, whose message carries the pager's key.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let e = testkit::endpoint(&mut sc);
    let u = client(&mut sc, &w, 1);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    let mut key = [0x33u8; 36];
    key[34..].copy_from_slice(&9u16.to_be_bytes());
    let r = kvm::pager::fail(&mut KStore, &cap::cap(w.pc), 1, 1, &key, &mut budget());
    assert_eq!(r.map(|r| r.map(|m| m.1.done)), Ok(Ok(1)));
    assert!(run_until(w_fault_queued, ms(5_000)));
    let (site, f) = handle(&mut sc, &w, e);
    assert_eq!(site.far, Some(VA + PAGE_SIZE));
    match f {
        kmsg::Fault::PageUnavailable {
            address, key: k, ..
        } => {
            assert_eq!(address, VA + PAGE_SIZE);
            assert_eq!(k.to_octets(), key);
        }
        f => panic!("{f:?}"),
    }
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_silent_pager_gives_page_deadline, {
    // ADR 0056, rule 4: no one receives the request; the mapping's fetch
    // timeout ends the wait with a page-deadline fault, timed out, and the
    // request is dropped with its frame.
    let mut sc = scratch();
    let w = world(&mut sc, ms(20));
    let e = testkit::endpoint(&mut sc);
    let before = vm::charges();
    let u = client(&mut sc, &w, 0);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_fault_queued, ms(5_000)));
    // Before the handler takes its buffer's frame.
    assert_eq!(vm::charges().frames, before.frames, "the frame went back");
    let (_, f) = handle(&mut sc, &w, e);
    assert!(matches!(
        f,
        kmsg::Fault::PageDeadline {
            cause: kmsg::DeadlineCause::TimedOut,
            ..
        }
    ));
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_cancel_page_wait_gives_canceled, {
    // ADR 0057, rule 6: a canceled page wait takes its page-deadline fault
    // at once, marked canceled.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let e = testkit::endpoint(&mut sc);
    let u = client(&mut sc, &w, 3);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    assert_eq!(donation::cancel(u.tcb), Ok(()));
    assert!(run_until(w_fault_queued, ms(5_000)));
    let (_, f) = handle(&mut sc, &w, e);
    assert!(matches!(
        f,
        kmsg::Fault::PageDeadline {
            cause: kmsg::DeadlineCause::Canceled,
            ..
        }
    ));
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_read_ahead_then_supply, {
    // ADR 0057, rule 7: a read-ahead page sends no request; a client's
    // fault joins it, and the Supply resumes the client.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let ps = source(&mut sc);
    let pc = cap::cap(w.pc);
    let r = kvm::pager::read_ahead(&mut KStore, &pc, 0, 2, &mut budget());
    assert_eq!(r.map(|r| r.map(|m| m.1.done)), Ok(Ok(0b11)));
    let u = client(&mut sc, &w, 1);
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    assert_eq!(
        crate::ipc::testkit::queue_len(w.ep),
        0,
        "no request was sent"
    );
    let r = kvm::pager::supply(&mut KStore, &pc, vm::space_of(ps), 1, 1, SRC, &mut budget());
    assert_eq!(r.map(|r| r.map(|m| m.1.done)), Ok(Ok(1)));
    assert!(run_until(w_suspended, ms(5_000)));
    assert_eq!(report::values_of(u.tcb.0).next(), Some(PATTERN));
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_evict_pending_and_resident, {
    // K45: Evict unmaps and frees a resident page, and drops a pending one,
    // whose waiter repeats its access and sends a new request.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let ps = source(&mut sc);
    let pc = cap::cap(w.pc);
    let _ = kvm::pager::read_ahead(&mut KStore, &pc, 0, 1, &mut budget());
    let _ = kvm::pager::supply(&mut KStore, &pc, vm::space_of(ps), 0, 1, SRC, &mut budget());
    vm::fault_in(w.client_space, VA, Access::Read);
    let u = client(&mut sc, &w, 2);
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    assert_eq!(crate::ipc::testkit::queue_len(w.ep), 1);
    while kvm::pager::evict(&mut KStore, &pc, 0, 4, &mut budget()).is_err() {}
    assert!(
        kvm::object::resident_frame(
            &KStore,
            &kvm::object::read(&KStore, vm::obj(w.pc)).unwrap(),
            0
        )
        .is_none()
    );
    // The request left the endpoint; the waiter, decided, repeats its
    // access once the work list resumes it, and carries a new request.
    assert_eq!(crate::ipc::testkit::queue_len(w.ep), 0);
    EP.store(w.ep.0, Ordering::Relaxed);
    assert!(run_until(w_requested, ms(5_000)));
    let _ = donation::cancel(u.tcb);
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_clean_query_dirty_and_accessed, {
    // K48: Query reports and clears the accessed bits; Clean write-protects
    // and clears the dirty bits, so the next write marks the page again.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 2, ep, TIMEOUT);
    let mo = vm::derive(&mut sc, pc);
    let s = test_space(&mut sc);
    vm::map(mo, s, VA, 0, 2, RW).unwrap();
    let ps = source(&mut sc);
    let pcap = cap::cap(pc);
    let r = kvm::pager::read_ahead(&mut KStore, &pcap, 0, 2, &mut budget());
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 0b11));
    // The source space has one page, so each page is supplied from it.
    for page in 0..2 {
        let r = kvm::pager::supply(
            &mut KStore,
            &pcap,
            vm::space_of(ps),
            page,
            1,
            SRC,
            &mut budget(),
        );
        assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1), "{r:?}");
    }
    vm::fault_in(s, VA, Access::Write);
    let q = |clear| loop {
        if let Ok(r) = kvm::pager::query(&mut KStore, &pcap, 0, 2, clear, &mut budget()) {
            break r.unwrap();
        }
    };
    let m = q(false);
    assert_eq!((m.resident, m.dirty, m.accessed), (0b11, 0b01, 0b01));
    assert_eq!(q(true).accessed, 0b01);
    assert_eq!(q(false).accessed, 0);
    while kvm::pager::clean(&mut KStore, &pcap, 0, 2, &mut budget()).is_err() {}
    assert_eq!(q(false).dirty, 0);
    vm::fault_in(s, VA, Access::Write);
    assert_eq!(q(false).dirty, 0b01);
    vm::check(s);
    testkit::finish(sc);
});

/// An EL0 store of `v` at `va` of the space in `s`, on the boot core, which
/// must end without a fault. Unlike `vm::fault_in`, it goes through the
/// core's TLB, which every EL0 thread of the space shares.
fn el0_store(sc: &mut Scratch, s: kcap::SlotRef, va: u64, v: u64) {
    let mut spec = Spec::of(Program::Store);
    spec.args[0] = va;
    spec.args[1] = v;
    let u = spawn_in(sc, s, spec);
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the store didn't end");
    assert!(u.tcb.has(flag::DONE), "the store faulted");
    cap::delete(u.thread);
    cap::delete(u.context);
}

crate::kernel_test!(vm_clean_makes_the_next_el0_store_fault, {
    // K48, through the TLB: an EL0 store leaves a writable translation in
    // the core's TLB; Clean write-protects the entry and must invalidate
    // it, so the next EL0 store faults and marks the page dirty again.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 1, ep, TIMEOUT);
    let mo = vm::derive(&mut sc, pc);
    let s = test_space(&mut sc);
    vm::map(mo, s, VA, 0, 1, RW).unwrap();
    let ps = source(&mut sc);
    let pcap = cap::cap(pc);
    let r = kvm::pager::read_ahead(&mut KStore, &pcap, 0, 1, &mut budget());
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1));
    let r = kvm::pager::supply(
        &mut KStore,
        &pcap,
        vm::space_of(ps),
        0,
        1,
        SRC,
        &mut budget(),
    );
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1), "{r:?}");
    let dirty = || loop {
        if let Ok(r) = kvm::pager::query(&mut KStore, &pcap, 0, 1, false, &mut budget()) {
            break r.unwrap().dirty;
        }
    };
    assert_eq!(dirty(), 0);
    el0_store(&mut sc, s, VA, 0x11);
    assert_eq!(dirty(), 1);
    while kvm::pager::clean(&mut KStore, &pcap, 0, 1, &mut budget()).is_err() {}
    assert_eq!(dirty(), 0);
    el0_store(&mut sc, s, VA, 0x22);
    assert_eq!(dirty(), 1, "the store after Clean faulted");
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_test!(vm_a_debugger_write_marks_a_pager_page_dirty, {
    // ADR 0061, rule 3, "A write is seen as a write": a debugger's write
    // to a resident page of a pager-backed object marks it dirty, as an
    // EL0 store does, so the pager's write-back sees it; its octets are
    // in the page.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 1, ep, TIMEOUT);
    let mo = vm::derive(&mut sc, pc);
    let s = test_space(&mut sc);
    vm::map(mo, s, VA, 0, 1, RW).unwrap();
    let ps = source(&mut sc);
    let pcap = cap::cap(pc);
    let r = kvm::pager::read_ahead(&mut KStore, &pcap, 0, 1, &mut budget());
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1));
    let r = kvm::pager::supply(
        &mut KStore,
        &pcap,
        vm::space_of(ps),
        0,
        1,
        SRC,
        &mut budget(),
    );
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1), "{r:?}");
    let dirty = || loop {
        if let Ok(r) = kvm::pager::query(&mut KStore, &pcap, 0, 1, false, &mut budget()) {
            break r.unwrap().dirty;
        }
    };
    assert_eq!(dirty(), 0);
    let space = vm::space_of(s);
    let data = 0x1122_3344_5566_7788u64.to_le_bytes();
    loop {
        match kvm::debug::write(&mut KStore, space, VA + 8, &data, None, &mut budget()) {
            Ok(kvm::debug::Step::Helped) => {}
            Ok(kvm::debug::Step::Done) => break,
            Err(e) => panic!("the debugger's write: {e:?}"),
        }
    }
    assert_eq!(dirty(), 1, "the debugger's write didn't mark the page");
    let f = vm::frame(mo, 0).expect("resident");
    assert_eq!(KStore.read(f + 8), u64::from_le_bytes(data));
    assert_eq!(KStore.read(f), PATTERN, "the write reached another word");
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_carrier_timeout_passes_the_request, {
    // ADR 0057, rule 6; K44: the thread whose fault carried a request
    // times out before the pager receives it; it takes its page-deadline
    // fault, and the request passes to the thread still waiting for the
    // page, so the pager that receives later still serves it.
    let mut sc = scratch();
    // Both map page 0 with the largest fetch timeout, so the joiner joins
    // whatever the load on the cores; only then does the test bring the
    // carrier's deadline near, as its attempt and its timer both say.
    let w = world(&mut sc, TIMEOUT);
    let mo = vm::derive(&mut sc, w.pc);
    const VB: u64 = 0x0300_0000;
    vm::map_t(mo, w.client_space, VB, 0, 4, R, TIMEOUT).unwrap();
    let e = testkit::endpoint(&mut sc);
    let carrier = client(&mut sc, &w, 0);
    thread::set_endpoint(carrier.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    EP.store(w.ep.0, Ordering::Relaxed);
    watch(carrier.tcb);
    assert!(run_until(w_requested, ms(5_000)), "no request was sent");
    let mut spec = Spec::of(Program::Load);
    spec.args[0] = VB;
    let joiner = spawn_in(&mut sc, w.client_space, on(spec, cores().1));
    watch(joiner.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    assert_eq!(carrier.tcb.wait(), Wait::Page);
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
    crate::sched::run::deadline_insert(carrier.tcb, d);
    // The carrier's deadline passes: its fault is queued on its endpoint,
    // and the one request is still queued, now the joiner's.
    watch(carrier.tcb);
    assert!(run_until(w_fault_queued, ms(5_000)));
    assert_eq!(joiner.tcb.wait(), Wait::Page);
    assert_eq!(
        crate::ipc::testkit::queue_len(w.ep),
        1,
        "the request stayed"
    );
    // Only now does a pager receive it, and supply the page.
    let ps = source(&mut sc);
    let (rs, _) = reply_obj(&mut sc);
    let mut spec = Spec::of(Program::Pager);
    spec.args = [sc.addr_of(w.ep), sc.addr_of(w.pc), sc.addr_of(rs)];
    spec.more[0] = 0;
    spec.more[1] = SRC;
    let p = spawn_in(&mut sc, ps, on(spec, cores().0));
    watch(joiner.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the joiner didn't end");
    assert!(joiner.tcb.has(flag::DONE), "the joiner faulted");
    assert_eq!(report::values_of(joiner.tcb.0).next(), Some(PATTERN));
    fn pager_reported() -> bool {
        report::count_of(watched().0) >= 2
    }
    watch(p.tcb);
    assert!(
        run_until(pager_reported, ms(5_000)),
        "the pager didn't report"
    );
    assert_eq!(
        report::values_of(p.tcb.0).nth(1),
        Some(0),
        "Supply's status"
    );
    let (_, f) = handle(&mut sc, &w, e);
    assert!(matches!(
        f,
        kmsg::Fault::PageDeadline {
            address: 0x0100_0000,
            cause: kmsg::DeadlineCause::TimedOut,
            ..
        }
    ));
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_suspended_waiters_fault_is_delivered, {
    // K20: a fetch timeout keeps running while its thread is suspended;
    // when it passes, the page-deadline fault is queued on the fault
    // endpoint and delivered, and the thread stays suspended.
    let mut sc = scratch();
    let w = world(&mut sc, ms(200));
    let e = testkit::endpoint(&mut sc);
    let u = client(&mut sc, &w, 2);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    thread::suspend(u.thread).unwrap();
    assert_eq!(
        u.tcb.wait(),
        Wait::Page,
        "the timeout passed before the suspend"
    );
    assert!(
        run_until(w_fault_queued, ms(5_000)),
        "the fault wasn't queued"
    );
    assert!(!u.tcb.has(flag::RESUMED));
    let (_, f) = handle(&mut sc, &w, e);
    assert!(matches!(
        f,
        kmsg::Fault::PageDeadline {
            cause: kmsg::DeadlineCause::TimedOut,
            ..
        }
    ));
    assert!(!u.tcb.has(flag::RESUMED), "the delivery resumed it");
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_long_ops_restart_under_force_preempt, {
    // K23: Query with clearing, Clean, Evict and Unmap, each made again
    // after every unit with every core up, end as they do without
    // preemption, and the kernel's records check after each call.
    use kcap::preempt::{Always, Budget};
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let pc = vm::pager_object(&mut sc, 4, ep, TIMEOUT);
    let mo = vm::derive(&mut sc, pc);
    let s = test_space(&mut sc);
    vm::map(mo, s, VA, 0, 4, RW).unwrap();
    let ps = source(&mut sc);
    let pcap = cap::cap(pc);
    let r = kvm::pager::read_ahead(&mut KStore, &pcap, 0, 4, &mut budget());
    assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 0b1111));
    for page in 0..4 {
        let r = kvm::pager::supply(
            &mut KStore,
            &pcap,
            vm::space_of(ps),
            page,
            1,
            SRC,
            &mut budget(),
        );
        assert!(matches!(r, Ok(Ok((Status::Ok, m))) if m.done == 1), "{r:?}");
        vm::fault_in(s, VA + page * PAGE_SIZE, Access::Write);
    }
    let every = || Budget::with_threshold(Always, 1);
    let checked = || {
        kvm::check::object(&KStore, vm::obj(pc)).unwrap();
        vm::check(s);
        audit();
    };
    let q = |clear| loop {
        if let Ok(r) = kvm::pager::query(&mut KStore, &pcap, 0, 4, clear, &mut budget()) {
            break r.unwrap();
        }
    };
    // Query with clearing.
    let mut calls = 0;
    let m = loop {
        match kvm::pager::query(&mut KStore, &pcap, 0, 4, true, &mut every()) {
            Ok(r) => break r.unwrap(),
            Err(_) => {
                checked();
                calls += 1;
            }
        }
    };
    assert!(calls > 0, "Query with clearing took no preemption point");
    assert_eq!((m.resident, m.dirty, m.accessed), (0b1111, 0b1111, 0b1111));
    assert_eq!(q(false).accessed, 0);
    // Clean.
    let mut calls = 0;
    while kvm::pager::clean(&mut KStore, &pcap, 0, 4, &mut every()).is_err() {
        checked();
        calls += 1;
    }
    assert!(calls > 0, "Clean took no preemption point");
    assert_eq!(q(false).dirty, 0);
    // Evict of the first two pages.
    let mut calls = 0;
    while kvm::pager::evict(&mut KStore, &pcap, 0, 2, &mut every()).is_err() {
        checked();
        calls += 1;
    }
    assert!(calls > 0, "Evict took no preemption point");
    assert_eq!(q(false).resident, 0b1100);
    // Unmap.
    let sp = cap::cap(s);
    let mut calls = 0;
    let r = loop {
        let r = kvm::mapping::unmap(&mut KStore, &sp, VA, 4, &mut every());
        super::reap();
        match r {
            Ok(r) => break r,
            Err(_) => {
                checked();
                calls += 1;
            }
        }
    };
    assert_eq!(r, Ok(()));
    assert!(calls > 0, "Unmap took no preemption point");
    for page in 0..4 {
        assert_eq!(
            vm::touch(s, VA + page * PAGE_SIZE, Access::Read),
            kvm::fault::Outcome::Unmapped
        );
    }
    checked();
    testkit::finish(sc);
});

/// No walk of a take-back is left on this core's work list.
fn walks_done() -> bool {
    crate::sched::percore::this_core().work.is_empty()
}

fn w_ready() -> bool {
    watched().wait() == Wait::None
}

/// A stranded-server world (K17): a passive server S in the world's
/// client space, with the timeout endpoint `tep` and a fault endpoint
/// `fep` no one receives on, serving a call from C, suspended, so S holds
/// C's context; then S faults on page 0 and waits on its page request. A
/// page fault wrongly owed would leave S queued on `fep`, where the walk
/// can't strand it. C, S, `tep` and `fep`.
fn stranded(sc: &mut Scratch, w: &World) -> (testkit::User, Tcb, kcap::SlotRef, kcap::SlotRef) {
    use crate::cap::boot as cboot;
    use crate::ipc::testkit::{info, set_words};
    let tep = testkit::endpoint(sc);
    let fep = testkit::endpoint(sc);
    let cep = testkit::endpoint(sc);
    let st = sc.make(kmem::untyped::ObjectType::Thread);
    thread::configure_space(st, cboot::root_slot(cboot::ROOT_SELF), w.client_space).unwrap();
    thread::set_priority(st, testkit::first_thread(), 10).unwrap();
    thread::set_endpoint(st, Binding::TimeoutEndpoint, Some(tep)).unwrap();
    thread::set_endpoint(st, Binding::FaultEndpoint, Some(fep)).unwrap();
    let s = Tcb::of(&cap::cap(st)).expect("a thread");
    let (_, r) = reply_obj(sc);
    assert_eq!(endpoint::recv(s, epc(cep), r, 0), Ok(Outcome::Blocked));
    let c = spawn_in(sc, w.client_space, Spec::of(Program::Spin));
    thread::suspend(c.thread).unwrap();
    set_words(c.tcb, [1, 0, 0, 0]);
    assert_eq!(
        endpoint::call(c.tcb, epc(cep), info(0, 8, 0), 0),
        Ok(Outcome::Blocked)
    );
    assert!(s.sc().is_some(), "the call donated");
    // A data abort from EL0, translation fault at level 3: a read of page
    // 0, which isn't resident.
    super::fault::abort(s, 0x24 << 26 | 0x07, VA);
    assert_eq!(s.wait(), Wait::Page);
    assert_eq!(
        crate::ipc::testkit::queue_len(w.ep),
        1,
        "S carries the request"
    );
    (c, s, tep, fep)
}

/// What K17 settles for a stranded server's page wait: no page fault is
/// owed, the request it carried is dropped, and the walk sends it its
/// context-withdrawn fault, which a page fault never overwrites.
fn stranded_after(w: &World, s: Tcb, tep: kcap::SlotRef, fep: kcap::SlotRef) {
    assert!(run_until(walks_done, ms(2_000)), "the walk didn't end");
    assert!(s.sc().is_none());
    assert_eq!(s.wait(), Wait::WithdrawnSend);
    assert_eq!(crate::ipc::testkit::queue_len(tep), 1);
    assert_eq!(
        crate::ipc::testkit::queue_len(fep),
        0,
        "no page fault was raised"
    );
    assert_eq!(
        s.state().fault.kind,
        crate::sched::fault::Kind::Withdrawn as u64
    );
    assert_eq!(kvm::pager::twait(&KStore, s.0), kvm::pager::TWait::None);
    assert_eq!(
        kvm::fault::attempt(&KStore, s.0),
        kvm::fault::Attempt::default()
    );
    assert_eq!(
        crate::ipc::testkit::queue_len(w.ep),
        0,
        "the request was dropped"
    );
    assert!(matches!(
        kvm::index::lookup(&KStore, &kvm::object::index_root(&KStore, vm::obj(w.pc)), 0),
        Entry::Absent
    ));
    check(w);
}

crate::kernel_test!(vm_stranded_page_wait_on_cancel, {
    // K17, C15's half: C's call is canceled, so the take-back's cut strands
    // S while it waits on a page.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let (c, s, tep, fep) = stranded(&mut sc, &w);
    thread::cancel(c.thread).unwrap();
    assert_eq!(c.tcb.wait(), Wait::None, "C has its context back");
    stranded_after(&w, s, tep, fep);
    testkit::finish(sc);
});

crate::kernel_test!(vm_stranded_after_its_own_page_deadline, {
    // K17: S's own fetch deadline passes, then C's call deadline, in one
    // batch, and the walk's step falls in a later one. S was owed a
    // page-deadline fault before the cut; the cut strands it, so the
    // fault is dropped, and the walk sends its context-withdrawn fault.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let (c, s, tep, fep) = stranded(&mut sc, &w);
    // The batch's two deadline units, S's first, as `run`'s batch takes
    // them, then the exit's raise, before any walk step.
    assert_eq!(donation::deadline(s), Ok(()));
    assert_eq!(s.wait(), Wait::None, "S's page wait timed out");
    assert!(s.sc().is_some(), "S still holds C's context");
    assert_eq!(donation::deadline(c.tcb), Ok(()));
    assert!(s.sc().is_none(), "the cut took S's context");
    super::pager::raise_owed();
    assert_ne!(s.wait(), Wait::FaultSend, "a page fault was raised");
    assert_eq!(crate::ipc::testkit::queue_len(fep), 0);
    stranded_after(&w, s, tep, fep);
    testkit::finish(sc);
});

crate::kernel_test!(vm_stranded_page_wait_on_deadline, {
    // K17, C15's half, on the batch path: C's call deadline passes, and the
    // cut and the walk's step run in the same batch.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let (c, s, tep, fep) = stranded(&mut sc, &w);
    crate::sched::run::deadline_insert(c.tcb, crate::timer::now() + ms(20));
    watch(c.tcb);
    assert!(
        run_until(w_ready, ms(2_000)),
        "the deadline didn't end C's call"
    );
    stranded_after(&w, s, tep, fep);
    testkit::finish(sc);
});

crate::kernel_test!(vm_fault_attempt_is_cleared_by_a_register_write, {
    // A fault the thread repeats after its registers are written, or after
    // a cancel, is a new one, with a fresh fetch timeout.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let (us, u) = idle_thread_in(&mut sc, w.client_space, 10);
    let now = crate::timer::now();
    kvm::fault::arm(&mut KStore, u.0, 0x1000, VA, now, 100);
    assert_ne!(kvm::fault::attempt(&KStore, u.0).deadline, 0);
    let regs = u.with(|b| b.ctx);
    thread::write_registers(us, &regs).unwrap();
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt::default()
    );
    kvm::fault::arm(&mut KStore, u.0, 0x1000, VA, now, 100);
    let _ = thread::cancel(us);
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt::default()
    );
    // The cancel call EL0 makes (the test trap's CANCEL) ends it too.
    let (_, caller) = crate::ipc::testkit::idle_thread(&mut sc, 10);
    kvm::fault::arm(&mut KStore, u.0, 0x1000, VA, now, 100);
    crate::ipc::syscall::cancel(caller, sc.addr_of(us));
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt::default(),
        "the cancel call kept the attempt"
    );
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_cancel_call_after_evict_gives_a_fresh_deadline, {
    // Evict decides a pending page, which keeps its waiter's attempt
    // (K45); the cancel call EL0 makes then ends it, so the access the
    // waiter repeats arms a fresh fetch timeout and carries a new request.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let pc = cap::cap(w.pc);
    let u = client(&mut sc, &w, 2);
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    let before = kvm::fault::attempt(&KStore, u.tcb.0);
    assert_ne!(before.deadline, 0, "the fault armed no deadline");
    while kvm::pager::evict(&mut KStore, &pc, 2, 1, &mut budget()).is_err() {}
    assert_eq!(crate::ipc::testkit::queue_len(w.ep), 0);
    let (_, caller) = crate::ipc::testkit::idle_thread(&mut sc, 10);
    crate::ipc::syscall::cancel(caller, sc.addr_of(u.thread));
    assert_eq!(
        kvm::fault::attempt(&KStore, u.tcb.0),
        kvm::fault::Attempt::default(),
        "the cancel call kept the attempt"
    );
    EP.store(w.ep.0, Ordering::Relaxed);
    assert!(run_until(w_requested, ms(5_000)));
    let after = kvm::fault::attempt(&KStore, u.tcb.0);
    assert!(
        after.deadline > before.deadline,
        "the repeated access kept the old deadline"
    );
    let _ = donation::cancel(u.tcb);
    check(&w);
    testkit::finish(sc);
});

crate::kernel_test!(vm_fault_attempt_ends_at_an_entry_but_its_own_interrupt, {
    // `vm::fault::entered`'s rule, called directly: an entry other than an
    // abort ends the attempt, unless it is an interrupt taken at the
    // attempt's own PC.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let (_, u) = idle_thread_in(&mut sc, w.client_space, 10);
    const PC: u64 = 0x40_1000;
    u.with(|b| b.ctx.pc = PC);
    let now = crate::timer::now();
    let armed = |pc| {
        kvm::fault::clear(&mut KStore, u.0);
        kvm::fault::arm(&mut KStore, u.0, pc, VA, now, ms(60_000))
    };
    let d = armed(PC);
    super::fault::entered(u, true);
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt {
            deadline: d,
            pc: PC,
            far: VA
        },
        "an interrupt at the attempt's own PC keeps it"
    );
    super::fault::entered(u, false);
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt::default(),
        "a system call ends it, at any PC"
    );
    armed(PC + 4);
    super::fault::entered(u, true);
    assert_eq!(
        kvm::fault::attempt(&KStore, u.0),
        kvm::fault::Attempt::default(),
        "an interrupt elsewhere ends it"
    );
    testkit::finish(sc);
});

/// The watched thread has reported.
fn w_reported() -> bool {
    report::count_of(watched().0) > 0
}

crate::kernel_test!(vm_fault_attempt_and_entries_from_el0, {
    // The same rule through the EL0 entry (`sched/entry.rs`): a thread
    // spinning on one instruction takes only interrupts, all at that
    // instruction, so an attempt armed there keeps its deadline across
    // them, and one armed elsewhere ends at the first; a system call ends
    // one armed at the thread's PC.
    let mut sc = scratch();
    let s = test_space(&mut sc);
    let spin = spawn_in(&mut sc, s, Spec::of(Program::Spin));
    let at = testkit::CODE_VA + Program::Spin.offset();
    let now = crate::timer::now();
    let entries = || crate::sched::percore::this_core().stats.entries;
    let d = kvm::fault::arm(&mut KStore, spin.tcb.0, at, VA, now, ms(60_000));
    let e = entries();
    testkit::run_ms(20);
    assert!(entries() > e, "the spinning thread took no interrupt");
    assert_eq!(
        kvm::fault::attempt(&KStore, spin.tcb.0),
        kvm::fault::Attempt {
            deadline: d,
            pc: at,
            far: VA
        },
        "interrupts at the attempt's own PC keep it"
    );
    kvm::fault::clear(&mut KStore, spin.tcb.0);
    kvm::fault::arm(&mut KStore, spin.tcb.0, at + 4, VA, now, ms(60_000));
    let e = entries();
    testkit::run_ms(20);
    assert!(entries() > e, "the spinning thread took no interrupt");
    assert_eq!(
        kvm::fault::attempt(&KStore, spin.tcb.0),
        kvm::fault::Attempt::default(),
        "an interrupt at another PC ends it"
    );
    thread::suspend(spin.thread).unwrap();
    // A thread whose first entry is its report's system call.
    let mut spec = Spec::of(Program::YieldReport);
    spec.args[0] = 0x77;
    let y = spawn_in(&mut sc, s, spec);
    let start = testkit::CODE_VA + Program::YieldReport.offset();
    kvm::fault::arm(&mut KStore, y.tcb.0, start, VA, now, ms(60_000));
    watch(y.tcb);
    assert!(run_until(w_reported, ms(5_000)), "no report");
    assert_eq!(
        kvm::fault::attempt(&KStore, y.tcb.0),
        kvm::fault::Attempt::default(),
        "a system call ends it"
    );
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_page_request_describes_the_fault, {
    // ADR 0057, rule 6; kernel specification, "The pager protocol": the
    // page request the kernel delivers carries the badge of the object's
    // endpoint copy, the page's offset in octets, a suggested length to the
    // mapping's end, and the access. The object is PAGER_CREATE's, from a
    // badged endpoint capability.
    let mut sc = scratch();
    let ep = testkit::endpoint(&mut sc);
    let badged = sc.take();
    cap::mint(
        ep,
        badged,
        kcap::rights::Rights::ALL,
        kcap::ops::MintData::Badge(0x77),
    )
    .unwrap();
    let client_space = test_space(&mut sc);
    let (_, t) = idle_thread_in(&mut sc, client_space, 10);
    let pc = sc.take();
    super::syscall::pager_create(
        t,
        vm::untyped_address(sc.ram),
        sc.addr_of(badged),
        4,
        TIMEOUT,
        0,
        sc.addr_of(pc),
        &mut budget(),
    )
    .unwrap();
    assert_eq!(crate::ipc::testkit::status(t).0, Status::Ok);
    let mo = vm::derive(&mut sc, pc);
    vm::map_t(mo, client_space, VA, 0, 4, RW, TIMEOUT).unwrap();
    let mut spec = Spec::of(Program::Store);
    spec.args = [VA + 2 * PAGE_SIZE + 8, 1, 0];
    let u = spawn_in(&mut sc, client_space, on(spec, cores().1));
    watch(u.tcb);
    EP.store(ep.0, Ordering::Relaxed);
    assert!(run_until(w_requested, ms(5_000)), "no request");
    // A receiver with a buffer, as a pager has.
    let (hs, h) = idle_thread_in(&mut sc, client_space, 10);
    let (_, pa) = give_buffer(&mut sc, client_space, hs, 3);
    let (_, r) = reply_obj(&mut sc);
    assert_eq!(endpoint::recv(h, epc(ep), r, 0), Ok(Outcome::Done));
    assert_eq!(
        crate::ipc::testkit::x(h, kipc::msg::regs::BADGE),
        0x77,
        "the endpoint copy's badge"
    );
    let (m, len) = crate::ipc::testkit::received(h, Some(pa));
    let req = kmsg::decode_page_request(&m[..len]).expect("a page request");
    assert_eq!(
        req,
        kmsg::PageRequest {
            offset: 2 * PAGE_SIZE,
            length: 2,
            access: kmsg::Access::Write,
        }
    );
    let _ = donation::cancel(u.tcb);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_cancel_after_unbind_gives_canceled, {
    // ADR 0057, rule 6; K17: a waiter whose own context was unbound while
    // it waited serves no reply, so it isn't a stranded server. Canceled, it
    // takes its page-deadline fault at once, marked canceled.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let e = testkit::endpoint(&mut sc);
    let u = client(&mut sc, &w, 3);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    thread::unbind_context(u.thread).unwrap();
    assert_eq!(u.tcb.wait(), Wait::Page, "the unbind ended the wait");
    assert_eq!(donation::cancel(u.tcb), Ok(()));
    assert!(run_until(w_fault_queued, ms(5_000)), "no fault");
    assert!(super::pager::owed_is_empty());
    let (_, f) = handle(&mut sc, &w, e);
    assert!(
        matches!(
            f,
            kmsg::Fault::PageDeadline {
                cause: kmsg::DeadlineCause::Canceled,
                ..
            }
        ),
        "{f:?}"
    );
    check(&w);
    testkit::finish(sc);
});

/// The watched thread's page wait has ended.
fn w_not_page_waiting() -> bool {
    watched().wait() != Wait::Page
}

fn w_done() -> bool {
    watched().has(flag::DONE)
}

crate::kernel_smp_test!(vm_suspended_waiter_supplied_runs_once_resumed, {
    // K20: a page supplied while its waiter is suspended ends the wait, and
    // the thread repeats its access only once it is resumed.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let ps = source(&mut sc);
    let u = client(&mut sc, &w, 1);
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    thread::suspend(u.thread).unwrap();
    let r = kvm::pager::supply(
        &mut KStore,
        &cap::cap(w.pc),
        vm::space_of(ps),
        1,
        1,
        SRC,
        &mut budget(),
    );
    assert_eq!(r.map(|r| r.map(|m| m.1.done)), Ok(Ok(1)));
    assert!(
        run_until(w_not_page_waiting, ms(5_000)),
        "the work list didn't end the wait"
    );
    assert!(!u.tcb.has(flag::RESUMED) && !u.tcb.has(flag::DONE));
    assert_eq!(report::count_of(u.tcb.0), 0, "it ran while suspended");
    thread::resume(u.thread).unwrap();
    assert!(run_until(w_done, ms(5_000)), "the load didn't end");
    assert_eq!(report::values_of(u.tcb.0).next(), Some(PATTERN));
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_suspended_waiter_failed_faults_and_its_reply_waits, {
    // K20: a Fail while the waiter is suspended queues its page-unavailable
    // fault on its fault endpoint, delivered while it stays suspended, and
    // the handler's reply is held until it is resumed.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let e = testkit::endpoint(&mut sc);
    let u = client(&mut sc, &w, 1);
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(u.tcb);
    assert!(run_until(w_page_wait, ms(5_000)));
    thread::suspend(u.thread).unwrap();
    let mut key = [0x33u8; 36];
    key[34..].copy_from_slice(&9u16.to_be_bytes());
    let r = kvm::pager::fail(&mut KStore, &cap::cap(w.pc), 1, 1, &key, &mut budget());
    assert_eq!(r.map(|r| r.map(|m| m.1.done)), Ok(Ok(1)));
    assert!(
        run_until(w_fault_queued, ms(5_000)),
        "the fault wasn't queued"
    );
    let (hs, h) = idle_thread_in(&mut sc, w.client_space, 10);
    let (_, pa) = give_buffer(&mut sc, w.client_space, hs, 3);
    let (_, rp) = reply_obj(&mut sc);
    assert_eq!(endpoint::recv(h, epc(e), rp, 0), Ok(Outcome::Done));
    let (_, f) = fault_received(h, Some(pa)).expect("a fault message");
    assert!(matches!(f, kmsg::Fault::PageUnavailable { .. }), "{f:?}");
    assert!(!u.tcb.has(flag::RESUMED), "the delivery resumed it");
    assert_eq!(endpoint::reply(h, rp, false, 0), Ok(()));
    // The reply is held: the thread neither resumes nor runs.
    assert!(!u.tcb.has(flag::RESUMED), "the reply resumed it");
    assert_eq!(report::count_of(u.tcb.0), 0);
    // Resumed, it repeats its access, and the page, failed, is asked for
    // again.
    thread::set_endpoint(u.thread, Binding::FaultEndpoint, None).unwrap();
    thread::resume(u.thread).unwrap();
    EP.store(w.ep.0, Ordering::Relaxed);
    assert!(run_until(w_requested, ms(5_000)), "no new request");
    let _ = donation::cancel(u.tcb);
    check(&w);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_destroyed_carrier_passes_its_request, {
    // K44; kernel specification, "Ending a job": a carrier destroyed while
    // it waits on a page, from another core where there is one, passes its
    // request to the next waiter, raises no fault, and leaves the owed list
    // before its memory can be reused.
    let mut sc = scratch();
    let w = world(&mut sc, TIMEOUT);
    let e = testkit::endpoint(&mut sc);
    let a = client(&mut sc, &w, 2);
    thread::set_endpoint(a.thread, Binding::FaultEndpoint, Some(e)).unwrap();
    watch(a.tcb);
    EP.store(w.ep.0, Ordering::Relaxed);
    assert!(run_until(w_requested, ms(5_000)), "no request");
    let b = client(&mut sc, &w, 2);
    watch(b.tcb);
    assert!(run_until(w_page_wait, ms(5_000)), "no join");
    assert_eq!(crate::ipc::testkit::queue_len(w.ep), 1);
    cap::delete(a.thread);
    assert!(super::pager::owed_is_empty());
    assert_eq!(b.tcb.wait(), Wait::Page);
    assert_eq!(
        crate::ipc::testkit::queue_len(w.ep),
        1,
        "the next waiter carries the request"
    );
    assert_eq!(
        crate::ipc::testkit::queue_len(e),
        0,
        "the dead thread sent a fault"
    );
    check(&w);
    let _ = donation::cancel(b.tcb);
    testkit::finish(sc);
});

// ---------------------------------------------------------------------
// K78: a read-through clone holds a copy of the capability it was made
// from, and revoking that capability cuts its read-through.
// ---------------------------------------------------------------------

/// Makes page `page` of the pager-backed object `o` resident in a frame of
/// the root job whose words all hold `v`, as a Supply would.
fn put_page(o: kvm::Obj, page: u64, v: u64) {
    let root = super::pool::root_job();
    let f = super::pool::take(root, kvm::job::Use::Frame).expect("a frame");
    for off in (0..PAGE_SIZE).step_by(8) {
        KStore.write(f + off, v);
    }
    let mut ix = kvm::object::index_root(&KStore, o);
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
    kvm::object::set_index_root(&mut KStore, o, &ix);
    let mut r = kvm::object::read(&KStore, o).expect("an object");
    r.resident += 1;
    kvm::object::write(&mut KStore, o, &r);
}

/// Makes trap call `num` from an EL0 thread of the space in `s`, on the
/// boot core, with x0 to x7 `regs`: its x0, the status.
fn trap(sc: &mut Scratch, s: kcap::SlotRef, num: u64, regs: [u64; 8]) -> Status {
    let mut spec = Spec::of(Program::TrapAll);
    spec.args.copy_from_slice(&regs[..3]);
    spec.more.copy_from_slice(&regs[3..]);
    spec.call = num;
    let u = spawn_in(sc, s, spec);
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "call {num} didn't end");
    assert!(u.tcb.has(flag::DONE), "call {num} faulted");
    let x0 = report::values_of(u.tcb.0).next().expect("x0");
    cap::delete(u.thread);
    cap::delete(u.context);
    Status::from_word(x0)
        .unwrap_or_else(|| panic!("x0 holds {x0:#x}, no status"))
        .0
}

/// What an EL0 access at `va` of the space in `s`, on the clients' core,
/// came to: the word loaded or stored, or the kind of fault taken.
fn access_on_client_core(
    sc: &mut Scratch,
    s: kcap::SlotRef,
    va: u64,
    store: Option<u64>,
) -> Result<u64, u64> {
    let mut spec = match store {
        Some(v) => {
            let mut spec = Spec::of(Program::Store);
            spec.args[1] = v;
            spec
        }
        None => Spec::of(Program::Load),
    };
    spec.args[0] = va;
    let u = spawn_in(sc, s, on(spec, cores().1));
    watch(u.tcb);
    assert!(run_until(w_suspended, ms(5_000)), "the access didn't end");
    let seen = if u.tcb.has(flag::DONE) {
        Ok(report::values_of(u.tcb.0).next().expect("a report"))
    } else {
        Err(u.tcb.state().fault.kind)
    };
    cap::delete(u.thread);
    cap::delete(u.context);
    report::clear();
    seen
}

crate::kernel_smp_test!(
    vm_revoking_a_clients_capability_cuts_its_read_through_clone,
    {
        // K78; ADR 0049, rule 4; ADR 0057, rule 4: a client clones all of a
        // pager-backed object through EL0's CLONE, from a read-only copy of
        // the manager's capability, and the kernel keeps a copy of it in the
        // clone. The manager revokes its capability through EL0's REVOKE,
        // stopped at every preemption point: the clone keeps the page it
        // wrote, its entry of the root's frame is gone on the clients' core,
        // whose TLB held it, and its other pages take page-unavailable faults
        // with `original_destroyed`, sending the pager nothing.
        use crate::testing::trap::{CLONE, FORCE_PREEMPT, REVOKE};
        use kcap::rights::Rights;
        let mut sc = scratch();
        let w = world(&mut sc, TIMEOUT);
        let r = vm::obj(w.pc);
        let m = vm::derive(&mut sc, w.pc);
        let ro = sc.take();
        cap::mint(m, ro, Rights::READ, kcap::ops::MintData::None).unwrap();
        put_page(r, 0, PATTERN);
        put_page(r, 1, PATTERN + 1);
        // The client's space, which maps the clone.
        let s = test_space(&mut sc);
        let cl = sc.take();
        let regs = [
            sc.addr_of(ro),
            vm::untyped_address(sc.ram),
            0,
            4,
            sc.addr_of(cl),
            0,
            0,
            0,
        ];
        assert_eq!(trap(&mut sc, s, CLONE, regs), Status::Ok);
        let c = vm::obj(cl);
        let copy = kcap::SlotRef(c.0 + kvm::reader::SLOT);
        let kept = cap::cap(copy);
        assert_eq!(kept.binding(), Some(Binding::ReadThrough));
        assert_eq!(kept.rights(), Rights::READ);
        assert_eq!(kcap::mdb::first_child(&cap::DirectSlots, ro), Some(copy));
        vm::map(cl, s, VB_K78, 0, 4, vm::RW).unwrap();
        // More mappings of the clone, so the cut's walk alone outlasts a
        // budget check (100 units): each is at least a unit.
        for i in 0..EXTRA_K78 {
            vm::map(cl, s, VB_K78 + (16 + i) * PAGE_SIZE, 3, 1, R).unwrap();
        }
        // On the clients' core: a store to page 0, and a load of page 1, which
        // reads the root's frame and leaves it in that core's TLB.
        assert_eq!(
            access_on_client_core(&mut sc, s, VB_K78, Some(0x80)),
            Ok(0x80)
        );
        assert_eq!(
            access_on_client_core(&mut sc, s, VB_K78 + PAGE_SIZE, None),
            Ok(PATTERN + 1)
        );
        let frames = vm::charges().frames;
        let restarts = crate::sched::percore::this_core().stats.restarts;
        FORCE_PREEMPT.store(true, Ordering::Relaxed);
        let a_m = sc.addr_of(m);
        let st = trap(&mut sc, s, REVOKE, [a_m, 0, 0, 0, 0, 0, 0, 0]);
        FORCE_PREEMPT.store(false, Ordering::Relaxed);
        assert_eq!(st, Status::Ok);
        assert!(
            crate::sched::percore::this_core().stats.restarts > restarts,
            "never made again"
        );
        assert!(cap::cap(ro).is_null());
        assert!(cap::cap(copy).is_null());
        let cr = kvm::object::read(&KStore, c).expect("the clone");
        assert!(cr.flags.root_destroyed && !cr.flags.cutting && cr.root == 0);
        let rr = kvm::object::read(&KStore, r).expect("the root");
        assert!(!rr.flags.destroyed);
        assert_eq!(rr.readers.count, 0);
        kvm::check::object(&KStore, c).unwrap();
        check(&w);
        vm::check(s);
        // The written page stays; the root's page is gone from the clients'
        // core too, and the absent one isn't asked for.
        assert_eq!(access_on_client_core(&mut sc, s, VB_K78, None), Ok(0x80));
        for page in [1, 2] {
            assert_eq!(
                access_on_client_core(&mut sc, s, VB_K78 + page * PAGE_SIZE, None),
                Err(crate::sched::fault::Kind::PageUnavailable as u64),
                "page {page}"
            );
        }
        // The faults took no frame from the root's job. (The handlers below
        // take one each, for their IPC buffers.)
        assert_eq!(vm::charges().frames, frames);
        // Each fault's message carries `original_destroyed` (K46).
        for page in [1, 2] {
            let e = testkit::endpoint(&mut sc);
            let mut spec = Spec::of(Program::Load);
            spec.args[0] = VB_K78 + page * PAGE_SIZE;
            // On the boot core, so its fault endpoint is set before it runs.
            let u = spawn_in(&mut sc, s, spec);
            thread::set_endpoint(u.thread, Binding::FaultEndpoint, Some(e)).unwrap();
            watch(u.tcb);
            assert!(run_until(w_fault_queued, ms(5_000)), "no fault was sent");
            let (hs, h) = idle_thread_in(&mut sc, s, 10);
            let (_, pa) = give_buffer(&mut sc, s, hs, 2 + page);
            let (_, rep) = reply_obj(&mut sc);
            assert_eq!(endpoint::recv(h, epc(e), rep, 0), Ok(Outcome::Done));
            match fault_received(h, Some(pa)).expect("a fault message") {
                (_, kmsg::Fault::PageUnavailable { address, key, .. }) => {
                    assert_eq!(address, VB_K78 + page * PAGE_SIZE);
                    assert_eq!(key, kmsg::Key::ORIGINAL_DESTROYED);
                }
                f => panic!("page {page}: {f:?}"),
            }
        }
        // The pager received nothing from the clone.
        assert_eq!(crate::ipc::testkit::queue_len(w.ep), 0);
        let rr = kvm::object::read(&KStore, r).expect("the root");
        assert_eq!((rr.pending.count, rr.held.count), (0, 0));
        assert!(matches!(
            kvm::index::lookup(&KStore, &rr.index, 2),
            Entry::Absent
        ));
        check(&w);
        vm::check(s);
        testkit::finish(sc);
    }
);

/// Where the client of the K78 test maps its clone: apart from the world's
/// mapping of the root.
const VB_K78: u64 = 0x0300_0000;
/// The K78 test's extra one-page mappings of its clone.
const EXTRA_K78: u64 = 160;
