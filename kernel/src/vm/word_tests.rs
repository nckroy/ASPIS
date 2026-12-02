// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests of word waits (ADR 0053, rule 6; ADR 0048, rule 5;
//! kernel specification, "Word waits", K34): the logic is tested on the
//! host, in `kvm::wordwait`; these check it on the kernel's threads,
//! deadlines, word-wait table and EL0 trap calls.
//!
//! Every step is ordered by handshakes (a thread's wait, its end), never by
//! elapsed time. The waiter runs on core 1 and the waker on core 2 when
//! there are three cores or more, else both on the boot core.

use super::store::KStore;
use super::testkit::{self as vm, RW};
use super::word;
use crate::cap::testkit::Scratch;
use crate::cap::{self, budget};
use crate::ipc::testkit::{idle_thread_in, status};
use crate::sched::donation;
use crate::sched::object::{Tcb, Wait, flag};
use crate::sched::testkit::{self, Spec, make_room, ms, space as test_space, spawn_in};
use crate::testing::driver::run_until;
use crate::testing::report;
use crate::testing::trap::{WORD_WAIT, WORD_WAKE};
use crate::testing::user::Program;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kvm::PhysWords;
use kvm::wordwait;

const VA: u64 = 0x0100_0000;
const VB: u64 = 0x0200_0000;
const VALUE: u64 = 0x0123_4567_89ab_cdef;

fn scratch() -> Scratch {
    make_room();
    report::clear();
    Scratch::with_device(18)
}

/// The cores the waiter and the waker run on.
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

/// The threads a test watches.
static WATCHED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn watched(i: usize) -> Tcb {
    Tcb(WATCHED[i].load(Ordering::Relaxed))
}

fn first_word_waits() -> bool {
    watched(0).wait() == Wait::Word
}

fn both_ended() -> bool {
    (0..2).all(|i| watched(i).has(flag::DONE) && !watched(i).has(flag::RESUMED))
}

/// An anonymous object of `pages` pages whose first page is resident and
/// holds [`VALUE`] at offset 0, mapped read-write at [`VA`] of a new space:
/// the object's capability and the space's.
fn object(sc: &mut Scratch, pages: u64) -> (SlotRef, SlotRef) {
    let mo = vm::anonymous(sc, pages);
    KStore.write(vm::page(mo, 0), VALUE);
    let s = test_space(sc);
    vm::map(mo, s, VA, 0, pages, RW).unwrap();
    (mo, s)
}

/// Checks the word-wait table, and that `n` threads wait in it.
fn check_words(n: usize) {
    assert_eq!(kvm::check::words(&KStore), Ok(n));
}

crate::kernel_smp_test!(vm_word_wait_and_wake_across_cores, {
    // ADR 0053, rule 6: a thread waits on a word of an object two address
    // spaces map; a thread of the other space, on another core, wakes it
    // through its own mapping, whose page it never touched.
    let mut sc = scratch();
    let (mo, s1) = object(&mut sc, 1);
    let s2 = test_space(&mut sc);
    vm::map(mo, s2, VB, 0, 1, RW).unwrap();
    let (c1, c2) = cores();
    let mut w = Spec::of(Program::TrapReport);
    w.args = [VA, 8, VALUE];
    w.more[0] = WORD_WAIT;
    let waiter = spawn_in(&mut sc, s1, on(w, c1));
    WATCHED[0].store(waiter.tcb.0, Ordering::Relaxed);
    assert!(run_until(first_word_waits, ms(5_000)), "no word wait");
    check_words(1);
    // TrapValueReport makes call x5 and reports x0 and x1.
    let mut k = Spec::of(Program::TrapValueReport);
    k.args = [VB, 4, 0];
    k.more = [0, 0, WORD_WAKE, 0, 0];
    let waker = spawn_in(&mut sc, s2, on(k, c2));
    WATCHED[1].store(waker.tcb.0, Ordering::Relaxed);
    assert!(
        run_until(both_ended, ms(5_000)),
        "the wait or the wake didn't end"
    );
    assert!(report::values_of(waiter.tcb.0).eq([Status::Ok as u64]));
    assert!(report::values_of(waker.tcb.0).eq([Status::Ok as u64, 1]));
    check_words(0);
    vm::check(s1);
    vm::check(s2);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_word_wait_errors, {
    // K30: every refusal returns at once, and waits for nothing.
    let mut sc = scratch();
    let (mo, s) = object(&mut sc, 2);
    let dev = vm::device(&mut sc, 12);
    vm::map(dev, s, VB, 0, 1, RW).unwrap();
    let (_, t) = idle_thread_in(&mut sc, s, 10);
    let refused = |va, size, v| {
        word::wait(t, va, size, v, 0);
        assert_eq!(t.wait(), Wait::None);
        status(t).0
    };
    assert_eq!(refused(VA, 8, VALUE + 1), Status::ValueChanged);
    assert_eq!(refused(VA + PAGE_SIZE, 8, 0), Status::NotResident);
    assert_eq!(refused(VA + 4, 8, 0), Status::Misaligned);
    assert_eq!(refused(VB, 8, 0), Status::NotRam);
    assert_eq!(refused(VB + 2 * PAGE_SIZE, 8, 0), Status::NotMapped);
    assert_eq!(refused(VA, 3, 0), Status::InvalidArgument);
    // The low half of the word, as a 4-octet wait sees it.
    word::wait(t, VA, 4, VALUE & 0xffff_ffff, 0);
    assert_eq!(t.wait(), Wait::Word);
    check_words(1);
    // A passed deadline times out only a wait that would block (K19).
    let (_, u) = idle_thread_in(&mut sc, s, 10);
    word::wait(u, VA, 8, VALUE, 1);
    assert_eq!((u.wait(), status(u).0), (Wait::None, Status::TimedOut));
    assert!(!wordwait::is_waiting(&KStore, u.0));
    // A cancel ends a wait, through donation's `cancel_other`.
    assert_eq!(donation::cancel(t), Ok(()));
    assert_eq!((t.wait(), status(t).0), (Wait::None, Status::Canceled));
    check_words(0);
    let _ = mo;
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_word_wake_order_and_count, {
    // A wake wakes up to its count, in arrival order, each "ok", and
    // returns how many it woke in x1.
    let mut sc = scratch();
    let (_mo, s) = object(&mut sc, 1);
    let ts: [Tcb; 4] = core::array::from_fn(|_| idle_thread_in(&mut sc, s, 10).1);
    for &t in &ts {
        word::wait(t, VA, 8, VALUE, 0);
        assert_eq!(t.wait(), Wait::Word);
    }
    check_words(4);
    let (_, k) = idle_thread_in(&mut sc, s, 10);
    word::wake(k, VA, 3, &mut budget());
    assert_eq!((status(k).0, k.with(|b| b.ctx.x[1])), (Status::Ok, 3));
    for &t in &ts[..3] {
        assert_eq!((t.wait(), status(t).0), (Wait::None, Status::Ok));
    }
    assert_eq!(ts[3].wait(), Wait::Word);
    word::wake(k, VA, 10, &mut budget());
    assert_eq!(k.with(|b| b.ctx.x[1]), 1);
    check_words(0);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_word_waiters_woken_on_destruction, {
    // K30: destroying the object wakes each waiter "object destroyed", one
    // per unit of its teardown, even with its mappings gone.
    let mut sc = scratch();
    let (mo, s) = object(&mut sc, 1);
    let ts: [Tcb; 3] = core::array::from_fn(|_| idle_thread_in(&mut sc, s, 10).1);
    for &t in &ts {
        word::wait(t, VA, 8, VALUE, 0);
        assert_eq!(t.wait(), Wait::Word);
    }
    assert_eq!(vm::unmap(s, VA, 1), Ok(()));
    assert!(
        ts.iter().all(|t| t.wait() == Wait::Word),
        "unmapping wakes no one"
    );
    cap::delete(mo);
    for &t in &ts {
        assert_eq!(
            (t.wait(), status(t)),
            (Wait::None, (Status::ObjectDestroyed, false))
        );
    }
    check_words(0);
    vm::check(s);
    testkit::finish(sc);
});

crate::kernel_smp_test!(vm_word_waiter_destroyed_leaves_the_others, {
    // ADR 0053, rule 6; K34: a word waiter destroyed, from another core
    // where there is one, leaves the table, and the others still wake in
    // their arrival order.
    let mut sc = scratch();
    let (_mo, s) = object(&mut sc, 1);
    let (c1, c2) = cores();
    let mut waiters = [None; 3];
    for (n, w) in waiters.iter_mut().enumerate() {
        let mut spec = Spec::of(Program::TrapReport);
        spec.args = [VA, 8, VALUE];
        spec.more[0] = WORD_WAIT;
        let u = spawn_in(&mut sc, s, on(spec, c1));
        WATCHED[0].store(u.tcb.0, Ordering::Relaxed);
        assert!(run_until(first_word_waits, ms(5_000)), "no word wait");
        check_words(n + 1);
        *w = Some(u);
    }
    let [first, second, third] = waiters.map(|u| u.expect("a waiter"));
    cap::delete(second.thread);
    check_words(2);
    // Each wake wakes one, the earliest that is left.
    for (woken, left) in [(first, 1), (third, 0)] {
        let mut k = Spec::of(Program::TrapValueReport);
        k.args = [VA, 1, 0];
        k.more = [0, 0, WORD_WAKE, 0, 0];
        let waker = spawn_in(&mut sc, s, on(k, c2));
        WATCHED[0].store(woken.tcb.0, Ordering::Relaxed);
        WATCHED[1].store(waker.tcb.0, Ordering::Relaxed);
        assert!(run_until(both_ended, ms(5_000)), "the wake didn't end");
        assert!(report::values_of(waker.tcb.0).eq([Status::Ok as u64, 1]));
        assert!(report::values_of(woken.tcb.0).eq([Status::Ok as u64]));
        check_words(left);
        // The waker's context goes with it: on one core, every context is
        // the boot core's, and two wakers' 20% each beside the waiters'
        // and the first thread's would pass the root job's share.
        cap::delete(waker.thread);
        cap::delete(waker.context);
    }
    vm::check(s);
    testkit::finish(sc);
});
