// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Word waits on the kernel's objects (C15; ADR 0053, rule 6; ADR 0048,
//! rule 5; kernel specification, "Word waits", K34): `kvm::wordwait`'s
//! logic, the one implementation, run over [`KStore`].
//!
//! - **The table** is two boot pages, 1024 bucket roots of eight octets,
//!   that `mm::seal` takes before it seals the boot allocator ([`init`]),
//!   so a wait never needs memory. The arrival counter is a word here,
//!   under the kernel lock.
//! - **A wait** is the thread's [`Wait::Word`], donation's `Other`, a
//!   system call's wait with its deadline in its core's tree: it ends "ok"
//!   at a Wake, "object destroyed" when its object's teardown reaches it,
//!   or canceled or timed out through donation, whose `cancel_other` takes
//!   it out of its tree ([`cancel_other`]).
//! - **A Wake** ticks the caller's budget once per waiter it wakes, and at
//!   a preemption point returns how many it woke, in x1, never made again.

use super::store::KStore;
use crate::ipc::endpoint::{conclude, set_status};
use crate::sched::donation;
use crate::sched::object::{Tcb, Wait};
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::cap::Cap;
use kcap::preempt::{Budget, Pending};
use kipc::msg::Status;
use ksched::donation::Res;
use kvm::wordwait::{self, BUCKETS, WordEnd};

/// The table's two pages: buckets 0 to 511, then 512 to 1023. Set once at
/// boot.
static PAGES: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// The last arrival number given. Under the kernel lock.
static ARRIVAL: AtomicU64 = AtomicU64::new(0);

/// The buckets a page holds.
const PER_PAGE: u64 = kmem::PAGE_SIZE / 8;
const _: () = assert!(2 * PER_PAGE == BUCKETS);

/// Takes the table's two zeroed boot pages, at boot.
pub fn init(pages: [u64; 2]) {
    for (slot, pa) in PAGES.iter().zip(pages) {
        slot.store(pa, Ordering::Relaxed);
    }
}

/// The address of bucket `i`'s root word.
pub fn bucket(i: u64) -> u64 {
    debug_assert!(i < BUCKETS);
    let page = PAGES[(i / PER_PAGE) as usize].load(Ordering::Relaxed);
    assert!(page != 0, "the word-wait table is used before boot gave it");
    page + 8 * (i % PER_PAGE)
}

/// The next arrival number (`kvm::store::VmStore::next_arrival`).
pub fn next_arrival() -> u64 {
    ARRIVAL.fetch_add(1, Ordering::Relaxed) + 1
}

/// `t`, running, starts its word wait (`kvm` has linked it): the kernel
/// names the wait, and donation starts it. Its deadline comes after, as
/// every system call's does.
pub fn begin(t: Tcb) {
    t.update(|s| s.wait = Wait::Word as u8);
    donation::wait_other(t);
}

/// `t`'s word wait ends as `end` says (`kvm` has unlinked it): "ok" or
/// "object destroyed", in x0, as donation writes a system call's result.
pub fn end(t: Tcb, end: WordEnd) {
    let res = match end {
        WordEnd::Woken => Res::Replied,
        WordEnd::Destroyed => Res::Destroyed,
    };
    let _ = donation::wake(t, res);
}

/// Donation's `cancel_other` for a word wait: at its deadline, a cancel, or
/// the thread's destruction, it leaves its tree. Donation ends the wait.
pub fn cancel_other(t: Tcb) {
    wordwait::cancel(&mut KStore, t.0);
}

/// The address space `t` runs in, as its slot 2 names it.
fn own_space(t: Tcb) -> Result<u64, Status> {
    match t.slot_cap(2) {
        Cap::AddressSpace { base, .. } => Ok(base),
        _ => Err(Status::InvalidArgument),
    }
}

/// WORD_WAIT: `t` waits while the `size`-octet word at `va` of its own
/// address space holds `expected`, until a Wake, `deadline` (0 for none),
/// a cancel, or its object's destruction (`kvm::wordwait`). A word that
/// holds another value returns "value changed" at once; every refusal
/// returns at once, and a passed deadline times out only a wait that
/// would block (K19).
pub fn wait(t: Tcb, va: u64, size: u64, expected: u64, deadline: u64) {
    // The running thread's time is charged first, since the wait may move
    // its context.
    let _ = crate::sched::donation::KStore::begin();
    let r =
        own_space(t).and_then(|space| wordwait::wait(&mut KStore, t.0, space, va, size, expected));
    let _ = conclude(t, r, deadline);
}

/// WORD_WAKE: wakes up to `count` waiters of the word at `va` of `t`'s own
/// address space, in arrival order: x1 how many it woke. At a preemption
/// point it returns what it woke so far, and is never made again.
pub fn wake<P: Pending>(t: Tcb, va: u64, count: u64, budget: &mut Budget<P>) {
    // A wake makes threads ready, which may move contexts.
    let _ = crate::sched::donation::KStore::begin();
    let r = own_space(t).and_then(|space| wordwait::wake(&mut KStore, space, va, count, budget));
    match r {
        Ok(n) => {
            t.with(|b| b.ctx.x[1] = n);
            set_status(t, Status::Ok);
        }
        Err(s) => set_status(t, s),
    }
}
