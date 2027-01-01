// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the main thread does beside a worker that two things have to wake: it
//! waits for another server's eventcount, and rings the worker's bell. The shell
//! and the process manager wait for dm like that. It has no heap.
//!
//! It is free for that: only another thread can have an eventcount bound to it
//! ([`crate::worker`]), and that one has a bell already. And the process ends
//! here, since its manager reads a status from its main thread alone
//! (`aspis_rt::exit`).
//!
//! It is the `work` of a [`Beside`](crate::worker::Beside).

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::exit::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::{AddressSpace, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_session::{Kernel, Rt};
use idl_rt::kernel::Slot;

/// The longest wait.
const LONGEST_NS: u64 = 1_000_000_000;

/// The other server's eventcount, and the bell.
static GIVEN: Handoff<(CSlot, CSlot)> = Handoff::new();
/// Whether there is something in it.
static BEGINS: AtomicU64 = AtomicU64::new(0);
/// One more than the status that the process ends with, once it must.
static ENDS: AtomicU64 = AtomicU64::new(0);

/// How often [`end`] cancels the main thread's wait. A cancel of a thread that
/// doesn't wait leaves nothing behind.
const CANCELS_NS: u64 = 5_000_000;

/// Has it wake whoever `bell` wakes, for good.
pub fn begin(points: CSlot, bell: CSlot) {
    if GIVEN.put((points, bell)).is_ok() {
        BEGINS.store(1, Ordering::Release);
        let _ = <AddressSpace as space::Calls>::word_wake(BEGINS.as_ptr() as u64, 1);
    }
}

/// The worker: ends the process with this status. `main` is the main thread's
/// slot.
pub fn end(main: CSlot, status: u64) -> ! {
    ENDS.store(status.saturating_add(1), Ordering::Release);
    let main = Thread::from(Slot(main.address));
    loop {
        // The next one comes soon if it didn't wait.
        let _ = thread::Calls::cancel(&main);
        let _ = time::sleep(CANCELS_NS);
    }
}

/// Advances an eventcount of this process's.
fn ring(kernel: &Rt, bell: CSlot) {
    assert!(kernel.advance(bell), "the kernel refused an eventcount");
}

/// Ends the process if it has to end.
fn ends() {
    if let Some(status) = ENDS.load(Ordering::Acquire).checked_sub(1) {
        exit(status);
    }
}

/// The main thread's work.
pub fn run() -> ! {
    while BEGINS.load(Ordering::Acquire) == 0 {
        ends();
        // It returns at once if the word has changed.
        let _ = <AddressSpace as space::Calls>::word_wait(BEGINS.as_ptr() as u64, 8, 0, None);
    }
    let (Some((points, bell)), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the waker was given nothing");
    };
    let mut seen = 0_u64;
    loop {
        ends();
        match kernel.count(points) {
            Some(count) if count > seen => {
                seen = count;
                ring(&kernel, bell);
            }
            Some(_) => {
                let until = time::Deadline::after(LONGEST_NS).map(|d| d.counts());
                // If its time is up, it asks again.
                let _ = kernel.wait_count(points, seen.saturating_add(1), until.ok());
            }
            // The server has ended, or takes the eventcount back. The worker finds
            // out which.
            None => {
                ring(&kernel, bell);
                let _ = time::sleep(LONGEST_NS);
            }
        }
    }
}
