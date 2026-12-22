// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has many threads fault at once. The first fault ends the process: the
//! root server stops its job, and answers every fault, and none of the
//! threads runs again.
//!
//! It has scheduling control of three cores, by routes, for its threads.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::interfaces::{address_space::v1 as space, sched_control::v1 as sched_control};
use aspis_rt::kernel::{AddressSpace, SchedControl};
use aspis_rt::thread::Builder;
use aspis_rt::time;
use idl_rt::kernel::Slot;

use crate::{PAGE, Process, fault, sleep_ms};

/// How many of the threads run.
static HERE: AtomicU64 = AtomicU64::new(0);
/// The clock's count at which they all fault, or 0 before they are woken.
static AT: AtomicU64 = AtomicU64::new(0);
/// How long after the wake that is: long enough that each core runs one of
/// them by then, and within the budget of the one that waits.
const TOGETHER_NS: u64 = 500_000;

/// What each thread gets: 1 ms in a second.
const SHARE: (u64, u64) = (1_000, 1_000_000);
const STACK: u64 = 4 * PAGE;

extern "C" fn one(_: u64) -> ! {
    HERE.fetch_add(1, Ordering::AcqRel);
    let at = loop {
        match AT.load(Ordering::Acquire) {
            0 => {
                let word = AT.as_ptr() as u64;
                let _ = <AddressSpace as space::Calls>::word_wait(word, 8, 0, None);
            }
            at => break time::Deadline::at(at),
        }
    };
    while at.has_passed() == Ok(false) {}
    fault()
}

/// `THREADS`: how many. `AFTER_MS`: how long after it is ready they fault,
/// so that `lender` runs by then.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let threads = p.number("THREADS");
    let controls = ["control_0", "control_1", "control_2"]
        .map(|name| SchedControl::from(Slot(p.named(name).address)));
    let own = p.start.block.self_;
    let b = Builder::new(own, 0).stack(STACK).priority(100, 100);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    for n in 0..threads {
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let made = match space.with(|slots| b.make_in(area, pool, slots, one, n)) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {n}: {e:?}"),
        };
        let (budget, period) = SHARE;
        let sc = made.sc.slot();
        let control = &controls[n as usize % controls.len()];
        if let Err(e) = sched_control::Calls::configure(control, sc, budget, period, 0, 0, 0) {
            panic!("the thread {n}'s share: {e:?}");
        }
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {n}: {e:?}");
        }
    }
    while HERE.load(Ordering::Acquire) < threads {
        sleep_ms(5);
    }
    say!(p, "has {threads} threads");
    p.ready();
    sleep_ms(p.number("AFTER_MS"));
    match time::Deadline::after(TOGETHER_NS) {
        Ok(at) => AT.store(at.counts(), Ordering::Release),
        Err(e) => panic!("no clock: {e:?}"),
    }
    let _ = <AddressSpace as space::Calls>::word_wake(AT.as_ptr() as u64, threads);
    sleep_ms(5_000);
    say!(p, "goes on after its threads' faults");
    crate::stay()
}
