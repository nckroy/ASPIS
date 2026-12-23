// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has three threads look one name up, again and again, so that the name
//! service's queue is never empty. The root server gets the next entry's
//! grants from the service meanwhile, and is to wait for no more than the
//! turn under way: it asks at the endpoint's own priority, above all of these
//! (ADR 0073, rule 3).
//!
//! They end once the name is there, which is the first thing that the next
//! entry makes. Without that they would go on for `calls` calls together, or
//! for [`LONG_NS`]. Either is a failure.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::directory::v1::{self as directory, errors::Error, methods};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::sched_control::v1 as sched_control;
use aspis_rt::kernel::SchedControl;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::Builder;
use aspis_rt::time::{self, Deadline};
use aspis_session::{Binder, Caller, Rt, Session, Space, Want};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Str};

use super::{HERE, u};
use crate::{PAGE, Process, limit, opts, sleep_ms, stay};

const THREADS: usize = 3;
/// The processor time that each gets in a period, in microseconds: more calls
/// than the service can answer.
const SHARE: (u64, u64) = (1_000, 20_000);
/// Enough for a call.
const STACK: u64 = 16 * PAGE;
/// Each one's slots: three that an answer's capabilities would arrive in,
/// and one more.
const SLOTS: u64 = 4;
/// No thread goes on for longer.
const LONG_NS: u64 = 60_000_000_000;

/// What a thread starts with.
struct Own {
    session: CSlot,
    slots: Slots,
    /// The most calls of all of them together.
    calls: u64,
}

static OWN: [Handoff<Own>; THREADS] = [const { Handoff::new() }; THREADS];
/// How many calls were answered.
static CALLS: AtomicU64 = AtomicU64::new(0);
/// How many threads have had an answer.
static ANSWERED: AtomicU64 = AtomicU64::new(0);
/// How many have found the name.
static FOUND: AtomicU64 = AtomicU64::new(0);

extern "C" fn one(n: u64) -> ! {
    let own = OWN.get(n as usize).and_then(|o| o.take());
    let (Some(own), Some(kernel), Ok(hz), Ok(until)) =
        (own, Rt::new(), time::frequency(), Deadline::after(LONG_NS))
    else {
        panic!("the thread {n} has nothing to start with");
    };
    let mut slots = own.slots;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(hz),
    };
    let channel: Session<'_, Rt> = Session::borrowed(&caller, own.session, directory::MINOR);
    let mut root = directory::Client { channel };
    let mut first = true;
    loop {
        let path = Bytes::Borrowed(HERE);
        let found = match root.walk(
            &opts(),
            methods::walk::Request {
                path,
                unknown_: u(),
            },
        ) {
            Ok(_) => true,
            Err(e) if matches!(e.app(), Some(Error::NoSuchEntry(_))) => false,
            Err(e) => panic!("the thread {n}'s walk: {e:?}"),
        };
        let calls = CALLS.fetch_add(1, Ordering::AcqRel) + 1;
        if core::mem::take(&mut first) {
            ANSWERED.fetch_add(1, Ordering::AcqRel);
        }
        if found {
            FOUND.fetch_add(1, Ordering::AcqRel);
            stay()
        }
        if calls >= own.calls || until.has_passed() != Ok(false) {
            panic!("nobody made the name in {calls} calls");
        }
    }
}

/// Waits until all threads have come this far.
fn all(count: &AtomicU64, what: &str) {
    // Longer than they go on for.
    let until = match Deadline::after(LONG_NS + LONG_NS / 2) {
        Ok(d) => d,
        Err(e) => panic!("no clock: {e:?}"),
    };
    while count.load(Ordering::Acquire) < THREADS as u64 {
        if until.has_passed() != Ok(false) {
            panic!("not every thread {what}");
        }
        sleep_ms(5);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let calls = p.number("calls");
    let want = Want {
        groups: Some(&[Str::Borrowed("lookup")]),
        ..Want::all(&directory::META, p.name)
    };
    let session = match Binder::new(p.caller, p.named("tree")).bind(&want, limit()) {
        // It is never closed.
        Ok(s) => s.into_cap(),
        Err(e) => panic!("no session: {e:?}"),
    };
    // Two of them on one core, and the third on another where there is one.
    let controls =
        ["control_1", "control_3"].map(|name| SchedControl::from(Slot(p.named(name).address)));
    let b = Builder::new(p.start.block.self_, 0)
        .stack(STACK)
        .priority(127, 127);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    for (n, (own, control)) in OWN.iter().zip(controls.iter().cycle()).enumerate() {
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let Some(slots) = space.with(|slots| slots.split_off(SLOTS)) else {
            panic!("no slots for the thread {n}");
        };
        let own_ = Own {
            session,
            slots,
            calls,
        };
        if own.put(own_).is_err() {
            panic!("the thread {n} was made twice");
        }
        let made = match space.with(|slots| b.make_in(area, pool, slots, one, n as u64)) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {n}: {e:?}"),
        };
        let (budget, period) = SHARE;
        let sc = made.sc.slot();
        if let Err(e) = sched_control::Calls::configure(control, sc, budget, period, 0, 0, 0) {
            panic!("the thread {n}'s share: {e:?}");
        }
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {n}: {e:?}");
        }
    }
    all(&ANSWERED, "had an answer");
    say!(p, "has {THREADS} threads that call");
    p.ready();
    let before = CALLS.load(Ordering::Acquire);
    all(&FOUND, "found the name");
    let calls = CALLS.load(Ordering::Acquire);
    say!(
        p,
        "found the name after {calls} calls, {} of them since it was ready",
        calls - before
    );
    stay()
}
