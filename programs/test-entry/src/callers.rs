// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has many threads call one slow server (`stopping`), so that its queue is
//! never short. Then the root server stops this entry, and their calls stay
//! where they are: the question to finish must pass them all (C72; ADR
//! 0081, rule 4).
//!
//! With the route `power` they call the root server instead, and say that the
//! power key was pressed. They have no right to that, so each call is refused
//! and changes nothing. But all of them wait at the endpoint that the power
//! key's own calls come in at (rule 3). It is started on request then.
//!
//! `PRIORITY` is what the threads run at. Each gets 1 ms in every
//! `PERIOD_US`.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::root::v1::{self as root, methods::pressed};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::sched_control::v1 as sched_control;
use aspis_rt::kernel::SchedControl;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::Builder;
use aspis_rt::time::{self, Deadline};
use aspis_session::{Binder, Caller, Rt, Session, Space, Want};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::interfaces::org::example::counter::v1 as counter;
use crate::{PAGE, Process, limit, opts, sleep_ms, stay};

/// How many threads there are: about as many as a process has slots for.
const THREADS: usize = 10;
/// The processor time that each gets in a period, in microseconds.
const BUDGET_US: u64 = 1_000;
/// Enough for a call.
const STACK: u64 = 16 * PAGE;
/// Each one's slots: three that an answer's capabilities would arrive in,
/// and one more.
const SLOTS: u64 = 4;
/// No thread goes on for longer.
const LONG_NS: u64 = 120_000_000_000;

/// What a thread starts with.
struct Own {
    session: CSlot,
    /// Whether that is one of `aspis.root`.
    power: bool,
    slots: Slots,
}

static OWN: [Handoff<Own>; THREADS] = [const { Handoff::new() }; THREADS];
/// How many of them are about to call.
static HERE: AtomicU64 = AtomicU64::new(0);

extern "C" fn one(n: u64) -> ! {
    let own = OWN.get(n as usize).and_then(|o| o.take());
    let (Some(own), Some(kernel), Ok(hz), Ok(until)) =
        (own, Rt::new(), time::frequency(), Deadline::after(LONG_NS))
    else {
        panic!("the thread {n} has nothing to start with");
    };
    let Own {
        session,
        power,
        mut slots,
    } = own;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(hz),
    };
    HERE.fetch_add(1, Ordering::AcqRel);
    // The queue is what matters, and not what comes of a call.
    if power {
        let channel: Session<'_, Rt> = Session::borrowed(&caller, session, root::MINOR);
        let mut server = root::Client { channel };
        while until.has_passed() == Ok(false) {
            let unknown_ = Unknown::default();
            let _ = server.pressed(&opts(), pressed::Request { at: 0, unknown_ });
        }
    } else {
        let channel: Session<'_, Rt> = Session::borrowed(&caller, session, counter::MINOR);
        let mut server = counter::Client { channel };
        while until.has_passed() == Ok(false) {
            let unknown_ = Unknown::default();
            let _ = server.run(&opts(), counter::methods::run::Request { unknown_ });
        }
    }
    stay()
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let power = p.start.cap("power").is_some();
    let session = if power {
        p.named("power")
    } else {
        let mut b = Binder::new(p.caller, p.named("busy"));
        match b.bind(&Want::all(&counter::META, p.name), limit()) {
            // It is never closed.
            Ok(s) => s.into_cap(),
            Err(e) => panic!("no session: {e:?}"),
        }
    };
    let priority = p.number("PRIORITY") as u8;
    let period = p.number("PERIOD_US");
    let control = SchedControl::from(Slot(p.named("control").address));
    let b = Builder::new(p.start.block.self_, 0)
        .stack(STACK)
        .priority(priority, priority);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    for (n, own) in OWN.iter().enumerate() {
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let Some(slots) = space.with(|slots| slots.split_off(SLOTS)) else {
            panic!("no slots for the thread {n}");
        };
        let own_ = Own {
            session,
            power,
            slots,
        };
        if own.put(own_).is_err() {
            panic!("the thread {n} was made twice");
        }
        let made = match space.with(|slots| b.make_in(area, pool, slots, one, n as u64)) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {n}: {e:?}"),
        };
        let sc = made.sc.slot();
        if let Err(e) = sched_control::Calls::configure(&control, sc, BUDGET_US, period, 0, 0, 0) {
            panic!("the thread {n}'s share: {e:?}");
        }
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {n}: {e:?}");
        }
    }
    while HERE.load(Ordering::Acquire) < THREADS as u64 {
        sleep_ms(5);
    }
    say!(p, "has {THREADS} threads that call");
    p.ready();
    stay()
}
