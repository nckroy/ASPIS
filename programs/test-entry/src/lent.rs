// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the entries of the table `memory` share: the session with the memory
//! server, through the client's helper, and threads that each have one.

use aspis_call::limits::Timing;
use aspis_rt::handoff::Handoff;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::Builder;
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_session::manager::Configure;
use aspis_session::memory::{Lock, Memory, NoMemory, Short};
use aspis_session::{Caller, Rt, Space};

use crate::{PAGE, Process, limit, sleep_ms};

/// The job's one lock of its session.
pub static LOCK: Lock = Lock::new();

/// The count of the clock by which a request must be done: four minutes from
/// now. The memory server and the test run at a small share, on a machine that
/// may be slow, and a job whose calls took more of the server's time than it
/// may use waits until that has come back, a second for each millisecond.
pub fn by() -> u64 {
    match time::Deadline::after(240_000_000_000) {
        Ok(d) => d.counts(),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// What every thread of the process asks for memory with.
#[derive(Clone, Copy)]
pub struct Session {
    pub session: CSlot,
    /// The eventcount that goes with [`LOCK`].
    freed: CSlot,
}

impl Session {
    pub fn of(p: &mut Process<'_, '_>) -> Session {
        let session = p.start.block.memory_endpoint;
        let Some(session) = session.and_then(|a| p.start.slot(a)) else {
            panic!("no session with the memory server");
        };
        Session {
            session,
            freed: p.make(Object::Eventcount),
        }
    }

    pub fn memory<'a>(&self, caller: &Caller<'a, Rt>) -> Memory<'a, Rt> {
        Memory::new(caller, self.session, &LOCK, self.freed)
    }
}

/// Asks for `count` pages for as long as the server says "later", as a
/// program does that can't go on without them.
pub fn insist(m: &mut Memory<'_, Rt>, mut count: u32) {
    for _ in 0..60 {
        match m.pages(count, by()) {
            Ok(_) => return,
            Err(Short {
                lent,
                why: NoMemory::Exhausted { again },
            }) => {
                count = count.saturating_sub(lent);
                if let Err(e) = time::sleep_until(time::Deadline::at(again)) {
                    panic!("can't sleep: {e:?}");
                }
            }
            Err(e) => panic!("{count} pages: {e:?}"),
        }
    }
    panic!("{count} pages are still missing");
}

/// The most threads of a process.
pub const THREADS: usize = 32;
/// The slots that each has: for the session of its calls and what those
/// bring.
const SLOTS: u64 = 8;
const STACK: u64 = 8 * PAGE;

/// What a thread starts with.
struct Seat {
    slots: Slots,
    session: Session,
    hz: u64,
    work: fn(u64, &Caller<'_, Rt>, &Session),
}

static SEATS: [Handoff<Seat>; THREADS] = [const { Handoff::new() }; THREADS];

extern "C" fn one(n: u64) -> ! {
    let seat = SEATS.get(n as usize).and_then(Handoff::take);
    let (Some(mut seat), Some(kernel)) = (seat, Rt::new()) else {
        panic!("the thread {n} starts with nothing");
    };
    let space = Space::new(&mut seat.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(seat.hz),
    };
    (seat.work)(n, &caller, &seat.session);
    crate::stay()
}

/// Has `count` more threads do `work`, each with a share of `budget`
/// microseconds in every `period` on core 0, where such an entry runs.
pub fn start(
    p: &mut Process<'_, '_>,
    session: Session,
    count: usize,
    (budget, period): (u64, u64),
    work: fn(u64, &Caller<'_, Rt>, &Session),
) {
    let b = Builder::new(p.start.block.self_, 0)
        .stack(STACK)
        .priority(100, 100);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    for (n, at) in SEATS.iter().enumerate().take(count) {
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let made = match space.with(|slots| b.make_in(area, pool, slots, one, n as u64)) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {n}: {e:?}"),
        };
        let Some(slots) = space.with(|slots| slots.split_off(SLOTS)) else {
            panic!("no slots for the thread {n}");
        };
        let seat = Seat {
            slots,
            session,
            hz: time::frequency().unwrap_or(1),
            work,
        };
        assert!(at.put(seat).is_ok(), "the thread {n} is made twice");
        let Some(context) = p.start.slot(made.sc.address()) else {
            panic!("the context is in no slot");
        };
        let share = Configure {
            core: 0,
            budget,
            period,
            extra_refills: 0,
            badge: 0,
        };
        if let Err(e) = p.manager().configure(&context, share, limit()) {
            panic!("the thread {n}'s share: {e:?}");
        }
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {n}: {e:?}");
        }
    }
}

/// Waits until `done` says so, and not for good.
pub fn wait_until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..24_000 {
        if done() {
            return;
        }
        sleep_ms(10);
    }
    panic!("{what} takes too long");
}
