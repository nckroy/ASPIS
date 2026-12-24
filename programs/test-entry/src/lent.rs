// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the entries of the tables `memory` and `attack` share: the session
//! with the memory server, through the client's helper, and threads that each
//! have one.

use core::sync::atomic::{AtomicUsize, Ordering};

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::manager::v1::errors::Error as Refused;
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
/// program does that can't go on without them. Returns how many it was lent:
/// the server lends whole batches.
pub fn insist(m: &mut Memory<'_, Rt>, mut count: u32) -> u32 {
    let mut had = 0;
    for _ in 0..60 {
        match m.pages(count, by()) {
            Ok(lent) => return had + lent,
            Err(Short {
                lent,
                why: NoMemory::Exhausted { again },
            }) => {
                had += lent;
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
/// How many of them were started.
static STARTED: AtomicUsize = AtomicUsize::new(0);

/// Threads that all do the same.
#[derive(Clone, Copy)]
pub struct Threads {
    pub count: usize,
    /// Microseconds in every so many.
    pub share: (u64, u64),
    /// Where the entry has its share.
    pub core: u16,
    pub priority: u8,
    pub stack: u64,
    /// The slots that each has: for the session of its calls and what those
    /// bring.
    pub slots: u64,
    /// Whether the job pays for the whole stack at once.
    pub resident: bool,
}

/// One that asks for memory, on core 0.
pub const ONE: Threads = Threads {
    count: 1,
    share: (500, 40_000),
    core: 0,
    priority: 100,
    stack: 8 * PAGE,
    slots: 8,
    resident: false,
};

/// What a thread starts with.
struct Seat {
    /// Its number among those started with it.
    n: u64,
    slots: Slots,
    session: Session,
    hz: u64,
    work: fn(u64, &Caller<'_, Rt>, &Session),
}

static SEATS: [Handoff<Seat>; THREADS] = [const { Handoff::new() }; THREADS];

extern "C" fn one(at: u64) -> ! {
    let seat = SEATS.get(at as usize).and_then(Handoff::take);
    let (Some(mut seat), Some(kernel)) = (seat, Rt::new()) else {
        panic!("the thread {at} starts with nothing");
    };
    let space = Space::new(&mut seat.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(seat.hz),
    };
    (seat.work)(seat.n, &caller, &seat.session);
    crate::stay()
}

/// Has more threads do `work`.
pub fn start(
    p: &mut Process<'_, '_>,
    session: Session,
    like: Threads,
    work: fn(u64, &Caller<'_, Rt>, &Session),
) {
    let mut b = Builder::new(p.start.block.self_, 0)
        .stack(like.stack)
        .priority(like.priority, like.priority);
    if like.resident {
        b = b.resident();
    }
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let first = STARTED.fetch_add(like.count, Ordering::Relaxed);
    let seats = SEATS.iter().enumerate().skip(first).take(like.count);
    assert_eq!(seats.len(), like.count, "too many threads");
    for (n, (at, place)) in seats.enumerate() {
        let area = p.addresses(span);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let made = match space.with(|slots| b.make_in(area, pool, slots, one, at as u64)) {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {at}: {e:?}"),
        };
        let Some(slots) = space.with(|slots| slots.split_off(like.slots)) else {
            panic!("no slots for the thread {at}");
        };
        let seat = Seat {
            n: n as u64,
            slots,
            session,
            hz: time::frequency().unwrap_or(1),
            work,
        };
        assert!(place.put(seat).is_ok(), "the thread {at} is made twice");
        give_share(p, made.sc.address(), like.core, like.share);
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {at}: {e:?}");
        }
    }
}

/// Has the root server give the context in this slot a share of the core. A
/// node has one core, whatever the manifest names, or all that it names.
pub fn give_share(p: &Process<'_, '_>, context: u64, core: u16, (budget, period): (u64, u64)) {
    let Some(context) = p.start.slot(context) else {
        panic!("the context is in no slot");
    };
    let on = |core| Configure {
        core,
        budget,
        period,
        extra_refills: 0,
        badge: 0,
    };
    let mut manager = p.manager();
    for core in [core, 0] {
        match manager.configure(&context, on(core), limit()) {
            Ok(_) => return,
            Err(e) if core != 0 && matches!(e.app(), Some(Refused::InvalidArgument(_))) => {}
            Err(e) => panic!("a thread's share: {e:?}"),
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
