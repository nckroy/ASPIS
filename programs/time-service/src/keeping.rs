// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keeper's thread, which keeps the record on the disk (ADR 0088, rule
//! 5). It is made only if the root server gave the service a grant on
//! storage, named [`STORE`].
//!
//! **It alone calls storage.** A call there may take a minute, so the main
//! thread never waits for this one. What is between the two is
//! `aspis_time::kept`, and an eventcount that wakes this thread for a job.
//!
//! **All of its memory is there before the service is ready:** its stack is
//! touched when it is made, since the service has no memory endpoint.

use aspis_call::limits::Timing;
use aspis_driver::{Log, Process, limit};
use aspis_rt::{
    exit::exit,
    handoff::Handoff,
    id,
    slots::{CSlot, Slots},
    thread::{Builder, Tls},
    untyped::Object,
};
use aspis_session::{Caller, Kernel, Rt, Space, kernel::WaitError, manager::Configure};
use aspis_time::{
    keeper::Wait,
    kept::{Keeping, Kept, Places},
    stored::Stored,
};

use crate::identity::Node;

/// The grant on storage, by its name in CAPS.
pub const STORE: &str = "store";

/// The thread's priority, below the main thread's, and its share of the
/// entry's core. The entry's row has room for both threads' shares:
/// `tools/boot-manifest/src/entries/time.rs`.
const AT: u8 = 100;
const CORE: u16 = 0;
const BUDGET_US: u64 = 1_000;
const PERIOD_US: u64 = 500_000;
/// The deepest call is a bind, at some 35 KB: with half of this the thread
/// ran into its guard page.
const STACK: u64 = 64 << 10;
/// Slots of its own: for its session, and for what a new object brings.
const SLOTS: u64 = 24;
const PAGE: u64 = 4096;

/// The process's exit code if the keeper can't start.
const NOT_STARTED: u64 = 3;

/// What the thread starts with.
struct Given {
    slots: Slots,
    timing: Timing,
    log: Log,
    grant: CSlot,
    bell: CSlot,
}

static GIVEN: Handoff<Given> = Handoff::new();
static PLACES: Places = Places::new();

/// Makes the thread and lets it run. Returns the main thread's side, and the
/// eventcount to advance for each new job.
pub fn start(p: &mut Process<'_, '_>, grant: CSlot) -> (Kept<'static>, CSlot) {
    let bell = p.make(Object::Eventcount);
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .resident()
        .priority(AT, AT)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("the keeper's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| builder.make_in(area, pool, slots, keeper, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make the keeper: {e:?}"),
    };

    let Some(context): Option<CSlot> = p.start.slot(made.sc.address()) else {
        panic!("the keeper's context is in no slot");
    };
    let share = Configure {
        core: CORE,
        budget: BUDGET_US,
        period: PERIOD_US,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = p.manager().configure(&context, share, limit()) {
        panic!("no share for the keeper: {e:?}");
    }
    let Some(slots) = space.with(|s| s.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots, of {}", space.available());
    };
    let given = Given {
        slots,
        timing: p.caller.timing,
        log: p.log(),
        grant,
        bell,
    };
    assert!(GIVEN.put(given).is_ok(), "a second keeper");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the keeper: {e:?}");
    }
    (Kept::new(&PLACES), bell)
}

/// The thread's start.
extern "C" fn keeper(_: u64) -> ! {
    let Some(given) = GIVEN.take() else {
        exit(NOT_STARTED);
    };
    keep(given)
}

fn keep(given: Given) -> ! {
    let Given {
        mut slots,
        timing,
        log,
        grant,
        bell,
    } = given;
    let Some(kernel) = Rt::new() else {
        exit(NOT_STARTED);
    };
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    let mut store = Stored::new(&caller, grant);
    let mut keeping = Keeping::new(&PLACES);
    let mut trouble = None;
    loop {
        // Its count first, so that a job that comes later ends the wait.
        let Some(seen) = kernel.count(bell) else {
            panic!("the kernel refuses the keeper's eventcount");
        };
        let now = timing.nanoseconds(kernel.now());
        let wait = keeping.turn(now, &mut store, &mut Node);
        let is = keeping.report().trouble;
        if is != trouble {
            // Once for each change, and a failure is tried again after 5 s at
            // the least. If the log is busy the line is lost.
            match is {
                Some(why) => log.try_say(format_args!("the record: {why:?}")),
                None => log.try_say(format_args!("the record: all is well again")),
            };
            trouble = is;
        }
        let Wait::For { until, changes } = wait else {
            continue;
        };
        // A node that gets its identity later has an eventcount of its own
        // for that, and then this needs a wait for either of the two.
        debug_assert!(changes.is_none_or(|n| n == 0));
        let until = until.map(|at| timing.counts(at));
        match kernel.wait_count(bell, seen.saturating_add(1), until) {
            Ok(_) | Err(WaitError::TimedOut | WaitError::Canceled) => {}
            Err(e) => panic!("the keeper's wait: {e:?}"),
        }
    }
}
