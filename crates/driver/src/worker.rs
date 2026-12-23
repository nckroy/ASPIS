// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread of a server that something besides a call wakes: an interrupt,
//! or another server's eventcount.
//!
//! A thread that waits for calls also wakes when the eventcount that is
//! bound to it advances ([`aspis_session::Turn::Advance`]). Only who may
//! write a thread's state binds one to it, and a process may not do that to
//! its main thread, whose capability it gets with no rights (ADR 0060). So
//! the main thread makes another one, a worker, and gives it everything it
//! has. Then it does nothing more, or what little a [`Beside`] says.
//!
//! ```ignore
//! fn main(start: &mut Start<'_>) -> u64 {
//!     worker::run(start, "virtio-net", SHARE, serve)
//! }
//! fn serve(p: &mut Process<'_, '_>, bell: CSlot) -> ! { ... }
//! ```
//!
//! **The share.** The kernel holds a process's contexts together to its
//! entry's share, which the main thread's has at the start. So the main
//! thread first gives up half, which the worker gets. The worker then leaves
//! the main thread what it is to keep, [`IDLE`] if it only sleeps, and takes
//! [`Share::rest_beside`]. In this order each of them has a fair share for as
//! long as it has something to do: with [`IDLE`], a few milliseconds of work
//! would take as many seconds. The entry's row in the manifest says
//! `serves_on_another_thread`.

use aspis_interfaces::aspis::manager::v1::errors::Error as Refused;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::slots::CSlot;
use aspis_rt::start::{Start, for_good};
use aspis_rt::thread::{Builder, Made, Tls};
use aspis_rt::untyped::Object;
use aspis_rt::window::Area;
use aspis_session::manager::Configure;
use idl_rt::kernel::Slot;

use crate::process::with_area;
use crate::{Process, limit, stay};

const PAGE: u64 = 4096;
/// As much as a main thread that builds a server's tables asks for
/// ([`crate::server::giving`]).
const STACK: u64 = 512 << 10;

/// So many microseconds in each period of so many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub budget_us: u64,
    pub period_us: u64,
}

/// What a main thread keeps that only sleeps.
pub const IDLE: Budget = Budget {
    budget_us: 1_000,
    period_us: 1_000_000,
};

/// An entry's share, and where it is.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    pub core: u16,
    /// The entry's budget in the manifest.
    pub whole: Budget,
    /// The worker's priority, at most the main thread's own.
    pub priority: u8,
}

impl Share {
    /// Half of it, for each thread while the worker starts.
    const fn half(&self) -> Budget {
        Budget {
            budget_us: self.whole.budget_us,
            period_us: 2 * self.whole.period_us,
        }
    }

    /// What is left for the worker beside [`IDLE`].
    pub const fn rest(&self) -> Budget {
        self.rest_beside(IDLE)
    }

    /// What is left for the worker beside what the main thread keeps: the
    /// same budget as the whole, in a period that is longer by so much.
    /// Rounded up, so the two together are never more than the whole.
    pub const fn rest_beside(&self, kept: Budget) -> Budget {
        let Budget {
            budget_us: b,
            period_us: t,
        } = self.whole;
        // b/t' = b/t - i/j, so t' = b*t*j / (b*j - i*t).
        let (i, j) = (kept.budget_us, kept.period_us);
        let left = (b * j).saturating_sub(i * t);
        assert!(left > 0, "a share that leaves nothing for a worker");
        Budget {
            budget_us: b,
            period_us: (b * t * j).div_ceil(left),
        }
    }
}

/// The worker's own work. It gets the eventcount that wakes it, and whose
/// count [`aspis_session::Turn::Advance`] tells.
pub type Work = fn(&mut Process<'_, '_>, CSlot) -> !;

/// What the main thread does once the worker runs. It has no [`Process`], and
/// no capability slots either: the worker gives it what it needs.
#[derive(Clone, Copy, Debug)]
pub struct Beside {
    pub budget: Budget,
    pub work: fn() -> !,
}

/// It sleeps.
pub const NOTHING: Beside = Beside {
    budget: IDLE,
    work: stay,
};

struct Given {
    start: &'static mut Start<'static>,
    area: Option<Area>,
    name: &'static str,
    bell: CSlot,
    contexts: Contexts,
    share: Share,
    /// What the main thread keeps.
    kept: Budget,
    work: Work,
}

/// The two threads' scheduling contexts.
#[derive(Clone, Copy)]
struct Contexts {
    main: CSlot,
    worker: CSlot,
}

static GIVEN: Handoff<Given> = Handoff::new();

extern "C" fn worker(_: u64) -> ! {
    let Some(g) = GIVEN.take() else {
        panic!("a worker with nothing to do");
    };
    with_area(g.start, g.name, g.area, |p| {
        configure(p, g.share.core, g.contexts.main, g.kept);
        let rest = g.share.rest_beside(g.kept);
        configure(p, g.share.core, g.contexts.worker, rest);
        (g.work)(p, g.bell)
    })
}

/// Has a worker do `work`, as the process whose lines of the log begin with
/// `name`. The calling thread is the main one, and sleeps for good.
pub fn run(start: &mut Start<'_>, name: &'static str, share: Share, work: Work) -> ! {
    run_beside(start, name, share, NOTHING, work)
}

/// The same, with something for the main thread to do. It does it at the
/// priority that it has from its entry.
pub fn run_beside(
    start: &mut Start<'_>,
    name: &'static str,
    share: Share,
    beside: Beside,
    work: Work,
) -> ! {
    for_good(start, |start| {
        let area = start.area();
        let (made, bell, contexts, area) = with_area(start, name, area, |p| {
            let (made, bell, contexts) = make(p, share);
            (made, bell, contexts, p.rest())
        });
        let given = Given {
            start,
            area,
            name,
            bell,
            contexts,
            share,
            kept: beside.budget,
            work,
        };
        assert!(GIVEN.put(given).is_ok(), "one worker for each process");
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the worker: {e:?}");
        }
        (beside.work)()
    })
}

/// Has the root server give a context this budget. A node has one core,
/// whatever the manifest names, or all that it names.
fn configure(p: &Process<'_, '_>, core: u16, context: CSlot, b: Budget) {
    let on = |core| Configure {
        core,
        budget: b.budget_us,
        period: b.period_us,
        extra_refills: 0,
        badge: 0,
    };
    let mut manager = p.manager();
    for core in [core, 0] {
        match manager.configure(&context, on(core), limit()) {
            Ok(_) => return,
            Err(e) if core != 0 && matches!(e.app(), Some(Refused::InvalidArgument(_))) => {}
            Err(e) => panic!("no share of {b:?}: {e:?}"),
        }
    }
}

/// Makes the worker and its eventcount, and shares the budget between the
/// two threads.
// An error is returned by value: there is no allocator to box it in.
#[allow(clippy::result_large_err)]
fn make(p: &mut Process<'_, '_>, share: Share) -> (Made, CSlot, Contexts) {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .priority(share.priority, share.priority)
        .tls(Tls::of(&block.main_thread));
    let own = block.self_.main_sc;
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a worker's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| builder.make_in(area, pool, slots, worker, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a worker: {e:?}"),
    };
    let bell = p.make(Object::Eventcount);
    if let Err(e) = thread::Calls::bind_eventcount(&made.thread, Slot(bell.address)) {
        panic!("a worker takes no eventcount: {e:?}");
    }
    let context = |address| match p.start.slot(address) {
        Some(s) => s,
        None => panic!("a context is in no slot"),
    };
    let contexts = Contexts {
        main: context(own),
        worker: context(made.sc.address()),
    };
    // The main thread gives up first what the worker gets.
    for c in [contexts.main, contexts.worker] {
        configure(p, share.core, c, share.half());
    }
    (made, bell, contexts)
}
