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
//! A thread has one eventcount at a time. A server that another server's has
//! to wake can't have a bell too, so [`run_unbound`] binds none, and gives
//! the worker its own thread, to bind what comes.
//!
//! **The share.** The kernel holds a process's contexts together to its
//! entry's share, which the main thread's has at the start. So the main
//! thread first gives up half, which the worker gets. The worker then leaves
//! the main thread what it is to keep, [`IDLE`] if it only sleeps, and takes
//! [`Share::rest_beside`]. In this order each of them has a fair share for as
//! long as it has something to do: with [`IDLE`], a few milliseconds of work
//! would take as many seconds. The entry's row in the manifest says
//! `serves_on_another_thread`.

use aspis_interfaces::aspis::manager::v1::errors::Error;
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
    /// As in the manifest, so modulo the number of cores online.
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

/// What the worker gets to be woken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wakes {
    /// An eventcount of the process's own, which is bound to it.
    Bell,
    /// Its own thread, with every right, to which nothing is bound.
    Itself,
}

struct Given {
    start: &'static mut Start<'static>,
    area: Option<Area>,
    name: &'static str,
    /// The bell, or the thread ([`Wakes`]).
    cap: CSlot,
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
        (g.work)(p, g.cap)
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
    run_with(start, name, share, beside, Wakes::Bell, work)
}

/// As [`run`], but no eventcount is bound to the worker, and `work` gets the
/// capability of the worker's own thread in place of the bell. So it can
/// bind another server's eventcount to itself, and unbind it again.
pub fn run_unbound(start: &mut Start<'_>, name: &'static str, share: Share, work: Work) -> ! {
    run_with(start, name, share, NOTHING, Wakes::Itself, work)
}

fn run_with(
    start: &mut Start<'_>,
    name: &'static str,
    share: Share,
    beside: Beside,
    wakes: Wakes,
    work: Work,
) -> ! {
    for_good(start, |start| {
        let area = start.area();
        let (made, cap, contexts, core, area) = with_area(start, name, area, |p| {
            let (made, cap, contexts, core) = make(p, share, wakes);
            (made, cap, contexts, core, p.rest())
        });
        let given = Given {
            start,
            area,
            name,
            cap,
            contexts,
            share: Share { core, ..share },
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

/// What the root server says to a share of a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// It is given.
    Given,
    /// The core isn't online, or the numbers can't be.
    Invalid,
    /// The process has no such share there, so the core is online.
    TooMuch,
}

/// Which core the manifest's `core` is on this machine: that number modulo
/// the cores online. Nothing tells a process how many there are, but `ask`
/// says [`Said::Invalid`] for a core that isn't. When this is done, `ask`
/// has given the share on the core that it returns. None if it gives none.
pub fn core_of(core: u16, mut ask: impl FnMut(u16) -> Said) -> Option<u16> {
    for last in (0..=core).rev() {
        let said = ask(last);
        if said == Said::Invalid {
            continue;
        }
        let place = core % (last + 1);
        let said = if place == last { said } else { ask(place) };
        return (said == Said::Given).then_some(place);
    }
    None
}

fn share_of(core: u16, b: Budget) -> Configure {
    Configure {
        core,
        budget: b.budget_us,
        period: b.period_us,
        extra_refills: 0,
        badge: 0,
    }
}

/// Has the root server give a context this budget.
fn configure(p: &Process<'_, '_>, core: u16, context: CSlot, b: Budget) {
    if let Err(e) = p.manager().configure(&context, share_of(core, b), limit()) {
        panic!("no share of {b:?}: {e:?}");
    }
}

/// The same for the main thread's context, the first of all. It returns the
/// entry's core ([`core_of`]).
fn configure_first(p: &Process<'_, '_>, core: u16, context: CSlot, b: Budget) -> u16 {
    let ask = |core| match p.manager().configure(&context, share_of(core, b), limit()) {
        Ok(()) => Said::Given,
        Err(e) => match e.app() {
            Some(Error::InvalidArgument(_)) => Said::Invalid,
            Some(Error::OverShare(_)) => Said::TooMuch,
            _ => panic!("no share of {b:?}: {e:?}"),
        },
    };
    match core_of(core, ask) {
        Some(core) => core,
        None => panic!("no share of {b:?} on core {core}"),
    }
}

/// Makes the worker and what wakes it, and shares the budget between the two
/// threads. The last is the entry's core.
// An error is returned by value: there is no allocator to box it in.
#[allow(clippy::result_large_err)]
fn make(p: &mut Process<'_, '_>, share: Share, wakes: Wakes) -> (Made, CSlot, Contexts, u16) {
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
    let in_slot = |p: &Process<'_, '_>, address| match p.start.slot(address) {
        Some(s) => s,
        None => panic!("a thread or a context is in no slot"),
    };
    let cap = match wakes {
        Wakes::Bell => {
            let bell = p.make(Object::Eventcount);
            if let Err(e) = thread::Calls::bind_eventcount(&made.thread, Slot(bell.address)) {
                panic!("a worker takes no eventcount: {e:?}");
            }
            bell
        }
        Wakes::Itself => in_slot(p, made.thread.address()),
    };
    let contexts = Contexts {
        main: in_slot(p, own),
        worker: in_slot(p, made.sc.address()),
    };
    // The main thread gives up first what the worker gets.
    let core = configure_first(p, share.core, contexts.main, share.half());
    configure(p, core, contexts.worker, share.half());
    (made, cap, contexts, core)
}
