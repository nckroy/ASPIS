// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread: it makes everything, and is then the worker's guardian
//! (`aspis_session::guardian`), at the process's highest priority.
//!
//! A process may not change its main thread, so that one can't be the
//! passive one: it has no right to give itself a timeout endpoint.
//!
//! **All of the process's memory is there before the service is ready.** It
//! has no memory endpoint, and its reservation is all that it may have. So
//! the two other threads' stacks are touched when they are made. The main
//! thread's own goes deepest here, and the guardian's loop needs less.

use core::sync::atomic::AtomicU64;

use aspis_boot::check::LIFECYCLE_OFFER;
use aspis_driver::server::LIFECYCLE;
use aspis_driver::{Process, now_ms, say, with};
use aspis_rt::exit::exit;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::Untyped;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::thread::{Builder, Made, Tls};
use aspis_rt::time;
use aspis_rt::untyped::Object;
use aspis_session::guardian::{Charge, FAULTS, Guards, STARTED};
use aspis_session::manager::Configure;
use aspis_session::{Guardian, Kernel, Rt, Until};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::kernel::Slot;

use crate::outside::Points;
use crate::sampler::{self, GIVEN, Given, sampler};
use crate::worker::{self, WORK, Work, worker};
use crate::{code, seed};

/// What its lines of the log begin with.
const NAME: &str = "entropy";

/// The other threads' priorities. The entry's row has the main thread's,
/// which is above them, and the worker's as the endpoint's `serves_at`:
/// `tools/boot-manifest/src/entries/entropy.rs`. Every client is at or below
/// [`WORKER_AT`].
pub const WORKER_AT: u8 = 151;
pub const SAMPLER_AT: u8 = 100;

/// The core that the entry's share is of.
const CORE: u16 = 0;

/// The guardian's, the spare's and the sampler's shares: the three are the
/// entry's 4%. Until the other two have theirs, the main thread has 3% from
/// the entry's row: it needs some 30 ms to set up, which would be 3 s of every
/// boot with the guardian's own share.
///
/// The sampler's budget is long, and its period too: a budget that ends in
/// the middle of a request costs the guardian a rescue.
const GUARDIAN: Share = Share {
    budget_us: 1_000,
    period_us: 100_000,
};
const SPARE: Share = Share {
    budget_us: 1_000,
    period_us: 50_000,
};
const SAMPLER: Share = Share {
    budget_us: 5_000,
    period_us: 500_000,
};

#[derive(Clone, Copy)]
struct Share {
    budget_us: u64,
    period_us: u64,
}

/// The worker's stack: the server's tables, of some 65 KB, are on it, and
/// while the server starts there are six copies of them for a moment: 256 KiB
/// in [`worker`]'s frame and 128 KiB in that of the core's start. The rest is
/// to spare, since a new compiler may move that.
const WORKER_STACK: u64 = 512 << 10;
const SAMPLER_STACK: u64 = 32 << 10;

/// How long the worker may take to start, and the root server for each
/// answer.
const START_MS: u64 = 10_000;
const ANSWER_MS: u64 = 5_000;

const PAGE: u64 = 4096;

/// The worker's rescues in this boot.
static RESCUES: AtomicU64 = AtomicU64::new(0);

#[cfg(aspis_test_build)]
pub fn rescues() -> u64 {
    RESCUES.load(core::sync::atomic::Ordering::Relaxed)
}

fn until(ms: u64) -> Until {
    Until::At(by(ms))
}

fn by(ms: u64) -> u64 {
    match time::Deadline::after(ms * 1_000_000) {
        Ok(d) => d.counts(),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Starts the service, and guards it for good.
pub fn run(start: &'static mut Start<'static>) -> ! {
    let mut ready = None;
    with(start, NAME, |p| ready = Some(set_up(p)));
    let Some(Ready {
        mut guardian,
        sampler,
        slots,
        rest,
    }) = ready
    else {
        panic!("nothing was set up");
    };
    let log = rest.log;
    let given = Given {
        start,
        slots,
        timing: rest.timing,
        log,
        points: rest.points,
        sessions: rest.sessions,
    };
    assert!(GIVEN.put(given).is_ok(), "a second sampler");
    if let Err(e) = sampler.bind_and_resume() {
        panic!("can't start the sampler: {e:?}");
    }
    let why = guardian.run();
    say!(log, "the guardian stopped: {why:?}");
    exit(code::UNGUARDED)
}

/// What is left to do once the service serves.
struct Ready {
    guardian: Guardian<'static, Rt>,
    /// The sampler's thread, and its slots.
    sampler: Made,
    slots: Slots,
    rest: Rest,
}

struct Rest {
    log: aspis_driver::Log,
    timing: aspis_call::limits::Timing,
    points: Points,
    sessions: worker::Made,
}

fn set_up(p: &mut Process<'_, '_>) -> Ready {
    let from = now_ms();
    let seed = seed::take(p);
    let seeded = seed.is_some();
    let points = Points::make(p);
    let to_read = points.read_only(p);
    let page = points.page(p);
    let made = worker::Made {
        minter: p.slot(),
        rndrrs: p.slot(),
        jitter: p.slot(),
        lifecycle: p.slot(),
    };

    // The timeout endpoint's two copies can send, and take no capability.
    let kernel = p.caller.kernel;
    let timeouts = p.make(Object::Endpoint);
    let sends = p.slot();
    if let Err(e) = kernel.copy(timeouts, sends, Rights::WRITE.union(Rights::GRANT_REPLY)) {
        panic!("can't copy the timeout endpoint: {e:?}");
    }
    let [faults, started] = [FAULTS, STARTED].map(|badge| {
        let to = p.slot();
        if let Err(e) = kernel.mint(sends, to, badge) {
            panic!("no badge {badge} on the timeout endpoint: {e:?}");
        }
        to
    });

    // The worker's reply object has a piece of its own, the smallest.
    let (piece, reply) = (p.slot(), p.slot());
    if let Err(e) = p.start.untyped.carve(12, &piece) {
        panic!("no piece for the reply object: {e:?}");
    }
    let piece = Untyped::from(Slot(piece.address));
    assert!(kernel.make_reply(piece, reply), "no reply object");

    let server = thread(p, WORKER_AT, WORKER_STACK, worker);
    let role = thread::types::EndpointRole::TIMEOUT;
    let faults = Some(Slot(faults.address));
    if let Err(e) = thread::Calls::set_endpoint(&server.thread, role, faults) {
        panic!("can't set the worker's timeout endpoint: {e:?}");
    }
    let sampler = thread(p, SAMPLER_AT, SAMPLER_STACK, sampler);
    let work = Work {
        endpoint: p.named("main"),
        reply,
        started,
        slots: slots(p, worker::SLOTS),
        timing: p.caller.timing,
        log: p.log(),
        run: p.run,
        points,
        to_read,
        page,
        seed,
        #[cfg(feature = "hook")]
        hook: hook(p),
        made,
    };
    // The guardian's comes first, which frees the others'.
    let own = p.start.block.self_.main_sc;
    configure(p, own, GUARDIAN);
    configure(p, server.sc.address(), SPARE);
    configure(p, sampler.sc.address(), SAMPLER);
    assert!(WORK.put(work).is_ok(), "a second worker");
    let mut guardian = Guardian::new(
        kernel,
        Charge {
            endpoint: timeouts,
            reply: p.make(Object::Reply),
            worker: server.thread,
            spare: server.sc,
            worker_reply: reply,
            piece,
            rescues: &RESCUES,
        },
    );
    let deadline = by(START_MS);
    if let Err(e) = server.bind_and_resume() {
        panic!("can't start the worker: {e:?}");
    }
    if let Err(e) = guardian.run_until_started(deadline) {
        say!(p, "the server didn't start: {e:?}");
        exit(code::NOT_STARTED);
    }

    // No request comes before this. A fault that does come before the
    // guardian goes on waits for it.
    let mut manager = p.manager();
    if let Err(e) = manager.announce(CapArg::Move(made.minter), until(ANSWER_MS)) {
        panic!("announce: {e:?}");
    }
    let (number, session) = (LIFECYCLE_OFFER.0, CapArg::Move(made.lifecycle));
    if let Err(e) = manager.offer(number, LIFECYCLE.meta, session, until(ANSWER_MS)) {
        panic!("offer {number}: {e:?}");
    }
    if let Err(e) = manager.ready(until(ANSWER_MS)) {
        panic!("ready: {e:?}");
    }
    say!(
        p,
        "ready in {} ms, with {} seed from the firmware",
        now_ms() - from,
        if seeded { "a" } else { "no" }
    );
    Ready {
        guardian,
        sampler,
        slots: slots(p, sampler::SLOTS),
        rest: Rest {
            log: p.log(),
            timing: p.caller.timing,
            points,
            sessions: made,
        },
    }
}

/// The seed hook's seed, and a line that says that there is one.
#[cfg(feature = "hook")]
fn hook(p: &Process<'_, '_>) -> Option<seed::Hook> {
    let hook = seed::hook(p);
    if hook.is_some() {
        say!(p, "all output comes from the seed on the command line");
    }
    hook
}

/// Slots of the process's, for a thread of its own.
fn slots(p: &Process<'_, '_>, n: u64) -> Slots {
    match p.caller.space.with(|s| s.split_off(n)) {
        Some(s) => s,
        None => panic!("no {n} slots, of {}", p.caller.space.available()),
    }
}

/// Makes a thread, whose stack is all there.
fn thread(p: &mut Process<'_, '_>, at: u8, stack: u64, entry: extern "C" fn(u64) -> !) -> Made {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(stack)
        .resident()
        .priority(at, at)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    match space.with(|slots| builder.make_in(area, pool, slots, entry, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    }
}

/// Has the root server give a thread's context its share. `context` is its
/// slot.
fn configure(p: &Process<'_, '_>, context: u64, share: Share) {
    let Some(context): Option<CSlot> = p.start.slot(context) else {
        panic!("a context is in no slot");
    };
    let c = Configure {
        core: CORE,
        budget: share.budget_us,
        period: share.period_us,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = p.manager().configure(&context, c, until(ANSWER_MS)) {
        panic!("no share: {e:?}");
    }
}
