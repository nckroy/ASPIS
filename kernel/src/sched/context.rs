// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Scheduling contexts and scheduling control (ADR 0051, rule 1; ADR 0058,
//! rule 8; kernel specification, "Scheduling contexts and budgets", K13,
//! K14 and K15).
//!
//! [`configure`] is seL4's `SchedControl_ConfigureFlags` with no flags,
//! through one core's scheduling-control capability: a budget and a period
//! in microseconds, the number of extra refills, and the badge that timeout
//! and context-withdrawn faults report. It binds the context to that core.
//! It checks, in this order, before it changes anything:
//!
//! 1. the core is online;
//! 2. the platform's shortest budget ≤ budget ≤ period ≤ one hour, the
//!    first compared in counts ([`ksched::time::check_limits`]; K94): the
//!    minimum left for a call plus the time from a dispatch to the trap,
//!    10 µs where they aren't measured ([`super::boot::timing`]);
//! 3. the refills fit the context: two plus the extra, or one for
//!    round-robin, within the capacity its size gives (K15);
//! 4. the share check: the context's job's contexts on that core stay within
//!    the job's share of it (K13).
//!
//! **Shares live in jobs** (C16; `kjob::share`): a context counts against
//! the share of the job its untyped memory belonged to at its retype (K14),
//! the root job for the first thread's, whose share is the whole of each
//! core; a child job's share is carved from its parent's, and counts in
//! its parent's sum as a context does (K13).

use super::Error;
use super::boot::timing;
use super::object::{Sc, capacity, sc_flag};
use super::percore::this_core;
use super::run::{self, Stop};
use crate::cap;
use crate::job::KJobs;
use kcap::SlotRef;
use kcap::cap::Cap;
use kirq::MAX_CORES;
use ksched::refill::{Invalid, MIN_REFILLS};
use ksched::share::{Refused, Share, Used};
use ksched::time;

/// The root job's share of each core: the whole core.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub const ROOT_SHARE: Share = Share::WHOLE;

/// The root job's bandwidth on `core`, for the tests.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn used(core: usize) -> Used {
    match kjob::share::used(&KJobs, crate::job::root(), core) {
        Ok(u) => u,
        Err(e) => panic!("the root job's use of core {core} is corrupt: {e:?}"),
    }
}

/// A share refusal of `kjob`'s, as the scheduler's.
fn refused(e: kjob::Error) -> Error {
    match e {
        kjob::Error::AtLimit => Error::Share(Refused::PastShare),
        kjob::Error::Invalid => Error::Share(Refused::TooFine),
        e => panic!("a share check failed: {e:?}"),
    }
}

/// Whether core `core` is online: the boot core, and each core PSCI
/// brought up.
pub fn is_online(core: usize) -> bool {
    crate::smp::is_online(core)
}

/// Configures the scheduling context in `sc` through the scheduling-control
/// capability in `control` (module docs).
pub fn configure(
    control: SlotRef,
    sc: SlotRef,
    budget_us: u64,
    period_us: u64,
    extra_refills: u32,
    badge: u64,
) -> Result<(), Error> {
    let core = match cap::cap(control) {
        Cap::SchedControl { core } => core as usize,
        Cap::Null => return Err(Error::Cap(kcap::ops::Error::Empty)),
        _ => return Err(Error::WrongKind),
    };
    let (c, bits) = match cap::cap(sc) {
        Cap::SchedContext { ptr, bits, .. } => (Sc(ptr), bits),
        Cap::Null => return Err(Error::Cap(kcap::ops::Error::Empty)),
        _ => return Err(Error::WrongKind),
    };
    if core >= MAX_CORES || !is_online(core) {
        return Err(Error::CoreOffline);
    }
    let (timing, clock) = (timing(), run::clock());
    time::check_limits(timing, clock, budget_us, period_us).map_err(Error::Limits)?;
    let round_robin = budget_us == period_us;
    let max = if round_robin {
        1
    } else {
        MIN_REFILLS
            .checked_add(extra_refills)
            .ok_or(Error::TooManyRefills)?
    };
    if max > capacity(bits) {
        return Err(Error::TooManyRefills);
    }
    // The share check, before anything changes (ADR 0058, rule 8), against
    // the share of the context's job (C16; K14).
    let (old, job) = c.with(|h| {
        (
            (h.flags & sc_flag::CONFIGURED != 0).then_some((
                h.core as usize,
                h.budget_us,
                h.period_us,
            )),
            crate::job::of_context(h.job),
        )
    });
    let m = &mut KJobs;
    match old {
        Some((oc, ob, op)) if oc == core => {
            kjob::share::reconfigure(m, job, core, (ob, op), (budget_us, period_us))
                .map_err(refused)?;
        }
        Some((oc, ob, op)) => {
            kjob::share::admit(m, job, core, budget_us, period_us).map_err(refused)?;
            kjob::share::release(m, job, oc, ob, op).map_err(refused)?;
        }
        None => {
            kjob::share::admit(m, job, core, budget_us, period_us).map_err(refused)?;
        }
    }
    // The thread on the context stops, with its time charged, and is put
    // back where it belongs afterwards.
    let holder = c.with(|h| h.holder);
    let t = super::object::Tcb(holder);
    if holder != 0 {
        // On another core it is stalled there first, with its time charged
        // (kernel specification, "Cross-core signals and TLB maintenance").
        crate::smp::remote::stall(t);
        if this_core().current == holder {
            run::stop_current(Stop::Preempted);
        }
        run::dequeue(t);
    }
    run::release_remove(c);
    let budget = clock.budget(budget_us);
    let period = if round_robin {
        budget
    } else {
        clock.period(period_us, budget)
    };
    // Both the least left at a call's trap (`run::budget_holds`) and the
    // smallest head a thread is dispatched on.
    let min = timing.left(clock);
    let now = crate::timer::now();
    // As seL4 17.0.0's `invokeSchedControl_ConfigureFlags`: a context in
    // use, on the same core with a runnable thread on it, keeps its head
    // refill (`refill_update`); any other gets its whole new budget from
    // now (`refill_new`), as an exhausted thread blocked in its timeout
    // fault does when its handler lends it budget (ADR 0051, rule 3).
    let in_use = holder != 0 && old.is_some_and(|(oc, _, _)| oc == core) && run::eligible(t);
    let r = c.with_refills(bits, |r| {
        if in_use {
            r.reconfigure(budget, period, max, min, now)
        } else {
            r.configure(budget, period, max, min, now)
        }
    });
    match r {
        Ok(()) => {}
        // Checked above: the budget is at least one count and at most the
        // period, and the refills fit.
        Err(Invalid::TooManyRefills) | Err(Invalid::Budget) => {
            panic!("configure's checks passed, but the refills refused {r:?}")
        }
    }
    c.with(|h| {
        h.budget_us = budget_us;
        h.period_us = period_us;
        h.badge = badge;
        h.core = core as u8;
        h.bits = bits;
        h.flags |= sc_flag::CONFIGURED;
    });
    if holder != 0 {
        run::place(t);
    }
    Ok(())
}

/// The context's last capability is gone (`kcap`'s finish hook): it leaves
/// its release tree and its bandwidth is released (K13). No thread holds
/// it: a thread's binding is itself a capability to it, deleted first, and
/// its unbind took a donated context back. Walks of its take-backs that are
/// still pending go on without it (`super::donation`).
pub fn finish(ptr: u64) -> u32 {
    let c = Sc(ptr);
    let units = super::donation::destroy_sc(c);
    run::release_remove(c);
    let h = c.header();
    assert!(
        h.home == 0,
        "a scheduling context was destroyed while bound to {:#x}",
        h.home
    );
    if h.flags & sc_flag::CONFIGURED != 0 {
        let job = crate::job::of_context(h.job);
        if let Err(e) =
            kjob::share::release(&mut KJobs, job, h.core as usize, h.budget_us, h.period_us)
        {
            panic!("can't release a context's share: {e:?}");
        }
    }
    c.with(|h| h.flags = 0);
    units
}
