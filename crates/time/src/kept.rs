// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keeper in a thread of its own: what is between it and the main thread
//! of the time service.
//!
//! [`Places`] are two places in memory, one for a [`Job`] and one for a
//! [`Report`]. The main thread has a [`Kept`], and the keeper's thread a
//! [`Keeping`]. Neither ever waits for the other at a place.
//!
//! - **The main thread can't be woken by the keeper.** So [`Kept::turn`] says
//!   that it is due again [`LOOK`] later, for as long as a report is expected.
//! - **The keeper is woken by an eventcount,** which the program advances when
//!   [`Turned::job`] says so. The keeper reads its count before it looks for a
//!   job, so none is missed.
//! - **Only the newest counts.** A report says how things stand, so a newer one
//!   takes the place of one that nobody has read. A job has everything that is
//!   to be written, so the main thread offers the newest alone, once the
//!   keeper has taken the one before.
//!
//! **Before the process is ended** ([`Kept::last`]) the main thread waits for
//! the keeper after all, within a few seconds.

use aspis_interfaces::aspis::time::control::v1::types::StoreState;
use aspis_rt::handoff::Handoff;

use crate::{
    SECOND,
    keeper::{Identity, Job, Keeper, Report, Store, Wait},
    service::{Outside, TimeService},
};

/// How often the main thread looks for a report that it expects.
pub const LOOK: u64 = SECOND;
/// How soon the keeper offers a report again, when the main thread was at the
/// place at the same moment.
pub const AGAIN: u64 = SECOND / 100;
/// How often the main thread looks for the last report before the end.
pub const LAST_LOOK: u64 = SECOND / 20;

/// Why something isn't on the disk at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwritten {
    /// The store refuses, or the node has no identity yet.
    Failing,
    /// The time was over first.
    Late,
}

/// What is between the two threads (module docs).
#[derive(Debug, Default)]
pub struct Places {
    jobs: Handoff<Job>,
    reports: Handoff<Report>,
}

impl Places {
    /// Both are empty.
    pub const fn new() -> Places {
        Places {
            jobs: Handoff::new(),
            reports: Handoff::new(),
        }
    }
}

/// What a turn of the main thread came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turned {
    /// The count at which the next turn is due, if nothing comes before.
    pub due: Option<u64>,
    /// The keeper has a new job, and is to be woken.
    pub job: bool,
}

/// The main thread's side (module docs).
#[derive(Debug)]
pub struct Kept<'p> {
    places: &'p Places,
    /// The newest job, while the place still has the one before.
    job: Option<Job>,
}

impl<'p> Kept<'p> {
    pub fn new(places: &'p Places) -> Kept<'p> {
        Kept { places, job: None }
    }

    /// Does what is due in the service, takes what the keeper has reported,
    /// and hands it what is to be written. It calls nobody, and waits for
    /// nothing.
    pub fn turn<O: Outside>(&mut self, service: &mut TimeService<O>) -> Turned {
        if let Some(report) = self.places.reports.take() {
            service.report(&report);
        }
        service.look();
        let newest = service.job().or(self.job.take());
        let job = match newest.map(|job| self.places.jobs.put(job)) {
            Some(Err(back)) => {
                self.job = Some(back);
                false
            }
            Some(Ok(())) => true,
            None => false,
        };
        let look = service
            .expects()
            .then(|| service.count_of(service.moment().saturating_add(LOOK)));
        Turned {
            due: [service.due(), look].into_iter().flatten().min(),
            job,
        }
    }

    /// Has the record written a last time, and waits for that until the count
    /// `until`. With `wait` the program wakes the keeper if there is a new job,
    /// and sleeps until a count.
    ///
    /// Without a date there is no more to write than what is under way, and
    /// while the record is still being read there is nothing. After a failure
    /// it doesn't wait for the next try, which may be minutes away.
    pub fn last<O: Outside>(
        &mut self,
        service: &mut TimeService<O>,
        until: u64,
        mut wait: impl FnMut(&mut O, bool, u64),
    ) -> Result<(), Unwritten> {
        service.last();
        loop {
            let turned = self.turn(service);
            if !service.unwritten() {
                return Ok(());
            }
            let now = service.out.count();
            let soon = service.count_of(service.moment().saturating_add(LAST_LOOK));
            let refused = matches!(
                service.shown().1.store,
                StoreState::FAILING | StoreState::NO_IDENTITY
            );
            let ends = refused || now >= until;
            let next = if ends { now } else { soon.min(until) };
            wait(&mut service.out, turned.job, next);
            if refused {
                return Err(Unwritten::Failing);
            }
            if ends {
                return Err(Unwritten::Late);
            }
        }
    }
}

/// The keeper's side (module docs).
#[derive(Debug)]
pub struct Keeping<'p> {
    places: &'p Places,
    keeper: Keeper,
    /// What the main thread was told last.
    told: Option<Report>,
}

impl<'p> Keeping<'p> {
    pub fn new(places: &'p Places) -> Keeping<'p> {
        Keeping {
            places,
            keeper: Keeper::new(),
            told: None,
        }
    }

    /// How things stand.
    pub fn report(&self) -> Report {
        self.keeper.report()
    }

    /// Takes a job if there is one and it may, makes at most one call, and
    /// reports what changed. It says when to come back ([`Keeper::step`]).
    pub fn turn(&mut self, now: u64, store: &mut impl Store, identity: &mut impl Identity) -> Wait {
        if self.keeper.idle()
            && let Some(job) = self.places.jobs.take()
        {
            self.keeper.give(job, now);
        }
        let wait = self.keeper.step(now, store, identity);
        let report = self.keeper.report();
        if self.told == Some(report) {
            return wait;
        }
        // One that nobody has read says less than this one.
        let _ = self.places.reports.take();
        if self.places.reports.put(report).is_ok() {
            self.told = Some(report);
            return wait;
        }
        // The main thread is taking the last one just now.
        let again = now.saturating_add(AGAIN);
        match wait {
            Wait::No => Wait::No,
            Wait::For { until, changes } => Wait::For {
                until: Some(until.map_or(again, |at| at.min(again))),
                changes,
            },
        }
    }
}
