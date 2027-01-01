// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The programs' job (ADR 0113, proposed; `aspis_boot::programs`): a job for the
//! programs that an entry starts itself. The process manager gets it.
//!
//! It is in the entry's service job, beside the run's own job, and new in each
//! run. [`start`] makes it with its pages, its piece and its shares, and
//! [`name_all`] hands it over. B keeps the original. [`stop`] stops all programs
//! as soon as the run is over, and [`end`] ends the job, and with it every job
//! that the process made there: nothing of a program is left then, whatever the
//! process did last. That holds too for a start that fails half way.
//!
//! **Nobody lends to it.** It isn't registered with the memory server, and has
//! no memory endpoint, so K hears of it neither.
//!
//! One entry at most has such a job (`aspis_boot::check`, rule 48), so B has one
//! set of slots for it.

use aspis_boot::badge::{Run, Writer};
use aspis_boot::manifest::types::Entry;
use aspis_boot::plan::Outcome;
use aspis_boot::programs::{
    PROGRAMS_IMAGE, PROGRAMS_JOB, PROGRAMS_LIBRARY, PROGRAMS_LOG, PROGRAMS_MEMORY, limit,
    programs_share_on, reserved,
};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::job::v1::{self as job, types::Unit};
use aspis_rt::kernel::Job;
use aspis_rt::slots::CSlot;
use aspis_spawn::JobError;
use idl_rt::kernel::Slot;

use crate::entry::{Given, Starts};
use crate::jobs::{failed, service};
use crate::memory::code;
use crate::slots::{copy, revoke};

/// B's own slots for it, from the entry's first start on.
#[derive(Clone, Copy)]
pub struct Slots {
    /// The entry's place.
    entry: usize,
    /// Untyped memory of the service job, for the piece and for the record of
    /// each run's programs' job (`jobs::make_lasting`).
    pub giver: CSlot,
    pub record: CSlot,
    /// The run's: the job's piece, and the job.
    piece: CSlot,
    job: CSlot,
    /// Whether there is a job now.
    is: bool,
}

/// The slots, for what lasts. None if there are none left.
pub fn slots(on: &Starts<'_>, entry: usize) -> Option<Slots> {
    if on.programs.get().is_none() {
        let slot = || on.slots.own.alloc();
        on.programs.set(Some(Slots {
            entry,
            giver: slot()?,
            record: slot()?,
            piece: slot()?,
            job: slot()?,
            is: false,
        }));
    }
    on.programs.get().filter(|s| s.entry == entry)
}

/// The slots of the entry's programs' job, while there is one.
fn now(on: &Starts<'_>, entry: usize) -> Option<Slots> {
    on.programs.get().filter(|s| s.is && s.entry == entry)
}

/// The programs' job of the entry's run, while there is one.
pub fn of(on: &Starts<'_>, entry: usize) -> Option<Job> {
    now(on, entry).map(|s| Job::from(Slot(s.job.address)))
}

/// Makes the run's programs' job, if the entry has one. When a part fails, the
/// caller's `jobs::undo_start` ends all that there is.
pub fn start(on: &Starts<'_>, e: &Entry<'_>, run: Run) -> Outcome {
    if e.jobs.programs.is_none() {
        return Outcome::Done;
    }
    match make(on, e, run) {
        Ok(()) => Outcome::Done,
        Err((what, n)) => failed(&e.name, what, n),
    }
}

/// The job itself, with its reservation, its piece and its shares. An error
/// says which part, and the kernel's number.
fn make(on: &Starts<'_>, e: &Entry<'_>, run: Run) -> Result<(), (&'static str, u32)> {
    let service = service(&on.slots.rows, run.entry);
    let part = |what| move |e: JobError| (what, code(&e));
    // `jobs::make_lasting` has them.
    let slots = slots(on, run.entry).ok_or(("its programs' job", 0))?;
    let (record, job) = (Slot(slots.record.address), slots.job.address);
    job::Calls::make_child(&service, record, job, limit(e)).map_err(part("its programs' job"))?;
    on.programs.set(Some(Slots { is: true, ..slots }));
    for (here, core) in on.cores.iter() {
        if let Some((budget, period)) = programs_share_on(e, here, on.cores.len()) {
            job::Calls::set_share(&service, Slot(job), core.number, budget, period)
                .map_err(part("its programs' share"))?;
        }
    }
    let carve = |unit, amount, to| job::Calls::carve(&service, Slot(job), unit, amount, to);
    if reserved(e) > 0 {
        carve(Unit::PAGES, reserved(e), 0).map_err(part("its programs' pages"))?;
    }
    let (giver, piece) = (slots.giver.address, slots.piece.address);
    carve(Unit::PIECE, giver, piece)
        .map(drop)
        .map_err(part("its programs' piece"))
}

/// Names what the process gets with the job, all five, or nothing if there is no
/// job.
pub fn name_all(on: &Starts<'_>, run: Run, to: &mut Given) -> Result<(), (&'static str, u32)> {
    let Some(slots) = now(on, run.entry) else {
        return Ok(());
    };
    to.name(PROGRAMS_JOB, slots.job.address)?;
    to.name(PROGRAMS_MEMORY, slots.piece.address)?;
    // To write there, and not to read what others wrote.
    let badge = Writer::Programs(run.run).badge();
    let log = (on.log_ring, Rights::WRITE, badge.ok_or((PROGRAMS_LOG, 0))?);
    let image = (on.object.address(), Rights::READ, 0);
    let library = (on.library.address(), Rights::READ, 0);
    let copies = [
        (PROGRAMS_LOG, log),
        (PROGRAMS_IMAGE, image),
        (PROGRAMS_LIBRARY, library),
    ];
    for ((name, (from, rights, badge)), n) in copies.into_iter().zip(0..) {
        let slot = on.slots.own.alloc().ok_or((name, 0))?;
        // It is noted first, so that it is given back whatever comes.
        match to.of_programs.get_mut(n) {
            Some(place) => *place = Some(slot),
            None => return Err((name, 0)),
        }
        copy(from, &slot, rights, badge).map_err(|error| (name, error))?;
        to.name(name, slot.address)?;
    }
    Ok(())
}

/// Stops all programs of the run, if it has any. Its own threads are stopped
/// already, or not: that is `jobs::stop`'s.
pub fn stop(on: &Starts<'_>, run: Run) -> Outcome {
    match of(on, run.entry).map(|j| job::Calls::stop(&j)) {
        None | Some(Ok(())) => Outcome::Done,
        // The process may have ended the job itself: then nothing runs there.
        Some(Err(e)) if matches!(e.app(), Some(job::errors::Error::JobDying(_))) => Outcome::Done,
        Some(Err(e)) => {
            let name = on.entry(run.entry).name;
            failed(&name, "the stop of its programs", code(&e))
        }
    }
}

/// Ends the run's programs' job, if there is one, with every job in it. Its
/// memory is the service job's again.
pub fn end(on: &Starts<'_>, run: Run) -> Outcome {
    let Some(slots) = now(on, run.entry) else {
        return Outcome::Done;
    };
    let ended = job::Calls::end(&Job::from(Slot(slots.job.address)));
    revoke(&slots.giver);
    revoke(&slots.record);
    on.programs.set(Some(Slots { is: false, ..slots }));
    let name = on.entry(run.entry).name;
    match ended {
        Ok(()) => {
            if cfg!(aspis_test_build) {
                let free = on.slots.own.available();
                log!(
                    INFO,
                    "{}'s programs have ended, and {free} slots are free",
                    &*name
                );
            }
            Outcome::Done
        }
        Err(e) => failed(&name, "the end of its programs' job", code(&e)),
    }
}
