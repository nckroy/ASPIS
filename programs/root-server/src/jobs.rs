// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The jobs of an entry (ADR 0082, rule 3; ADR 0073, rule 2): a **service
//! job**, a child of the root job, that lasts; and in it an **instance job**
//! for each run.
//!
//! B makes every service job before the first entry starts, those of the
//! entries that start on request too. So what an entry was promised is out
//! of the pool, and no early entry can borrow it.
//!
//! **Where a service job's memory comes from.** Its record is made from the
//! entries' half of the bank, since a job's record is its parent's. Its
//! piece is one of that half's too, and holds everything else that lasts.
//!
//! **A third job, for a storage server's cache** (C22; ADR 0077, rule 7):
//! [`cache_start`] and [`cache_end`] are its place. Its slots are B's own
//! ([`crate::slots::Slots::own`]), since a row has none left.

use core::cell::Cell;

use aspis_boot::badge::{Message, Run};
#[cfg(aspis_test_build)]
use aspis_boot::check::{KEEP_ORIGINAL, POOL_ORIGINALS, SERVICE_LIMIT};
use aspis_boot::check::{gets_pool, instance_limit, reserved_pages, service_limit, share_on};
#[cfg(aspis_test_build)]
use aspis_boot::env;
use aspis_boot::manifest::consts::MAX_SERVES;
use aspis_boot::manifest::types::{Entry, Manifest};
use aspis_boot::plan::Outcome;
use aspis_boot::{ENTRIES, originals};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::endpoint::v1 as endpoint;
use aspis_rt::interfaces::job::v1::{self as job, types::Unit};
use aspis_rt::kernel::{Endpoint, Job};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{AllocError, Object, Pool, size};
use aspis_spawn::JobError;
use idl_rt::kernel::Slot;

use crate::cores::Cores;
use crate::entry::Starts;
use crate::lending;
use crate::memory::{
    self, Memory, NotLent, code, free_pages, held_below, root_and_lent, set_job_endpoint,
};
#[cfg(aspis_test_build)]
use crate::slots::move_into;
use crate::slots::{Place, Rows, copy, delete, revoke};

/// Makes the service job of every entry of `m`, with its reservation, its
/// piece, its shares and its limit. A failure stops the boot: the checks
/// have found that all of it fits.
pub fn make_service_jobs(
    m: &Manifest<'_>,
    root: &Job,
    memory: &mut Memory<'_>,
    rows: &Rows,
    cores: &Cores,
) {
    // The pieces first, the largest first, so that none is padded.
    let mut half = Pool::<1>::new();
    half.add(memory.entries.slot, memory.entries.bits, false);
    let mut order: [Option<(u8, usize)>; ENTRIES] = [None; ENTRIES];
    for (to, (place, e)) in order.iter_mut().zip(m.entries.iter().enumerate()) {
        *to = Some((e.jobs.service_piece_bits, place));
    }
    order.sort_unstable_by_key(|o| core::cmp::Reverse(o.map_or(0, |(bits, _)| bits)));
    for (bits, place) in order.into_iter().flatten() {
        let to = rows.slot(place, Place::ServiceGiver);
        if let Err(e) = half.carve(bits, &to) {
            panic!("no memory for the entry {place}'s jobs: {e:?}");
        }
    }
    // Then the records, from what is left of the same half. The kernel
    // knows where that starts; `half` isn't used any more.
    for (place, e) in m.entries.iter().enumerate() {
        make(&e, place, root, memory.entries.slot, rows, cores);
    }
}

/// Makes one service job.
fn make(e: &Entry<'_>, place: usize, root: &Job, records: u64, rows: &Rows, cores: &Cores) {
    let name = &*e.name;
    let at = |p| rows.slot(place, p).address;
    let reserved = reserved_pages(e);
    let service = at(Place::ServiceJob);
    let limit = service_limit(e);
    #[cfg(aspis_test_build)]
    let limit = test_number(e, SERVICE_LIMIT).unwrap_or(limit);
    let made = job::Calls::make_child(root, Slot(records), service, limit);
    if let Err(e) = made {
        panic!("can't make the job of {name}: {e:?}");
    }
    for (here, core) in cores.iter() {
        if let Some((budget, period)) = share_on(&e.jobs.shares, here, cores.len()) {
            let r = job::Calls::set_share(root, Slot(service), core.number, budget, period);
            if let Err(e) = r {
                panic!("can't give {name} its share of core {}: {e:?}", core.number);
            }
        }
    }
    let carve = |unit, amount, to| job::Calls::carve(root, Slot(service), unit, amount, to);
    if reserved > 0
        && let Err(e) = carve(Unit::PAGES, reserved, 0)
    {
        panic!("can't reserve {reserved} pages for {name}: {e:?}");
    }
    let (giver, piece) = (at(Place::ServiceGiver), at(Place::ServicePiece));
    if let Err(e) = carve(Unit::PIECE, giver, piece) {
        panic!("can't give {name} its piece: {e:?}");
    }
}

/// The octets of the entries' half of the bank, for the log.
pub fn half_of(memory: &Memory<'_>) -> u64 {
    originals::pages(memory.entries.bits) << 12
}

/// What the boot monitor shows of the jobs of the entry at `place`, or of
/// the root job for any place past the entries.
#[cfg(aspis_test_build)]
pub fn accounts(rows: &Rows, root: &Job, place: usize) -> aspis_boot::cells::Jobs {
    let pages = |of: Job| {
        let d = job::Calls::info(&of).ok()?.details;
        Some(aspis_boot::cells::Pages {
            free: d.free,
            reserved: d.reserved,
            borrowed: d.borrowed,
            limit: d.limit,
        })
    };
    if place >= ENTRIES {
        return [pages(Job::from(root.slot())), None];
    }
    [pages(service(rows, place)), pages(instance(rows, place))]
}

/// The untyped memory for the record of an instance job: the least there is,
/// which holds one.
const RECORD_BITS: u8 = 12;

/// What is made from a service job's piece, once.
#[derive(Clone, Copy)]
enum Part {
    /// Untyped memory for the piece of each run.
    Giver,
    /// The same, for the record of each run's job.
    Record,
    KeepNode,
    KeepObject,
    /// The endpoint of this place in the manifest's list.
    Endpoint(usize),
}

/// Logs why a part of `name`'s jobs isn't there. The plan logs the number
/// too, with the step that failed.
fn failed(name: &str, what: &str, error: u32) -> Outcome {
    log!(ERROR, "{name}: {what}: error {error}");
    Outcome::Failed(error)
}

/// Marks an endpoint calls-only, for a passive server.
fn mark(endpoint: &CSlot) -> Result<(), u32> {
    let endpoint = Endpoint::from(Slot(endpoint.address));
    endpoint::Calls::set_calls_only(&endpoint).map_err(|e| e.app().map_or(0, |a| a.code().into()))
}

/// Makes what lasts for all the runs of the entry at `place` from its
/// service job's piece: the memory of the runs' jobs, the endpoints it
/// serves on, and the keep node and the keep memory. The largest is made
/// first, so none is padded.
///
/// **A passive endpoint is marked calls-only as soon as it is made** (ADR
/// 0051, rule 3): the kernel marks one only while it has no other capability
/// and nobody waits at it. Without the mark its server doesn't start, so a
/// failure is the entry's.
fn make_lasting(e: &Entry<'_>, place: usize, rows: &Rows) -> Result<(), u32> {
    let j = &e.jobs;
    let mut parts = [None; 4 + MAX_SERVES as usize];
    let keep_node = (j.keep_slots_bits > 0).then_some(Part::KeepNode);
    let keep_object = (j.keep_pages > 0).then_some(Part::KeepObject);
    let endpoints = (0..e.serves.len()).map(Part::Endpoint);
    let all = [
        Some(Part::Giver),
        Some(Part::Record),
        keep_node,
        keep_object,
    ];
    let bits = |p| match p {
        Part::Giver => j.instance_piece_bits,
        Part::Record => RECORD_BITS,
        Part::KeepNode => Object::CNode(j.keep_slots_bits).bits(),
        Part::KeepObject => size::MEMORY_OBJECT,
        Part::Endpoint(_) => Object::Endpoint.bits(),
    };
    for (to, p) in parts
        .iter_mut()
        .zip(all.into_iter().flatten().chain(endpoints))
    {
        *to = Some(p);
    }
    parts.sort_unstable_by_key(|p| core::cmp::Reverse(p.map_or(0, bits)));

    let passive = |n| e.serves.iter().nth(n).is_some_and(|s| s.passive);
    let mut from = Pool::<1>::new();
    from.add(
        rows.slot(place, Place::ServicePiece).address,
        j.service_piece_bits,
        false,
    );
    for p in parts.into_iter().flatten() {
        let made = match p {
            Part::Giver => from.retype(
                Object::Untyped(bits(p)),
                1,
                &rows.slot(place, Place::InstanceGiver),
            ),
            Part::Record => from.retype(
                Object::Untyped(bits(p)),
                1,
                &rows.slot(place, Place::InstanceRecord),
            ),
            Part::KeepNode => {
                let what = Object::CNode(j.keep_slots_bits);
                from.retype(what, 1, &rows.slot(place, Place::KeepNode))
            }
            Part::KeepObject => {
                from.make_memory(j.keep_pages.into(), &rows.slot(place, Place::KeepObject))
            }
            Part::Endpoint(n) => from.retype(Object::Endpoint, 1, &rows.endpoint(place, n)),
        };
        let made = made.map_err(|e| match e {
            AllocError::NoMemory => 0,
            AllocError::Retype(e) => e.app().map_or(0, |a| a.code().into()),
        });
        let marked = made.and_then(|_| match p {
            Part::Endpoint(n) if passive(n) => mark(&rows.endpoint(place, n)),
            _ => Ok(()),
        });
        if let Err(e) = marked {
            revoke(&rows.slot(place, Place::ServicePiece));
            return Err(e);
        }
    }
    Ok(())
}

/// Makes the instance job of a run, with its reservation, its piece, its
/// shares, its limit and its memory endpoint; and on the first one what
/// lasts ([`make_lasting`]). When a part fails, nothing of it is left.
pub fn start(on: &Starts<'_>, e: &Entry<'_>, run: Run, first: bool) -> Outcome {
    let name = &*e.name;
    let rows = &on.slots.rows;
    if first && let Err(n) = make_lasting(e, run.entry, rows) {
        return failed(name, "its lasting memory", n);
    }
    #[cfg(aspis_test_build)]
    if first && let Err(n) = keep_original(on, e, run.entry) {
        revoke(&rows.slot(run.entry, Place::ServicePiece));
        return failed(name, "the original for its keep node", n);
    }
    if gets_pool(e) {
        // Of class `Reboot`, so it has one run.
        if let Err(why) = memory::hand_over(on, e, run.entry) {
            log!(ERROR, "{name} can't have the pool: {why}");
            return Outcome::Failed(0);
        }
        on.lender.starts(run);
    }
    if let Some(kept) = on.kept.get(run.entry).filter(|_| first) {
        kept.set(Some(free_pages(&service(rows, run.entry))));
    }
    let made = make_instance(on, e, run);
    if let Err((what, n)) = made {
        clear(rows, run.entry);
        if first {
            revoke(&rows.slot(run.entry, Place::ServicePiece));
        }
        return failed(name, what, n);
    }
    Outcome::Done
}

/// Undoes a [`start`] whose next part failed: the instance job, and on the
/// first run what lasts, so that the next start is a first one again.
pub fn undo_start(on: &Starts<'_>, run: Run, first: bool) {
    // Its trouble comes second to that of the part that failed.
    let _ = end(on, run);
    if first {
        revoke(&on.slots.rows.slot(run.entry, Place::ServicePiece));
    }
}

/// The number that a variable of the boot test's has in an entry's
/// environment.
#[cfg(aspis_test_build)]
fn test_number(e: &Entry<'_>, name: &str) -> Option<u64> {
    let n = env::get(&e.environment, name)?;
    core::str::from_utf8(n).ok()?.parse().ok()
}

/// How many originals the pool may have, if an entry of `m` says so
/// ([`POOL_ORIGINALS`]).
#[cfg(aspis_test_build)]
pub fn pool_originals(m: &Manifest<'_>) -> Option<usize> {
    let mut all = m.entries.iter();
    all.find_map(|e| test_number(&e, POOL_ORIGINALS))
        .and_then(|n| n.try_into().ok())
}

/// An original of the pool's, if an entry of `m` gets one in its keep node
/// ([`keep_original`]). Else the pool stays whole.
#[cfg(aspis_test_build)]
pub fn take_original(m: &Manifest<'_>, memory: &mut Memory<'_>) -> Option<u64> {
    let mut all = m.entries.iter();
    let wants = |e: Entry<'_>| env::get(&e.environment, KEEP_ORIGINAL).is_some();
    all.any(wants).then(|| memory.take_one()).flatten()
}

/// Moves an original of the pool's into the keep node of an entry whose
/// environment has [`KEEP_ORIGINAL`], at the slot that it says, as
/// [`memory::hand_over`] does with all of them for the memory server. The
/// boot test looks whether it outlives a run.
#[cfg(aspis_test_build)]
fn keep_original(on: &Starts<'_>, e: &Entry<'_>, place: usize) -> Result<(), u32> {
    let Some(slot) = env::get(&e.environment, KEEP_ORIGINAL) else {
        return Ok(());
    };
    let slot = core::str::from_utf8(slot).ok();
    let slot = slot.and_then(|s| s.parse().ok()).ok_or(0u32)?;
    let original = on.original.take().ok_or(0u32)?;
    let node = on.slots.rows.slot(place, Place::KeepNode);
    move_into(original, &node, slot, e.jobs.keep_slots_bits)
}

/// The job itself. An error says which part, and the kernel's number.
fn make_instance(on: &Starts<'_>, e: &Entry<'_>, run: Run) -> Result<(), (&'static str, u32)> {
    let at = |p| on.slots.rows.slot(run.entry, p).address;
    let service = service(&on.slots.rows, run.entry);
    let instance = at(Place::InstanceJob);
    let part = |what| move |e: JobError| (what, code(&e));
    let record = Slot(at(Place::InstanceRecord));
    job::Calls::make_child(&service, record, instance, instance_limit(e))
        .map_err(part("its job"))?;
    for (here, core) in on.cores.iter() {
        if let Some((budget, period)) = share_on(&e.jobs.shares, here, on.cores.len()) {
            job::Calls::set_share(&service, Slot(instance), core.number, budget, period)
                .map_err(part("its job's share"))?;
        }
    }
    let carve = |unit, amount, to| job::Calls::carve(&service, Slot(instance), unit, amount, to);
    if e.jobs.pages > 0 {
        carve(Unit::PAGES, e.jobs.pages.into(), 0).map_err(part("its job's pages"))?;
    }
    let (giver, piece) = (at(Place::InstanceGiver), at(Place::InstancePiece));
    carve(Unit::PIECE, giver, piece).map_err(part("its job's piece"))?;

    // The job keeps a copy of its own, so this one goes again.
    let what = "its job's memory endpoint";
    let badge = Message::Memory(run).badge().ok_or((what, 0))?;
    let endpoint = on.slots.own.alloc().ok_or((what, 0))?;
    let set = copy(on.kernel, &endpoint, Rights::WRITE, badge)
        .and_then(|()| set_job_endpoint(&Job::from(Slot(instance)), endpoint.address));
    delete(&endpoint);
    on.slots.own.free(endpoint);
    set.map_err(|n| (what, n))
}

/// Takes back the memory of a run's job, once the job has ended or was
/// never made: it and its piece go with what was made from their untyped
/// memory, which the next run uses again.
fn clear(rows: &Rows, entry: usize) {
    revoke(&rows.slot(entry, Place::InstanceGiver));
    revoke(&rows.slot(entry, Place::InstanceRecord));
}

/// The entry's service job.
fn service(rows: &Rows, entry: usize) -> Job {
    Job::from(Slot(rows.slot(entry, Place::ServiceJob).address))
}

/// The instance job of the entry's run.
pub fn instance(rows: &Rows, entry: usize) -> Job {
    Job::from(Slot(rows.slot(entry, Place::InstanceJob).address))
}

/// Lends the instance job what its spawn is short of. An error of this call
/// fails the start. Without it the spawn itself would fault, in B.
pub fn lend(on: &Starts<'_>, e: &Entry<'_>, run: Run, needed: u64) -> Outcome {
    let to = instance(&on.slots.rows, run.entry);
    let Some(short) = needed.checked_sub(free_pages(&to)).filter(|&n| n > 0) else {
        return Outcome::Done;
    };
    match memory::lend(&on.root, to.address(), short, memory::floor_of_new(short)) {
        Ok(_) => Outcome::Done,
        Err(why) => {
            let error = match why {
                NotLent::Short | NotLent::AtLimit => 0,
                NotLent::Refused(n) => n,
            };
            log!(
                ERROR,
                "{}: its spawn needs {needed} pages, and {short} are missing: {why:?}",
                &*e.name
            );
            Outcome::Failed(error)
        }
    }
}

/// Stops the instance job's threads.
pub fn stop(on: &Starts<'_>, run: Run) -> Outcome {
    match job::Calls::stop(&instance(&on.slots.rows, run.entry)) {
        Ok(()) => Outcome::Done,
        Err(e) => Outcome::Failed(code(&e)),
    }
}

/// Ends the instance job. Only [`crate::watch::end_job`] calls it, which
/// knows that the process is gone.
pub fn end(on: &Starts<'_>, run: Run) -> Outcome {
    let ended = job::Calls::end(&instance(&on.slots.rows, run.entry));
    #[cfg(aspis_test_build)]
    let still = borrows(on, run.entry);
    lending::unregister(on, run.entry);
    clear(&on.slots.rows, run.entry);
    if ended.is_ok() {
        came_back(on, run);
        #[cfg(aspis_test_build)]
        log_borrowed(on, run, still);
    }
    match ended {
        Ok(()) => Outcome::Done,
        Err(e) => Outcome::Failed(code(&e)),
    }
}

/// Logs a page that an ended run didn't give back: one of its reservation,
/// which is its service job's again, or one that it borrowed.
fn came_back(on: &Starts<'_>, run: Run) {
    let e = on.entry(run.entry);
    let name = &*e.name;
    let now = free_pages(&service(&on.slots.rows, run.entry));
    let kept = on.kept.get(run.entry).and_then(Cell::get);
    // A run may have been the first to touch a page of the keep memory.
    if let Some(kept) = kept
        && e.jobs.keep_pages == 0
        && now != kept
    {
        log!(ERROR, "{name}'s end gave back {now} pages of {kept}");
    }
    // The kernel's own checkers cover it in more ways, so only a test build
    // takes the time.
    if cfg!(aspis_test_build) {
        // Nothing else has a job below the entry's own.
        match held_below(&service(&on.slots.rows, run.entry)) {
            Some(0) => {}
            n => log!(ERROR, "after {name}'s end a job still has {n:?} pages"),
        }
        let all = match root_and_lent(&on.root, |n| instance(&on.slots.rows, n)) {
            Ok(n) => n,
            Err((sum, all)) => {
                log!(
                    ERROR,
                    "after {name}'s end {sum} pages are to lend, of {all}: some job has the others"
                );
                return;
            }
        };
        let before = on.pool.unwrap_or(0);
        // The memory server gives the store whole originals, and nothing
        // ever takes one back.
        let grown = all.checked_sub(before);
        if !grown.is_some_and(|n| n == 0 || on.lender.may_have_given(on, n)) {
            log!(
                ERROR,
                "after {name}'s end {all} pages are to lend, of {before}"
            );
        }
        // It never borrows, so its reservation must be enough.
        if let Some(left) = on.lender.pages_left(on).filter(|&n| n < SPARE_PAGES) {
            log!(ERROR, "the memory server has only {left} pages left");
        }
    }
}

/// What an ended job, whose record is still there, holds as borrowed: in all,
/// and of that in pieces. Its end must have given both back.
#[cfg(aspis_test_build)]
fn borrows(on: &Starts<'_>, entry: usize) -> Option<(u64, u64)> {
    let is = job::Calls::info(&instance(&on.slots.rows, entry)).ok()?;
    Some((is.borrowed, is.details.piece_borrowed))
}

/// Logs that, and how much the store has grown since the start. The memory
/// server lends meanwhile, and gives the store originals. `came_back` has
/// said what is wrong with the second number.
#[cfg(aspis_test_build)]
fn log_borrowed(on: &Starts<'_>, run: Run, still: Option<(u64, u64)>) {
    let name = on.entry(run.entry).name;
    let Some((0, 0)) = still else {
        log!(ERROR, "{}'s ended job still borrows {still:?}", &*name);
        return;
    };
    let all = root_and_lent(&on.root, |n| instance(&on.slots.rows, n));
    let grown = all.ok().and_then(|n| n.checked_sub(on.pool?));
    if let Some(grown) = grown {
        log!(
            INFO,
            "{}'s ended job borrows nothing, and the store has {grown} pages more than at the start",
            &*name
        );
    }
}

/// How many free pages the memory server's job must have at any time.
const SPARE_PAGES: u64 = 64;

/// C22: makes a run's cache job, right after its instance job. For now it
/// does nothing: the checks refuse an entry that asks for one.
pub fn cache_start(run: Run) -> Outcome {
    let _ = run;
    Outcome::Done
}

/// C22: ends the cache job, right after the instance job's end, however that
/// went.
pub fn cache_end(run: Run) -> Outcome {
    let _ = run;
    Outcome::Done
}
