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

use aspis_boot::badge::Run;
use aspis_boot::check::{reserved_pages, service_limit, share_on};
use aspis_boot::manifest::types::{Entry, Manifest};
use aspis_boot::plan::Outcome;
use aspis_boot::{ENTRIES, originals};
use aspis_rt::interfaces::job::v1::{self as job, types::Unit};
use aspis_rt::kernel::Job;
use aspis_rt::untyped::Pool;
use idl_rt::kernel::Slot;

use crate::cores::Cores;
use crate::entry::NOT_YET;
use crate::memory::Memory;
use crate::slots::{Place, Rows};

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
    let made = job::Calls::make_child(root, Slot(records), service, service_limit(e));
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

/// Makes the instance job of a run, and on the first one what lasts: the
/// served endpoints and the keep objects. Step 4. Its limit is
/// [`aspis_boot::check::instance_limit`].
pub fn start(run: Run, first: bool) -> Outcome {
    let _ = (run, first);
    NOT_YET
}

/// Lends the instance job what its spawn is short of. Step 4.
pub fn lend(run: Run) -> Outcome {
    let _ = run;
    NOT_YET
}

/// Stops the instance job's threads. Step 4.
pub fn stop(run: Run) -> Outcome {
    let _ = run;
    NOT_YET
}

/// Ends the instance job. Step 4.
pub fn end(run: Run) -> Outcome {
    let _ = run;
    NOT_YET
}

/// C22: makes a run's cache job, right after its instance job. For now it
/// does nothing: the checks refuse an entry that asks for one.
pub fn cache_start(run: Run) -> Outcome {
    let _ = run;
    Outcome::Done
}

/// C22: ends the cache job, right after the instance job's end.
pub fn cache_end(run: Run) -> Outcome {
    let _ = run;
    Outcome::Done
}
