// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The programs' job (ADR 0113, proposed): a job for the programs that an
//! entry starts itself, which the process manager gets. What the manifest says
//! of one is here: its sums, its names, and rule 48 of [`crate::check`].
//!
//! **It lasts as long as the entry's run.** The root server makes it beside
//! the run's own job, hands it over, and ends it with the run. So no program
//! outlives the process manager that started it, and the next run finds all of
//! its memory and all of its shares free.
//!
//! **The process gets five things with it,** all of them or none:
//!
//! | Name | What |
//! |---|---|
//! | [`PROGRAMS_JOB`] | The job, to make jobs in it, and to give them pages and shares |
//! | [`PROGRAMS_MEMORY`] | The job's piece, untyped memory for the records and the pieces of those jobs |
//! | [`PROGRAMS_LOG`] | The log, to write, with the badge that all its programs have together ([`Writer::Programs`](crate::badge::Writer::Programs)) |
//! | [`PROGRAMS_IMAGE`] | The initial image, read-only, in which the programs are |
//! | [`PROGRAMS_LIBRARY`] | The kernel interface library, read-only, which whoever starts a process maps into it |
//!
//! **What the programs use is theirs alone.** All of it is reserved in the
//! entry's service job: the pages, the piece and the shares of the cores. No
//! memory server knows the job, and it has no memory endpoint. So a program
//! that wants more than there is gets a fault, and no other server goes short.

use aspis_object_id::well_known;
use kmem::untyped::MIN_BITS;

use crate::check::{BANK_BITS, Flavor, MAX_CORES, Reason, Refusal, piece_pages, share_on, sum_of};
use crate::manifest::types::{Entry, Manifest, Name, Resource, Share};

/// The capabilities that an entry with a programs' job gets besides its own
/// (module docs).
pub const PROGRAMS_JOB: &str = "programs_job";
pub const PROGRAMS_MEMORY: &str = "programs_memory";
pub const PROGRAMS_LOG: &str = "programs_log";
pub const PROGRAMS_IMAGE: &str = "programs_image";
pub const PROGRAMS_LIBRARY: &str = "programs_library";
/// All five.
pub const NAMES: [&str; 5] = [
    PROGRAMS_JOB,
    PROGRAMS_MEMORY,
    PROGRAMS_LOG,
    PROGRAMS_IMAGE,
    PROGRAMS_LIBRARY,
];

/// The executable whose entry may have a programs' job in every build. In a
/// test build one entry of any program may.
pub const PROGRAMS_PROGRAM: &str = "process-manager";

/// The least piece of a programs' job, as a power of two in octets: 64 KiB.
/// One program's own piece takes at least half of that, and the records of its
/// job and of the job around it come beside it.
pub const MIN_PROGRAMS_PIECE_BITS: u8 = 16;

/// The names of the five, if the entry has such a job.
pub(crate) fn names<'a>(e: &Entry<'a>) -> impl Iterator<Item = Name<'a>> + use<'a> {
    let has = e.jobs.programs.is_some();
    NAMES.into_iter().map(Name::from).filter(move |_| has)
}

/// What the entry's programs get of the cores, as the manifest has it.
pub(crate) fn shares<'e>(e: &'e Entry<'_>) -> impl Iterator<Item = Share> + 'e {
    e.jobs.programs.iter().flat_map(|p| p.shares.iter())
}

/// The pages that are reserved for them.
pub fn reserved(e: &Entry<'_>) -> u64 {
    e.jobs.programs.as_ref().map_or(0, |p| p.pages.into())
}

/// The most pages that they may hold, the job's piece aside.
pub fn most(e: &Entry<'_>) -> u64 {
    e.jobs.programs.as_ref().map_or(0, |p| p.limit_pages.into())
}

/// The limit of the job itself, which its piece counts against too.
pub fn limit(e: &Entry<'_>) -> u64 {
    let piece = |p: &crate::manifest::types::ProgramsJob<'_>| piece_pages(p.piece_bits);
    most(e) + e.jobs.programs.as_ref().map_or(0, piece)
}

/// The octets that the service job's piece holds for it: its own piece, and
/// the untyped memory for its record.
pub(crate) fn parts(e: &Entry<'_>) -> u64 {
    match &e.jobs.programs {
        None => 0,
        // `sizes` has found that there can be such a piece.
        Some(p) => 1u64.checked_shl(p.piece_bits.into()).unwrap_or(0) + (1 << MIN_BITS),
    }
}

/// The share of core `core`, of `cores` online, that the programs' job gets
/// ([`share_on`]).
pub fn programs_share_on(e: &Entry<'_>, core: usize, cores: usize) -> Option<(u64, u64)> {
    let p = e.jobs.programs.as_ref()?;
    share_on(&p.shares, core, cores)
}

/// The share of the entry's service job, which holds that of its run and that
/// of its programs, as the kernel adds them up.
pub fn service_share_on(e: &Entry<'_>, core: usize, cores: usize) -> Option<(u64, u64)> {
    let both = [
        share_on(&e.jobs.shares, core, cores),
        programs_share_on(e, core, cores),
    ];
    sum_of(|| both.into_iter().flatten())
}

/// Rule 48, for the sizes of an entry on its own.
pub(crate) fn sizes(e: &Entry<'_>) -> Result<(), Reason> {
    let Some(p) = &e.jobs.programs else {
        return Ok(());
    };
    if p.limit_pages < p.pages {
        return Err(Reason::ProgramsLimitUnderPages);
    }
    if !(MIN_PROGRAMS_PIECE_BITS..=BANK_BITS).contains(&p.piece_bits) {
        return Err(Reason::BadProgramsPiece);
    }
    Ok(())
}

/// Rule 48, but for the sizes.
pub(crate) fn check(m: &Manifest<'_>, flavor: Flavor) -> Result<(), Refusal> {
    let service = Some(well_known::ENTROPY_SERVICE);
    let entropy = m.entries.iter().find(|e| e.role == service);
    let mut has = false;
    for (i, e) in m.entries.iter().enumerate() {
        if e.jobs.programs.is_none() {
            continue;
        }
        let at = |reason| Refusal {
            entry: Some(i),
            reason,
        };
        if *e.executable != *PROGRAMS_PROGRAM && !matches!(flavor, Flavor::Test) {
            return Err(at(Reason::NotProcessManager));
        }
        // All programs write to the log under one name.
        if core::mem::replace(&mut has, true) {
            return Err(at(Reason::SecondPrograms));
        }
        // What people type goes through their programs.
        if !e.never_debug {
            return Err(at(Reason::ProgramsDebugged));
        }
        let controls = |core| {
            let mut routes = e.routes.iter();
            routes.any(|r| r.resource == Resource::SchedControl && r.core == Some(core))
        };
        if shares(&e).next().is_none() || shares(&e).any(|s| !controls(s.core)) {
            return Err(at(Reason::ProgramsCantRun));
        }
        // A node with fewer cores than that has no trusted one, and one with
        // fewer than the entry needs doesn't start it.
        let trusted = m.trusted_core.map(usize::from);
        let on_trusted = |t: usize| {
            let mut counts = (t + 1).max(e.fewest_cores.into())..=MAX_CORES;
            counts.any(|cores| programs_share_on(&e, t, cores).is_some())
        };
        if trusted.is_some_and(on_trusted) {
            return Err(at(Reason::ProgramsOnTrustedCore));
        }
        let draws = |s: &Entry<'_>| e.grants.iter().any(|g| g.manager == s.name);
        if !entropy.as_ref().is_none_or(draws) {
            return Err(at(Reason::ProgramsWithoutPrefixes));
        }
    }
    Ok(())
}
