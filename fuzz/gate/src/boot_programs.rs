// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `boot-manifest`'s part about the job for the programs that an entry starts
//! itself (ADR 0113, proposed): what the root server relies on, counted without
//! `aspis_boot::programs`, and the seeds ([`crate::boot_targets`]).

use aspis_boot::check::{Flavor, share_on};
use aspis_boot::manifest::types::{Entry, Manifest, ProgramsJob, Resource};

use crate::boot_targets::common::*;

/// The one program whose entry may have such a job in production.
const PROGRAM: &str = "process-manager";

/// Whether the entry has one and is there for a test build alone.
pub fn for_tests(e: &Entry<'_>) -> bool {
    e.jobs.programs.is_some() && &*e.executable != PROGRAM
}

/// The pages that are reserved for programs, and the most that they may hold.
pub fn pages(e: &Entry<'_>) -> (u64, u64) {
    let of = |p: &ProgramsJob<'_>| (p.pages.into(), p.limit_pages.into());
    e.jobs.programs.as_ref().map_or((0, 0), of)
}

/// What the service piece holds for the job: its piece and its record.
pub fn parts(e: &Entry<'_>) -> u64 {
    let of = |p: &ProgramsJob<'_>| (1 << p.piece_bits) + (4 << 10);
    e.jobs.programs.as_ref().map_or(0, of)
}

/// The part of a core that programs get, beside the entry's own.
pub fn part(e: &Entry<'_>, core: usize, cores: usize) -> f64 {
    let p = e.jobs.programs.as_ref();
    let share = p.and_then(|p| share_on(&p.shares, core, cores));
    share.map_or(0.0, |(budget, period)| budget as f64 / period as f64)
}

/// What the root server and the process manager rely on.
pub fn promises(m: &Manifest<'_>, entries: &[Entry<'_>], flavor: Flavor) {
    let has = |e: &&Entry<'_>| e.jobs.programs.is_some();
    // One writer in the log, and one set of slots.
    assert!(entries.iter().filter(has).count() <= 1, "two for programs");
    for e in entries.iter().filter(has) {
        let p = e.jobs.programs.as_ref().expect("a programs' job");
        assert!(
            flavor == Flavor::Test || !for_tests(e),
            "another's programs"
        );
        assert!(e.never_debug, "a debugger reads what people type");
        assert!(p.pages <= p.limit_pages, "a programs' job's limit");
        // One program's piece of 32 KiB, and the records of two jobs.
        assert!(p.piece_bits >= 16, "a programs' job's piece");
        assert!(p.shares.iter().next().is_some(), "no core for programs");
        for s in p.shares.iter() {
            let mut routes = e.routes.iter();
            let control = |r: &aspis_boot::manifest::types::Route<'_>| {
                r.resource == Resource::SchedControl && r.core == Some(s.core)
            };
            assert!(routes.any(|r| control(&r)), "a core without control");
            assert!(s.budget_us >= 1_000 && s.period_us >= s.budget_us);
            for cores in usize::from(e.fewest_cores)..=8 {
                let t = m.trusted_core.map(usize::from).filter(|&t| t < cores);
                assert_ne!(Some(usize::from(s.core) % cores), t, "the trusted core");
            }
        }
        for name in [
            "programs_job",
            "programs_memory",
            "programs_log",
            "programs_image",
            "programs_library",
        ] {
            let taken = e.routes.iter().any(|r| *r.name == *name)
                || e.grants.iter().any(|g| *g.name == *name)
                || e.serves.iter().any(|s| *s.name == *name);
            assert!(!taken, "two capabilities of one name");
        }
        let role = Some(aspis_object_id::well_known::ENTROPY_SERVICE);
        let service = entries.iter().find(|e| e.role == role);
        let granted = |s: &Entry<'_>| e.grants.iter().any(|g| g.manager == s.name);
        assert!(service.is_none_or(granted), "no prefixes for programs");
    }
}

/// `driver` as the process manager.
fn manager(e: &mut Entry<'static>) {
    e.executable = s(PROGRAM);
    e.never_debug = true;
    e.jobs.service_piece_bits = 19;
    e.jobs.programs = Some(ProgramsJob {
        pages: 768,
        limit_pages: 768,
        piece_bits: 17,
        shares: seq(vec![share(1, 2_000, 20_000)]),
    });
    e.routes = seq(vec![control(1)]);
}

fn control(core: u16) -> aspis_boot::manifest::types::Route<'static> {
    aspis_boot::manifest::types::Route {
        core: Some(core),
        ..route("control", Resource::SchedControl)
    }
}

/// The seeds: one that passes, and each way to get it wrong. With each name comes
/// whether the root server is a test build's.
pub fn seeds() -> Vec<(&'static str, bool, Manifest<'static>)> {
    type Change = fn(&mut ProgramsJob<'static>, &mut Entry<'static>);
    let changes: &[(&str, bool, Change)] = &[
        ("with-programs", true, |_, _| {}),
        ("with-programs-in-production", false, |_, _| {}),
        ("programs-of-a-test", true, |_, e| {
            e.executable = s("server")
        }),
        ("not-process-manager", false, |_, e| {
            e.executable = s("server");
        }),
        ("programs-limit-under-pages", true, |p, _| {
            p.limit_pages = 767;
        }),
        ("bad-programs-piece", true, |p, _| p.piece_bits = 15),
        ("programs-debugged", true, |_, e| e.never_debug = false),
        ("programs-without-control", true, |_, e| {
            e.routes = seq(vec![]);
        }),
        ("programs-without-a-share", true, |p, _| {
            p.shares = seq(vec![]);
        }),
        ("programs-on-trusted-core", true, |p, e| {
            p.shares = seq(vec![share(3, 1_000, 20_000)]);
            e.routes = seq(vec![control(3)]);
        }),
        ("programs-past-a-core", true, |p, _| {
            p.shares = seq(vec![share(1, 19_000, 20_000)]);
        }),
        ("programs-past-the-piece", true, |p, _| p.piece_bits = 19),
        ("programs-too-much-to-clear", true, |p, _| {
            p.limit_pages = 73_728;
        }),
        ("programs-name-taken", true, |_, e| {
            e.routes = seq(vec![control(1), route("programs_log", Resource::LogWrite)]);
        }),
    ];
    let mut all = Vec::new();
    for &(name, test, change) in changes {
        let mut e = entries();
        manager(&mut e[DRIVER]);
        let mut p = e[DRIVER].jobs.programs.take().expect("a programs' job");
        change(&mut p, &mut e[DRIVER]);
        e[DRIVER].jobs.programs = Some(p);
        all.push((name, test, manifest_of(e)));
    }
    let mut two = entries();
    for i in [DRIVER, CLIENT] {
        manager(&mut two[i]);
    }
    two[CLIENT].grants = seq(vec![]);
    two[CLIENT].namespace = seq(vec![]);
    two[CLIENT].systype = None;
    all.push(("second-programs", true, manifest_of(two)));
    let mut drawn = entries();
    drawn[STORE].role = Some(aspis_object_id::well_known::ENTROPY_SERVICE);
    manager(&mut drawn[DRIVER]);
    all.push(("programs-without-prefixes", true, manifest_of(drawn)));
    all
}
