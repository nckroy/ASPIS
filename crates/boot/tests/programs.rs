// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The programs' job in the manifest's checks: rule 48, and every other sum and
//! rule that counts it. Each refusal has a manifest that is one step away from
//! one that passes.

mod common;

use aspis_boot::check::*;
use aspis_boot::manifest::types::*;
use aspis_boot::programs::*;
use aspis_boot::shutdown::slow_clear_ms;
use aspis_object_id::well_known;
use common::*;
use idl_rt::view::Seq;
use ksched::share::{Share as Bandwidth, Used};

/// The place of the entry with the programs' job, after the four of
/// [`entries`].
const PM: usize = 4;

/// Such an entry: 3,840 pages for five programs, and 25% of core 1 for them
/// beside its own 5%.
fn manager() -> Entry<'static> {
    let mut e = entry("programs");
    e.executable = s(PROGRAMS_PROGRAM);
    e.never_debug = true;
    e.jobs.service_piece_bits = 20;
    e.jobs.programs = Some(ProgramsJob {
        pages: 3_840,
        limit_pages: 4_096,
        piece_bits: 19,
        shares: seq(vec![share(1, 5_000, 20_000)]),
    });
    e.routes = seq(vec![control("control", 1)]);
    e
}

fn control(name: &str, core: u16) -> Route<'static> {
    Route {
        core: Some(core),
        ..route(name, Resource::SchedControl)
    }
}

/// The manifest with that entry, changed by `f`.
fn with(f: impl FnOnce(&mut Entry<'static>)) -> Manifest<'static> {
    let mut e = entries();
    e.push(manager());
    f(&mut e[PM]);
    manifest_of(e)
}

/// The same for a change of the job alone.
fn job(f: impl FnOnce(&mut ProgramsJob<'static>)) -> Manifest<'static> {
    with(|e| f(e.jobs.programs.as_mut().expect("a programs' job")))
}

fn run(m: &Manifest<'_>, flavor: Flavor) -> Result<Sums, Refusal> {
    let inputs = Inputs {
        executable: &|n| ["server", PROGRAMS_PROGRAM].contains(&n),
        data: &|_| false,
        cores: Cores::Any,
        flavor,
        spawn: None,
    };
    check(m, &inputs)
}

fn passes(m: &Manifest<'_>) -> Sums {
    for flavor in [Flavor::Production, Flavor::Test] {
        run(m, flavor).expect("passes");
    }
    run(m, Flavor::Test).expect("passes")
}

/// Why both flavors refuse the entry.
fn refused(m: &Manifest<'_>) -> Reason {
    let [a, b] = [Flavor::Production, Flavor::Test].map(|f| run(m, f).expect_err("refused"));
    assert_eq!(a, b);
    assert_eq!(a.entry, Some(PM));
    a.reason
}

#[test]
fn an_entry_with_a_programs_job_passes() {
    passes(&with(|_| {}));
    passes(&with(|e| e.jobs.programs = None));
}

/// Every sum has the pages, the limit and the piece.
#[test]
fn the_sums_have_the_programs_job() {
    let (mut without, has) = (manager(), manager());
    without.jobs.programs = None;
    assert_eq!(reserved_pages(&has), reserved_pages(&without) + 3_840);
    assert_eq!(service_limit(&has), service_limit(&without) + 4_096);
    // The piece, and the untyped memory for the job's record.
    let parts = service_parts(&without) + (1 << 19) + (1 << 12);
    assert_eq!(service_parts(&has), parts);
    assert_eq!(slow_clear_ms(&has), slow_clear_ms(&without) + 4_096);
    // The job's own limit has its piece beside what the programs may hold.
    assert_eq!((reserved(&has), most(&has)), (3_840, 4_096));
    assert_eq!(limit(&has), 4_096 + 128);
    assert_eq!(
        (reserved(&without), most(&without), limit(&without)),
        (0, 0, 0)
    );

    let sums = passes(&with(|_| {})).pages;
    let none = passes(&with(|e| e.jobs.programs = None)).pages;
    assert_eq!(sums, none + 3_840);
    // Half of a piece of 2^19 is the programs', and a run's 2^17 and two
    // records fit beside it. Of 2^20 nothing does.
    passes(&with(|e| e.jobs.service_piece_bits = 20));
    let small = with(|e| e.jobs.service_piece_bits = 19);
    assert_eq!(refused(&small), Reason::ServicePieceTooSmall);
    let much = job(|p| (p.pages, p.limit_pages) = (MAX_PAGES as u32, u32::MAX));
    assert_eq!(refused(&much), Reason::TooManyPages);
}

/// Rule 22: a shutdown clears what programs hold too.
#[test]
fn what_programs_hold_is_cleared() {
    for flavor in [Flavor::Production, Flavor::Test] {
        // `gate` is marked too, and may hold 512 pages, as this entry's own run.
        let most = flavor.max_cleared_pages() as u32 - 2 * 512;
        run(&job(|p| p.limit_pages = most), flavor).expect("passes");
        let refused = run(&job(|p| p.limit_pages = most + 1), flavor).expect_err("refused");
        let much = Refusal {
            entry: Some(PM),
            reason: Reason::TooMuchToClear,
        };
        assert_eq!(refused, much);
    }
}

/// Rule 1: the five names are taken where there is such a job, and only there.
#[test]
fn the_five_names_are_taken() {
    assert_eq!(NAMES.len(), 5);
    for name in NAMES {
        let named = |e: &mut Entry<'static>| {
            e.routes = seq(vec![control("control", 1), route(name, Resource::LogWrite)]);
        };
        assert_eq!(
            refused(&with(named)),
            Reason::DuplicateCapabilityName,
            "{name}"
        );
        passes(&with(|e| {
            named(e);
            e.jobs.programs = None;
        }));
    }
}

/// Rules 5 and 6: the programs' shares count like the entry's own.
#[test]
fn the_shares_of_programs_count() {
    let short = job(|p| p.shares = seq(vec![share(1, 99, 20_000)]));
    assert_eq!(refused(&short), Reason::ShortBudget);
    // The entry's own 5% are there already, and the other entries' on core 1.
    let full = job(|p| p.shares = seq(vec![share(1, 19_500, 20_000)]));
    assert!(matches!(refused(&full), Reason::CoreFull { .. }));
    // The first thread gets none of the programs' share.
    let own = with(|e| e.thread.budget_us = 1_001);
    assert!(matches!(refused(&own), Reason::PastShare { .. }));
}

/// The service job's share holds the run's and the programs', by the kernel's
/// own rule, whatever their periods are and however many cores there are.
#[test]
fn the_service_jobs_share_holds_both() {
    // All four together are less than a whole core, which is the most there is.
    let periods = [1_000, 3_000, 7_000, 20_000, 33_333, 100_000];
    for (a, b) in periods.iter().flat_map(|a| periods.map(|b| (*a, b))) {
        let mut e = manager();
        e.jobs.shares = seq(vec![share(1, 201, a), share(2, 53, a)]);
        if let Some(p) = &mut e.jobs.programs {
            p.shares = seq(vec![share(1, 251, b), share(5, 133, b)]);
        }
        for cores in 1..=MAX_CORES {
            for core in 0..cores {
                let parts = [
                    share_on(&e.jobs.shares, core, cores),
                    programs_share_on(&e, core, cores),
                ];
                let Some((budget, period)) = service_share_on(&e, core, cores) else {
                    assert_eq!(parts, [None, None]);
                    continue;
                };
                let mut used = Used::EMPTY;
                for (b, p) in parts.into_iter().flatten() {
                    used = (used.admit(Bandwidth::new(budget, period), b, p)).expect("fits");
                }
            }
        }
    }
    // Nothing changes for an entry without one.
    let e = entry("e");
    assert_eq!(service_share_on(&e, 1, 4), share_on(&e.jobs.shares, 1, 4));
    assert_eq!(programs_share_on(&e, 1, 4), None);
}

#[test]
fn rule_47_sizes() {
    let under = Reason::ProgramsLimitUnderPages;
    assert_eq!(refused(&job(|p| p.limit_pages = 3_839)), under);
    passes(&job(|p| p.limit_pages = 3_840));
    for bits in [0, 12, 15, 25, 64, 255] {
        let m = job(|p| p.piece_bits = bits);
        assert_eq!(refused(&m), Reason::BadProgramsPiece, "2^{bits}");
    }
    passes(&job(|p| p.piece_bits = MIN_PROGRAMS_PIECE_BITS));
}

/// Any program may have one in a test build, and the process manager alone in
/// production.
#[test]
fn rule_47_whose_it_is() {
    let m = with(|e| e.executable = s("server"));
    run(&m, Flavor::Test).expect("passes");
    let refused = run(&m, Flavor::Production).expect_err("refused");
    assert_eq!(refused.entry, Some(PM));
    assert_eq!(refused.reason, Reason::NotProcessManager);
}

#[test]
fn rule_47_one_in_a_node() {
    let mut all = entries();
    let mut first = manager();
    first.name = s("first");
    // Both fit on the core.
    for e in [&mut first, &mut manager()] {
        if let Some(p) = &mut e.jobs.programs {
            p.shares = seq(vec![share(1, 1_000, 20_000)]);
        }
        all.push(e.clone());
    }
    for flavor in [Flavor::Production, Flavor::Test] {
        let refused = run(&manifest_of(all.clone()), flavor).expect_err("refused");
        assert_eq!(refused.entry, Some(PM + 1));
        assert_eq!(refused.reason, Reason::SecondPrograms);
    }
}

#[test]
fn rule_47_no_debugger() {
    let m = with(|e| e.never_debug = false);
    assert_eq!(refused(&m), Reason::ProgramsDebugged);
}

#[test]
fn rule_47_a_core_to_run_on() {
    let cant = Reason::ProgramsCantRun;
    assert_eq!(refused(&job(|p| p.shares = Seq::default())), cant);
    assert_eq!(refused(&with(|e| e.routes = Seq::default())), cant);
    let other = |e: &mut Entry<'static>| e.routes = seq(vec![control("control", 2)]);
    assert_eq!(refused(&with(other)), cant);
    // Each of two cores needs its own.
    let two = |p: &mut ProgramsJob<'static>| {
        p.shares = seq(vec![share(1, 1_000, 20_000), share(2, 1_000, 20_000)]);
    };
    assert_eq!(refused(&job(two)), cant);
    passes(&with(|e| {
        two(e.jobs.programs.as_mut().expect("a programs' job"));
        e.routes = seq(vec![control("one", 1), control("two", 2)]);
    }));
}

/// The trusted core is the window manager's, with any number of cores.
#[test]
fn rule_47_not_on_the_trusted_core() {
    let trusted = |trusted: u16, core: u16, fewest: u8| {
        let m = with(|e| {
            e.fewest_cores = fewest;
            e.routes = seq(vec![control("control", core)]);
            if let Some(p) = &mut e.jobs.programs {
                p.shares = seq(vec![share(core, 1_000, 20_000)]);
            }
        });
        Manifest {
            trusted_core: Some(trusted),
            ..m
        }
    };
    let on = Reason::ProgramsOnTrustedCore;
    assert_eq!(refused(&trusted(3, 3, 1)), on);
    // Core 7 of four cores is core 3. An entry that waits for eight never runs
    // there.
    assert_eq!(refused(&trusted(3, 7, 1)), on);
    assert_eq!(refused(&trusted(3, 7, 4)), on);
    passes(&trusted(3, 7, 8));
    passes(&trusted(3, 1, 1));
}

/// The prefixes of the programs' request IDs come from the entropy service.
#[test]
fn rule_47_a_grant_for_the_prefixes() {
    let m = |granted: bool| {
        let mut all = entries();
        let mut entropy = entry("entropy");
        entropy.role = Some(well_known::ENTROPY_SERVICE);
        entropy.serves = seq(vec![served("main", 100)]);
        all.insert(0, entropy);
        let mut pm = manager();
        if granted {
            pm.grants = seq(vec![grant("entropy", "entropy", "main")]);
        }
        all.push(pm);
        manifest_of(all)
    };
    run(&m(true), Flavor::Test).expect("passes");
    let refused = run(&m(false), Flavor::Test).expect_err("refused");
    assert_eq!(refused.entry, Some(PM + 1));
    assert_eq!(refused.reason, Reason::ProgramsWithoutPrefixes);
}
