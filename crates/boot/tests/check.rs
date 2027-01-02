// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The manifest's checks: each rule refuses a manifest that breaks it and
//! nothing else. Every test starts from `common`'s manifest, which passes,
//! and changes one thing.

mod common;

use aspis_boot::check::*;
use aspis_boot::env;
use aspis_boot::manifest::types::*;
use aspis_boot::programs::PROGRAMS_PROGRAM;
use common::*;
use idl_rt::view::{Bytes, Seq};
use idl_rt::wire::Id;
use ksched::share::{Share as Bandwidth, Used};

const ALL: Cores = Cores::Any;

fn inputs<'i>() -> Inputs<'i> {
    Inputs {
        executable: &|n| ["server", NETWORK_PROGRAM].contains(&n),
        data: &|n| ["a.ttf", "b.ttf"].contains(&n),
        cores: ALL,
        flavor: Flavor::Test,
        spawn: None,
    }
}

fn refusal(m: &Manifest<'_>) -> Refusal {
    check(m, &inputs()).expect_err("refused")
}

fn at(entry: usize, reason: Reason) -> Refusal {
    Refusal {
        entry: Some(entry),
        reason,
    }
}

fn whole(reason: Reason) -> Refusal {
    Refusal {
        entry: None,
        reason,
    }
}

/// The refusal of the manifest with the entry at `i` changed by `f`.
fn changed(i: usize, f: impl FnOnce(&mut Entry<'static>)) -> Refusal {
    refusal(&with(i, f))
}

fn with(i: usize, f: impl FnOnce(&mut Entry<'static>)) -> Manifest<'static> {
    let mut e = entries();
    f(&mut e[i]);
    manifest_of(e)
}

fn passes(m: &Manifest<'_>) -> Sums {
    check(m, &inputs()).expect("passes")
}

#[test]
fn a_good_manifest_passes() {
    let m = manifest();
    for flavor in [Flavor::Production, Flavor::Test] {
        for cores in [ALL].into_iter().chain((1..=8).map(Cores::Online)) {
            let i = Inputs {
                cores,
                flavor,
                ..inputs()
            };
            let sums = check(&m, &i).expect("passes");
            // Four entries of 128 pages, a keep object of 4 with its 8,
            // and the headroom.
            assert_eq!(sums.pages, 4 * 128 + 12 + 4_096);
            // Four pieces and four job records.
            assert_eq!(sums.bank, 4 * ((1 << 18) + (1 << kmem::untyped::JOB_BITS)));
        }
    }
}

/// The production table until the first server's chunk: no entries.
#[test]
fn a_manifest_with_no_entries_passes() {
    for flavor in [Flavor::Production, Flavor::Test] {
        let i = Inputs {
            executable: &|_| false,
            data: &|_| false,
            flavor,
            ..inputs()
        };
        let sums = check(&manifest_of(Vec::new()), &i).expect("passes");
        assert_eq!((sums.bank, sums.pages), (0, 4_096));
    }
}

#[test]
fn more_entries_than_the_type_allows() {
    let many = |n: usize| {
        let mut m = manifest_of(
            (0..n)
                .map(|i| {
                    let mut e = entry(&format!("e{i}"));
                    e.jobs.shares = seq(vec![share(1, 1_000, 200_000)]);
                    e.thread.period_us = 200_000;
                    e
                })
                .collect(),
        );
        m.trusted_core = None;
        m
    };
    passes(&many(32));
    assert_eq!(refusal(&many(33)), whole(Reason::TooManyEntries));
}

// Rule 1.

#[test]
fn rule_1_names() {
    for bad in ["", "Store", "1st", "a.b", "a_b", "-a", "a b"] {
        assert_eq!(
            changed(DRIVER, |e| e.name = s(bad)),
            at(DRIVER, Reason::BadName),
            "{bad:?}"
        );
    }
    assert_eq!(
        changed(DRIVER, |e| e.name = s("store")),
        at(DRIVER, Reason::DuplicateName)
    );
    let mut m = manifest();
    m.conditions = seq(vec![condition("open", "gate"), condition("open", "store")]);
    assert_eq!(refusal(&m), whole(Reason::DuplicateCondition));
    m.conditions = seq(vec![condition("open", "gate"), condition("a.b", "store")]);
    assert_eq!(refusal(&m), whole(Reason::BadName));
}

#[test]
fn rule_1_capability_names() {
    for bad in ["", "Seed", "self", "a-b", "a.b"] {
        assert_eq!(
            changed(GATE, |e| e.routes = seq(vec![route(bad, Resource::Seed)])),
            at(GATE, Reason::BadCapabilityName),
            "{bad:?}"
        );
    }
    // Two of one name, among endpoints, grants and routes alike.
    assert_eq!(
        changed(CLIENT, |e| {
            e.routes = seq(vec![offered("files", "store", 0, 3)]);
        }),
        at(CLIENT, Reason::DuplicateCapabilityName)
    );
    // The keep node's and the keep memory's names are taken, when there
    // are such.
    for name in [KEEP, KEEP_MEMORY] {
        assert_eq!(
            changed(STORE, |e| e.routes =
                seq(vec![route(name, Resource::LogWrite)])),
            at(STORE, Reason::DuplicateCapabilityName),
            "{name}"
        );
        passes(&with(DRIVER, |e| {
            e.routes = seq(vec![route(name, Resource::LogWrite)]);
        }));
    }
    // The same of the cache job's two.
    for name in [CACHE_MEMORY, CACHE_PAGER] {
        let named = |e: &mut Entry<'static>| {
            e.routes = seq(vec![route(name, Resource::LogWrite)]);
        };
        passes(&with(STORE, named));
        assert_eq!(
            changed(STORE, |e| {
                named(e);
                cached(e);
            }),
            at(STORE, Reason::DuplicateCapabilityName),
            "{name}"
        );
    }
}

#[test]
fn rule_1_environments() {
    use env::Error::*;
    for (block, why) in [
        (&b"a=1"[..], Unended),
        (b"a\0", NoValue),
        (b"a b=1\0", BadName),
        (b"a=1\0a=2\0", Duplicate),
        (b"ASPIS_RUN=1\0", Reserved),
    ] {
        assert_eq!(
            changed(DRIVER, |e| e.environment = Bytes::Borrowed(block)),
            at(DRIVER, Reason::BadEnvironment(why)),
        );
    }
}

// Rule 2.

#[test]
fn rule_2_an_executable_the_image_lacks() {
    assert_eq!(
        changed(GATE, |e| e.executable = s("servers")),
        at(GATE, Reason::NoExecutable)
    );
}

// Rule 3.

#[test]
fn rule_3_names_of_nobody() {
    let unknown = |i| at(i, Reason::UnknownEntry);
    assert_eq!(
        changed(GATE, |e| e.waits = seq(vec![Wait::Ready(s("nobody"))])),
        unknown(GATE)
    );
    assert_eq!(
        changed(CLIENT, |e| e.grants =
            seq(vec![grant("files", "nobody", "main")])),
        unknown(CLIENT)
    );
    assert_eq!(
        changed(CLIENT, |e| {
            e.routes = seq(vec![offered("session", "nobody", 0, 3)]);
        }),
        unknown(CLIENT)
    );
    assert_eq!(
        changed(GATE, |e| e.waits = seq(vec![Wait::Condition(s("shut"))])),
        at(GATE, Reason::UnknownCondition)
    );
    let mut m = manifest();
    m.conditions = seq(vec![condition("open", "nobody")]);
    assert_eq!(refusal(&m), whole(Reason::UnknownEntry));
}

#[test]
fn rule_3_entries_need_only_earlier_ones() {
    let late = |i| at(i, Reason::NotEarlier);
    let later = |i, w| changed(i, |e| e.waits = seq(vec![w]));
    assert_eq!(later(STORE, Wait::Ready(s("gate"))), late(STORE));
    assert_eq!(later(GATE, Wait::Ready(s("gate"))), late(GATE));
    assert_eq!(later(GATE, Wait::Condition(s("open"))), late(GATE));
    // One that starts on request can't need a later one either.
    assert_eq!(later(DRIVER, Wait::Ready(s("client"))), late(DRIVER));
    assert_eq!(
        changed(STORE, |e| e.grants = seq(vec![grant("g", "client", "x")])),
        late(STORE)
    );
    assert_eq!(
        changed(STORE, |e| e.routes =
            seq(vec![offered("o", "client", 0, 3)])),
        late(STORE)
    );
    // But a later one that starts on request may be needed.
    let mut e = entries();
    e.swap(DRIVER, GATE);
    e[1].waits = seq(vec![Wait::Ready(s("driver"))]);
    passes(&manifest_of(e));
}

#[test]
fn rule_3_no_cycle() {
    // Two on request that need each other.
    let mut a = entry("a");
    a.start = Start::OnRequest;
    a.waits = seq(vec![Wait::Ready(s("b"))]);
    let mut b = entry("b");
    b.start = Start::OnRequest;
    b.waits = seq(vec![Wait::Ready(s("a"))]);
    assert_eq!(
        refusal(&manifest_of(vec![a.clone(), b.clone()])).reason,
        Reason::Cycle
    );
    // One on request that needs itself.
    b.waits = seq(vec![Wait::Ready(s("b"))]);
    assert_eq!(refusal(&manifest_of(vec![b])).reason, Reason::Cycle);
    // `x` waits for `drv`, on request, which waits for `y`, which starts
    // in its turn after `x`: no single wait shows it.
    let mut x = entry("x");
    x.waits = seq(vec![Wait::Ready(s("drv"))]);
    let y = entry("y");
    let mut drv = entry("drv");
    drv.start = Start::OnRequest;
    drv.waits = seq(vec![Wait::Ready(s("y"))]);
    assert_eq!(
        refusal(&manifest_of(vec![x.clone(), y.clone(), drv.clone()])).reason,
        Reason::Cycle
    );
    // The same three without `x`'s wait.
    x.waits = Seq::default();
    passes(&manifest_of(vec![x, y, drv]));
}

/// The policy decision point needs a manager, who would have it decide about
/// its own callers (C32). A grant is as good as a wait, so that manager can't
/// be one that the decision point needs, whoever is between them.
#[test]
fn rule_3_a_decision_point_that_needs_whom_it_decides_for() {
    let server = |name: &'static str, start, needs: &[&'static str]| {
        let mut e = entry(name);
        e.serves = seq(vec![served("main", 100)]);
        e.start = start;
        e.grants = seq(needs.iter().map(|of| grant(of, of, "main")).collect());
        e
    };
    let circle = |start, first: &[&'static str]| {
        manifest_of(vec![
            server("tree", start, first),
            server("names", start, &["tree"]),
            server("pdp", start, &["tree", "names"]),
        ])
    };
    for start in [Start::InOrder, Start::OnRequest] {
        passes(&circle(start, &[]));
        let reason = match start {
            Start::InOrder => Reason::NotEarlier,
            _ => Reason::Cycle,
        };
        for first in ["pdp", "names"] {
            assert_eq!(refusal(&circle(start, &[first])), at(0, reason), "{first}");
        }
    }
}

// Rule 4.

#[test]
fn rule_4_an_entrys_own_priorities() {
    let bad = at(DRIVER, Reason::BadPriority);
    assert_eq!(changed(DRIVER, |e| e.thread.priority = 101), bad);
    assert_eq!(changed(DRIVER, |e| e.thread.calls_at = 101), bad);
    assert_eq!(changed(DRIVER, |e| e.thread.max_priority = 255), bad);
    passes(&with(DRIVER, |e| {
        e.thread.priority = 254;
        e.thread.max_priority = 254;
        e.thread.calls_at = 0;
    }));
}

#[test]
fn rule_4_a_thread_runs_as_high_as_it_serves() {
    let high = at(STORE, Reason::ServesTooHigh);
    // The main thread runs at 100, any other at up to 120.
    assert_eq!(
        changed(STORE, |e| {
            e.serves = seq(vec![served("main", 101)]);
        }),
        high
    );
    assert_eq!(
        changed(STORE, |e| {
            e.serves = seq(vec![
                served("main", 100),
                Served {
                    by_main: false,
                    ..served("other", 121)
                },
            ]);
        }),
        high
    );
}

/// Takes an entry's namespace away.
fn unnamed(e: &mut Entry<'static>) {
    e.namespace = Seq::default();
    e.systype = None;
}

#[test]
fn rule_4_a_manager_serves_as_high_as_its_callers() {
    let raise = |to: u8| {
        move |e: &mut Entry<'static>| {
            e.thread.priority = to;
            e.thread.max_priority = to;
            e.thread.calls_at = to;
        }
    };
    let low = at(CLIENT, Reason::ServedTooLow);
    // By its grant.
    assert_eq!(
        changed(CLIENT, |e| {
            raise(101)(e);
            e.routes = Seq::default();
        }),
        low
    );
    // By its offered session, which may be any endpoint's.
    assert_eq!(
        changed(CLIENT, |e| {
            raise(101)(e);
            unnamed(e);
            e.grants = Seq::default();
        }),
        low
    );
    // A thread that runs higher and calls nobody is no caller.
    passes(&with(CLIENT, |e| {
        raise(200)(e);
        e.thread.calls_at = 100;
    }));
}

/// The root server calls every manager at 64, whatever its clients do.
#[test]
fn rule_4_the_root_server_is_a_client_too() {
    let m = |serves_at: u8| {
        let mut e = entries();
        e[STORE].serves = seq(vec![served("main", serves_at)]);
        e[CLIENT].thread.calls_at = 10;
        manifest_of(e)
    };
    passes(&m(BOOT_PRIORITY));
    assert_eq!(
        refusal(&m(BOOT_PRIORITY - 1)),
        at(STORE, Reason::ServesRootTooLow)
    );
}

#[test]
fn rule_4_an_endpoint_there_is() {
    let none = at(CLIENT, Reason::UnknownEndpoint);
    assert_eq!(
        changed(CLIENT, |e| e.grants =
            seq(vec![grant("files", "store", "mian")])),
        none
    );
    assert_eq!(
        changed(CLIENT, |e| {
            e.routes = seq(vec![offered("session", "driver", 0, 3)]);
        }),
        none
    );
}

// Rule 5.

/// One entry whose share of `core` is `budget` in 100 ms.
fn one(core: u16, budget: u32) -> Manifest<'static> {
    let mut e = entry("one");
    e.jobs.shares = seq(vec![share(core, budget, 100_000)]);
    e.thread.core = core;
    let mut m = manifest_of(vec![e]);
    m.trusted_core = None;
    m
}

fn on(m: &Manifest<'_>, cores: Cores, flavor: Flavor) -> Result<Sums, Refusal> {
    check(
        m,
        &Inputs {
            cores,
            flavor,
            ..inputs()
        },
    )
}

/// The root server takes 32% of core 0, or 34% with the monitor, and
/// nothing of another core.
#[test]
fn rule_5_the_root_servers_share() {
    for (flavor, left) in [(Flavor::Production, 68_000), (Flavor::Test, 66_000)] {
        for cores in (1..=8).map(Cores::Online).chain([ALL]) {
            on(&one(0, left), cores, flavor).expect("fits");
            let full = on(&one(0, left + 1), cores, flavor).expect_err("full");
            assert_eq!(full.entry, Some(0));
            assert!(matches!(full.reason, Reason::CoreFull { core: 0, .. }));
        }
        // A whole other core is free, and is core 0 when it is the only
        // one there is.
        for n in 2..=8 {
            on(&one(1, 100_000), Cores::Online(n), flavor).expect("fits");
        }
        let full = at(0, Reason::CoreFull { core: 0, cores: 1 });
        assert_eq!(on(&one(1, 100_000), Cores::Online(1), flavor), Err(full));
        assert_eq!(on(&one(1, 100_000), ALL, flavor), Err(full));
    }
}

/// Every number of cores from 1 to 8 is checked: two entries that each
/// take 60% of a core, on cores that are the same one with `n` alone.
#[test]
fn rule_5_every_number_of_cores() {
    for (a, b, clash) in [
        // Cores that are one core modulo n, by their difference.
        (1u16, 3, 2),
        (1, 4, 3),
        (1, 5, 4),
        (1, 6, 5),
        (2, 8, 6),
        (1, 8, 7),
        (2, 10, 8),
    ] {
        let mut e = Vec::new();
        for (name, core) in [("a", a), ("b", b)] {
            let mut x = entry(name);
            x.jobs.shares = seq(vec![share(core, 60_000, 100_000)]);
            x.thread.core = core;
            e.push(x);
        }
        let mut m = manifest_of(e);
        m.trusted_core = None;
        let r = on(&m, Cores::Online(clash), Flavor::Production).expect_err("clash");
        let core = usize::from(a) % clash;
        assert_eq!(r.reason, Reason::CoreFull { core, cores: clash });
        // The tool checks all eight, so it finds the clash too, or one
        // with fewer cores.
        assert!(on(&m, ALL, Flavor::Production).is_err());
    }
}

/// Several shares of an entry on one core are one share there, that
/// covers what each would.
#[test]
fn rule_5_shares_that_fall_on_one_core() {
    let shares = [
        share(0, 1_000, 20_000),
        share(2, 1_000, 30_000),
        share(1, 7_000, 70_000),
    ];
    let shares = Seq::Slice(&shares);
    assert_eq!(share_on(&shares, 0, 3), Some((1_000, 20_000)));
    assert_eq!(share_on(&shares, 2, 3), Some((1_000, 30_000)));
    assert_eq!(share_on(&shares, 1, 3), Some((7_000, 70_000)));
    assert_eq!(share_on(&shares, 3, 4), None);
    // 5% and 3.3% of the longer period, rounded up.
    assert_eq!(share_on(&shares, 0, 2), Some((2_500, 30_000)));
    let (b, p) = share_on(&shares, 0, 1).expect("a share");
    assert_eq!((b, p), (3_500 + 2_334 + 7_000, 70_000));
    // Each thread, with its own share as its budget, fits in it.
    let mut used = Used::EMPTY;
    for s in shares.iter() {
        used = used
            .admit(Bandwidth::new(b, p), s.budget_us.into(), s.period_us.into())
            .expect("fits");
    }
}

#[test]
fn rule_5_the_main_thread_fits_its_share() {
    assert_eq!(
        changed(DRIVER, |e| e.thread.budget_us = 1_001),
        at(DRIVER, Reason::PastShare { cores: 1 })
    );
    // On a core with no share of the entry's: with 2 cores, 0 and 1 are
    // two.
    assert_eq!(
        changed(DRIVER, |e| e.thread.core = 0),
        at(DRIVER, Reason::PastShare { cores: 2 })
    );
}

// Rule 6.

#[test]
fn rule_6_budgets() {
    let short = at(DRIVER, Reason::ShortBudget);
    assert_eq!(changed(DRIVER, |e| e.thread.budget_us = 999), short);
    assert_eq!(
        changed(DRIVER, |e| {
            e.jobs.shares = seq(vec![share(1, 1_000, 20_000), share(2, 999, 20_000)]);
        }),
        short
    );
    let bad = at(DRIVER, Reason::BadPeriod);
    assert_eq!(changed(DRIVER, |e| e.thread.period_us = 999), bad);
    assert_eq!(changed(DRIVER, |e| e.thread.period_us = 0), bad);
    assert_eq!(
        changed(DRIVER, |e| {
            e.jobs.shares = seq(vec![
                share(1, 1_000, 20_000),
                share(2, 1_000, 3_600_000_001),
            ]);
        }),
        bad
    );
}

// Rule 7.

#[test]
fn rule_7_pages() {
    assert_eq!(
        changed(DRIVER, |e| e.jobs.limit_pages = 127),
        at(DRIVER, Reason::LimitUnderPages)
    );
    // Half of 1 GiB, the headroom and the keep memory included.
    let m = |pages: u32| {
        with(CLIENT, |e| {
            e.jobs.pages = pages;
            e.jobs.limit_pages = u32::MAX;
        })
    };
    let rest = MAX_PAGES as u32 - (3 * 128 + 12 + 4_096);
    assert_eq!(passes(&m(rest)).pages, MAX_PAGES);
    let full = at(CLIENT, Reason::TooManyPages);
    assert_eq!(refusal(&m(rest + 1)), full);
    assert_eq!(refusal(&m(u32::MAX)), full);
    let mut m = m(rest);
    m.store_headroom_pages += 1;
    assert_eq!(refusal(&m), full);
    // The headroom alone, with no entry to refuse.
    let m = |pages: u64| Manifest {
        store_headroom_pages: u32::try_from(pages).unwrap(),
        ..manifest_of(Vec::new())
    };
    assert_eq!(passes(&m(MAX_PAGES)).pages, MAX_PAGES);
    let full = whole(Reason::TooManyPages);
    assert_eq!(refusal(&m(MAX_PAGES + 1)), full);
    assert_eq!(refusal(&m(u32::MAX.into())), full);
}

/// The root server keeps its floor, and can lend a batch above it.
#[test]
fn rule_7_the_headroom_is_more_than_the_floor() {
    let m = |pages: u64| Manifest {
        store_headroom_pages: u32::try_from(pages).unwrap(),
        ..manifest()
    };
    assert_eq!(MIN_HEADROOM_PAGES, 1_024 + 64);
    passes(&m(MIN_HEADROOM_PAGES));
    let short = whole(Reason::ShortHeadroom);
    for pages in [0, 1_024, MIN_HEADROOM_PAGES - 1] {
        assert_eq!(refusal(&m(pages)), short, "{pages}");
    }
}

/// The keep object's page index is reserved with its pages, whatever its
/// size. `kvm`'s own test holds the same numbers against a real index.
#[test]
fn rule_7_keep_memory_has_room_for_its_index() {
    for (pages, index) in [
        (1, 1),
        (64, 1),
        // Six nodes and their root fill a slab page.
        (384, 1),
        (385, 2),
        // 55 nodes and their root fill eight.
        (3_520, 8),
        (3_521, 9),
        (4_096, 10),
        (65_536, 149),
    ] {
        assert_eq!(index_pages(pages), index, "{pages} pages");
        // The nodes over any page of the object, each once.
        let mut nodes = std::collections::HashSet::new();
        let height = (1..=6).find(|h| pages <= 1 << (6 * h)).unwrap();
        for page in 0..pages {
            nodes.extend((1..=height).map(|h| (h, page >> (6 * h))));
        }
        assert_eq!(nodes.len().div_ceil(7) as u64, index, "{pages} pages");

        let mut e = entry("e");
        e.jobs.keep_pages = pages as u32;
        assert_eq!(
            reserved_pages(&e),
            128 + pages + index + KEEP_OTHER_PAGES,
            "{pages} pages"
        );
    }
    assert_eq!(reserved_pages(&entry("e")), 128, "no keep memory");
}

/// The jobs' limits leave a run what the manifest says that it may borrow,
/// as the kernel counts: pages, and the pages of each job's piece.
#[test]
fn a_run_may_borrow_up_to_its_limit() {
    let mut e = entry("e");
    for (service, instance, keep) in [(20, 19, 0), (12, 12, 0), (24, 13, 100)] {
        e.jobs.service_piece_bits = service;
        e.jobs.instance_piece_bits = instance;
        e.jobs.keep_pages = keep;
        let borrowed = u64::from(e.jobs.limit_pages - e.jobs.pages);
        let run = u64::from(e.jobs.pages) + (1 << (instance - 12));
        assert_eq!(instance_limit(&e), run + borrowed);
        let service = reserved_pages(&e) + (1 << (service - 12));
        assert_eq!(service_limit(&e), service + borrowed);
    }
}

// Rule 8.

#[test]
fn rule_8_what_a_spawn_takes() {
    let run = |pages, skeleton, m: &Manifest<'_>| {
        let spawn = |e: &Entry<'_>| (&*e.name == "gate").then_some(Spawn { pages, skeleton });
        let i = Inputs {
            spawn: Some(&spawn),
            ..inputs()
        };
        check(m, &i).map(|_| ())
    };
    let m = manifest();
    assert_eq!(run(128, 1 << 17, &m), Ok(()));
    assert_eq!(
        run(129, 1 << 17, &m),
        Err(at(GATE, Reason::TooFewPages { needed: 129 }))
    );
    let small = Err(at(GATE, Reason::InstancePieceTooSmall));
    assert_eq!(run(128, (1 << 17) + 1, &m), small);
    // A larger capability table takes its place in the piece too: 2^10
    // slots are 24 KiB more than 2^8.
    let m = with(GATE, |e| e.jobs.table_bits = 10);
    assert_eq!(run(1, (1 << 17) - (24 << 10), &m), Ok(()));
    assert_eq!(run(1, (1 << 17) - (24 << 10) + 1, &m), small);
}

// Rule 9.

#[test]
fn rule_9_sizes_there_can_be() {
    let bad = at(DRIVER, Reason::BadSize);
    for bits in [0, 11, 25, 64, 255] {
        assert_eq!(
            changed(DRIVER, |e| e.jobs.service_piece_bits = bits),
            bad,
            "service 2^{bits}"
        );
        assert_eq!(
            changed(DRIVER, |e| e.jobs.instance_piece_bits = bits),
            bad,
            "instance 2^{bits}"
        );
    }
    for bits in [20, 64, 255] {
        assert_eq!(
            changed(DRIVER, |e| e.jobs.keep_slots_bits = bits),
            bad,
            "keep 2^{bits}"
        );
    }
}

#[test]
fn rule_9_the_service_piece_holds_its_parts() {
    let small = at(DRIVER, Reason::ServicePieceTooSmall);
    // The instance's piece leaves no room for its job's record.
    assert_eq!(changed(DRIVER, |e| e.jobs.instance_piece_bits = 18), small);
    // A keep node of 128 KiB takes the half the instance's piece leaves,
    // and leaves none for the record. One of half that fits.
    assert_eq!(changed(DRIVER, |e| e.jobs.keep_slots_bits = 12), small);
    passes(&with(DRIVER, |e| e.jobs.keep_slots_bits = 11));
}

#[test]
fn rule_9_the_bank() {
    // Service pieces of 1 MiB, each with its job's record: 15 fit in 16
    // MiB, and 16 don't.
    let m = |n: usize| {
        let mut m = manifest_of(
            (0..n)
                .map(|i| {
                    let mut e = entry(&format!("e{i}"));
                    e.jobs.service_piece_bits = 20;
                    e.jobs.shares = seq(vec![share(1, 1_000, 100_000)]);
                    e.thread.period_us = 100_000;
                    e
                })
                .collect(),
        );
        m.trusted_core = None;
        m
    };
    assert!(passes(&m(15)).bank <= 1 << BANK_BITS);
    assert_eq!(refusal(&m(16)), at(15, Reason::BankFull));
}

// Rule 10.

#[test]
fn rule_10_what_the_root_server_has_slots_for() {
    // Offered sessions, so that no manager has too many grants: 16 to
    // each of 8 clients.
    let m = |more: bool| {
        let mut e = entries();
        e.truncate(1);
        for c in 0..9 {
            let mut x = entry(&format!("c{c}"));
            x.jobs.shares = seq(vec![share(1, 1_000, 100_000)]);
            x.thread.period_us = 100_000;
            let n = if c < 8 { 16 } else { usize::from(more) };
            x.routes = seq((0..n)
                .map(|r| offered(&format!("o{r}"), "store", 0, 3))
                .collect());
            e.push(x);
        }
        manifest_of(e)
    };
    passes(&m(false));
    assert_eq!(refusal(&m(true)), at(9, Reason::TooManyGiven));
}

#[test]
fn rule_10_endpoints_and_offers() {
    assert_eq!(
        changed(STORE, |e| {
            e.serves = seq(vec![
                served("main", 100),
                served("b", 100),
                served("c", 100),
            ]);
        }),
        at(STORE, Reason::TooManyEndpoints)
    );
    let offers = |n: u16| {
        with(CLIENT, |e| {
            e.routes = seq((0..n)
                .map(|i| offered(&format!("o{i}"), "store", i * 7, 3))
                .collect());
        })
    };
    passes(&offers(3));
    assert_eq!(refusal(&offers(4)), at(STORE, Reason::TooManyOffers));
    // One offer is one interface.
    assert_eq!(
        changed(CLIENT, |e| {
            e.routes = seq(vec![
                offered("a", "store", 0, 3),
                offered("b", "store", 0, 4),
            ]);
        }),
        at(STORE, Reason::OfferMismatch)
    );
}

// Rule 11.

#[test]
fn rule_11_grants() {
    let m = |n: usize| {
        let mut e = entries();
        // One more client, since an entry has at most 16 grants.
        let grants = |n: usize, p: &str| {
            seq((0..n)
                .map(|i| grant(&format!("{p}{i}"), "store", "main"))
                .collect())
        };
        // Its prefixes name the grant that it had.
        unnamed(&mut e[CLIENT]);
        e[CLIENT].grants = grants(8, "a");
        let mut other = entry("other");
        other.grants = grants(n - 8, "b");
        e.push(other);
        manifest_of(e)
    };
    passes(&m(16));
    assert_eq!(refusal(&m(17)), at(STORE, Reason::TooManyGrants));
    // The root server has a grant of the entropy service itself.
    let entropy = |n: usize| {
        use aspis_object_id::well_known;
        let mut e: Vec<_> = m(n).entries.iter().collect();
        e[STORE].role = Some(well_known::ENTROPY_SERVICE);
        manifest_of(e)
    };
    passes(&entropy(15));
    assert_eq!(refusal(&entropy(16)), at(STORE, Reason::TooManyGrants));
    let twice = |major| {
        with(CLIENT, |e| {
            let mut g = grant("files", "store", "main");
            g.allows = seq(vec![
                allowed(1, 1, None),
                allowed(2, 1, None),
                allowed(1, major, Some(vec!["read"])),
            ]);
            e.grants = seq(vec![g]);
        })
    };
    passes(&twice(2));
    assert_eq!(refusal(&twice(1)), at(CLIENT, Reason::AllowedTwice));
}

/// The record's own bounds keep an entry under 64 capabilities, so the
/// check matters only for a table in memory.
#[test]
fn rule_11_a_processs_capabilities() {
    let routes = |n: usize| {
        with(DRIVER, |e| {
            e.routes = seq((0..n)
                .map(|i| route(&format!("r{i}"), Resource::LogWrite))
                .collect());
        })
    };
    passes(&routes(64));
    assert_eq!(
        refusal(&routes(65)),
        at(DRIVER, Reason::TooManyCapabilities)
    );
}

// Rule 12.

#[test]
fn rule_12_one_seed_and_one_pool() {
    let seed = changed(CLIENT, |e| {
        e.routes = seq(vec![route("mine", Resource::Seed)]);
    });
    assert_eq!(seed, at(CLIENT, Reason::SecondSeed));
    let pool = node("asker", |e| {
        e.routes = seq(vec![route("mine", Resource::Pool)]);
    });
    assert_eq!(refusal(&pool), at(place("asker"), Reason::SecondPool));
}

/// The restore eventcount goes to the entropy service and one other entry,
/// each once.
#[test]
fn rule_12_the_restore_eventcount() {
    use aspis_object_id::well_known;
    let m = |service: bool, routes: [usize; 4]| {
        let mut e = entries();
        if service {
            e[DRIVER].role = Some(well_known::ENTROPY_SERVICE);
        }
        for (e, n) in e.iter_mut().zip(routes) {
            let more = (0..n).map(|n| route(&format!("restore{n}"), Resource::RestoreSignal));
            e.routes = seq(e.routes.iter().chain(more).collect());
        }
        manifest_of(e)
    };
    // In the places' order: the store, the service, the gate, the client.
    for passed in [
        [0; 4],
        [0, 1, 0, 0],
        [0, 1, 0, 1],
        [1, 1, 0, 0],
        [0, 0, 1, 0],
    ] {
        passes(&m(true, passed));
    }
    let second = |i| at(i, Reason::SecondRestore);
    assert_eq!(refusal(&m(true, [0, 1, 1, 1])), second(CLIENT));
    assert_eq!(refusal(&m(true, [1, 1, 1, 0])), second(GATE));
    assert_eq!(refusal(&m(true, [0, 2, 0, 0])), second(DRIVER));
    assert_eq!(refusal(&m(true, [0, 0, 0, 2])), second(CLIENT));
    let none = at(CLIENT, Reason::RestoreWithoutService);
    assert_eq!(refusal(&m(false, [0, 0, 0, 1])), none);
}

#[test]
fn rule_12_roles() {
    use aspis_object_id::well_known;
    // A number of an interface, a spare one, and 0.
    for n in [well_known::MANAGER, 0x8fff, 0] {
        assert_eq!(
            changed(DRIVER, |e| e.role = Some(n)),
            at(DRIVER, Reason::UnknownRole),
            "{n:#x}"
        );
    }
    assert_eq!(
        changed(DRIVER, |e| e.role = Some(well_known::CATALOG)),
        at(DRIVER, Reason::DuplicateRole)
    );
    passes(&with(DRIVER, |e| e.role = Some(well_known::NAME_SERVICE)));
}

#[test]
fn rule_12_a_route_has_what_its_resource_needs() {
    let bad = at(DRIVER, Reason::BadRoute);
    let r = |r: Route<'static>| changed(DRIVER, |e| e.routes = seq(vec![r]));
    assert_eq!(r(route("a", Resource::ImageData)), bad);
    assert_eq!(r(image_data(&[])), bad);
    for resource in [Resource::LogWrite, Resource::BootInformation] {
        let names = Route {
            resource,
            ..image_data(&["a.ttf"])
        };
        assert_eq!(r(names), bad);
        let none = Route {
            resource,
            ..image_data(&[])
        };
        assert_eq!(r(none), bad);
    }
    assert_eq!(r(route("a", Resource::SchedControl)), bad);
    assert_eq!(r(route("a", Resource::Offered)), bad);
    assert_eq!(
        r(Route {
            core: Some(0),
            ..route("a", Resource::LogWrite)
        }),
        bad
    );
    assert_eq!(
        r(Route {
            resource: Resource::LogWrite,
            ..offered("a", "store", 0, 3)
        }),
        bad
    );
}

// Rule 13.

#[test]
fn rule_13_a_reboot_entry_is_critical() {
    assert_eq!(
        changed(GATE, |e| e.critical = false),
        at(GATE, Reason::RebootNotCritical)
    );
    // An entry of another class may be critical too.
    passes(&with(DRIVER, |e| e.critical = true));
}

// Rule 29.

/// Gives an entry a cache job, as a storage server's is, and room for it in
/// its service piece.
fn cached(e: &mut Entry<'static>) {
    e.jobs.cache_pages = 256;
    e.jobs.cache_limit_pages = 1_024;
    e.jobs.cache_piece_bits = MIN_CACHE_PIECE_BITS;
    e.jobs.service_piece_bits = 19;
}

/// The manifest whose store has a cache job, changed by `f`.
fn with_cache(f: impl FnOnce(&mut Jobs<'static>)) -> Manifest<'static> {
    with(STORE, |e| {
        cached(e);
        f(&mut e.jobs);
    })
}

/// Why that is refused.
fn cache(f: impl FnOnce(&mut Jobs<'static>)) -> Reason {
    let refused = refusal(&with_cache(f));
    assert_eq!(refused.entry, Some(STORE));
    refused.reason
}

#[test]
fn rule_29_no_cache_job_has_no_sizes() {
    let none = at(DRIVER, Reason::CacheWithoutPages);
    assert_eq!(changed(DRIVER, |e| e.jobs.cache_limit_pages = 1), none);
    assert_eq!(changed(DRIVER, |e| e.jobs.cache_piece_bits = 17), none);
    assert_eq!(cache(|j| j.cache_pages = 0), Reason::CacheWithoutPages);
}

#[test]
fn rule_29_a_cache_jobs_limit_and_piece() {
    let under = Reason::CacheLimitUnderPages;
    assert_eq!(cache(|j| j.cache_limit_pages = 255), under);
    assert_eq!(cache(|j| j.cache_limit_pages = 0), under);
    passes(&with_cache(|j| j.cache_limit_pages = 256));

    // 32 rows of 4 KiB are 128 KiB.
    assert_eq!(MIN_CACHE_PIECE_BITS, 17);
    for bits in [0, 12, 16, 25, 64, 255] {
        let refused = cache(|j| j.cache_piece_bits = bits);
        assert_eq!(refused, Reason::BadCachePiece, "2^{bits}");
    }
    passes(&with_cache(|_| {}));
    let large = |j: &mut Jobs<'_>| {
        j.cache_piece_bits = 22;
        j.service_piece_bits = 23;
    };
    passes(&with_cache(large));
}

/// The cache job's pages and its piece are in every sum.
#[test]
fn rule_29_the_sums_have_the_cache_job() {
    let mut e = entry("e");
    let (parts, reserved, limit) = (service_parts(&e), reserved_pages(&e), service_limit(&e));
    cached(&mut e);
    // The piece, and the untyped memory for the job's record.
    assert_eq!(service_parts(&e), parts + (1 << 17) + (1 << 12));
    assert_eq!(reserved_pages(&e), reserved + 256);
    // Its limit, and the larger piece of the service job: 2^19 for 2^18.
    assert_eq!(service_limit(&e), limit + 1_024 + 64);
    e.jobs.keep_pages = 4;
    assert_eq!(service_limit(&e), limit + 1_024 + 64 + 12);

    // The store's keep node and object, and its two endpoints, are in the
    // piece already: half of 2^18 is the run's.
    let small = Reason::ServicePieceTooSmall;
    assert_eq!(cache(|j| j.service_piece_bits = 18), small);
    // The reserved pages count against what the machine has.
    let much = |j: &mut Jobs<'_>| {
        j.cache_pages = MAX_PAGES as u32;
        j.cache_limit_pages = u32::MAX;
    };
    assert_eq!(cache(much), Reason::TooManyPages);
}

/// A memory server has 32 rows, none of them its own, and keeps one free.
#[test]
fn rule_29_the_memory_servers_rows() {
    let m = |entries: usize, caches: usize, pool: bool| {
        let mut all: Vec<_> = (0..entries)
            .map(|i| {
                let mut e = entry(&format!("e{i}"));
                e.jobs.shares = seq(vec![share(1, 1_000, 200_000)]);
                e.thread.period_us = 200_000;
                e
            })
            .collect();
        if pool {
            all[0].routes = seq(vec![route("pool", Resource::Pool)]);
            all[0].serves = seq(vec![served("main", 100)]);
            (all[0].class, all[0].critical) = (Class::Reboot, true);
        }
        all.iter_mut().rev().take(caches).for_each(cached);
        let mut m = manifest_of(all);
        m.trusted_core = None;
        m
    };
    let many = whole(Reason::TooManyLentJobs);
    // The memory server, and 31 others.
    passes(&m(32, 0, true));
    assert_eq!(refusal(&m(32, 1, true)), many);
    assert_eq!(refusal(&m(31, 2, true)), many);
    passes(&m(31, 1, true));
    passes(&m(30, 2, true));
    // Without one there are no rows to run out.
    passes(&m(32, 1, false));
    assert_eq!(MAX_LENT_JOBS + 1, aspis_memory::settings::ROWS);
}

/// An entry with a cache job comes after the memory server, whose session it
/// needs from its start.
#[test]
fn rule_29_a_cache_job_comes_after_the_memory_server() {
    // The memory server is second, and the entry `cache` has a cache job.
    let m = |cache: usize, pool: bool| {
        let mut all: Vec<_> = (0..3).map(|i| entry(&format!("e{i}"))).collect();
        if pool {
            all[1].routes = seq(vec![route("pool", Resource::Pool)]);
            all[1].serves = seq(vec![served("main", 100)]);
            (all[1].class, all[1].critical) = (Class::Reboot, true);
        }
        cached(&mut all[cache]);
        manifest_of(all)
    };
    let before = at(0, Reason::CacheBeforeMemoryServer);
    assert_eq!(refusal(&m(0, true)), before);
    passes(&m(2, true));
    // Without a memory server the job stays at what it reserves.
    passes(&m(0, false));
}

// Rule 15.

#[test]
fn rule_15_no_deadline_is_zero() {
    let none = at(DRIVER, Reason::NoTime);
    assert_eq!(changed(DRIVER, |e| e.ready_within_ms = 0), none);
    assert_eq!(changed(DRIVER, |e| e.stop_within_ms = 0), none);
    assert_eq!(changed(DRIVER, |e| e.liveness_ms = Some(0)), none);
    passes(&with(DRIVER, |e| {
        e.ready_within_ms = 1;
        e.stop_within_ms = 1;
    }));
    let mut m = manifest();
    m.watchdog = watchdog("nobody", 0);
    assert_eq!(refusal(&m), whole(Reason::NoTime));
    m.watchdog = None;
    passes(&m);
    let open = |within_ms| Condition {
        within_ms,
        ..condition("open", "gate")
    };
    m.conditions = seq(vec![open(0)]);
    assert_eq!(refusal(&m), whole(Reason::NoTime));
    m.conditions = seq(vec![open(1)]);
    passes(&m);
}

// Rule 16.

#[test]
fn rule_16_a_task_that_ends_makes_no_condition() {
    let once = |e: &mut Entry<'static>| e.class = Class::Once;
    assert_eq!(changed(GATE, once), at(GATE, Reason::ConditionOfOnce));
    // It may still be waited for.
    passes(&with(DRIVER, once));
}

/// After its clean exit nothing starts it again, and who needs it waits for
/// good.
#[test]
fn rule_16_a_task_that_ends_is_no_manager() {
    let once = |e: &mut Entry<'static>| e.class = Class::Once;
    let not = at(STORE, Reason::ManagerOfOnce);
    assert_eq!(changed(STORE, once), not);
    // By a grant alone, and by an offered session alone.
    let mut e = entries();
    once(&mut e[STORE]);
    let grants = std::mem::take(&mut e[CLIENT].grants);
    e[CLIENT].namespace = Seq::default();
    e[CLIENT].systype = None;
    assert_eq!(refusal(&manifest_of(e.clone())), not);
    e[CLIENT].routes = Seq::default();
    passes(&manifest_of(e.clone()));
    e[CLIENT].grants = grants;
    assert_eq!(refusal(&manifest_of(e)), not);
}

// Rules 17 to 22, a shutdown's.

/// Changes the entry `name` of [`node_of`]'s manifest.
fn node(name: &str, f: impl FnOnce(&mut Entry<'static>)) -> Manifest<'static> {
    let mut e = servers();
    f(&mut e[place(name)]);
    node_of(e)
}

/// The rows that other chunks plan pass: the key service (C25), a client of
/// storage and of the entropy service, stops with the servers; and the
/// memory server (C73) never stops, and has a liveness check. Its row passes
/// a shutdown's rules and supervision's together: 13, 17, 21, 31 and 32.
#[test]
fn the_planned_servers_pass() {
    passes(&node("keys", |e| {
        assert_eq!(e.stops, StopPhase::Server);
        assert!(e.lifecycle && e.never_debug);
        assert_eq!((e.grants.len(), e.routes.len()), (2, 1));
    }));
    passes(&node("memory", |e| {
        assert_eq!(e.stops, StopPhase::Last);
        assert_eq!((e.lifecycle, e.liveness_ms), (true, Some(20_000)));
        assert_eq!((e.class, e.critical), (Class::Reboot, true));
    }));
    // The key service can't wait for the phase of the secrets: storage,
    // which it uses, stops before.
    assert_eq!(
        refusal(&node("keys", |e| e.stops = StopPhase::Secrets)),
        at(place("keys"), Reason::StopsAfter)
    );
}

#[test]
fn rule_10_lifecycle_is_an_offer() {
    let gate = |routes: &[(u16, u8)]| {
        let mut e = entries();
        e[GATE].serves = seq(vec![served("main", 100)]);
        e[GATE].lifecycle = true;
        e[GATE].stop_within_ms = 1_000;
        let offers = routes.iter().enumerate();
        e[CLIENT].routes = seq(offers
            .map(|(i, &(number, n))| offered(&format!("o{i}"), "gate", number, n))
            .collect());
        manifest_of(e)
    };
    passes(&gate(&[(1, 3), (2, 4)]));
    assert_eq!(
        refusal(&gate(&[(1, 3), (2, 4), (3, 5)])),
        at(GATE, Reason::TooManyOffers)
    );
    // Its number is taken.
    assert_eq!(refusal(&gate(&[(0, 3)])), at(GATE, Reason::OfferMismatch));
    // The session is served somewhere.
    assert_eq!(
        changed(DRIVER, |e| e.lifecycle = true),
        at(DRIVER, Reason::UnknownEndpoint)
    );
}

#[test]
fn rule_17_nobody_stops_after_what_it_uses() {
    let late = |i| at(i, Reason::StopsAfter);
    // By its grant, and by its offered session.
    let device = |e: &mut Entry<'static>| e.stops = StopPhase::Device;
    assert_eq!(
        changed(CLIENT, |e| {
            device(e);
            e.routes = Seq::default();
        }),
        late(CLIENT)
    );
    assert_eq!(
        changed(CLIENT, |e| {
            device(e);
            e.grants = Seq::default();
            (e.namespace, e.systype) = (Seq::default(), None);
        }),
        late(CLIENT)
    );
    // Together with it, the client must be the later one.
    let mut e = entries();
    e[STORE].start = Start::OnRequest;
    e[STORE].jobs.keep_slots_bits = 0;
    e[GATE].waits = Seq::default();
    e.swap(STORE, CLIENT);
    e[STORE].waits = Seq::default();
    let of = |stops: StopPhase| {
        let mut e = e.clone();
        e[CLIENT].stops = stops;
        manifest_of(e)
    };
    assert_eq!(refusal(&of(StopPhase::Server)), late(STORE));
    passes(&of(StopPhase::Storage));
    // One that no phase stops may use anybody, and be used by anybody.
    passes(&with(CLIENT, |e| e.stops = StopPhase::Last));
    passes(&with(STORE, |e| e.stops = StopPhase::Last));
}

/// A main thread at `priority`, in a process that may run at `max_priority`
/// and calls servers at `calls_at`.
fn calling(priority: u8, max_priority: u8, calls_at: u8) -> Thread {
    Thread {
        priority,
        max_priority,
        calls_at,
        ..entry("any").thread
    }
}

#[test]
fn rule_18_the_root_servers_holders() {
    let holders = |n: usize| {
        let mut e: Vec<_> = (0..n).map(|i| entry(&format!("e{i}"))).collect();
        for e in &mut e {
            e.routes = seq(vec![route("root", Resource::RootInterface)]);
        }
        manifest_of(e)
    };
    passes(&holders(4));
    assert_eq!(refusal(&holders(5)), at(4, Reason::TooManyRootHolders));
    // The power key's routes count with them, also of one entry with both.
    let mixed = |others: usize| {
        let mut e: Vec<_> = (0..=others).map(|i| entry(&format!("e{i}"))).collect();
        for e in &mut e {
            e.routes = seq(vec![route("root", Resource::RootInterface)]);
        }
        e[0].stops = StopPhase::Last;
        e[0].thread = calling(101, 101, 101);
        e[0].routes = seq(vec![
            route("root", Resource::RootInterface),
            route("key", Resource::PowerKey),
        ]);
        manifest_of(e)
    };
    passes(&mixed(2));
    assert_eq!(refusal(&mixed(3)), at(3, Reason::TooManyRootHolders));
}

/// Whoever says that the power key was pressed again must run for as long
/// as a shutdown does.
#[test]
fn rule_25_the_power_keys_driver_never_stops() {
    let key = place("power-key");
    passes(&node("power-key", |e| assert_eq!(e.stops, StopPhase::Last)));
    for stops in [
        StopPhase::Workload,
        StopPhase::Server,
        StopPhase::Storage,
        StopPhase::Device,
    ] {
        assert_eq!(
            refusal(&node("power-key", |e| {
                e.grants = Seq::default();
                e.stops = stops;
            })),
            at(key, Reason::PowerKeyStops),
            "{stops:?}"
        );
    }
    // One with the other route may stop when it likes.
    passes(&node("power-key", |e| {
        e.stops = StopPhase::Device;
        e.routes = seq(vec![route("root", Resource::RootInterface)]);
    }));
}

/// Both routes lead to one endpoint, whose callers wait by priority. So
/// whoever may only ask for a shutdown must not be able to hold up the power
/// key's calls.
#[test]
fn rule_26_nobody_holds_the_power_key_up() {
    // The key's driver and another entry, in both orders.
    let of = |key: Thread, other: Thread, resource, first: bool| {
        let mut k = entry("key");
        k.stops = StopPhase::Last;
        k.thread = key;
        k.routes = seq(vec![route("key", Resource::PowerKey)]);
        let mut o = entry("other");
        o.thread = other;
        o.routes = seq(vec![route("root", resource)]);
        manifest_of(if first { vec![k, o] } else { vec![o, k] })
    };
    let asks = Resource::RootInterface;
    for first in [true, false] {
        let late = at(usize::from(!first), Reason::PowerKeyWaits);
        for (key, other, ok) in [
            (calling(101, 101, 101), calling(100, 100, 100), true),
            (calling(100, 100, 100), calling(100, 100, 100), false),
            (calling(64, 64, 64), calling(200, 200, 200), false),
            // What the other's threads may run at counts, whatever it says
            // that they do.
            (calling(101, 101, 101), calling(50, 101, 50), false),
            // And of the key's, where it calls, and what its main thread
            // runs at. A thread for its interrupt may run higher.
            (calling(90, 200, 90), calling(100, 100, 100), false),
            (calling(150, 200, 90), calling(100, 100, 100), false),
            (calling(90, 200, 200), calling(100, 100, 100), false),
            (calling(150, 200, 150), calling(100, 100, 100), true),
        ] {
            let m = of(key.clone(), other.clone(), asks, first);
            if ok {
                passes(&m);
            } else {
                assert_eq!(refusal(&m), late, "{key:?} {other:?}");
            }
        }
        // Another driver of a power key has the same right, and one without
        // either route doesn't call there.
        let high = calling(200, 200, 200);
        let mut m = of(calling(64, 64, 64), high, Resource::PowerKey, first);
        let mut e = m.entries.iter().collect::<Vec<_>>();
        e[usize::from(first)].stops = StopPhase::Last;
        m.entries = seq(e.clone());
        passes(&m);
        e[usize::from(first)].routes = Seq::default();
        m.entries = seq(e);
        passes(&m);
    }
}

/// In a shutdown the boot thread gives its share to the thread that runs
/// it, by the kernel's own arithmetic, and to nobody else.
/// The entry `gate` of [`entries`], which serves passively at `serves_at`
/// with a main thread at 100 that has 1 ms in 100 ms, and a share of `budget`
/// in 100 ms.
fn passive(serves_at: u8, by_main: bool, budget: u32) -> Manifest<'static> {
    with(GATE, |e| {
        e.serves = seq(vec![Served {
            passive: true,
            by_main,
            ..served("main", serves_at)
        }]);
        e.thread.period_us = 100_000;
        e.jobs.shares = seq(vec![share(1, budget, 100_000)]);
    })
}

#[test]
fn rule_30_a_passive_server_has_a_guardian() {
    passes(&passive(99, false, 2_000));
    let by_main = at(GATE, Reason::PassiveByMain);
    assert_eq!(refusal(&passive(99, true, 2_000)), by_main);
    let high = at(GATE, Reason::PassiveTooHigh);
    assert_eq!(refusal(&passive(100, false, 2_000)), high);
}

/// The room is on the main thread's core, and of a whole shortest budget.
#[test]
fn rule_30_the_spare_context_has_room() {
    let short = |cores| at(GATE, Reason::NoSpareShare { cores });
    assert_eq!(refusal(&passive(99, false, 1_999)), short(1));
    // Room on another core does nothing where there are two.
    let mut e = entries();
    let one = passive(99, false, 1_000);
    e[GATE] = one.entries.iter().nth(GATE).expect("it");
    e[GATE].jobs.shares = seq(vec![share(1, 1_000, 100_000), share(2, 1_000, 100_000)]);
    let m = manifest_of(e);
    assert_eq!(refusal(&m), short(2));
    on(&m, Cores::Online(1), Flavor::Test).expect("room");
    // Without a passive endpoint, nothing is wanted.
    passes(&with(GATE, |e| e.thread.budget_us = 1_000));
}

#[test]
fn a_shutdown_takes_the_boot_threads_share() {
    use aspis_boot::check::{BOOT_LEFT, ROOT_SHARES, RUNNER_SHARE};
    use ksched::share::{Share, Used};
    let (budget, period) = ROOT_SHARES[0];
    let boot = Share::new(budget.into(), period.into());
    let used = [BOOT_LEFT, RUNNER_SHARE]
        .iter()
        .fold(Used::EMPTY, |u, &(b, p)| {
            u.admit(boot, b.into(), p.into()).expect("it fits")
        });
    // Nothing is left over.
    assert!(used.admit(boot, 1, 10_000).is_err());
}

/// The phases and the root server's own work together take 240 s at the most.
/// That is a constant here, and not the crate's: whoever changes that one looks
/// at this test, and at what the project owner allowed.
#[test]
fn rule_19_the_phases_times() {
    use aspis_boot::shutdown::{LONGEST_MS, Stops, WORK_MS};
    assert_eq!(LONGEST_MS, 240_000);
    // What the phases may have together.
    let most = 240_000 - u32::try_from(WORK_MS).expect("it fits");
    // Nobody is asked to stop.
    let quiet = with(GATE, |e| (e.lifecycle, e.liveness_ms) = (false, None));
    let m = |ms: [u32; 9]| with_phases(quiet.clone(), ms);
    passes(&m([0, 0, 0, 0, 0, 0, 500, 500, 0]));
    let long = whole(Reason::LongPhase);
    for phase in 0..9 {
        let mut ms = [1_000; 9];
        // One phase may have all that the others leave it.
        ms[phase] = most - 8_000;
        let longest = m(ms);
        passes(&longest);
        assert_eq!(Stops::of(&longest, 1).begin(None, 0).longest_ms(), 240_000);
        ms[phase] += 1;
        assert_eq!(refusal(&m(ms)), long, "phase {}", phase + 1);
        ms[phase] = 499;
        if phase == 6 || phase == 7 {
            assert_eq!(refusal(&m(ms)), whole(Reason::ShortPhase));
        } else {
            passes(&m(ms));
        }
    }
    // No sum overflows.
    assert_eq!(refusal(&m([u32::MAX; 9])), long);
}

#[test]
fn rule_20_the_questions_fit_in_their_phase() {
    let too_long = |name: &str| at(place(name), Reason::StopsTooLong);
    // Storage has three phases' time, 60 s.
    passes(&node("storage", |e| e.stop_within_ms = 60_000));
    assert_eq!(
        refusal(&node("storage", |e| e.stop_within_ms = 60_001)),
        too_long("storage")
    );
    // The devices share theirs: `pcie` has 2 s of the 5 s, and `disk`,
    // which comes later in the manifest, the rest.
    passes(&node("disk", |e| e.stop_within_ms = 3_000));
    assert_eq!(
        refusal(&node("disk", |e| e.stop_within_ms = 3_001)),
        too_long("disk")
    );
    // One that isn't asked takes none of it: it has no session, or its
    // phase asks nobody, or no phase stops it.
    passes(&node("devices", |e| e.stop_within_ms = u32::MAX));
    passes(&node("memory", |e| e.stop_within_ms = u32::MAX));
    passes(&node("asker", |e| {
        e.serves = seq(vec![served("main", 99)]);
        e.lifecycle = true;
        e.stop_within_ms = u32::MAX;
    }));
}

#[test]
fn rule_21_secrets_are_cleared() {
    assert_eq!(
        refusal(&node("entropy", |e| e.never_debug = false)),
        at(place("entropy"), Reason::SecretsNotCleared)
    );
}

/// The memory server and the watchdog's driver serve until the power goes,
/// so a shutdown may not end their jobs to clear them.
#[test]
fn rule_21_what_only_the_power_ends_is_not_cleared() {
    for name in ["memory", "watchdog"] {
        assert_eq!(
            refusal(&node(name, |e| e.never_debug = true)),
            at(place(name), Reason::LastCleared)
        );
    }
}

/// Whoever held such a session could stop a server under its clients.
#[test]
fn rule_23_only_the_root_server_stops_a_server() {
    use aspis_boot::check::LIFECYCLE_OFFER;
    let (own, id, _) = LIFECYCLE_OFFER;
    // By the entry's own offer or by one that a route makes up, whatever
    // the number and the major.
    for lifecycle in [true, false] {
        for (number, major) in [(own, 1), (own, 2), (1, 1)] {
            let mut e = entries();
            e[GATE].serves = seq(vec![served("main", 100)]);
            e[GATE].lifecycle = lifecycle;
            e[GATE].liveness_ms = None;
            let mut r = offered("o", "gate", number, 3);
            let offer = r.offer.as_mut().expect("an offer");
            (offer.interface, offer.major) = (id, major);
            e[CLIENT].routes = seq(vec![r]);
            assert_eq!(
                refusal(&manifest_of(e)),
                at(CLIENT, Reason::GivesLifecycle),
                "{lifecycle} {number} {major}"
            );
        }
    }
    // By a grant to bind it.
    let mut e = entries();
    let mut a = allowed(3, 1, None);
    a.interface = id;
    let mut g = grant("g", "store", "main");
    g.allows = seq(vec![allowed(3, 1, None), a]);
    e[CLIENT].grants = seq(vec![g]);
    assert_eq!(refusal(&manifest_of(e)), at(CLIENT, Reason::GivesLifecycle));
}

/// The memory server serves every job, so its end reboots the node, and its
/// callers wait for no thread below them.
#[test]
fn rule_27_the_memory_server() {
    let is = |f: fn(&mut Entry<'static>), reason| {
        assert_eq!(refusal(&node("memory", f)), at(place("memory"), reason));
    };
    is(|e| e.class = Class::Restart, Reason::PoolNotReboot);
    is(|e| e.class = Class::Once, Reason::PoolNotReboot);
    is(|e| e.critical = false, Reason::RebootNotCritical);
    // Without a session to stop it, so that the pool alone asks for one.
    let quiet = |serves: Vec<Served<'static>>| {
        let mut e = servers();
        e[place("memory")].lifecycle = false;
        e[place("memory")].liveness_ms = None;
        e[place("memory")].serves = seq(serves);
        e[place("storage")].grants = seq(Vec::new());
        with_phases(manifest_of(e), PHASES_MS)
    };
    passes(&quiet(vec![served("main", 100)]));
    assert_eq!(
        refusal(&quiet(vec![])),
        at(place("memory"), Reason::UnknownEndpoint)
    );
    // The lowest of its endpoints counts, for the root server and for the
    // others: the first in the table is refused.
    let two = |low| quiet(vec![served("main", 100), served("calls", low)]);
    assert_eq!(
        refusal(&two(BOOT_PRIORITY - 1)),
        at(place("memory"), Reason::ServesRootTooLow)
    );
    assert_eq!(
        refusal(&two(99)),
        at(place("entropy"), Reason::ServedTooLow)
    );
    // Its own threads don't call it.
    passes(&node("memory", |e| {
        e.thread.max_priority = 130;
        e.thread.calls_at = 130;
    }));
    let high = node("asker", |e| {
        e.thread.max_priority = 101;
        e.thread.calls_at = 101;
        e.grants = seq(Vec::new());
    });
    assert_eq!(refusal(&high), at(place("asker"), Reason::ServedTooLow));
}

#[test]
fn rule_28_the_low_watermark() {
    let with = |low, headroom| {
        let mut m = node("memory", |_| {});
        m.memory.low_watermark_pages = low;
        m.store_headroom_pages = headroom;
        m
    };
    passes(&with(3_072, 3_072));
    passes(&with(3_072, 4_096));
    assert_eq!(refusal(&with(3_071, 4_096)), whole(Reason::LowWatermark));
    assert_eq!(
        refusal(&with(4_096, 4_095)),
        whole(Reason::HeadroomUnderWatermark)
    );
    // Nothing reads it without a memory server.
    let mut m = manifest();
    m.memory.low_watermark_pages = 0;
    passes(&m);
    // The server refuses what the manifest's check would let through.
    use aspis_memory::settings;
    assert_eq!(MIN_LOW_WATERMARK_PAGES, settings::MIN_LOW_WATERMARK_PAGES);
    assert_eq!(FLOOR_PAGES, settings::KEPT_PAGES);
}

/// Production's bound is 160 MiB, and a test build's is larger.
#[test]
fn rule_22_what_a_shutdown_clears_has_a_bound() {
    assert_eq!(Flavor::Production.max_cleared_pages(), 40_960);
    assert_eq!(Flavor::Test.max_cleared_pages(), 81_920);
    for flavor in [Flavor::Production, Flavor::Test] {
        let most = flavor.max_cleared_pages() as u32;
        let inputs = Inputs { flavor, ..inputs() };
        let passes = |m: &Manifest<'_>| {
            check(m, &inputs).expect("passes");
        };
        let refusal = |m: &Manifest<'_>| check(m, &inputs).expect_err("refused");
        // `gate` alone is marked. Its piece isn't counted.
        let m = |limit: u32, keep: u32| {
            with(GATE, |e| {
                e.jobs.limit_pages = limit;
                e.jobs.keep_pages = keep;
            })
        };
        passes(&m(most, 0));
        let much = at(GATE, Reason::TooMuchToClear);
        assert_eq!(refusal(&m(most + 1, 0)), much);
        // Its keep memory is, and what goes with it.
        let keep = most - 64 - 1 - KEEP_OTHER_PAGES as u32;
        passes(&m(keep, 64));
        assert_eq!(refusal(&m(keep + 1, 64)), much);
        // All the marked ones count together.
        let mut e = entries();
        e[GATE].jobs.limit_pages = most - 512;
        e[CLIENT].never_debug = true;
        passes(&manifest_of(e.clone()));
        e[CLIENT].jobs.limit_pages = 513;
        assert_eq!(refusal(&manifest_of(e)), at(CLIENT, Reason::TooMuchToClear));
        // Those that aren't don't.
        passes(&with(DRIVER, |e| e.jobs.limit_pages = most + 20_000));
    }
}

// Rule 24.

#[test]
fn rule_24_a_namespace() {
    let of = |prefixes: Vec<Prefix<'static>>| {
        with(CLIENT, |e| {
            e.namespace = seq(prefixes);
            e.systype = None;
        })
    };
    let refused = |prefixes, reason| {
        assert_eq!(refusal(&of(prefixes)), at(CLIENT, reason));
    };
    // The roots, and any order; one grant may have several.
    passes(&of(vec![]));
    passes(&of(vec![prefix(b"/", "files")]));
    passes(&of(vec![
        prefix(b"/tmp", "files"),
        prefix(b"//", "files"),
        prefix(b"/", "files"),
    ]));
    const LONG: &[u8; 48] = b"/456789012345678901234567890123456789012345678 X";
    const LONGER: &[u8; 49] = b"/456789012345678901234567890123456789012345678 XY";
    passes(&of(vec![prefix(LONG, "files")]));

    for path in [
        &b""[..],
        b"tmp",
        b"/tmp/",
        b"///",
        b"/a//b",
        b"/a/./b",
        b"/a/..",
        b"/a\0",
        LONGER,
    ] {
        refused(vec![prefix(path, "files")], Reason::BadPrefix);
        let second = vec![prefix(b"/", "files"), prefix(path, "files")];
        refused(second, Reason::BadPrefix);
    }
    let twice = |a, b| {
        vec![
            prefix(a, "files"),
            prefix(b"/z", "files"),
            prefix(b, "files"),
        ]
    };
    refused(twice(b"/", b"/"), Reason::DuplicatePrefix);
    refused(twice(b"/tmp", b"/tmp"), Reason::DuplicatePrefix);
    passes(&of(twice(b"/tmp", b"/tmpx")));
    // A grant of the entry's own: no offered session, no other's, no name
    // that nothing has.
    for name in ["session", "file", "filesx", ""] {
        refused(vec![prefix(b"/", name)], Reason::UnknownGrant);
    }
    let of_store = at(STORE, Reason::UnknownGrant);
    let theirs = |e: &mut Entry<'static>| e.namespace = seq(vec![prefix(b"/", "files")]);
    assert_eq!(changed(STORE, theirs), of_store);

    // As many as a startup block carries.
    let paths: [&[u8]; 9] = [
        b"/0", b"/1", b"/2", b"/3", b"/4", b"/5", b"/6", b"/7", b"/8",
    ];
    let many = |n: usize| -> Vec<Prefix<'static>> {
        paths[..n].iter().map(|p| prefix(p, "files")).collect()
    };
    passes(&of(many(8)));
    refused(many(9), Reason::TooManyPrefixes);
}

#[test]
fn rule_24_a_systype_needs_a_prefix() {
    for systype in [Systype::Native, Systype::Posix] {
        assert_eq!(
            changed(DRIVER, |e| e.systype = Some(systype)),
            at(DRIVER, Reason::SystypeAlone)
        );
        passes(&with(CLIENT, |e| e.systype = Some(systype)));
    }
    passes(&with(CLIENT, |e| e.systype = None));
}

/// `//` is the realms' root, and `/` the node's own. A prefix for the one never
/// gets a grant for the other, which the grant's role alone tells apart.
#[test]
fn rule_36_a_prefix_leads_to_its_root() {
    use aspis_boot::check::{NETWORK_ROLE, TRUSTED_ROLE};
    use aspis_object_id::well_known;
    let of = |manager_role, path, role, object| {
        let mut e = entries();
        e[STORE].role = Some(manager_role);
        e[CLIENT].grants = seq(vec![Grant {
            role,
            object,
            ..grant("tree", "store", "main")
        }]);
        e[CLIENT].namespace = seq(vec![prefix(path, "tree")]);
        manifest_of(e)
    };
    let names = |path, role| of(well_known::NAME_SERVICE, path, role, None);
    let wrong = at(CLIENT, Reason::WrongRoot);
    const NETWORK: Option<u32> = Some(NETWORK_ROLE);
    for path in [&b"//"[..], b"//example.org", b"//example.org/apps"] {
        passes(&names(path, NETWORK));
        for role in [None, Some(0), Some(TRUSTED_ROLE), Some(3)] {
            assert_eq!(refusal(&names(path, role)), wrong, "{path:?} {role:?}");
        }
    }
    for path in [&b"/"[..], b"/tmp", b"/a/b"] {
        for role in [None, Some(TRUSTED_ROLE)] {
            passes(&names(path, role));
        }
        for role in [NETWORK, Some(0), Some(3)] {
            assert_eq!(refusal(&names(path, role)), wrong, "{path:?} {role:?}");
        }
    }
    // The second prefix of an entry too.
    let mut e: Vec<_> = names(b"/", None).entries.iter().collect();
    e[CLIENT].namespace = seq(vec![prefix(b"/", "tree"), prefix(b"//", "tree")]);
    assert_eq!(refusal(&manifest_of(e)), wrong);
    // A directory that the grant names may be put anywhere, and other
    // managers' roles mean what they say.
    for path in [&b"/"[..], b"//"] {
        for role in [None, NETWORK, Some(7)] {
            let object = Some(interface(9));
            passes(&of(well_known::NAME_SERVICE, path, role, object));
            passes(&of(well_known::CATALOG, path, role, None));
        }
    }
}

/// The manifest's bounds are the startup block's, and so are its values of
/// `SYSTYPE`.
#[test]
fn a_namespace_fits_the_startup_block() {
    use aspis_boot::manifest::consts::{MAX_PREFIX, MAX_PREFIXES};
    assert_eq!(MAX_PREFIXES as usize, aspis_startup_block::MAX_PREFIXES);
    assert_eq!(MAX_PREFIX as usize, aspis_startup_block::MAX_PREFIX);
}

// Rules 31 to 35, supervision's.

#[test]
fn rule_31_a_liveness_check_has_a_session_and_time() {
    let live = |ms, lifecycle| {
        move |e: &mut Entry<'static>| {
            e.serves = seq(vec![served("main", 100)]);
            (e.liveness_ms, e.lifecycle) = (Some(ms), lifecycle);
            e.stop_within_ms = 1_000;
        }
    };
    passes(&with(DRIVER, live(4_000, true)));
    let short = at(DRIVER, Reason::ShortLiveness);
    assert_eq!(changed(DRIVER, live(3_999, true)), short);
    let unasked = at(DRIVER, Reason::LivenessNotAsked);
    assert_eq!(changed(DRIVER, live(4_000, false)), unasked);
    // Also where no phase of a shutdown asks it.
    for stops in [StopPhase::Workload, StopPhase::Last] {
        let of = |lifecycle| {
            let set = live(4_000, lifecycle);
            move |e: &mut Entry<'static>| {
                set(e);
                e.stops = stops;
            }
        };
        passes(&with(DRIVER, of(true)));
        assert_eq!(changed(DRIVER, of(false)), unasked);
    }
}

#[test]
fn rule_32_a_critical_entry_needs_critical_ones() {
    // `keys` has grants of storage and of the entropy service, and a session
    // that storage offers. All are critical, down to the device manager.
    let needs = |name: &str| at(place(name), Reason::NeedsUncritical);
    passes(&node("keys", |e| assert!(e.critical)));
    for (manager, client) in [
        ("devices", "watchdog"),
        ("pcie", "disk"),
        ("disk", "storage"),
        ("storage", "keys"),
    ] {
        let refused = refusal(&node(manager, |e| e.critical = false));
        assert_eq!(refused, needs(client), "{manager}");
    }
    // By its grants alone, and by its offered session alone.
    let mut e = servers();
    e[place("storage")].critical = false;
    let keys = &mut e[place("keys")];
    let (grants, routes) = (keys.grants.clone(), keys.routes.clone());
    keys.routes = Seq::default();
    assert_eq!(refusal(&node_of(e.clone())), needs("keys"));
    let keys = &mut e[place("keys")];
    keys.grants = Seq::default();
    passes(&node_of(e.clone()));
    e[place("keys")].routes = routes;
    assert_eq!(refusal(&node_of(e.clone())), needs("keys"));
    // One that isn't critical may need anybody.
    e[place("keys")].grants = grants;
    e[place("keys")].critical = false;
    passes(&node_of(e));

    // By a condition: only its maker can meet it.
    let of = |waits: Wait<'static>, critical: bool| {
        let mut e = entries();
        (e[GATE].class, e[GATE].critical) = (Class::Restart, critical);
        e[DRIVER].critical = true;
        e[DRIVER].start = Start::InOrder;
        e[DRIVER].waits = seq(vec![waits]);
        e[CLIENT].waits = Seq::default();
        e.swap(DRIVER, GATE);
        manifest_of(e)
    };
    // They changed places.
    let driver = GATE;
    let open = || Wait::Condition(s("open"));
    passes(&of(open(), true));
    let refused = refusal(&of(open(), false));
    assert_eq!(refused, at(driver, Reason::NeedsUncritical));
    // To be ready is another matter: the wait may end without it.
    passes(&of(Wait::Ready(s("gate")), false));
}

#[test]
fn rule_33_only_a_restart_entry_starts_again_with_its_manager() {
    let class = |c: Class, with: bool| {
        move |e: &mut Entry<'static>| {
            let mut g = grant("files", "store", "main");
            g.restart_with = with;
            e.grants = seq(vec![g]);
            e.class = c;
        }
    };
    passes(&with(CLIENT, class(Class::Restart, true)));
    passes(&with(CLIENT, class(Class::Once, false)));
    let not = at(CLIENT, Reason::RestartWithClass);
    assert_eq!(changed(CLIENT, class(Class::Once, true)), not);
    let mut e = entries();
    class(Class::Reboot, true)(&mut e[CLIENT]);
    (e[CLIENT].critical, e[STORE].critical) = (true, true);
    assert_eq!(refusal(&manifest_of(e)), not);
}

/// An entry that starts without a manager may come before it, stop after it, be
/// critical where it isn't, and run on fewer cores. All else that a grant needs
/// holds for it too.
#[test]
fn rule_43_a_start_without_a_manager() {
    let of = |change: fn(&mut Grant<'static>, &mut [Entry<'static>])| {
        let mut e = vec![entry("client"), entry("store")];
        e[1].serves = seq(vec![served("main", 100)]);
        let mut g = grant("files", "store", "main");
        g.start_without = true;
        change(&mut g, &mut e);
        e[0].grants = seq(vec![g]);
        manifest_of(e)
    };
    let because = |reason| at(0, reason);
    passes(&of(|_, _| {}));
    let needs = refusal(&of(|g, _| g.start_without = false));
    assert_eq!(needs, because(Reason::NotEarlier));
    passes(&of(|_, e| {
        (e[0].critical, e[1].fewest_cores) = (true, 2);
        e[0].stops = StopPhase::Device;
    }));
    let both = refusal(&of(|g, _| g.restart_with = true));
    assert_eq!(both, because(Reason::StartWithoutRestart));
    let unknown = refusal(&of(|g, _| g.manager = s("nobody")));
    assert_eq!(unknown, because(Reason::UnknownEntry));
    let low = refusal(&of(|_, e| {
        let t = &mut e[0].thread;
        (t.priority, t.max_priority, t.calls_at) = (120, 120, 120);
    }));
    assert_eq!(low, because(Reason::ServedTooLow));
}

#[test]
fn rule_34_a_restart_bound() {
    let bound = |restarts, window_ms, backoff_ms| {
        move |e: &mut Entry<'static>| {
            e.restart_bound = Some(RestartBound {
                restarts,
                window_ms,
                backoff_ms,
            });
        }
    };
    for (restarts, window, backoff, good) in [
        (1, 1_000, 10, true),
        (1, 60_000, 30_000, true),
        (3, 60_000, 4_285, true),
        (8, 5_100, 10, true),
        (0, 60_000, 100, false),
        (9, 60_000, 100, false),
        (3, 999, 100, false),
        (3, 60_000, 9, false),
        (3, 60_000, 60_001, false),
    ] {
        let f = bound(restarts, window, backoff);
        if good {
            passes(&with(DRIVER, f));
        } else {
            let bad = at(DRIVER, Reason::BadRestartBound);
            assert_eq!(changed(DRIVER, f), bad, "{restarts} {window} {backoff}");
        }
    }
    // Its waits take more than half of the window.
    for (restarts, window, backoff) in [
        (1, 60_000, 30_001),
        (3, 60_000, 4_286),
        (3, 60_000, 60_000),
        (5, 60_000, 2_000),
        (8, 60_000, 250),
        (8, 5_099, 10),
        (8, u32::MAX, u32::MAX),
    ] {
        let long = at(DRIVER, Reason::LongRestartWaits);
        let f = bound(restarts, window, backoff);
        assert_eq!(changed(DRIVER, f), long, "{restarts} {window} {backoff}");
    }
    let b = &aspis_boot::supervise::DEFAULT_BOUND;
    passes(&with(DRIVER, bound(b.restarts, b.window_ms, b.backoff_ms)));
}

/// The hardware waits for two of the watchdog's times, and a quarter of one may
/// have passed when a step begins. The numbers are written out here: a step of
/// 103.5 s with a watchdog of 60 s.
#[test]
fn rule_44_no_step_outlasts_the_watchdog() {
    use aspis_boot::guard::longest_step_ms;
    use aspis_boot::shutdown::slow_clear_ms;
    assert_eq!(longest_step_ms(60_000), 103_500);
    assert_eq!(longest_step_ms(5_000), 7_250);
    assert_eq!((longest_step_ms(0), longest_step_ms(800)), (0, 0));
    assert_eq!(longest_step_ms(u32::MAX), 7 * (1 << 30) - 1 - 1_500);

    let outlasts = |name: &str| at(place(name), Reason::OutlastsWatchdog);
    let of = |name: &str, f: &dyn Fn(&mut Entry<'static>)| {
        let mut e = servers();
        f(&mut e[place(name)]);
        // Storage's phase has more than a watchdog of 60 s has for one step.
        let mut ms = PHASES_MS;
        ms[3] = 120_000;
        with_phases(node_of(e), ms)
    };
    let stops = |ms: u32| move |e: &mut Entry<'static>| e.stop_within_ms = ms;
    passes(&of("storage", &stops(103_500)));
    assert_eq!(
        refusal(&of("storage", &stops(103_501))),
        outlasts("storage")
    );
    // Without a watchdog nothing resets the node.
    passes(&Manifest {
        watchdog: None,
        ..of("storage", &stops(103_501))
    });
    // One that nobody asks may say what it likes.
    passes(&of("memory", &stops(u32::MAX)));
    passes(&of("devices", &stops(u32::MAX)));

    // What an entry with secrets may hold takes as long to clear, whether the
    // entry is asked or not. A watchdog of 20 s has 33.5 for it: 33,000 pages.
    let holds = |pages: u32, cache: u32, asked: bool| {
        let mut e = servers();
        let i = place("disk");
        (e[i].lifecycle, e[i].jobs.limit_pages) = (asked, pages);
        if !asked {
            e[i].liveness_ms = None;
        }
        if cache > 0 {
            e[i].jobs.cache_pages = 1;
            e[i].jobs.cache_limit_pages = cache;
            e[i].jobs.cache_piece_bits = 17;
            e[i].jobs.service_piece_bits = 19;
        }
        e[place("storage")].stop_within_ms = 20_000;
        // The storage server is a manager, and has less time to be ready.
        e[place("storage")].ready_within_ms = 20_000;
        assert_eq!(slow_clear_ms(&e[i]), u64::from(500 + pages + cache));
        Manifest {
            watchdog: watchdog("watchdog", 20_000),
            ..node_of(e)
        }
    };
    for asked in [true, false] {
        passes(&holds(33_000, 0, asked));
        assert_eq!(refusal(&holds(33_001, 0, asked)), outlasts("disk"));
        passes(&holds(32_000, 1_000, asked));
        assert_eq!(refusal(&holds(32_000, 1_001, asked)), outlasts("disk"));
    }
}

/// Only the process manager is never given up, and nothing else about it may leave
/// it stopped.
#[test]
fn rule_45_never_given_up() {
    let manager = |f: &dyn Fn(&mut Entry<'static>)| {
        let mut e = entries();
        let mut manager = entry("programs");
        manager.executable = s(PROGRAMS_PROGRAM);
        manager.never_given_up = true;
        manager.lifecycle = true;
        manager.serves = seq(vec![served("main", 100)]);
        manager.stop_within_ms = 200;
        manager.liveness_ms = Some(20_000);
        manager.grants = seq(vec![Grant {
            restart_with: true,
            ..grant("pad", "store", "main")
        }]);
        f(&mut manager);
        e.push(manager);
        let inputs = Inputs {
            executable: &|n| n == "server" || n == PROGRAMS_PROGRAM,
            ..inputs()
        };
        check(&manifest_of(e), &inputs).map(drop)
    };
    let refused = |reason| Err(at(4, reason));
    let never = refused(Reason::NeverGivenUp);
    assert_eq!(manager(&|_| {}), Ok(()));
    assert_eq!(manager(&|e| e.name = s("programs-2")), Ok(()));
    assert_eq!(manager(&|e| e.executable = s("server")), never);
    assert_eq!(
        manager(&|e| e.class = Class::Once),
        refused(Reason::RestartWithClass)
    );
    assert_eq!(manager(&|e| e.liveness_ms = None), never);
    let bound = aspis_boot::supervise::DEFAULT_BOUND;
    assert_eq!(manager(&|e| e.restart_bound = Some(bound.clone())), never);
    let own = |restart_with, start_without| {
        manager(&|e| {
            e.grants = seq(vec![Grant {
                restart_with,
                start_without,
                ..grant("pad", "store", "main")
            }]);
        })
    };
    // A manager that it starts without leaves it running, whatever it does.
    assert_eq!([own(false, false), own(false, true)], [never, Ok(())]);
    for class in [Class::Once, Class::Reboot] {
        let alone = manager(&|e| {
            e.grants = Seq::default();
            e.class = class;
            e.critical = class == Class::Reboot;
        });
        assert_eq!(alone, never);
    }
    assert_eq!(
        manager(&|e| (e.critical, e.grants) = (true, Seq::default())),
        never
    );
    // No other program may have it, whatever its entry is called.
    for i in 0..4 {
        let other = changed(i, |e| {
            e.never_given_up = true;
            e.lifecycle = true;
            e.liveness_ms = Some(20_000);
        });
        assert_eq!(other, at(i, Reason::NeverGivenUp));
    }
}

#[test]
fn rule_35_the_watchdogs_entry() {
    let of = |by: &str, ms: u32, f: &dyn Fn(&mut Vec<Entry<'static>>)| {
        let mut e = servers();
        f(&mut e);
        Manifest {
            watchdog: watchdog(by, ms),
            ..node_of(e)
        }
    };
    // Storage has a minute to be ready, and is a manager.
    passes(&of("watchdog", 60_000, &|_| {}));
    let short = whole(Reason::ShortWatchdog);
    assert_eq!(refusal(&of("watchdog", 59_999, &|_| {})), short);
    // How long one that nobody calls may take doesn't matter, and an offered
    // session makes a manager as a grant does.
    let names = place("names");
    passes(&of("watchdog", 60_000, &|e| {
        e[names].ready_within_ms = 90_000;
        e[place("asker")].grants = Seq::default();
    }));
    let offers = |e: &mut Vec<Entry<'static>>| {
        e[names].ready_within_ms = 90_000;
        e[place("asker")].grants = Seq::default();
        let route = offered("name", "names", 2, 5);
        e[place("asker")].routes = seq(vec![route]);
    };
    assert_eq!(refusal(&of("watchdog", 60_000, &offers)), short);

    assert_eq!(
        refusal(&of("nobody", 60_000, &|_| {})),
        whole(Reason::UnknownEntry)
    );
    let dog = place("watchdog");
    assert_eq!(
        refusal(&of("watchdog", 60_000, &|e| e[dog].critical = false)),
        at(dog, Reason::WatchdogNotCritical)
    );
    // The memory server has the same number for another session.
    assert_eq!(
        refusal(&of("memory", 60_000, &|_| {})),
        at(place("memory"), Reason::OfferMismatch)
    );
    // Its session is an offer: it is served somewhere, and has its number.
    let dumb = |e: &mut Vec<Entry<'static>>| {
        e[dog].serves = Seq::default();
        e[dog].lifecycle = false;
    };
    assert_eq!(
        refusal(&of("watchdog", 60_000, &dumb)),
        at(dog, Reason::UnknownEndpoint)
    );
    let taken = |e: &mut Vec<Entry<'static>>| {
        e[place("asker")].routes = seq(vec![offered("dog", "watchdog", 1, 3)]);
    };
    assert_eq!(
        refusal(&of("watchdog", 60_000, &taken)),
        at(dog, Reason::OfferMismatch)
    );
}

/// A grant for other nodes' calls: `how` says what is wrong with it.
#[test]
fn rule_38_a_remote_grant() {
    let with = |program: &str, taken: bool, interface: Id| {
        let mut e = entries();
        e[STORE].serves = seq(vec![
            Served {
                remote: taken,
                ..served("main", 100)
            },
            Served {
                by_main: false,
                ..served("other", 120)
            },
        ]);
        e[CLIENT].executable = s(program);
        let allows = [allowed(1, 1, None).interface, interface].map(|interface| Allowed {
            interface,
            ..allowed(1, 1, None)
        });
        e[CLIENT].grants = seq(vec![Grant {
            remote: true,
            allows: seq(allows.into()),
            ..grant("files", "store", "main")
        }]);
        manifest_of(e)
    };
    // What peers may call, and three things that they may not.
    let base = aspis_interfaces::aspis::base::v1::ID;
    let peers = aspis_interfaces::aspis::rpc::peers::v1::ID;
    let thread = aspis_interfaces::aspis::kernel::thread::v1::ID;
    let fault = aspis_interfaces::aspis::kernel::fault::v1::ID;
    let network = NETWORK_PROGRAM;
    passes(&with(network, true, base));
    let refused = |m| refusal(&m).reason;
    assert_eq!(
        refusal(&with("server", true, base)),
        at(CLIENT, Reason::RemoteNotNetwork)
    );
    assert_eq!(refused(with(network, false, base)), Reason::RemoteNotTaken);
    for local in [peers, thread, fault] {
        assert_eq!(refused(with(network, true, local)), Reason::RemoteLocal);
    }
    // Another grant of the network server's isn't marked, and a server that
    // takes remote grants gives others too.
    let mut e = entries();
    e[CLIENT].executable = s(network);
    e[STORE].serves = seq(vec![Served {
        remote: true,
        ..served("main", 100)
    }]);
    passes(&manifest_of(e));
}

// The marks of later chunks.

#[test]
fn the_capability_tables_size() {
    for bits in [0, 7, 13, 64, 255] {
        assert_eq!(
            changed(DRIVER, |e| e.jobs.table_bits = bits),
            at(DRIVER, Reason::BadTable),
            "2^{bits}"
        );
    }
    for bits in TABLE_BITS {
        passes(&with(DRIVER, |e| e.jobs.table_bits = bits));
    }
}

#[test]
fn the_trusted_core() {
    let m = |core| Manifest {
        trusted_core: core,
        ..manifest()
    };
    for core in [None, Some(1), Some(7)] {
        passes(&m(core));
    }
    for core in [0, 8, u16::MAX] {
        assert_eq!(refusal(&m(Some(core))), whole(Reason::BadTrustedCore));
    }
}

#[test]
fn rule_39_what_few_cores_leave_out() {
    let with = |i: usize, change: fn(&mut Entry<'static>)| {
        let mut e = entries();
        change(&mut e[i]);
        manifest_of(e)
    };
    // The client needs the store and the gate, and nobody needs the client.
    passes(&with(CLIENT, |e| e.fewest_cores = 8));
    // A critical entry is critical where it starts.
    let mut all = entries();
    all.iter_mut().for_each(|e| e.critical = true);
    all[CLIENT].fewest_cores = 2;
    passes(&manifest_of(all));
    for (i, change, reason) in [
        (
            CLIENT,
            (|e| e.fewest_cores = 0) as fn(&mut Entry<'static>),
            Reason::BadFewestCores,
        ),
        (CLIENT, |e| e.fewest_cores = 9, Reason::BadFewestCores),
    ] {
        assert_eq!(refusal(&with(i, change)), at(i, reason));
    }
    // Who can't start without one needs as many cores.
    for critical in [false, true] {
        let both = |store, client| {
            let mut e = entries();
            e[STORE].class = Class::Restart;
            if critical {
                e.iter_mut().for_each(|e| e.critical = true);
            } else {
                e[STORE].critical = false;
            }
            (e[STORE].fewest_cores, e[CLIENT].fewest_cores) = (store, client);
            manifest_of(e)
        };
        passes(&both(3, 3));
        passes(&both(3, 4));
        assert_eq!(refusal(&both(3, 2)), at(CLIENT, Reason::NeedsLeftOut));
    }
}

/// The same for the maker of a condition, and not for one that is only waited
/// for: such a wait is over when nothing starts it.
#[test]
fn rule_39_a_wait_for_what_is_left_out() {
    let of = |w: Wait<'static>, waiter| {
        let (mut made, mut waits) = (entry("made"), entry("waits"));
        made.fewest_cores = 2;
        waits.fewest_cores = waiter;
        waits.waits = seq(vec![w]);
        let mut m = manifest_of(vec![made, waits]);
        m.conditions = seq(vec![Condition {
            name: s("open"),
            entry: s("made"),
            detail: 1,
            within_ms: 1_000,
        }]);
        m
    };
    let open = || Wait::Condition(s("open"));
    assert_eq!(refusal(&of(open(), 1)), at(1, Reason::NeedsLeftOut));
    passes(&of(open(), 2));
    passes(&of(Wait::Ready(s("made")), 1));
}

/// An entry that a node leaves out takes nothing of its cores.
#[test]
fn rule_39_its_shares_count_where_it_starts() {
    let with = |fewest| {
        let mut big = entry("big");
        big.fewest_cores = fewest;
        big.jobs.shares = seq(vec![share(1, 90_000, 100_000)]);
        manifest_of(vec![big])
    };
    // Beside the root server on the only core, 90% is too much.
    let full = Reason::CoreFull { core: 0, cores: 1 };
    assert_eq!(refusal(&with(1)), at(0, full));
    passes(&with(2));
}

/// Each reason reads as a sentence after an entry's name, on one line.
#[test]
fn reasons_read_as_sentences() {
    for r in [
        Reason::BadName,
        Reason::TooFewPages { needed: 40 },
        Reason::CoreFull { core: 1, cores: 4 },
        Reason::PastShare { cores: 2 },
        Reason::BadEnvironment(env::Error::Unended),
        Reason::NoTime,
        Reason::ConditionOfOnce,
        Reason::ManagerOfOnce,
        Reason::StopsAfter,
        Reason::TooManyRootHolders,
        Reason::LongPhase,
        Reason::ShortPhase,
        Reason::StopsTooLong,
        Reason::SecretsNotCleared,
        Reason::LastCleared,
        Reason::TooMuchToClear,
        Reason::GivesLifecycle,
        Reason::TooManyPrefixes,
        Reason::BadPrefix,
        Reason::DuplicatePrefix,
        Reason::UnknownGrant,
        Reason::SystypeAlone,
        Reason::PowerKeyStops,
        Reason::PowerKeyWaits,
        Reason::RestoreWithoutService,
        Reason::SecondRestore,
        Reason::PassiveByMain,
        Reason::PassiveTooHigh,
        Reason::NoSpareShare { cores: 2 },
        Reason::ShortLiveness,
        Reason::LivenessNotAsked,
        Reason::NeedsUncritical,
        Reason::RestartWithClass,
        Reason::BadRestartBound,
        Reason::LongRestartWaits,
        Reason::WatchdogNotCritical,
        Reason::ShortWatchdog,
        Reason::WrongRoot,
        Reason::RemoteNotNetwork,
        Reason::RemoteNotTaken,
        Reason::RemoteLocal,
        Reason::BadFewestCores,
        Reason::NeedsLeftOut,
        Reason::SecondSlotKey,
        Reason::SlotKeyNotKeys,
        Reason::SlotKeyDebugged,
        Reason::SlotKeyWithoutStore,
        Reason::KeysWithoutSlotKey,
        Reason::ReadsLog,
        Reason::TooManyLogReaders,
        Reason::LogReadTwice,
        Reason::LogReaderDebugged,
        Reason::SecondStatus,
        Reason::StartWithoutRestart,
        Reason::OutlastsWatchdog,
        Reason::NeverGivenUp,
        Reason::NoData,
        Reason::DataTwice,
        Reason::ReadsImage,
        Reason::ProgramsLimitUnderPages,
        Reason::BadProgramsPiece,
        Reason::NotProcessManager,
        Reason::SecondPrograms,
        Reason::ProgramsDebugged,
        Reason::ProgramsCantRun,
        Reason::ProgramsWithoutPrefixes,
        Reason::ProgramsOnTrustedCore,
    ] {
        let t = r.to_string();
        assert!(
            !t.is_empty() && !t.ends_with('.') && !t.contains('\n'),
            "{t}"
        );
    }
    assert_eq!(
        Reason::TooFewPages { needed: 40 }.to_string(),
        "reserves too few pages: its spawn needs 40"
    );
}

// Rule 37.

/// The nodes that rule 37 is tried on: an ordinary entry at [`CLIENT`], made
/// the storage server by `f`.
fn with_storage(f: impl Fn(&mut Vec<Entry<'static>>)) -> Result<Sums, Refusal> {
    let mut e = entries();
    let mut storage = entry("storage");
    storage.executable = s(DISK_KEY_PROGRAM);
    storage.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
    storage.never_debug = true;
    storage.stops = StopPhase::Storage;
    e.push(storage);
    f(&mut e);
    let inputs = Inputs {
        executable: &|n| n == "server" || n == DISK_KEY_PROGRAM,
        ..inputs()
    };
    check(&manifest_of(e), &inputs)
}

#[test]
fn rule_37_the_page_with_the_disks_key() {
    // Where the storage server is.
    const STORAGE: usize = 4;
    let refused = |i, why| Err(at(i, why));
    with_storage(|_| {}).expect("passes");
    // The boot stub looks for the same program.
    assert_eq!(DISK_KEY_PROGRAM, initfs::STORAGE_SERVER_NAME);

    // An entry of that program without the page.
    assert_eq!(
        with_storage(|e| e[STORAGE].routes = Seq::default()),
        refused(STORAGE, Reason::StorageWithoutDiskKey)
    );
    // Another program with it, beside the storage server or without one.
    let mine = || seq(vec![route("mine", Resource::DiskKey)]);
    assert_eq!(
        with_storage(|e| e[CLIENT].routes = mine()),
        refused(CLIENT, Reason::DiskKeyNotStorage)
    );
    assert_eq!(
        with_storage(|e| e[STORAGE].executable = s("server")),
        refused(STORAGE, Reason::DiskKeyNotStorage)
    );
    // Two entries of the program, or two pages for one.
    let second = |e: &mut Vec<Entry<'static>>| {
        let mut other = e[STORAGE].clone();
        other.name = s("other");
        e.push(other);
    };
    assert_eq!(
        with_storage(second),
        refused(STORAGE + 1, Reason::SecondDiskKey)
    );
    let twice = |e: &mut Vec<Entry<'static>>| {
        let two = ["disk_key", "again"].map(|n| route(n, Resource::DiskKey));
        e[STORAGE].routes = seq(two.to_vec());
    };
    assert_eq!(with_storage(twice), refused(STORAGE, Reason::SecondDiskKey));
    // One that a debugger may read.
    assert_eq!(
        with_storage(|e| e[STORAGE].never_debug = false),
        refused(STORAGE, Reason::DiskKeyDebugged)
    );
    // One that stops at another time.
    for phase in [StopPhase::Workload, StopPhase::Server, StopPhase::Secrets] {
        assert_eq!(
            with_storage(|e| e[STORAGE].stops = phase),
            refused(STORAGE, Reason::DiskKeyPhase),
            "{phase:?}"
        );
    }
}

// Rule 40.

/// Where rule 40's nodes have the storage server, and behind it the key
/// service.
const STORAGE: usize = 4;
const KEYS: usize = 5;

/// The nodes that rule 40 is tried on, changed by `f`.
fn with_keys(f: impl Fn(&mut Vec<Entry<'static>>)) -> Result<Sums, Refusal> {
    let mut e = entries();
    let mut storage = entry("storage");
    storage.executable = s(DISK_KEY_PROGRAM);
    storage.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
    storage.serves = seq(vec![served("main", 100)]);
    storage.never_debug = true;
    storage.stops = StopPhase::Storage;
    let mut keys = entry("keys");
    keys.executable = s(SLOT_KEY_PROGRAM);
    keys.routes = seq(vec![route("slot_key", Resource::SlotKey)]);
    keys.grants = seq(vec![grant("store", "storage", "main")]);
    keys.never_debug = true;
    keys.stops = StopPhase::Server;
    e.extend([storage, keys]);
    f(&mut e);
    let inputs = Inputs {
        executable: &|n| ["server", DISK_KEY_PROGRAM, SLOT_KEY_PROGRAM].contains(&n),
        ..inputs()
    };
    check(&manifest_of(e), &inputs)
}

#[test]
fn rule_40_the_page_with_the_slots_key() {
    let refused = |i, why| Err(at(i, why));
    with_keys(|_| {}).expect("passes");
    // The boot stub looks for the same program.
    assert_eq!(SLOT_KEY_PROGRAM, initfs::KEY_SERVICE_NAME);
    // A node with a store and no key service, as production's is so far.
    with_keys(|e| e.truncate(KEYS)).expect("passes");

    // An entry of that program without the page.
    assert_eq!(
        with_keys(|e| e[KEYS].routes = Seq::default()),
        refused(KEYS, Reason::KeysWithoutSlotKey)
    );
    // Another program with it, beside the key service or without one. The
    // storage server is one: the slot's key isn't its own.
    let mine = || seq(vec![route("mine", Resource::SlotKey)]);
    assert_eq!(
        with_keys(|e| e[CLIENT].routes = mine()),
        refused(CLIENT, Reason::SlotKeyNotKeys)
    );
    let both = |e: &mut Vec<Entry<'static>>| {
        let all = e[STORAGE].routes.iter().chain(mine().iter()).collect();
        e[STORAGE].routes = seq(all);
    };
    assert_eq!(with_keys(both), refused(STORAGE, Reason::SlotKeyNotKeys));
    assert_eq!(
        with_keys(|e| e[KEYS].executable = s("server")),
        refused(KEYS, Reason::SlotKeyNotKeys)
    );
    // Two entries of the program, or two pages for one.
    let second = |e: &mut Vec<Entry<'static>>| {
        let mut other = e[KEYS].clone();
        other.name = s("other");
        e.push(other);
    };
    assert_eq!(with_keys(second), refused(KEYS + 1, Reason::SecondSlotKey));
    let twice = |e: &mut Vec<Entry<'static>>| {
        let two = ["slot_key", "again"].map(|n| route(n, Resource::SlotKey));
        e[KEYS].routes = seq(two.to_vec());
    };
    assert_eq!(with_keys(twice), refused(KEYS, Reason::SecondSlotKey));
    // One that a debugger may read.
    assert_eq!(
        with_keys(|e| e[KEYS].never_debug = false),
        refused(KEYS, Reason::SlotKeyDebugged)
    );
    // One with no grant on the storage server: with none at all, with one on
    // another entry, and in a node where nobody has a store.
    let on = |m: &'static str| {
        move |e: &mut Vec<Entry<'static>>| {
            e[KEYS].grants = seq(vec![grant("store", m, "main")]);
        }
    };
    let nowhere = refused(KEYS, Reason::SlotKeyWithoutStore);
    assert_eq!(with_keys(|e| e[KEYS].grants = Seq::default()), nowhere);
    assert_eq!(with_keys(on("store")), nowhere);
    let no_store = |e: &mut Vec<Entry<'static>>| e.retain(|e| *e.name != *"storage");
    assert_eq!(
        with_keys(no_store),
        refused(STORAGE, Reason::SlotKeyWithoutStore)
    );
    // The check names no phase: no entry stops after its manager, and one that
    // is `never_debug` can't stay until the power goes.
    with_keys(|e| e[KEYS].stops = StopPhase::Workload).expect("passes");
    assert_eq!(
        with_keys(|e| e[KEYS].stops = StopPhase::Secrets),
        refused(KEYS, Reason::StopsAfter)
    );
    let last = with_keys(|e| e[KEYS].stops = StopPhase::Last);
    assert!(last.is_err(), "{last:?}");
}

// Rule 41.

#[test]
fn rule_41_one_entry_of_another_program_reads_the_log_in_a_test_build() {
    // The entry at `CLIENT` reads it, less what `f` changes.
    let with_reader = |f: &dyn Fn(&mut Vec<Entry<'static>>)| {
        let mut e = entries();
        e[CLIENT].routes = seq(vec![route("log_read", Resource::LogRead)]);
        e[CLIENT].never_debug = true;
        f(&mut e);
        check(&manifest_of(e), &inputs())
    };
    let refused = |i, why| Err(at(i, why));
    with_reader(&|_| {}).expect("passes");
    // It may write there too, as any number of others may.
    let both = [("log_read", Resource::LogRead), ("log", Resource::LogWrite)];
    let both = both.map(|(name, r)| route(name, r)).to_vec();
    with_reader(&|e| e[CLIENT].routes = seq(both.clone())).expect("passes");
    let writes = |e: &mut Vec<Entry<'static>>| {
        let mut other = entry("other");
        other.routes = seq(vec![route("log", Resource::LogWrite)]);
        e.push(other);
    };
    with_reader(&writes).expect("passes");

    // One that a debugger may read.
    assert_eq!(
        with_reader(&|e| e[CLIENT].never_debug = false),
        refused(CLIENT, Reason::LogReaderDebugged)
    );
    // Another entry with it, whose program isn't one of the two.
    let another = |name: &'static str| {
        let mut other = entry(name);
        other.routes = seq(vec![route("mine", Resource::LogRead)]);
        other.never_debug = true;
        other
    };
    let last = entries().len();
    assert_eq!(
        with_reader(&|e| e.push(another("second"))),
        refused(last, Reason::TooManyLogReaders)
    );
    // One that gets it twice.
    let twice = ["log_read", "again"].map(|n| route(n, Resource::LogRead));
    assert_eq!(
        with_reader(&|e| e[CLIENT].routes = seq(twice.to_vec())),
        refused(CLIENT, Reason::LogReadTwice)
    );
}

#[test]
fn rule_41_the_two_programs_that_read_the_log() {
    let reads = |name: &'static str, program: &'static str| {
        let mut e = entry(name);
        e.executable = program.into();
        e.routes = seq(vec![route("log_read", Resource::LogRead)]);
        e.never_debug = true;
        e
    };
    let run = |more: &[Entry<'static>], flavor| {
        let mut e = entries();
        e.extend_from_slice(more);
        let known = |n: &str| n == "server" || n == NETWORK_PROGRAM || LOG_READERS.contains(&n);
        let on = Inputs {
            executable: &known,
            flavor,
            ..inputs()
        };
        check(&manifest_of(e), &on)
    };
    let (first, both) = (entries().len(), LOG_READERS.map(|p| reads(p, p)));
    let mut all = both.to_vec();
    all.push(reads("cable", "server"));
    for flavor in [Flavor::Production, Flavor::Test] {
        run(&both, flavor).expect("passes");
        // Each program in one entry.
        for p in LOG_READERS {
            assert_eq!(
                run(&[reads("one", p), reads("two", p)], flavor),
                Err(at(first + 1, Reason::TooManyLogReaders)),
                "{p}"
            );
        }
        // Nobody may debug them either.
        let mut debugged = both.to_vec();
        debugged[1].never_debug = false;
        assert_eq!(
            run(&debugged, flavor),
            Err(at(first + 1, Reason::LogReaderDebugged))
        );
    }
    // Another program beside them, in a test build alone, by itself too.
    run(&all, Flavor::Test).expect("passes");
    assert_eq!(
        run(&all, Flavor::Production),
        Err(at(first + 2, Reason::ReadsLog))
    );
    assert_eq!(
        run(&all[2..], Flavor::Production),
        Err(at(first, Reason::ReadsLog))
    );
    // It is the program that counts, and not the entry's name.
    assert_eq!(
        run(&[reads(LOG_READERS[0], "server")], Flavor::Production),
        Err(at(first, Reason::ReadsLog))
    );
}

#[test]
fn rule_42_one_entry_hears_how_the_entries_do() {
    let with_status = |f: &dyn Fn(&mut Vec<Entry<'static>>)| {
        let mut e = entries();
        e[CLIENT].routes = seq(vec![route("status", Resource::Status)]);
        f(&mut e);
        check(&manifest_of(e), &inputs())
    };
    let refused = |i, why| Err(at(i, why));
    with_status(&|_| {}).expect("passes");
    // It may ask for a shutdown too.
    let both = [
        ("status", Resource::Status),
        ("root", Resource::RootInterface),
    ];
    let both = both.map(|(name, r)| route(name, r)).to_vec();
    with_status(&|e| e[CLIENT].routes = seq(both.clone())).expect("passes");

    let second = |e: &mut Vec<Entry<'static>>| {
        let mut other = entry("other");
        other.routes = seq(vec![route("mine", Resource::Status)]);
        e.push(other);
    };
    let last = entries().len();
    assert_eq!(with_status(&second), refused(last, Reason::SecondStatus));
    let twice = ["status", "again"].map(|n| route(n, Resource::Status));
    assert_eq!(
        with_status(&|e| e[CLIENT].routes = seq(twice.to_vec())),
        refused(CLIENT, Reason::SecondStatus)
    );
}

// Rule 47.

#[test]
fn rule_46_a_route_names_data_that_the_image_has() {
    // `inputs` has `a.ttf` and `b.ttf`, and the executable `server`.
    let run = |program: &'static str, names: &[&str], flavor| {
        let mut e = entries();
        e[CLIENT].executable = program.into();
        e[CLIENT].routes = seq(vec![image_data(names)]);
        let on = Inputs {
            executable: &|n| ["server", NETWORK_PROGRAM, IMAGE_READERS[0]].contains(&n),
            flavor,
            ..inputs()
        };
        check(&manifest_of(e), &on)
    };
    let refused = |why| Err(at(CLIENT, why));
    let service = IMAGE_READERS[0];
    for flavor in [Flavor::Production, Flavor::Test] {
        run(service, &["a.ttf"], flavor).expect("passes");
        run(service, &["b.ttf", "a.ttf"], flavor).expect("passes");
        // One that isn't there, or of another kind, wherever it stands.
        for names in [
            &["c.ttf"][..],
            &["a.ttf", "c.ttf"],
            &["server", "a.ttf"],
            &[""],
            &["A.ttf"],
        ] {
            assert_eq!(run(service, names, flavor), refused(Reason::NoData));
        }
        let twice = ["a.ttf", "b.ttf", "a.ttf"];
        assert_eq!(run(service, &twice, flavor), refused(Reason::DataTwice));
    }
    // Any other program in a test build alone.
    run("server", &["a.ttf"], Flavor::Test).expect("passes");
    assert_eq!(
        run("server", &["a.ttf"], Flavor::Production),
        refused(Reason::ReadsImage)
    );
}
