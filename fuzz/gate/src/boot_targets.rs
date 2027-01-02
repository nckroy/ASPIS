// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot manifest's target (C19): `boot-manifest`, for the record that
//! the root server decodes and checks before it starts anything (ADR 0073,
//! rules 1 and 8). The image's digest covers the record, so it is no other
//! principal's input, and ADR 0068, rule 1 doesn't ask for the target.
//!
//! **An input** is octet 0, and then a record. Bits 0 to 3 of octet 0 are
//! the cores online, from 1 to 8, or any number of them for 0; bit 4 is a
//! test build's root server; bit 5 has a spawn of each entry take
//! [`SPAWN`]; and bit 7 repeats the entries past the most there may be,
//! which no decoder lets by.
//!
//! **What is checked:**
//!
//! - A record that decodes encodes to the same octets, and not into a buffer
//!   that is one shorter.
//! - What is refused for a number of cores is refused for all numbers, and
//!   what passes for all passes for each, and takes the same.
//! - A production root server takes what a test build's does.
//! - What passes keeps the promises that the root server relies on, which
//!   [`promises`] counts again in its own way. It has a plan, and each
//!   entry has an environment.

use std::collections::{BTreeMap, BTreeSet};

use aspis_boot::badge::grant_number;
use aspis_boot::check::{
    BANK_BITS, BOOT_PRIORITY, Cores, DEVICES_SHARE, Flavor, Inputs, LIFECYCLE_OFFER, MANAGE_OFFER,
    MAX_CORES, MAX_GIVEN, MAX_MANAGER_GRANTS, MAX_OFFERS, MAX_PAGES, MAX_PRIORITY, MIN_BUDGET_US,
    MONITOR_SHARE, NETWORK_PROGRAM, ROOT_SHARES, Reason, Refusal, SHUTDOWN_SHARE, Spawn, Sums,
    WATCHDOG_OFFER, check, is_segment, reserved_pages, share_on,
};
use aspis_boot::manifest::types::{Class, Entry, Manifest, Resource, Start, StopPhase, Wait};
use aspis_boot::plan::Plan;
use aspis_boot::supervise::Supervisor;
use aspis_boot::{ENTRIES, decode, encode, encoded_len, env};
use idl_rt::view::Seq;
use kmem::untyped::JOB_BITS;

use crate::boot_programs;

/// The longest input: octet 0, and a record of 16 KiB. The boot test's
/// largest is under 4 KiB.
pub const BOOT_MAX: usize = 1 + (16 << 10);

/// The one executable that the image hasn't, and the one name of data.
const MISSING: &str = "missing";

/// What a spawn takes, with bit 5.
const SPAWN: Spawn = Spawn {
    pages: 100,
    skeleton: 96 << 10,
};

kinds! {
    /// The kinds `boot-manifest` reaches: a record that doesn't decode, one
    /// that passes, without a cache job, with one and with a job for programs,
    /// and every reason there is to refuse one.
    pub const BOOT_KINDS = ["malformed", "passes", "passes-with-a-cache", "passes-with-programs"];
    /// A reason's name.
    fn reason_kind(r: &Reason) {
        // More than the record's types allow, which only a manifest made in
        // memory has: here the entries alone, with bit 7.
        Reason::TooManyEntries | Reason::TooManyEndpoints | Reason::TooManyCapabilities
            | Reason::TooManyPrefixes
            => "too-many",
        Reason::BadName => "bad-name",
        Reason::DuplicateName => "duplicate-name",
        Reason::DuplicateCondition => "duplicate-condition",
        Reason::BadCapabilityName => "bad-capability-name",
        Reason::DuplicateCapabilityName => "duplicate-capability-name",
        Reason::BadEnvironment(_) => "bad-environment",
        Reason::NoExecutable => "no-executable",
        Reason::UnknownEntry => "unknown-entry",
        Reason::UnknownCondition => "unknown-condition",
        Reason::NotEarlier => "not-earlier",
        Reason::Cycle => "cycle",
        Reason::BadPriority => "bad-priority",
        Reason::ServesTooHigh => "serves-too-high",
        Reason::ServedTooLow => "served-too-low",
        Reason::ServesRootTooLow => "serves-root-too-low",
        Reason::UnknownEndpoint => "unknown-endpoint",
        Reason::CoreFull { .. } => "core-full",
        Reason::PastShare { .. } => "past-share",
        Reason::ShortBudget => "short-budget",
        Reason::BadPeriod => "bad-period",
        Reason::TooManyPages => "too-many-pages",
        Reason::ShortHeadroom => "short-headroom",
        Reason::LimitUnderPages => "limit-under-pages",
        Reason::TooFewPages { .. } => "too-few-pages",
        Reason::InstancePieceTooSmall => "instance-piece-too-small",
        Reason::BadSize => "bad-size",
        Reason::BankFull => "bank-full",
        Reason::ServicePieceTooSmall => "service-piece-too-small",
        Reason::TooManyGiven => "too-many-given",
        Reason::TooManyOffers => "too-many-offers",
        Reason::OfferMismatch => "offer-mismatch",
        Reason::TooManyGrants => "too-many-grants",
        Reason::AllowedTwice => "allowed-twice",
        Reason::SecondSeed => "second-seed",
        Reason::SecondPool => "second-pool",
        Reason::PoolNotReboot => "pool-not-reboot",
        Reason::LowWatermark => "low-watermark",
        Reason::HeadroomUnderWatermark => "headroom-under-watermark",
        Reason::UnknownRole => "unknown-role",
        Reason::DuplicateRole => "duplicate-role",
        Reason::BadRoute => "bad-route",
        Reason::RebootNotCritical => "reboot-not-critical",
        Reason::NoTime => "no-time",
        Reason::ConditionOfOnce => "condition-of-once",
        Reason::ManagerOfOnce => "manager-of-once",
        Reason::StopsAfter => "stops-after",
        Reason::TooManyRootHolders => "too-many-root-holders",
        Reason::LongPhase => "long-phase",
        Reason::ShortPhase => "short-phase",
        Reason::StopsTooLong => "stops-too-long",
        Reason::SecretsNotCleared => "secrets-not-cleared",
        Reason::LastCleared => "last-cleared",
        Reason::TooMuchToClear => "too-much-to-clear",
        Reason::GivesLifecycle => "gives-lifecycle",
        Reason::BadPrefix => "bad-prefix",
        Reason::DuplicatePrefix => "duplicate-prefix",
        Reason::UnknownGrant => "unknown-grant",
        Reason::SystypeAlone => "systype-alone",
        Reason::WrongRoot => "wrong-root",
        Reason::PowerKeyStops => "power-key-stops",
        Reason::PowerKeyWaits => "power-key-waits",
        Reason::CacheWithoutPages => "cache-without-pages",
        Reason::CacheLimitUnderPages => "cache-limit-under-pages",
        Reason::BadCachePiece => "bad-cache-piece",
        Reason::TooManyLentJobs => "too-many-lent-jobs",
        Reason::CacheBeforeMemoryServer => "cache-before-memory-server",
        Reason::ShortLiveness => "short-liveness",
        Reason::LivenessNotAsked => "liveness-not-asked",
        Reason::NeedsUncritical => "needs-uncritical",
        Reason::RestartWithClass => "restart-with-class",
        Reason::BadRestartBound => "bad-restart-bound",
        Reason::LongRestartWaits => "long-restart-waits",
        Reason::WatchdogNotCritical => "watchdog-not-critical",
        Reason::ShortWatchdog => "short-watchdog",
        Reason::RemoteNotNetwork => "remote-not-network",
        Reason::RemoteNotTaken => "remote-not-taken",
        Reason::RemoteLocal => "remote-local",
        Reason::BadFewestCores => "bad-fewest-cores",
        Reason::NeedsLeftOut => "needs-left-out",
        Reason::BadTable => "bad-table",
        Reason::BadTrustedCore => "bad-trusted-core",
        Reason::RestoreWithoutService => "restore-without-service",
        Reason::SecondRestore => "second-restore",
        Reason::PassiveByMain => "passive-by-main",
        Reason::PassiveTooHigh => "passive-too-high",
        Reason::NoSpareShare { .. } => "no-spare-share",
        Reason::SecondDiskKey => "second-disk-key",
        Reason::DiskKeyNotStorage => "disk-key-not-storage",
        Reason::DiskKeyDebugged => "disk-key-debugged",
        Reason::DiskKeyPhase => "disk-key-phase",
        Reason::StorageWithoutDiskKey => "storage-without-disk-key",
        Reason::SecondSlotKey => "second-slot-key",
        Reason::SlotKeyNotKeys => "slot-key-not-keys",
        Reason::SlotKeyDebugged => "slot-key-debugged",
        Reason::SlotKeyWithoutStore => "slot-key-without-store",
        Reason::KeysWithoutSlotKey => "keys-without-slot-key",
        Reason::ReadsLog => "reads-log",
        Reason::TooManyLogReaders => "too-many-log-readers",
        Reason::LogReadTwice => "log-read-twice",
        Reason::LogReaderDebugged => "log-reader-debugged",
        Reason::SecondStatus => "second-status",
        Reason::NeverGivenUp => "never-given-up",
        Reason::StartWithoutRestart => "start-without-restart",
        Reason::OutlastsWatchdog => "outlasts-watchdog",
        Reason::NoData => "no-data",
        Reason::DataTwice => "data-twice",
        Reason::ReadsImage => "reads-image",
        Reason::ProgramsLimitUnderPages => "programs-limit-under-pages",
        Reason::BadProgramsPiece => "bad-programs-piece",
        Reason::NotProcessManager => "not-process-manager",
        Reason::SecondPrograms => "second-programs",
        Reason::ProgramsDebugged => "programs-debugged",
        Reason::ProgramsCantRun => "programs-cant-run",
        Reason::ProgramsWithoutPrefixes => "programs-without-prefixes",
        Reason::ProgramsOnTrustedCore => "programs-on-trusted-core",
    }
}

/// A check: [`check`], or a broken one (`tests/oracles.rs`).
pub type Checker = fn(&Manifest<'_>, &Inputs<'_>) -> Result<Sums, Refusal>;

/// Runs `boot-manifest`'s checks on a checker, and returns its kinds.
pub fn run(data: &[u8], checker: Checker) -> Vec<&'static str> {
    let Some((&first, record)) = data.split_first() else {
        return vec!["malformed"];
    };
    let Ok(m) = decode(record) else {
        return vec!["malformed"];
    };
    let n = encoded_len(&m).expect("what decodes has a length");
    let mut buf = vec![0; n];
    let back = encode(&m, &mut buf).expect("what decodes encodes");
    assert_eq!(back, record, "not the same octets");
    if let Some(short) = n.checked_sub(1) {
        assert!(encode(&m, &mut buf[..short]).is_err(), "too short a buffer");
    }

    let many: Vec<Entry<'_>>;
    let m = if first & 0x80 != 0 && !m.entries.is_empty() {
        let all: Vec<Entry<'_>> = m.entries.iter().collect();
        many = all.iter().cycle().take(ENTRIES + 1).cloned().collect();
        Manifest {
            entries: Seq::Slice(&many),
            ..m
        }
    } else {
        m
    };
    let spawn = |_: &Entry<'_>| Some(SPAWN);
    let flavor = match first & 0x10 {
        0 => Flavor::Production,
        _ => Flavor::Test,
    };
    let on = |cores, flavor| {
        let inputs = Inputs {
            executable: &|name| name != MISSING,
            data: &|name| name != MISSING,
            cores,
            flavor,
            spawn: (first & 0x20 != 0).then_some(&spawn),
        };
        checker(&m, &inputs)
    };
    let online = usize::from(first & 0x0f).min(MAX_CORES);
    let any = on(Cores::Any, flavor);
    let said = match online {
        0 => any,
        n => on(Cores::Online(n), flavor),
    };
    match (any, said) {
        (Ok(all), one) => assert_eq!(one, Ok(all), "{online} cores"),
        // Refused for the shares of another number of cores alone.
        (Err(why), Ok(_)) => {
            let (Reason::CoreFull { cores, .. }
            | Reason::PastShare { cores }
            | Reason::NoSpareShare { cores }) = why.reason
            else {
                panic!("{why:?}, but not for {online} cores");
            };
            assert_ne!(cores, online);
            assert_eq!(on(Cores::Online(cores), flavor), Err(why));
        }
        (Err(_), Err(_)) => {}
    }
    match said {
        Err(Refusal { entry, reason }) => {
            assert!(entry.is_none_or(|e| e < m.entries.len()), "no such entry");
            assert!(!reason.to_string().is_empty());
            let past = [
                Reason::TooManyEndpoints,
                Reason::TooManyCapabilities,
                Reason::TooManyPrefixes,
            ];
            assert!(!past.contains(&reason), "past the record's bounds");
            vec![reason_kind(&reason)]
        }
        Ok(sums) => {
            let cores = match online {
                0 => 1..=MAX_CORES,
                n => n..=n,
            };
            let same = match online {
                0 => Cores::Any,
                n => Cores::Online(n),
            };
            // Production takes whatever a test build does, with the same sums, but
            // for an entry that is for tests alone, and for one bound.
            let in_production = on(same, Flavor::Production);
            let first = |is: fn(&Entry<'_>) -> bool, why: Reason| {
                let i = m.entries.iter().position(|e| is(&e))?;
                Some((i, why))
            };
            let alone = first(reads_image, Reason::ReadsImage)
                .or_else(|| first(reads_log, Reason::ReadsLog))
                .or_else(|| first(boot_programs::for_tests, Reason::NotProcessManager));
            match alone {
                None if cleared(&m) > CLEARED[0] => assert_eq!(
                    in_production.map_err(|why| why.reason),
                    Err(Reason::TooMuchToClear),
                    "in production"
                ),
                None => assert_eq!(in_production, Ok(sums), "in production"),
                Some((i, reason)) => {
                    let why = in_production.expect_err("a test's entry in production");
                    assert_eq!((why.entry, why.reason), (Some(i), reason));
                }
            }
            promises(&m, &sums, cores, flavor);
            let cache = m.entries.iter().any(|e| e.jobs.cache_pages > 0);
            let programs = m.entries.iter().any(|e| e.jobs.programs.is_some());
            vec![if programs {
                "passes-with-programs"
            } else if cache {
                "passes-with-a-cache"
            } else {
                "passes"
            }]
        }
    }
}

/// Whether the entry is for a test build alone: it reads the log, and is neither
/// the display server nor the node manager.
fn reads_log(e: &Entry<'_>) -> bool {
    !["display-svg", "node-manager"].contains(&&*e.executable)
        && e.routes.iter().any(|r| r.resource == Resource::LogRead)
}

/// The same of one that reads the image, and isn't the font service. Each entry is
/// checked for that on its own, before any is for the other two.
fn reads_image(e: &Entry<'_>) -> bool {
    *e.executable != *"font-service" && e.routes.iter().any(|r| r.resource == Resource::ImageData)
}

/// The most pages that a shutdown clears, in production and in a test build
/// (ADR 0081): 160 MiB and 320 MiB.
const CLEARED: [u64; 2] = [40_960, 81_920];

/// What the entries that nobody may debug can hold together: a run's limit, and
/// what its service job has beside a run, but for the job's piece.
fn cleared(m: &Manifest<'_>) -> u64 {
    let of = |e: Entry<'_>| {
        let (pages, most) = boot_programs::pages(&e);
        let jobs = u64::from(e.jobs.pages) + u64::from(e.jobs.cache_pages) + pages;
        let kept = reserved_pages(&e) - jobs;
        u64::from(e.jobs.limit_pages) + u64::from(e.jobs.cache_limit_pages) + most + kept
    };
    m.entries.iter().filter(|e| e.never_debug).map(of).sum()
}

/// What the root server relies on in a manifest that passed, for each of
/// these numbers of cores.
fn promises(m: &Manifest<'_>, sums: &Sums, cores: impl Iterator<Item = usize>, flavor: Flavor) {
    let entries: Vec<Entry<'_>> = m.entries.iter().collect();
    let place: BTreeMap<&str, usize> = entries.iter().map(|e| &*e.name).zip(0..).collect();
    assert_eq!(place.len(), entries.len(), "two of one name");
    assert!(place.keys().all(|n| is_segment(n)), "a name");
    let find = |name: &str| *place.get(name).unwrap_or_else(|| panic!("no entry {name}"));

    // Each entry can start: what it needs comes first, or starts on
    // request and so does all that needs.
    let mut needs: Vec<BTreeSet<usize>> = Vec::new();
    let mut numbers = BTreeSet::new();
    let (mut given, mut caches) = (0, 0);
    let mut granted = vec![0; entries.len()];
    let mut offers: Vec<BTreeMap<u16, _>> = vec![BTreeMap::new(); entries.len()];
    for (e, mine) in entries.iter().zip(&mut offers) {
        if e.lifecycle {
            assert!(!e.serves.is_empty(), "no endpoint for its session");
            let (number, interface, major) = LIFECYCLE_OFFER;
            mine.insert(number, (interface, major));
        }
        if e.routes.iter().any(|r| r.resource == Resource::Pool) {
            // The memory server: its end is the node's, whoever may call it
            // may, and it has something to lend.
            assert!(e.class == Class::Reboot && e.critical, "it could restart");
            let at = e.serves.iter().map(|s| s.serves_at).min();
            let at = at.expect("no endpoint for its session");
            let mut others = entries.iter().filter(|o| o.name != e.name);
            assert!(at >= BOOT_PRIORITY && others.all(|o| o.thread.calls_at <= at));
            assert!(m.memory.low_watermark_pages >= 1_024 + 32 * 64);
            assert!(m.store_headroom_pages >= m.memory.low_watermark_pages);
            let (number, interface, major) = MANAGE_OFFER;
            mine.insert(number, (interface, major));
        }
    }
    if let Some(w) = &m.watchdog {
        let i = find(&w.by);
        assert!(!entries[i].serves.is_empty(), "no endpoint for the pets");
        let (number, interface, major) = WATCHDOG_OFFER;
        let twice = offers[i].insert(number, (interface, major)).is_some();
        assert!(!twice, "the memory server's too");
    }
    for (i, e) in entries.iter().enumerate() {
        let mut mine = BTreeSet::new();
        for w in e.waits.iter() {
            mine.insert(match w {
                Wait::Ready(name) => find(&name),
                Wait::Condition(name) => {
                    let c = m.conditions.iter().find(|c| c.name == name);
                    find(&c.expect("no such condition").entry)
                }
            });
        }
        for (n, g) in e.grants.iter().enumerate() {
            let manager = find(&g.manager);
            let serves = entries[manager].serves.iter();
            let at = serves.filter(|s| s.name == g.endpoint).map(|s| s.serves_at);
            let at = at.max().expect("no such endpoint");
            assert!(at >= e.thread.calls_at && at >= BOOT_PRIORITY, "served low");
            if !g.start_without {
                mine.insert(manager);
            }
            granted[manager] += 1;
            given += 1;
            let number = grant_number(i, n).expect("a grant has a number");
            assert!(numbers.insert(number), "two grants of one number");
        }
        for r in e.routes.iter() {
            assert_eq!(r.resource == Resource::Offered, r.offer.is_some());
            assert_eq!(r.resource == Resource::SchedControl, r.core.is_some());
            assert_eq!(r.resource == Resource::ImageData, r.data.is_some());
            if let Some(names) = r.data {
                let all: BTreeSet<String> = names.iter().map(|n| n.to_string()).collect();
                assert_eq!(all.len(), names.len(), "one entry of the image twice");
                assert!(!all.is_empty() && !all.contains(MISSING), "no data");
            }
            if let Some(o) = r.offer {
                let by = find(&o.by);
                mine.insert(by);
                given += 1;
                let is = (o.interface, o.major);
                assert_eq!(*offers[by].entry(o.number).or_insert(is), is);
            }
        }
        needs.push(mine);
        namespace(e);
        // A cache job, which C22's storage server has: its piece and its
        // record come out of the service piece beside the run's.
        let j = &e.jobs;
        let mut parts = (1u64 << j.instance_piece_bits) + (4 << 10) + boot_programs::parts(e);
        if j.cache_pages > 0 {
            caches += 1;
            assert!(j.cache_limit_pages >= j.cache_pages, "a cache job's limit");
            // 4 KiB for each of the 32 objects that may be open.
            assert!(j.cache_piece_bits >= 17, "a cache job's piece");
            parts += (1 << j.cache_piece_bits) + (4 << 10);
        } else {
            assert_eq!((j.cache_limit_pages, j.cache_piece_bits), (0, 0));
        }
        assert!(parts <= 1 << j.service_piece_bits, "a service piece");

        let t = &e.thread;
        assert!(t.priority <= t.max_priority && t.max_priority <= MAX_PRIORITY);
        assert!(t.budget_us >= MIN_BUDGET_US && t.period_us >= t.budget_us);
        let mut page = [0; env::MAX];
        for run in [1, env::MAX_RUN] {
            let line = kargs::parse(b"").map_while(Result::ok);
            let block = env::compose(&mut page, &e.name, run, &e.environment, line, |_, _| {});
            assert_eq!(block.map(env::run), Ok(Some(run)), "no environment");
        }
    }
    assert!(given <= MAX_GIVEN);
    let pool = |e: &Entry<'_>| e.routes.iter().any(|r| r.resource == Resource::Pool);
    // A memory server has 32 rows, and none for itself. One is left for a job
    // that ends.
    let lends = entries.iter().any(pool);
    assert!(
        !lends || entries.len() + caches <= 32,
        "too many to lend to"
    );
    // What backs a cache job gets its session with it at its start.
    let mut early = entries.iter().take_while(|e| lends && !pool(e));
    assert!(early.all(|e| e.jobs.cache_pages == 0), "nobody to ask");
    assert!(granted.iter().all(|&n| n <= MAX_MANAGER_GRANTS));
    assert!(offers.iter().all(|o| o.len() <= MAX_OFFERS));
    let mut done = vec![false; entries.len()];
    // As often as it takes when each round starts one alone.
    for _ in 0..entries.len() {
        // The first in order that has to wait stops those after it.
        let mut held = false;
        for (i, e) in entries.iter().enumerate() {
            let on_request = e.start == Start::OnRequest;
            if done[i] || (held && !on_request) {
                continue;
            }
            done[i] = needs[i].iter().all(|&n| done[n]);
            held |= !done[i] && !on_request;
        }
    }
    assert!(done.iter().all(|&d| d), "an entry that never starts");
    restore(&entries);
    disk_key(&entries);
    slot_key(&entries);
    lookers(&entries, flavor);
    boot_programs::promises(m, &entries, flavor);
    shutdown(m, &entries, find);
    let most = CLEARED[usize::from(flavor == Flavor::Test)];
    assert!(cleared(m) <= most, "more than a shutdown clears");
    supervision(m, &entries, find);
    entries.iter().for_each(|e| roots(e, &entries));

    // The memory.
    let pages: u64 = entries.iter().map(reserved_pages).sum();
    assert_eq!(sums.pages, pages + u64::from(m.store_headroom_pages));
    assert!(sums.pages <= MAX_PAGES);
    // The root server keeps 1,024 pages, and lends 64 at once.
    assert!(m.store_headroom_pages >= 1_024 + 64, "nothing to lend");
    // Each service job's piece, and its record beside it.
    let pieces = entries.iter().map(|e| 1u64 << e.jobs.service_piece_bits);
    let bank = pieces.map(|p| p + (1 << JOB_BITS)).sum::<u64>();
    assert!(bank == sums.bank && bank <= 1 << BANK_BITS, "the bank");

    // No core is promised more than all of its time, by the entries that a
    // node with so many cores starts.
    let part = |(budget, period): (u64, u64)| budget as f64 / period as f64;
    for cores in cores {
        for core in 0..cores {
            let of = |e: &Entry<'_>| {
                let own = share_on(&e.jobs.shares, core, cores).map_or(0.0, part);
                own + boot_programs::part(e, core, cores)
            };
            let here = || {
                entries
                    .iter()
                    .filter(|e| usize::from(e.fewest_cores) <= cores)
            };
            let mut all: f64 = here().map(of).sum();
            if core == 0 {
                let monitor = (flavor == Flavor::Test).then_some(MONITOR_SHARE);
                let root = ROOT_SHARES.into_iter().chain(monitor);
                let root = root.chain(DEVICES_SHARE).chain(SHUTDOWN_SHARE);
                all += root.map(|(b, p)| part((b.into(), p.into()))).sum::<f64>();
            }
            assert!(all < 1.0 + 1e-6, "{all} of core {core} of {cores}");
            here().for_each(|e| guarded(e, core, cores));
        }
    }

    assert!(Plan::new(m, 1, Supervisor::new(m, 1)).is_some(), "no plan");
}

/// Who gets the restore eventcount (ADR 0076; C21): the entropy service, and
/// one other at most, and nobody where there is no such service.
fn restore(entries: &[Entry<'_>]) {
    let service = |e: &Entry<'_>| e.role == Some(aspis_object_id::well_known::ENTROPY_SERVICE);
    let of = |e: &Entry<'_>| {
        let mine =
            |r: &aspis_boot::manifest::types::Route<'_>| r.resource == Resource::RestoreSignal;
        e.routes.iter().filter(mine).count()
    };
    let (own, others): (Vec<_>, Vec<_>) = entries.iter().partition(|e| service(e));
    let sum = |of_: Vec<&Entry<'_>>| of_.into_iter().map(of).sum::<usize>();
    let (there, own, others) = (!own.is_empty(), sum(own), sum(others));
    assert!(own <= 1 && others <= 1, "a restore that anybody may tell");
    assert!(there || own + others == 0, "a restore that nobody hears of");
}

/// Who gets the page with the disk's key: the storage server and nobody else.
/// There is one at most, no debugger reads it, and it stops in storage's
/// phase, before the root server clears the page.
fn disk_key(entries: &[Entry<'_>]) {
    let storage = |e: &&Entry<'_>| &*e.executable == "storage-server";
    let pages = |e: &Entry<'_>| {
        let mine = |r: &aspis_boot::manifest::types::Route<'_>| r.resource == Resource::DiskKey;
        e.routes.iter().filter(mine).count()
    };
    let total: usize = entries.iter().map(pages).sum();
    let servers: Vec<_> = entries.iter().filter(storage).collect();
    assert!(servers.len() <= 1, "two storage servers");
    assert_eq!(total, servers.len(), "a key for nobody, or for another");
    for e in servers {
        assert_eq!(pages(e), 1, "no key");
        assert!(e.never_debug && e.stops == StopPhase::Storage, "a key kept");
    }
}

/// Who gets the page with the genesis slot's key: the key service and nobody
/// else. There is one at most, no debugger reads it, and it isn't there
/// without the entry that has the disk's key.
fn slot_key(entries: &[Entry<'_>]) {
    let has = |e: &Entry<'_>, page| e.routes.iter().any(|r| r.resource == page);
    let mut pages = 0;
    for e in entries {
        let mine = e.routes.iter().filter(|r| r.resource == Resource::SlotKey);
        let mine = mine.count();
        pages += mine;
        let is_keys = &*e.executable == "key-service";
        assert_eq!(mine, usize::from(is_keys), "a slot's key for another");
        if is_keys {
            assert!(e.never_debug, "a slot's key for a debugger");
            let mut managers = entries
                .iter()
                .filter(|m| e.grants.iter().any(|g| g.manager == m.name));
            let keyed = managers.any(|m| has(m, Resource::DiskKey));
            assert!(keyed, "a slot's key without a store");
        }
    }
    assert!(pages <= 1, "two with the slot's key");
}

/// Who reads the log: the display server and the node manager, and in a test
/// build one more, each once, and no debugger reads those. Who hears how the
/// entries do: one, once.
fn lookers(entries: &[Entry<'_>], flavor: Flavor) {
    let (mut screen, mut node, mut others, mut status) = (0, 0, 0, 0);
    for e in entries {
        let of = |r: Resource| e.routes.iter().filter(|x| x.resource == r).count();
        let mine = of(Resource::LogRead);
        assert!(mine == 0 || e.never_debug, "the log for a debugger");
        assert!(mine <= 1, "the log twice for one entry");
        match &*e.executable {
            "display-svg" => screen += mine,
            "node-manager" => node += mine,
            _ => others += mine,
        }
        status += of(Resource::Status);
    }
    assert!(screen <= 1 && node <= 1, "a program reads the log twice");
    let may = usize::from(flavor == Flavor::Test);
    assert!(others <= may, "another program reads the log");
    assert!(status <= 1, "two that hear how the entries do");
}

/// What a passive server's guardian needs (C18): a thread of its own that
/// gets ahead of the server's, and 1 ms for the spare context beside its own.
fn guarded(e: &Entry<'_>, core: usize, cores: usize) {
    if !e.serves.iter().any(|s| s.passive) || usize::from(e.thread.core) % cores != core {
        return;
    }
    for s in e.serves.iter().filter(|s| s.passive) {
        assert!(!s.by_main && s.serves_at < e.thread.priority, "no guardian");
    }
    let (budget, period) = share_on(&e.jobs.shares, core, cores).expect("a share");
    // In microseconds of both periods together, with nothing rounded.
    let (own, its) = (
        u128::from(e.thread.budget_us),
        u128::from(e.thread.period_us),
    );
    let (budget, period) = (u128::from(budget), u128::from(period));
    assert!((budget - 1_000) * its >= own * period, "no spare context");
}

/// What the startup block can carry of an entry's namespace (ADR 0078, rule
/// 10; C23), and that each prefix leads to a grant.
fn namespace(e: &Entry<'_>) {
    let mut paths = BTreeSet::new();
    for p in e.namespace.iter() {
        let path = p.path.to_vec();
        assert!(path.len() <= 48 && !path.contains(&0), "no prefix");
        let below = path.strip_prefix(b"/").expect("a relative prefix");
        let below = below.strip_prefix(b"/").unwrap_or(below);
        let mut names = below.split(|&b| b == b'/');
        let clean = names.all(|n| !matches!(n, b"" | b"." | b".."));
        assert!(below.is_empty() || clean, "an unclean prefix");
        assert!(paths.insert(path), "a prefix twice");
        assert!(e.grants.iter().any(|g| g.name == p.grant), "no such grant");
    }
    assert!(paths.len() <= 8, "more prefixes than fit");
    assert!(e.systype.is_none() || !paths.is_empty(), "no link to read");
}

/// That no prefix leads to the other root (ADR 0078, rule 10). The name
/// service binds `/` for a grant without an object and a role, and `//` for
/// one with the role 1.
fn roots(e: &Entry<'_>, entries: &[Entry<'_>]) {
    let role = Some(aspis_object_id::well_known::NAME_SERVICE);
    for g in e.grants.iter().filter(|g| g.object.is_none()) {
        let manager = entries.iter().find(|m| m.name == g.manager);
        if manager.is_none_or(|m| m.role != role) {
            continue;
        }
        for p in e.namespace.iter().filter(|p| p.grant == g.name) {
            let network = p.path.get(1) == Some(&b'/');
            let there = if network { Some(1) } else { None };
            assert_eq!(g.role, there, "a prefix for the other root");
        }
    }
}

/// What the supervision relies on (ADR 0082, rules 1, 2, 3 and 8; C73).
fn supervision(m: &Manifest<'_>, entries: &[Entry<'_>], find: impl Fn(&str) -> usize) {
    let mut slowest = 0;
    for e in entries {
        let managers = e.grants.iter().map(|g| (g.manager, !g.start_without));
        let offers = e.routes.iter().filter_map(|r| Some((r.offer?.by, true)));
        let mut needs = Vec::new();
        for (name, is_needed) in managers.chain(offers) {
            let n = find(&name);
            slowest = slowest.max(entries[n].ready_within_ms);
            assert!(entries[n].class != Class::Once, "it ends, and is used");
            // Its start doesn't wait for the others.
            if is_needed {
                needs.push(n);
            }
        }
        for w in e.waits.iter() {
            let Wait::Condition(name) = w else { continue };
            let made = m.conditions.iter().filter(|c| c.name == name);
            needs.extend(made.map(|c| find(&c.entry)));
        }
        // One that stays away reboots the node by its own class.
        assert!(
            !e.critical || needs.iter().all(|&n| entries[n].critical),
            "left behind"
        );
        // One that starts has what it needs, whatever the node's cores.
        assert!(e.fewest_cores > 0 && e.fewest_cores < 9, "never started");
        assert!(!e.critical || e.fewest_cores == 1, "left out");
        assert!(
            needs
                .iter()
                .all(|&n| entries[n].fewest_cores <= e.fewest_cores),
            "it needs one that is left out"
        );
        if let Some(ms) = e.liveness_ms {
            // A quarter of it is a second, and there is a session to ask on.
            assert!(ms / 4 >= 1_000 && e.lifecycle, "never asked");
        }
        let mut tied = e.grants.iter().filter(|g| g.restart_with);
        assert!(
            tied.next().is_none() || e.class == Class::Restart,
            "it won't come back"
        );
        assert!(
            e.grants
                .iter()
                .all(|g| !(g.restart_with && g.start_without)),
            "it ends with one that it never needed"
        );
        assert!(
            !e.never_given_up
                || &*e.executable == aspis_boot::programs::PROGRAMS_PROGRAM
                    && e.class == Class::Restart
                    && !e.critical
                    && e.liveness_ms.is_some()
                    && e.restart_bound.is_none()
                    && e.grants.iter().all(|g| g.restart_with || g.start_without),
            "started for ever"
        );
        if let Some(b) = &e.restart_bound {
            assert!(b.restarts > 0 && b.restarts < 9, "more than is remembered");
            assert!(b.window_ms > 999 && b.backoff_ms > 9 && b.backoff_ms <= b.window_ms);
            // A crash loop with starts that take no time: every end is still
            // in the window at the last one, with as much time again to spare.
            let (mut at, mut wait) = (0, u64::from(b.backoff_ms));
            for _ in 0..b.restarts {
                (at, wait) = (at + wait, wait * 2);
            }
            assert!(at * 2 <= u64::from(b.window_ms), "a crash loop without end");
        }
    }
    if let Some(w) = &m.watchdog {
        assert!(entries[find(&w.by)].critical, "nobody else pets");
        assert!(
            w.timeout_ms > 0 && w.timeout_ms >= slowest,
            "it goes off in a call"
        );
    }
}

/// What an orderly shutdown relies on (ADR 0081, rule 4; C72).
fn shutdown(m: &Manifest<'_>, entries: &[Entry<'_>], find: impl Fn(&str) -> usize) {
    // The phases' numbers. The last one's entries end with the power.
    let phase = |e: &Entry<'_>| match e.stops {
        StopPhase::Workload => 2,
        StopPhase::Server => 3,
        StopPhase::Storage => 4,
        StopPhase::Device => 7,
        StopPhase::Secrets => 8,
        StopPhase::Last => 9,
    };
    // Whoever uses a server stops before it: in an earlier phase, or in the
    // same one from a later place.
    let turn = |i: usize| (phase(&entries[i]), entries.len() - i);
    for (i, e) in entries.iter().enumerate() {
        let needed = e.grants.iter().filter(|g| !g.start_without);
        let grants = needed.map(|g| find(&g.manager));
        let offers = e.routes.iter().filter_map(|r| Some(find(&r.offer?.by)));
        for used in grants.chain(offers) {
            assert!(phase(e) == 9 || turn(i) < turn(used), "stops after it");
        }
        assert!(phase(e) != 8 || e.never_debug, "its secrets stay");
        assert!(phase(e) != 9 || !e.never_debug, "ended too soon");
        // Nobody but the root server may stop a server.
        let (_, lifecycle, _) = LIFECYCLE_OFFER;
        let mut offers = e.routes.iter().filter_map(|r| r.offer);
        assert!(offers.all(|o| o.interface != lifecycle), "an offer");
        for g in e.grants.iter() {
            assert!(g.allows.iter().all(|a| a.interface != lifecycle), "a grant");
        }
    }
    let routes = entries.iter().flat_map(|e| e.routes.iter());
    let asks = [Resource::RootInterface, Resource::PowerKey];
    let holders = routes.filter(|r| asks.contains(&r.resource));
    assert!(holders.count() <= 4, "the root server's callers");
    // Whoever says that the power key was pressed again runs to the end.
    let key = |e: &&Entry<'_>| e.routes.iter().any(|r| r.resource == Resource::PowerKey);
    assert!(
        entries.iter().filter(key).all(|e| phase(e) == 9),
        "it stops"
    );
    // And nobody else who may call the same endpoint gets ahead of it.
    for (i, k) in entries.iter().enumerate().filter(|(_, e)| key(e)) {
        let calls_at = k.thread.calls_at.min(k.thread.priority);
        for (_, e) in entries.iter().enumerate().filter(|&(j, _)| j != i) {
            let mut routes = e.routes.iter();
            let same = [Resource::RootInterface, Resource::Status];
            let asks = routes.any(|r| same.contains(&r.resource));
            assert!(!asks || e.thread.max_priority < calls_at, "it waits");
        }
    }

    let ms: Vec<u64> = m.shutdown.phase_ms.iter().map(u64::from).collect();
    let &[_, _, servers, turn_ms, seed, last, devices, secrets, _] = &ms[..] else {
        panic!("nine phases");
    };
    // With 20 s for the root server's own work, four minutes.
    assert!(ms.iter().sum::<u64>() <= 220_000, "a longer shutdown");
    assert!(devices >= 500 && secrets >= 500);
    for (n, time) in [
        (3, servers),
        (4, turn_ms + seed + last),
        (7, devices),
        (8, secrets),
    ] {
        let asked = entries.iter().filter(|e| e.lifecycle && phase(e) == n);
        let asked: u64 = asked.map(|e| u64::from(e.stop_within_ms)).sum();
        assert!(asked <= time, "phase {n} asks for {asked} ms of {time}");
    }

    // The hardware waits for two of the watchdog's times. A quarter of one may
    // have passed as a step begins, and a call and what goes on beside the step
    // take 1.5 s.
    if let Some(w) = &m.watchdog {
        let step = |e: &Entry<'_>| {
            let asked = e.lifecycle && ![2, 9].contains(&phase(e));
            let j = &e.jobs;
            let pages = u64::from(j.limit_pages) + u64::from(j.cache_limit_pages);
            let pages = pages + boot_programs::pages(e).1;
            let asks = if asked { e.stop_within_ms.into() } else { 0 };
            asks.max(if e.never_debug { 500 + pages } else { 0 })
        };
        let quarters = |ms: u64| 4 * (ms + 1_500);
        let longest = entries.iter().map(step).max().unwrap_or(0);
        assert!(
            longest == 0 || quarters(longest) <= 7 * u64::from(w.timeout_ms),
            "a step of {longest} ms outlasts the watchdog"
        );
    }
}

/// `boot-manifest`: the boot manifest's decoder and checks (module docs).
pub fn boot_manifest(data: &[u8]) {
    let _ = run(data, check);
}

/// The kinds an input reaches in `boot-manifest`.
pub fn boot_manifest_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data, check)
}

/// The manifest that the crate's own tests start from, and its parts.
#[path = "../../../crates/boot/tests/common/mod.rs"]
pub(crate) mod common;

/// `boot-manifest`'s generated seeds: the manifest that uses every part of
/// the record, one with no entries, and for each reason one that is refused
/// for it, as in the crate's own tests.
pub fn boot_manifest_seeds() -> Vec<(String, Vec<u8>)> {
    use aspis_boot::manifest::types::{Grant, RestartBound, Served};
    use common::*;
    use idl_rt::view::Bytes;

    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, first: u8, m: &Manifest<'_>| {
        let mut input = vec![first; 1 + encoded_len(m).unwrap_or_else(|e| panic!("{name}: {e:?}"))];
        encode(m, &mut input[1..]).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(input.len() <= BOOT_MAX, "{name}: {}", input.len());
        out.push((name.into(), input));
    };
    const TEST: u8 = 0x10;
    add("good", TEST, &manifest());
    add("good-on-one-core", 1, &manifest());
    add("good-on-eight-cores", TEST | 8, &manifest());
    add("no-entries", 0, &manifest_of(Vec::new()));
    add("repeated", 0x80, &manifest());
    add("spawns", 0x20, &manifest());
    add("servers", TEST, &node_of(servers()));
    for (name, test, m) in boot_programs::seeds() {
        add(name, if test { TEST } else { 0 }, &m);
    }

    /// A passive server, with room for its guardian's spare context.
    fn passive(e: &mut Entry<'static>) {
        e.serves = seq(vec![Served {
            passive: true,
            by_main: false,
            ..served("main", 99)
        }]);
        e.thread.period_us = 100_000;
        e.jobs.shares = seq(vec![share(1, 2_000, 100_000)]);
    }

    /// A grant marked `remote`, for the interface `n`.
    fn remote(e: &mut Entry<'static>, program: &str, n: u8) {
        e.executable = s(program);
        e.grants = seq(vec![Grant {
            remote: true,
            allows: seq(vec![allowed(n, 1, None)]),
            ..grant("files", "store", "main")
        }]);
    }

    // One entry changed.
    type Change = fn(&mut Entry<'static>);
    let changes: &[(&str, usize, Change)] = &[
        ("bad-name", DRIVER, |e| e.name = s("a.b")),
        ("duplicate-name", DRIVER, |e| e.name = s("store")),
        ("bad-capability", GATE, |e| {
            e.routes = seq(vec![route("a-b", Resource::Seed)]);
        }),
        ("duplicate-capability", CLIENT, |e| {
            e.routes = seq(vec![offered("files", "store", 0, 3)]);
        }),
        ("bad-environment", DRIVER, |e| {
            e.environment = Bytes::Borrowed(b"ASPIS_RUN=1\0");
        }),
        ("no-executable", GATE, |e| e.executable = s(MISSING)),
        ("unknown-entry", GATE, |e| {
            e.waits = seq(vec![Wait::Ready(s("nobody"))]);
        }),
        ("unknown-condition", GATE, |e| {
            e.waits = seq(vec![Wait::Condition(s("shut"))]);
        }),
        ("not-earlier", STORE, |e| {
            e.waits = seq(vec![Wait::Ready(s("gate"))]);
        }),
        ("cycle", DRIVER, |e| {
            e.waits = seq(vec![Wait::Ready(s("driver"))]);
        }),
        ("bad-priority", DRIVER, |e| e.thread.priority = 101),
        ("serves-too-high", STORE, |e| {
            e.serves = seq(vec![served("main", 101)]);
        }),
        ("served-too-low", CLIENT, |e| {
            e.thread.max_priority = 130;
            e.thread.calls_at = 130;
        }),
        ("unknown-endpoint", CLIENT, |e| {
            e.grants = seq(vec![grant("files", "store", "mian")]);
        }),
        ("core-full", DRIVER, |e| {
            e.jobs.shares = seq(vec![share(1, 100_000, 100_000)]);
        }),
        ("core-full-on-one", DRIVER, |e| {
            e.jobs.shares = seq(vec![share(1, 60_000, 100_000)]);
        }),
        ("past-share", DRIVER, |e| e.thread.budget_us = 1_001),
        ("past-share-on-two", DRIVER, |e| e.thread.core = 0),
        ("short-budget", DRIVER, |e| e.thread.budget_us = 999),
        ("bad-period", DRIVER, |e| e.thread.period_us = 0),
        ("too-many-pages", DRIVER, |e| {
            e.jobs.pages = u32::MAX;
            e.jobs.limit_pages = u32::MAX;
        }),
        ("limit-under-pages", DRIVER, |e| e.jobs.limit_pages = 127),
        ("bad-size", DRIVER, |e| e.jobs.service_piece_bits = 64),
        ("small-service-piece", DRIVER, |e| {
            e.jobs.instance_piece_bits = 18;
        }),
        ("too-many-offers", CLIENT, |e| {
            let offers = (0..4).map(|i| offered(&format!("o{i}"), "store", i, 3));
            e.routes = seq(offers.collect());
        }),
        ("offer-mismatch", CLIENT, |e| {
            let of = |name, n| offered(name, "store", 0, n);
            e.routes = seq(vec![of("a", 3), of("b", 4)]);
        }),
        ("allowed-twice", CLIENT, |e| {
            let allows = seq(vec![allowed(1, 1, None), allowed(1, 1, None)]);
            e.grants = seq(vec![Grant {
                allows,
                ..grant("files", "store", "main")
            }]);
        }),
        ("second-seed", CLIENT, |e| {
            e.routes = seq(vec![route("mine", Resource::Seed)]);
        }),
        ("pool-not-reboot", STORE, |e| {
            e.routes = seq(vec![route("mine", Resource::Pool)]);
        }),
        ("pool-serves-nothing", GATE, |e| {
            e.routes = seq(vec![route("mine", Resource::Pool)]);
            (e.serves, e.lifecycle, e.liveness_ms) = (Seq::default(), false, None);
        }),
        ("unknown-role", DRIVER, |e| {
            e.role = Some(aspis_object_id::well_known::MANAGER);
        }),
        ("duplicate-role", DRIVER, |e| {
            e.role = Some(aspis_object_id::well_known::CATALOG);
        }),
        ("bad-route", DRIVER, |e| {
            e.routes = seq(vec![route("a", Resource::SchedControl)]);
        }),
        ("reboot-not-critical", GATE, |e| e.critical = false),
        ("with-a-cache", STORE, |e| {
            (e.jobs.cache_pages, e.jobs.cache_limit_pages) = (256, 1_024);
            e.jobs.cache_piece_bits = 17;
            e.jobs.service_piece_bits = 19;
        }),
        ("cache-without-pages", DRIVER, |e| {
            e.jobs.cache_piece_bits = 17;
        }),
        ("cache-limit-under-pages", DRIVER, |e| {
            e.jobs.cache_pages = 1
        }),
        ("bad-cache-piece", DRIVER, |e| {
            (e.jobs.cache_pages, e.jobs.cache_limit_pages) = (1, 1);
            e.jobs.cache_piece_bits = 16;
        }),
        ("no-time", DRIVER, |e| e.ready_within_ms = 0),
        ("condition-of-once", GATE, |e| e.class = Class::Once),
        ("manager-of-once", STORE, |e| e.class = Class::Once),
        ("bad-table", DRIVER, |e| e.jobs.table_bits = 13),
        ("stops-after", CLIENT, |e| e.stops = StopPhase::Device),
        ("too-many-root-holders", DRIVER, |e| {
            let routes = (0..5).map(|i| route(&format!("r{i}"), Resource::RootInterface));
            e.routes = seq(routes.collect());
        }),
        ("four-root-holders", DRIVER, |e| {
            let mut routes: Vec<_> = (0..4)
                .map(|i| route(&format!("r{i}"), Resource::RootInterface))
                .collect();
            routes[3].resource = Resource::PowerKey;
            e.routes = seq(routes);
            e.stops = StopPhase::Last;
        }),
        ("power-key-too-many", DRIVER, |e| {
            let mut routes: Vec<_> = (0..5)
                .map(|i| route(&format!("r{i}"), Resource::RootInterface))
                .collect();
            routes[4].resource = Resource::PowerKey;
            e.routes = seq(routes);
            e.stops = StopPhase::Last;
        }),
        ("power-key-stops", DRIVER, |e| {
            e.routes = seq(vec![route("key", Resource::PowerKey)]);
        }),
        ("stops-too-long", GATE, |e| {
            e.serves = seq(vec![served("main", 100)]);
            e.stop_within_ms = 120_000;
        }),
        ("secrets-not-cleared", DRIVER, |e| {
            e.stops = StopPhase::Secrets;
        }),
        ("last-cleared", GATE, |e| e.stops = StopPhase::Last),
        ("too-much-to-clear", GATE, |e| e.jobs.limit_pages = 81_921),
        ("clears-more-than-production", GATE, |e| {
            e.jobs.limit_pages = 40_961
        }),
        ("routes-lifecycle", CLIENT, |e| {
            let mut stop = offered("stop", "gate", 1, 3);
            if let Some(o) = &mut stop.offer {
                o.interface = LIFECYCLE_OFFER.1;
            }
            e.routes = seq(vec![stop]);
        }),
        ("grants-lifecycle", CLIENT, |e| {
            let mut stop = allowed(1, 1, None);
            stop.interface = LIFECYCLE_OFFER.1;
            e.grants = seq(vec![Grant {
                allows: seq(vec![stop]),
                ..grant("files", "store", "main")
            }]);
        }),
        ("bad-prefix", CLIENT, |e| {
            e.namespace = seq(vec![prefix(b"/a/../b", "files")]);
        }),
        ("duplicate-prefix", CLIENT, |e| {
            e.namespace = seq(vec![prefix(b"/", "files"), prefix(b"/", "files")]);
        }),
        ("unknown-grant", CLIENT, |e| {
            e.namespace = seq(vec![prefix(b"/", "session")]);
        }),
        ("systype-alone", CLIENT, |e| e.namespace = Seq::default()),
        ("restore-without-service", CLIENT, |e| {
            e.routes = seq(vec![route("restore", Resource::RestoreSignal)]);
        }),
        ("second-restore", CLIENT, |e| {
            e.role = Some(aspis_object_id::well_known::ENTROPY_SERVICE);
            let twice = ["a", "b"].map(|n| route(n, Resource::RestoreSignal));
            e.routes = seq(twice.into());
        }),
        ("log-reader", CLIENT, |e| {
            e.never_debug = true;
            e.routes = seq(vec![route("log_read", Resource::LogRead)]);
        }),
        ("log-reader-debugged", CLIENT, |e| {
            e.routes = seq(vec![route("log_read", Resource::LogRead)]);
        }),
        ("log-read-twice", CLIENT, |e| {
            e.never_debug = true;
            let twice = ["a", "b"].map(|n| route(n, Resource::LogRead));
            e.routes = seq(twice.into());
        }),
        ("status", CLIENT, |e| {
            e.routes = seq(vec![route("status", Resource::Status)]);
        }),
        ("data-of-another-resource", CLIENT, |e| {
            let mut log = image_data(&["a.ttf"]);
            log.resource = Resource::LogWrite;
            e.routes = seq(vec![log]);
        }),
        ("no-data", CLIENT, |e| {
            e.executable = "font-service".into();
            e.routes = seq(vec![image_data(&["a.ttf", MISSING])]);
        }),
        ("data-twice", CLIENT, |e| {
            e.executable = "font-service".into();
            e.routes = seq(vec![image_data(&["a.ttf", "a.ttf"])]);
        }),
        ("second-status", CLIENT, |e| {
            let twice = ["a", "b"].map(|n| route(n, Resource::Status));
            e.routes = seq(twice.into());
        }),
        ("passive-by-main", GATE, |e| {
            passive(e);
            e.serves = seq(vec![Served {
                passive: true,
                ..served("main", 99)
            }]);
        }),
        ("passive-too-high", GATE, |e| {
            passive(e);
            e.thread.priority = 99;
        }),
        ("no-spare-share", GATE, |e| {
            passive(e);
            e.jobs.shares = seq(vec![share(1, 1_999, 100_000)]);
        }),
        ("no-spare-share-on-two", GATE, |e| {
            passive(e);
            let one = |core| share(core, 1_000, 100_000);
            e.jobs.shares = seq(vec![one(1), one(2)]);
        }),
        ("passive", GATE, |e| {
            passive(e);
            e.role = Some(aspis_object_id::well_known::ENTROPY_SERVICE);
            e.routes = seq(vec![route("restore", Resource::RestoreSignal)]);
        }),
        ("short-liveness", GATE, |e| e.liveness_ms = Some(3_999)),
        ("liveness-not-asked", GATE, |e| e.lifecycle = false),
        ("needs-an-uncritical-manager", CLIENT, |e| {
            e.critical = true;
            e.waits = Seq::default();
        }),
        ("restart-with", CLIENT, |e| {
            e.class = Class::Restart;
            e.grants = seq(vec![Grant {
                restart_with: true,
                start_without: false,
                shows_credentials: false,
                ..grant("files", "store", "main")
            }]);
        }),
        ("remote-not-network", CLIENT, |e| remote(e, "server", 1)),
        ("remote-not-taken", CLIENT, |e| {
            remote(e, NETWORK_PROGRAM, 1);
        }),
        // Its manager comes later.
        ("start-without", STORE, |e| {
            e.grants = seq(vec![Grant {
                start_without: true,
                shows_credentials: false,
                ..grant("later", "gate", "life")
            }]);
        }),
        ("start-without-restart", CLIENT, |e| {
            e.class = Class::Restart;
            e.grants = seq(vec![Grant {
                restart_with: true,
                start_without: true,
                shows_credentials: false,
                ..grant("files", "store", "main")
            }]);
        }),
        ("restart-with-class", CLIENT, |e| {
            e.class = Class::Once;
            e.grants = seq(vec![Grant {
                restart_with: true,
                start_without: false,
                shows_credentials: false,
                ..grant("files", "store", "main")
            }]);
        }),
        ("restart-bound", DRIVER, |e| {
            e.restart_bound = Some(aspis_boot::supervise::DEFAULT_BOUND);
        }),
        // It serves something, since a question comes at an endpoint.
        ("never-given-up", DRIVER, |e| {
            e.serves = seq(vec![served("main", 100)]);
            (e.lifecycle, e.stop_within_ms) = (true, 200);
            e.liveness_ms = Some(20_000);
            e.never_given_up = true;
        }),
        ("process-manager", DRIVER, |e| {
            e.executable = s(aspis_boot::programs::PROGRAMS_PROGRAM);
            e.serves = seq(vec![served("main", 100)]);
            (e.lifecycle, e.stop_within_ms) = (true, 200);
            e.liveness_ms = Some(20_000);
            e.never_given_up = true;
        }),
        ("bad-restart-bound", DRIVER, |e| {
            e.restart_bound = Some(RestartBound {
                restarts: 9,
                ..aspis_boot::supervise::DEFAULT_BOUND
            });
        }),
        ("long-restart-waits", DRIVER, |e| {
            e.restart_bound = Some(RestartBound {
                backoff_ms: 10_000,
                ..aspis_boot::supervise::DEFAULT_BOUND
            });
        }),
    ];
    for (name, i, change) in changes {
        let mut e = entries();
        change(&mut e[*i]);
        add(name, TEST, &manifest_of(e));
    }
    // The same three on a number of cores that suits them.
    for name in [
        "core-full-on-one",
        "past-share-on-two",
        "no-spare-share-on-two",
    ] {
        let (_, i, change) = changes.iter().find(|c| c.0 == name).expect("one above");
        let mut e = entries();
        change(&mut e[*i]);
        let cores = if name.ends_with("-on-two") { 1 } else { 3 };
        add(&format!("{name}-of-{cores}"), cores, &manifest_of(e));
    }
    // Prefixes for both roots of the name service, and each with the other's
    // grant.
    let roots = |node: Option<u32>, network: Option<u32>| {
        let mut e = entries();
        e[STORE].role = Some(aspis_object_id::well_known::NAME_SERVICE);
        let of = |name, role| Grant {
            role,
            ..grant(name, "store", "main")
        };
        e[CLIENT].grants = seq(vec![of("tree", node), of("network", network)]);
        e[CLIENT].namespace = seq(vec![prefix(b"/", "tree"), prefix(b"//", "network")]);
        manifest_of(e)
    };
    add("both-roots", TEST, &roots(None, Some(1)));
    add("wrong-root", TEST, &roots(None, None));
    add("wrong-node-root", TEST, &roots(Some(1), Some(1)));
    let mut e = entries();
    e[STORE].serves = seq(vec![served("main", BOOT_PRIORITY - 1)]);
    e[CLIENT].thread.calls_at = 10;
    add("serves-root-too-low", TEST, &manifest_of(e));
    // The network server's grant for other nodes, to a server that takes it:
    // of an interface that may cross, and of one that may not.
    for (name, interface) in [
        ("remote", common::interface(1)),
        ("remote-local", aspis_boot::manifest::ID),
    ] {
        let mut e = entries();
        e[STORE].serves = seq(vec![Served {
            remote: true,
            ..served("main", 100)
        }]);
        remote(&mut e[CLIENT], NETWORK_PROGRAM, 1);
        let mut grants: Vec<_> = e[CLIENT].grants.iter().collect();
        for g in &mut grants {
            let mut allows: Vec<_> = g.allows.iter().collect();
            allows[0].interface = interface;
            g.allows = seq(allows);
        }
        e[CLIENT].grants = seq(grants);
        add(name, TEST, &manifest_of(e));
    }
    // The power key's driver, and another that may ask for a shutdown.
    let mut e = entries();
    e[DRIVER].routes = seq(vec![route("key", Resource::PowerKey)]);
    e[DRIVER].stops = StopPhase::Last;
    e[CLIENT].routes = seq(vec![route("root", Resource::RootInterface)]);
    add("power-key-waits", TEST, &manifest_of(e.clone()));
    let below = e[DRIVER].thread.priority - 1;
    e[CLIENT].thread.priority = below;
    e[CLIENT].thread.max_priority = below;
    e[CLIENT].thread.calls_at = below;
    add("power-key-first", TEST, &manifest_of(e));
    // One that hears how the entries do calls the same endpoint.
    let mut e = entries();
    e[DRIVER].routes = seq(vec![route("key", Resource::PowerKey)]);
    e[DRIVER].stops = StopPhase::Last;
    e[CLIENT].routes = seq(vec![route("status", Resource::Status)]);
    add("power-key-waits-for-status", TEST, &manifest_of(e));
    // Another program that reads the log, in both builds, and a second one; and
    // the two that always may, in production.
    let mut e = entries();
    let reads = |name| {
        let mut e = entry(name);
        e.never_debug = true;
        e.routes = seq(vec![route("log_read", Resource::LogRead)]);
        e
    };
    e.push(reads("first"));
    add("reads-log", 0, &manifest_of(e.clone()));
    e.push(reads("second"));
    add("too-many-log-readers", TEST, &manifest_of(e));
    let mut e = entries();
    e.extend(["display-svg", "node-manager"].map(|program| {
        let mut e = reads(program);
        e.executable = program.into();
        e
    }));
    add("two-log-readers", 0, &manifest_of(e));
    // Who reads the image: any program in a test build, and one in production.
    let mut e = entries();
    e[CLIENT].routes = seq(vec![image_data(&["a.ttf"])]);
    add("reads-image", 0, &manifest_of(e.clone()));
    e[CLIENT].executable = "font-service".into();
    add("font-service", 0, &manifest_of(e));
    let mut e = entries();
    e[DRIVER].jobs.pages = SPAWN.pages as u32 - 1;
    add("too-few-pages", 0x20, &manifest_of(e));
    let mut e = entries();
    e[DRIVER].jobs.instance_piece_bits = 16;
    add("small-instance-piece", 0x20, &manifest_of(e));

    // The manifest itself changed.
    let mut m = manifest();
    m.conditions = seq(vec![condition("open", "gate"), condition("open", "store")]);
    add("duplicate-condition", 0, &m);
    add(
        "no-watchdog-time",
        0,
        &Manifest {
            watchdog: watchdog("gate", 0),
            ..manifest()
        },
    );
    for (name, by, ms) in [
        ("unknown-watchdog", "nobody", 10_000),
        ("watchdog-not-critical", "store", 10_000),
        ("short-watchdog", "gate", 4_999),
    ] {
        let m = Manifest {
            watchdog: watchdog(by, ms),
            ..manifest()
        };
        add(name, 0, &m);
    }
    // A critical entry waits for a condition that one that isn't critical
    // makes.
    let mut e = entries();
    (e[GATE].class, e[GATE].critical) = (Class::Restart, false);
    e[CLIENT].critical = true;
    e[CLIENT].grants = Seq::default();
    e[CLIENT].routes = Seq::default();
    e[CLIENT].namespace = Seq::default();
    e[CLIENT].systype = None;
    add("needs-an-uncritical-condition", TEST, &manifest_of(e));
    add(
        "bad-trusted-core",
        0,
        &Manifest {
            trusted_core: Some(0),
            ..manifest()
        },
    );

    add(
        "short-headroom",
        0,
        &Manifest {
            store_headroom_pages: 1_024 + 63,
            ..manifest()
        },
    );

    // The memory server's.
    let node = |e| with_phases(manifest_of(e), PHASES_MS);
    let mut e = servers();
    e[place("asker")].routes = seq(vec![route("mine", Resource::Pool)]);
    add("second-pool", 0, &node(e));
    let mut e = servers();
    e[place("memory")].serves = seq(vec![served("main", 99)]);
    e[place("storage")].grants = Seq::default();
    add("pool-served-too-low", 0, &node(e));
    let mut e = servers();
    let mut early = entry("early");
    (early.jobs.cache_pages, early.jobs.cache_limit_pages) = (1, 1);
    early.jobs.cache_piece_bits = 17;
    early.jobs.service_piece_bits = 19;
    e.insert(0, early);
    add("cache-before-memory-server", 0, &node(e));
    let mut m = node(servers());
    m.memory.low_watermark_pages = 3_071;
    add("low-watermark", 0, &m);
    m.memory.low_watermark_pages = m.store_headroom_pages + 1;
    add("headroom-under-watermark", 0, &m);
    let mut m = node(servers());
    m.watchdog = watchdog("memory", 60_000);
    add("pool-watches", 0, &m);

    // Hardware that waits for 10 s, of which a step may have all but 2.75: what
    // `gate` may hold takes as long to clear, or one page's time longer.
    for (name, pages) in [("clears-in-time", 6_750), ("outlasts-watchdog", 6_751)] {
        let mut e = entries();
        e[GATE].jobs.limit_pages = pages;
        let m = Manifest {
            watchdog: watchdog("gate", 5_000),
            ..manifest_of(e)
        };
        add(name, 0, &m);
    }

    let mut ms = PHASES_MS;
    // One more than 220 s in all.
    ms[8] = 140_501;
    add("long-phase", 0, &with_phases(manifest(), ms));
    ms[8] = 0;
    ms[7] = 499;
    add("short-phase", 0, &with_phases(manifest(), ms));

    // A client that only a node with two cores starts, and each way to get
    // that wrong.
    let cores: &[(&str, usize, u8, bool)] = &[
        ("fewest-cores", CLIENT, 2, false),
        ("no-fewest-cores", CLIENT, 0, false),
        ("too-many-fewest-cores", CLIENT, 9, false),
        ("critical-left-out", CLIENT, 2, true),
        ("needs-left-out", STORE, 2, false),
    ];
    for &(name, i, fewest, critical) in cores {
        let mut e = entries();
        (e[i].fewest_cores, e[i].critical) = (fewest, critical);
        add(name, TEST, &manifest_of(e));
    }

    // The storage server, last of all, and each way to get its page wrong.
    let storage: &[(&str, Change)] = &[
        ("storage", |_| {}),
        ("second-disk-key", |e| {
            let twice = ["a", "b"].map(|n| route(n, Resource::DiskKey));
            e.routes = seq(twice.into());
        }),
        ("disk-key-not-storage", |e| e.executable = s("server")),
        ("disk-key-debugged", |e| e.never_debug = false),
        ("disk-key-phase", |e| e.stops = StopPhase::Server),
        ("storage-without-disk-key", |e| e.routes = Seq::default()),
    ];
    for (name, change) in storage {
        let mut e = entry("storage");
        e.executable = s("storage-server");
        e.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
        e.never_debug = true;
        e.stops = StopPhase::Storage;
        change(&mut e);
        let mut all = entries();
        all.push(e);
        add(name, TEST, &manifest_of(all));
    }

    // The key service behind it, and each way to get its page wrong.
    let keys: &[(&str, Change)] = &[
        ("keys", |_| {}),
        ("second-slot-key", |e| {
            let twice = ["a", "b"].map(|n| route(n, Resource::SlotKey));
            e.routes = seq(twice.into());
        }),
        ("slot-key-not-keys", |e| e.executable = s("server")),
        ("slot-key-debugged", |e| e.never_debug = false),
        ("slot-key-without-store", |e| {
            e.grants = seq(vec![grant("store", "store", "main")]);
        }),
        ("keys-without-slot-key", |e| e.routes = Seq::default()),
    ];
    for (name, change) in keys {
        let mut storage = entry("storage");
        storage.executable = s("storage-server");
        storage.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
        storage.serves = seq(vec![served("main", 100)]);
        storage.never_debug = true;
        storage.stops = StopPhase::Storage;
        let mut e = entry("keys");
        e.executable = s("key-service");
        e.routes = seq(vec![route("slot_key", Resource::SlotKey)]);
        e.grants = seq(vec![grant("store", "storage", "main")]);
        e.never_debug = true;
        e.stops = StopPhase::Server;
        change(&mut e);
        let mut all = entries();
        all.extend([storage, e]);
        add(name, TEST, &manifest_of(all));
    }

    // More of one kind than there may be. Each entry has a small share.
    let small = |name: String| {
        let mut e = entry(&name);
        e.jobs.shares = seq(vec![share(1, 1_000, 200_000)]);
        e.thread.period_us = 200_000;
        e
    };
    let without = |entries| Manifest {
        trusted_core: None,
        ..manifest_of(entries)
    };
    let all = (0..ENTRIES).map(|i| small(format!("e{i}")));
    let mut all: Vec<_> = all.collect();
    add("most-entries", TEST, &without(all.clone()));
    all[0].routes = seq(vec![route("pool", Resource::Pool)]);
    (all[1].jobs.cache_pages, all[1].jobs.cache_limit_pages) = (1, 1);
    all[1].jobs.cache_piece_bits = 17;
    add("too-many-lent-jobs", 0, &without(all));
    let large = (0..16).map(|i| {
        let mut e = small(format!("e{i}"));
        e.jobs.service_piece_bits = 20;
        e
    });
    add("bank-full", 0, &without(large.collect()));
    let mut e = entries();
    e.truncate(1);
    for c in 0..9 {
        let mut x = small(format!("c{c}"));
        let offers =
            (0..if c < 8 { 16 } else { 1 }).map(|r| offered(&format!("o{r}"), "store", 0, 3));
        x.routes = seq(offers.collect());
        e.push(x);
    }
    add("too-many-given", 0, &manifest_of(e));
    let mut e = entries();
    let grants = |n: usize, p: &str| {
        seq((0..n)
            .map(|i| grant(&format!("{p}{i}"), "store", "main"))
            .collect())
    };
    e[CLIENT].grants = grants(16, "a");
    e[CLIENT].namespace = seq(vec![prefix(b"/", "a0")]);
    let mut other = small("other".into());
    other.grants = grants(1, "b");
    e.push(other);
    add("too-many-grants", 0, &manifest_of(e));

    // Octets that are no record.
    let good = out[0].1.clone();
    out.push(("cut".into(), good[..good.len() - 1].to_vec()));
    out.push(("longer".into(), [&good[..], &[0]].concat()));
    out.push(("empty".into(), vec![]));
    out
}
