// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manifest that passes every check, for the tests to change one thing
//! of. It uses every part of the record.

#![allow(dead_code)]

pub mod boot;
pub mod random;

use aspis_boot::manifest::types::*;
use aspis_object_id::well_known;
use idl_rt::view::{Array, Bytes, Seq, Str};
use idl_rt::wire::Id;

/// The entries of [`manifest`], by their place.
pub const STORE: usize = 0;
pub const DRIVER: usize = 1;
pub const GATE: usize = 2;
pub const CLIENT: usize = 3;

/// A sequence for the test's life: without the runtime's `alloc` feature,
/// a sequence to encode is a slice.
pub fn seq<T>(v: Vec<T>) -> Seq<'static, T> {
    Seq::Slice(v.leak())
}

pub fn s(s: &str) -> Str<'static> {
    Str::Borrowed(s.to_owned().leak())
}

/// An interface's object ID, for grants and offers.
pub fn interface(n: u8) -> Id {
    let mut id = aspis_boot::manifest::ID;
    id[23] = n;
    id
}

pub fn share(core: u16, budget_us: u32, period_us: u32) -> Share {
    Share {
        core,
        budget_us,
        period_us,
    }
}

pub fn served(name: &str, serves_at: u8) -> Served<'static> {
    Served {
        name: s(name),
        serves_at,
        by_main: true,
        passive: false,
        remote: false,
    }
}

pub fn allowed(n: u8, major: u16, groups: Option<Vec<&str>>) -> Allowed<'static> {
    Allowed {
        interface: interface(n),
        major,
        groups: groups.map(|g| seq(g.into_iter().map(s).collect())),
    }
}

pub fn grant(name: &str, manager: &str, endpoint: &str) -> Grant<'static> {
    Grant {
        name: s(name),
        manager: s(manager),
        endpoint: s(endpoint),
        object: None,
        role: None,
        label: s("a client"),
        allows: seq(vec![allowed(1, 1, None)]),
        restart_with: false,
        start_without: false,
        shows_credentials: false,
        remote: false,
    }
}

pub fn route(name: &str, resource: Resource) -> Route<'static> {
    Route {
        name: s(name),
        resource,
        core: None,
        offer: None,
        data: None,
    }
}

/// The initial image, for these entries of it.
#[allow(dead_code)]
pub fn image_data(names: &[&str]) -> Route<'static> {
    Route {
        data: Some(seq(names.iter().map(|n| s(n)).collect())),
        ..route("image", Resource::ImageData)
    }
}

pub fn offered(name: &str, by: &str, number: u16, n: u8) -> Route<'static> {
    Route {
        offer: Some(Offer {
            by: s(by),
            number,
            interface: interface(n),
            major: 1,
        }),
        ..route(name, Resource::Offered)
    }
}

/// A prefix of a namespace, for the grant `grant`.
pub fn prefix(path: &'static [u8], grant: &str) -> Prefix<'static> {
    Prefix {
        path: Bytes::Borrowed(path),
        grant: s(grant),
    }
}

/// An entry that needs nobody, on core 1, with 5% of it.
pub fn entry(name: &str) -> Entry<'static> {
    Entry {
        name: s(name),
        executable: s("server"),
        role: None,
        start: Start::InOrder,
        fewest_cores: 1,
        waits: Seq::default(),
        ready_within_ms: 5_000,
        on_late: OnLate::Hold,
        jobs: Jobs {
            service_piece_bits: 18,
            instance_piece_bits: 17,
            pages: 128,
            limit_pages: 512,
            keep_slots_bits: 0,
            keep_pages: 0,
            cache_pages: 0,
            cache_limit_pages: 0,
            cache_piece_bits: 0,
            programs: None,
            table_bits: 8,
            shares: seq(vec![share(1, 1_000, 20_000)]),
        },
        thread: Thread {
            core: 1,
            priority: 100,
            max_priority: 100,
            calls_at: 100,
            budget_us: 1_000,
            period_us: 20_000,
        },
        serves: Seq::default(),
        grants: Seq::default(),
        routes: Seq::default(),
        namespace: Seq::default(),
        systype: None,
        environment: Bytes::default(),
        class: Class::Restart,
        critical: false,
        restart_bound: None,
        never_given_up: false,
        liveness_ms: None,
        stops: StopPhase::Server,
        lifecycle: false,
        stop_within_ms: 5_000,
        never_debug: false,
    }
}

/// The entries: a manager, a driver that starts on request, one that makes
/// a condition, and one that needs all three.
pub fn entries() -> Vec<Entry<'static>> {
    let mut store = entry("store");
    store.role = Some(well_known::CATALOG);
    store.serves = seq(vec![
        served("main", 100),
        Served {
            by_main: false,
            ..served("other", 120)
        },
    ]);
    store.thread.max_priority = 120;
    store.jobs.keep_slots_bits = 5;
    store.jobs.keep_pages = 4;
    store.routes = seq(vec![Route {
        core: Some(3),
        ..route("control", Resource::SchedControl)
    }]);

    let mut driver = entry("driver");
    driver.start = Start::OnRequest;
    driver.waits = seq(vec![Wait::Ready(s("store"))]);

    let mut gate = entry("gate");
    gate.waits = seq(vec![Wait::Ready(s("store"))]);
    gate.routes = seq(vec![route("seed", Resource::Seed)]);
    gate.class = Class::Reboot;
    gate.critical = true;
    gate.never_debug = true;
    gate.serves = seq(vec![served("life", 100)]);
    gate.lifecycle = true;
    gate.stop_within_ms = 1_000;
    gate.liveness_ms = Some(4_000);

    let mut client = entry("client");
    client.waits = seq(vec![
        Wait::Condition(s("open")),
        Wait::Ready(s("driver")),
        Wait::Ready(s("gate")),
    ]);
    client.on_late = OnLate::GoOn;
    client.grants = seq(vec![Grant {
        object: Some(interface(9)),
        role: Some(7),
        allows: seq(vec![
            allowed(1, 1, Some(vec!["read", "write"])),
            allowed(1, 2, None),
            allowed(2, 1, None),
        ]),
        ..grant("files", "store", "main")
    }]);
    client.routes = seq(vec![offered("session", "store", 0, 3)]);
    client.namespace = seq(vec![prefix(b"/tmp", "files"), prefix(b"/", "files")]);
    client.systype = Some(Systype::Posix);
    client.environment = Bytes::Borrowed(b"log=debug\0level=2\0");
    client.class = Class::Once;
    client.restart_bound = Some(RestartBound {
        restarts: 3,
        window_ms: 60_000,
        backoff_ms: 100,
    });
    client.jobs.shares = seq(vec![share(1, 1_000, 20_000), share(2, 1_000, 50_000)]);

    vec![store, driver, gate, client]
}

pub fn condition(name: &str, entry: &str) -> Condition<'static> {
    Condition {
        name: s(name),
        entry: s(entry),
        detail: 1,
        within_ms: 30_000,
    }
}

/// The manifest of `entries`, with the condition `open` if there is an
/// entry `gate` to make it.
pub fn manifest_of(entries: Vec<Entry<'static>>) -> Manifest<'static> {
    let conditions = entries
        .iter()
        .filter(|e| &*e.name == "gate")
        .take(1)
        .map(|_| condition("open", "gate"))
        .collect();
    Manifest {
        entries: seq(entries),
        conditions: seq(conditions),
        store_headroom_pages: 4_096,
        memory: Memory {
            low_watermark_pages: 4_096,
            reclaim_within_ms: 1_000,
            pressure_wait_ms: 100,
            pager_within_ms: 5_000,
            lending_batch_pages: 64,
        },
        shutdown: Shutdown {
            phase_ms: Array(seq((1..=9).map(|n| n * 1_000).collect())),
        },
        watchdog: None,
        trusted_core: Some(3),
    }
}

/// The manifest of [`entries`], whose `gate` drives the watchdog too.
pub fn manifest() -> Manifest<'static> {
    Manifest {
        watchdog: watchdog("gate", 10_000),
        ..manifest_of(entries())
    }
}

pub fn watchdog(by: &str, timeout_ms: u32) -> Option<Watchdog<'static>> {
    let by = s(by);
    Some(Watchdog { by, timeout_ms })
}

/// A manifest whose entries stop as M3's and M4's servers will (C72): each
/// phase of a shutdown has some, with grants and offers between them, and
/// the times are the tool's. The classes, and which of them are critical, are
/// C73's.
pub fn servers() -> Vec<Entry<'static>> {
    let server = |name: &str, stops: StopPhase| {
        let mut e = entry(name);
        e.stops = stops;
        e.serves = seq(vec![served("main", 100)]);
        e
    };
    // It is asked for a `stop` of at most `ms`.
    let asked = |name: &str, stops: StopPhase, ms: u32| {
        let mut e = server(name, stops);
        e.lifecycle = true;
        e.stop_within_ms = ms;
        e
    };
    let uses = |of: &[&str]| seq(of.iter().map(|m| grant(m, m, "main")).collect());

    let mut entropy = asked("entropy", StopPhase::Secrets, 1_000);
    entropy.never_debug = true;
    entropy.class = Class::Reboot;
    entropy.critical = true;
    entropy.liveness_ms = Some(20_000);
    // The memory server's row, as C73 has it.
    let mut memory = asked("memory", StopPhase::Last, 5_000);
    memory.role = Some(well_known::MEMORY_SERVER);
    memory.class = Class::Reboot;
    memory.critical = true;
    memory.liveness_ms = Some(20_000);
    memory.routes = seq(vec![route("pool", Resource::Pool)]);
    let mut devices = server("devices", StopPhase::Device);
    devices.critical = true;
    // It outlives the device manager, which it has a grant of.
    let mut watchdog = asked("watchdog", StopPhase::Last, 1_000);
    watchdog.critical = true;
    watchdog.grants = uses(&["devices"]);
    let mut pcie = asked("pcie", StopPhase::Device, 2_000);
    pcie.critical = true;
    pcie.liveness_ms = Some(20_000);
    pcie.grants = uses(&["devices"]);
    let mut disk = asked("disk", StopPhase::Device, 1_000);
    disk.never_debug = true;
    disk.critical = true;
    disk.liveness_ms = Some(40_000);
    disk.grants = uses(&["pcie"]);
    let mut storage = asked("storage", StopPhase::Storage, 60_000);
    storage.never_debug = true;
    storage.critical = true;
    storage.liveness_ms = Some(100_000);
    storage.ready_within_ms = 60_000;
    storage.grants = uses(&["entropy", "memory", "disk"]);
    let mut names = server("names", StopPhase::Server);
    names.role = Some(well_known::NAME_SERVICE);
    // The key service's row, as C25 has it.
    let mut keys = asked("keys", StopPhase::Server, 5_000);
    keys.role = Some(well_known::KEY_SERVICE);
    keys.critical = true;
    keys.never_debug = true;
    keys.grants = uses(&["storage", "entropy"]);
    if let Seq::Slice(all) = keys.grants {
        // It maps its objects.
        let mut all = all.to_vec();
        all[0].restart_with = true;
        keys.grants = seq(all);
    }
    keys.routes = seq(vec![offered("sequence", "storage", 1, 3)]);
    // It says a second press as long as the shutdown takes.
    let mut power_key = entry("power-key");
    power_key.stops = StopPhase::Last;
    power_key.grants = uses(&["pcie"]);
    power_key.routes = seq(vec![route("root", Resource::PowerKey)]);
    let mut asker = entry("asker");
    asker.stops = StopPhase::Workload;
    // It may ask for a shutdown, so it runs below the power key's driver.
    asker.thread.priority = 99;
    asker.thread.max_priority = 99;
    asker.thread.calls_at = 99;
    asker.grants = uses(&["storage", "names"]);
    asker.routes = seq(vec![route("root", Resource::RootInterface)]);
    vec![
        entropy, memory, devices, watchdog, pcie, disk, storage, names, keys, power_key, asker,
    ]
}

/// The manifest of [`servers`], with the tool's times and with the watchdog
/// that C73 plans.
pub fn node_of(entries: Vec<Entry<'static>>) -> Manifest<'static> {
    Manifest {
        watchdog: watchdog("watchdog", 60_000),
        ..with_phases(manifest_of(entries), PHASES_MS)
    }
}

/// The place of the entry `name` in [`servers`].
pub fn place(name: &str) -> usize {
    servers()
        .iter()
        .position(|e| &*e.name == name)
        .expect("an entry")
}

/// A shutdown's times, as the tool has them.
pub const PHASES_MS: [u32; 9] = [500, 2_000, 10_000, 45_000, 5_000, 10_000, 5_000, 2_000, 500];

/// `m` with these times for a shutdown's phases.
pub fn with_phases(m: Manifest<'static>, ms: [u32; 9]) -> Manifest<'static> {
    Manifest {
        shutdown: Shutdown {
            phase_ms: Array(seq(ms.to_vec())),
        },
        ..m
    }
}

/// How many seeds a seeded test tries: `n` per change, times
/// `KSCHED_RUNS_SCALE` if it is set, as the nightly sets it.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    n.saturating_mul(scale)
}
