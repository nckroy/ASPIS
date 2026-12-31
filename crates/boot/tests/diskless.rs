// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A machine without a disk, or without a place for a store: the boot stub
//! handed over no page with the disk's key, and the boot goes on without the
//! storage server, though it is critical. With a page, or if the server says
//! that something is wrong, its end is what every critical entry's is.
//!
//! **The key service follows from its grant on the storage server.** Nothing in
//! the plan names it: an entry whose manager isn't there isn't started, and
//! that is no failure, critical or not.
//!
//! `simulation.rs` has the same with random manifests.

mod common;

use aspis_boot::cells::Want;
use aspis_boot::check::{DISK_KEY_PROGRAM, NOTHING_TO_DO, UNLOCK_PROGRAM};
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::settled::Settling;
use common::boot::*;
use common::*;

/// The exit status of a storage server that failed.
const FAILED: u64 = 1;
const COMPLETE: &str = "boot complete: 1 entries";
const HALTED: &str = "is critical, and nothing more starts";

/// The driver of the store's disk, which the device manager would ask for, the
/// storage server and an entry after it.
fn node(page: bool) -> Boot {
    let mut driver = on_request(critical(after("driver", &[])));
    driver.serves = seq(vec![served("main", 100)]);
    driver.stops = StopPhase::Device;
    let mut storage = critical(after("storage", &["driver"]));
    storage.executable = s(DISK_KEY_PROGRAM);
    storage.never_debug = true;
    storage.stops = StopPhase::Storage;
    storage.grants = seq(vec![grant("disk", "driver", "main")]);
    storage.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
    let mut b = Boot::new(vec![driver, storage, after("names", &["storage"])]);
    if !page {
        b.plan.without_disk_key();
    }
    b
}

/// The same node with the unlock service before the storage server, which waits for
/// its condition (ADR 0110).
fn with_unlock() -> Boot {
    let mut driver = on_request(critical(after("driver", &[])));
    driver.serves = seq(vec![served("main", 100)]);
    driver.stops = StopPhase::Device;
    let mut unlock = critical(after("unlock", &["driver"]));
    unlock.executable = s(UNLOCK_PROGRAM);
    unlock.never_debug = true;
    unlock.grants = seq(vec![grant("disk", "driver", "main")]);
    unlock.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
    let mut storage = storage_server("storage", &["unlock"]);
    storage.grants = seq(vec![grant("disk", "driver", "main")]);
    storage.waits = seq(vec![
        Wait::Ready(s("unlock")),
        Wait::Condition(s("unlocked")),
    ]);
    let entries = vec![after("names", &[]), driver, unlock, storage];
    let mut m = manifest_of(entries);
    m.conditions = seq(vec![condition("unlocked", "unlock")]);
    let mut b = Boot::scaled(m, 1);
    b.plan.without_disk_key();
    b
}

/// Without a disk neither is started, and nothing is wrong with the node.
#[test]
fn no_disk_to_unlock() {
    let mut b = with_unlock();
    b.go();
    b.ready("names");
    b.pass(10 * 60_000);
    assert!(has(&b, COMPLETE), "{:?}", b.log);
    assert_eq!((b.run_of("unlock"), b.run_of("storage")), (0, 0));
    assert!(!has(&b, HALTED), "{:?}", b.log);
    for _ in 0..100 {
        b.pass(60_000);
        assert_eq!(b.plan.stuck(b.now), None);
    }
}

/// With one, storage waits for the person for as long as it takes, and for nobody
/// else.
#[test]
fn storage_waits_until_the_disk_is_unlocked() {
    let mut b = with_unlock();
    b.go();
    b.ready("names");
    b.ask("driver", Want::Start);
    b.ready("driver");
    b.ready("unlock");
    for _ in 0..100 {
        b.pass(60_000);
        assert_eq!(b.plan.stuck(b.now), None);
    }
    assert_eq!(b.run_of("storage"), 0);
    assert!(!has(&b, HALTED), "{:?}", b.log);
    b.meet("unlock");
    b.go();
    assert_eq!(b.run_of("storage"), 1);
    b.ready("storage");
    assert!(has(&b, "boot complete"), "{:?}", b.log);
}

/// The same node without a page, and a key service behind the storage server.
fn with_keys() -> Boot {
    let mut driver = on_request(critical(after("driver", &[])));
    driver.serves = seq(vec![served("main", 100)]);
    driver.stops = StopPhase::Device;
    let mut storage = storage_server("storage", &["driver"]);
    storage.grants = seq(vec![grant("disk", "driver", "main")]);
    let mut b = Boot::new(vec![
        driver,
        storage,
        key_service("keys", "storage"),
        after("names", &["keys"]),
    ]);
    b.plan.without_disk_key();
    b
}

/// The same, whose disk is there, up to the storage server's first run.
fn with_a_disk(page: bool) -> Boot {
    let mut b = node(page);
    b.go();
    b.ask("driver", Want::Start);
    b.ready("driver");
    assert_eq!(b.state("storage"), State::Running);
    b
}

fn has(b: &Boot, line: &str) -> bool {
    b.log.iter().any(|l| l.contains(line))
}

/// Nothing is wrong with the node, now and in the hours after.
fn stays_well(b: &mut Boot, runs: u16) {
    let mut settling = Settling::new(&b.m, 1, b.now);
    settling.line(b.now, &Line::Complete { entries: 1 });
    for _ in 0..100 {
        b.pass(60_000);
        assert_eq!(b.plan.stuck(b.now), None);
        settling.tries(b.plan.tries_since());
    }
    assert!(settling.settles(b.now), "it puts off no settling");
    assert_eq!(b.run_of("storage"), runs);
    assert!(!has(b, HALTED), "{:?}", b.log);
}

/// (a) No page, and nobody asks for the driver.
#[test]
fn a_machine_without_a_disk_goes_on_without_storage() {
    let mut b = node(false);
    let within = u64::from(b.m.entries.iter().next().unwrap().ready_within_ms);
    b.pass(within - 1);
    assert_eq!(b.state("storage"), State::Waiting, "a disk may be slow");
    assert_ne!(b.state("names"), State::Running);
    b.pass(1);
    assert_eq!(b.state("names"), State::Running);
    b.ready("names");
    assert!(has(&b, COMPLETE), "{:?}", b.log);
    assert!(
        has(&b, "storage starts once driver is ready"),
        "{:?}",
        b.log
    );
    assert!(!has(&b, "started storage run"));
    stays_well(&mut b, 0);
}

/// (b) No page, and no place for a store on the disk.
#[test]
fn a_disk_without_a_place_for_a_store_is_no_failure() {
    let mut b = with_a_disk(false);
    b.exit("storage", NOTHING_TO_DO);
    b.ready("names");
    assert!(has(&b, "ended storage run 1: exit status 3"), "{:?}", b.log);
    // The driver starts on request, so it isn't counted.
    assert!(has(&b, COMPLETE), "{:?}", b.log);
    assert!(!has(&b, "given up"), "{:?}", b.log);
    stays_well(&mut b, 1);
}

/// Whether the storage server that ends so in each run is past its bound, as
/// every critical entry is, and nothing starts after it.
fn halts(page: bool, status: u64) {
    let mut b = with_a_disk(page);
    let mut runs = 0;
    while !has(&b, HALTED) {
        assert!(runs < 100, "it has no bound: {:?}", b.log);
        assert_eq!(b.state("storage"), State::Running);
        b.exit("storage", status);
        runs += 1;
        b.pass(20_000);
    }
    let bound = aspis_boot::supervise::DEFAULT_BOUND.restarts;
    assert_eq!((runs, b.run_of("storage")), (bound + 1, bound as u16 + 1));
    assert!(!has(&b, COMPLETE));
    assert_ne!(b.state("names"), State::Running);
}

/// (c) No page, and the server says that something is wrong with the store.
#[test]
fn a_store_that_cant_be_opened_is_a_failure_without_a_page() {
    halts(false, FAILED);
    halts(false, 0);
    halts(false, 2);
    halts(false, 4);
}

/// (d) The stub had the disk's key made or opened, so there is a store.
#[test]
fn nothing_to_do_is_a_failure_where_there_is_a_page() {
    halts(true, NOTHING_TO_DO);
    halts(true, FAILED);
}

/// (e) The stub has seen the disk, and now it isn't there.
#[test]
fn a_disk_that_is_gone_since_holds_the_boot() {
    let mut b = node(true);
    b.pass(10_000_000);
    assert_eq!(b.state("storage"), State::Waiting);
    assert_ne!(b.state("names"), State::Running);
    let waits = "waiting to start storage for driver: never requested";
    let lines = b.log.iter().filter(|l| l.contains(waits)).count();
    assert!(lines > 100, "it says so again and again: {lines}");
    assert!(!has(&b, "boot complete"));
}

/// (f) The disk's driver comes up after the boot went on.
#[test]
fn a_disk_that_comes_late_still_gets_its_storage() {
    for ready in [true, false] {
        let mut b = node(false);
        b.pass(60_000);
        b.ready("names");
        assert!(has(&b, COMPLETE));
        b.ask("driver", Want::Start);
        b.ready("driver");
        assert_eq!(b.state("storage"), State::Running);
        if ready {
            b.ready("storage");
            assert!(b.plan.view(1).unwrap().up);
        } else {
            b.exit("storage", NOTHING_TO_DO);
        }
        stays_well(&mut b, 1);
    }
}

/// The rule is about a start with nothing to do. A server that was ready had
/// something to do.
#[test]
fn a_server_that_was_ready_isnt_spared() {
    let mut b = with_a_disk(false);
    b.ready("storage");
    b.exit("storage", NOTHING_TO_DO);
    b.pass(20_000);
    assert_eq!(b.run_of("storage"), 2, "it starts again");
}

/// Nor is any other entry, whatever it exits with.
#[test]
fn only_the_entry_with_the_key_is_spared() {
    let mut b = Boot::new(vec![
        on_request(after("driver", &[])),
        critical(after("other", &[])),
        after("last", &["driver"]),
    ]);
    b.plan.without_disk_key();
    b.go();
    b.exit("other", NOTHING_TO_DO);
    b.pass(20_000);
    assert_eq!(b.run_of("other"), 2);
    b.ready("other");
    b.pass(100_000);
    assert!(has(&b, "waiting to start last for driver: never requested"));
    assert!(!has(&b, "boot complete"));
}

/// After this no entry waits any more for one that isn't there: each has 5 s to
/// be ready. An entry that starts then has another 5 s.
const PAST_ALL_WAITS_MS: u64 = 10_000;

/// Whether the key service was never started, and nobody counts that against
/// it.
fn keys_never_ran(b: &mut Boot) {
    assert_eq!(b.run_of("keys"), 0);
    let why = State::Stopped(How::NotStarted(Why::Manager(1)));
    assert_eq!(b.state("keys"), why);
    for line in ["started keys run", "given up", HALTED] {
        assert!(!has(b, line), "{line}: {:?}", b.log);
    }
}

/// (g) No page and no disk: the critical key service has no store to ask, so
/// it isn't started, and the boot goes on without it as without storage.
#[test]
fn a_machine_without_a_disk_goes_on_without_the_key_service() {
    let mut b = with_keys();
    let within = u64::from(b.m.entries.iter().next().unwrap().ready_within_ms);
    b.pass(within - 1);
    assert_ne!(b.state("names"), State::Running);
    b.pass(1);
    assert_eq!(b.state("names"), State::Running, "{:?}", b.log);
    b.ready("names");
    assert!(has(&b, COMPLETE), "{:?}", b.log);
    keys_never_ran(&mut b);
    stays_well(&mut b, 0);
    keys_never_ran(&mut b);
}

/// (h) No page, and storage finds no place for a store.
#[test]
fn storage_with_nothing_to_do_takes_the_key_service_along() {
    let mut b = with_keys();
    b.go();
    b.ask("driver", Want::Start);
    b.ready("driver");
    assert_eq!(b.state("storage"), State::Running);
    assert_ne!(b.state("keys"), State::Running);
    b.exit("storage", NOTHING_TO_DO);
    b.pass(PAST_ALL_WAITS_MS);
    assert_eq!(b.state("names"), State::Running, "{:?}", b.log);
    b.ready("names");
    assert!(has(&b, COMPLETE), "{:?}", b.log);
    keys_never_ran(&mut b);
    stays_well(&mut b, 1);
    keys_never_ran(&mut b);
}

/// (i) The disk comes after the boot went on. If storage finds a store there,
/// the key service starts too: whether it has what it needs, it says itself.
/// If there is nothing for storage to do, there isn't for the key service.
#[test]
fn a_disk_that_comes_late_still_gets_its_key_service() {
    for ready in [true, false] {
        let mut b = with_keys();
        b.pass(PAST_ALL_WAITS_MS);
        b.ready("names");
        assert!(has(&b, COMPLETE));
        b.ask("driver", Want::Start);
        b.ready("driver");
        assert_eq!(b.state("storage"), State::Running);
        if ready {
            b.ready("storage");
            assert_eq!(b.state("keys"), State::Running, "{:?}", b.log);
            b.ready("keys");
            assert!(b.plan.view(2).unwrap().up);
        } else {
            b.exit("storage", NOTHING_TO_DO);
            keys_never_ran(&mut b);
        }
        stays_well(&mut b, 1);
    }
}

/// Where there is a store, its end is that of every critical entry.
#[test]
fn a_key_service_that_ran_isnt_spared() {
    let mut b = with_keys();
    b.go();
    b.ask("driver", Want::Start);
    b.ready("driver");
    b.ready("storage");
    let mut runs = 0;
    while !has(&b, HALTED) {
        assert!(runs < 100, "it has no bound: {:?}", b.log);
        assert_eq!(b.state("keys"), State::Running);
        b.exit("keys", NOTHING_TO_DO);
        runs += 1;
        b.pass(20_000);
    }
    let bound = aspis_boot::supervise::DEFAULT_BOUND.restarts;
    assert_eq!(runs, bound + 1);
}
