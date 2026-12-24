// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service's row once its directories are stored (C23b; ADR 0078,
//! rule 11), before any table has it. Production's names are volatile until
//! the key service is there to say which authority the node has, so
//! [`names`] is a function of this test alone, and a stand-in has the key
//! service's place.
//!
//! It holds the row to the manifest's checks, its limits to what
//! `aspis_names::kept` takes for a change, and the order in which the
//! service, the key service and storage stop.

use aspis_boot::check::{Cores, Flavor, Inputs, LIFECYCLE_OFFER, MAX_CORES, Reason, check};
use aspis_boot::shutdown::{How, Step, Stops};
use aspis_elf::writer::Writer;
use aspis_interfaces::aspis::{
    entropy::v1 as entropy, manager::v1 as stand_in, sequence::v1 as sequence, store::v1 as store,
};
use aspis_names::kept::{
    CHANGE_MS, LIVENESS_MS, LONGEST_TURN_MS, MANAGER, READY_WITHIN_MS, STOP_WITHIN_MS, WATCHDOG_MS,
};
use boot_manifest::{
    Programs, entries,
    entries::{
        entropy::{ENTROPY, GATE, MAIN},
        names::{CORE, ENDPOINT, NAMES, NAMES_AT, PROGRAM},
        storage::{STORAGE, STORE},
    },
    record,
    table::{Entry, Resource, StopPhase, Thread, allows, condition, manifest, ready, role},
};

/// The key service, and its endpoint.
const KEYS: &str = "keys";
/// Under which number storage offers its counters. The lifecycle's is 0
/// (`programs/storage-server/src/main.rs`).
const SEQUENCE: u16 = 1;

fn ms(of: u64) -> u32 {
    of.try_into().expect("some seconds")
}

/// The row. Every server that it calls serves at its own priority or above.
fn names() -> Entry {
    Entry::server(NAMES, PROGRAM)
        .role(role::NAMES)
        .waits_for(condition(GATE))
        .waits_for(ready(STORAGE))
        .thread(
            Thread::on(CORE)
                .priority(NAMES_AT)
                .budget_us(1_000, 100_000),
        )
        .serves(ENDPOINT, NAMES_AT)
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(MANAGER),
            vec![allows(store::ID, store::MAJOR, None)],
        )
        // What a run of storage that ended had of ours is gone, and so is the
        // session with its counters.
        .restart_with()
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(entropy::ID, entropy::MAJOR, Some(&["draw"]))],
        )
        .grant(
            KEYS,
            KEYS,
            KEYS,
            None,
            vec![allows(stand_in::ID, stand_in::MAJOR, None)],
        )
        .offered("sequence", STORAGE, SEQUENCE, sequence::ID, sequence::MAJOR)
        .route("log", Resource::LogWrite)
        .ready_within_ms(ms(READY_WITHIN_MS))
        .may_be_late()
        .lifecycle()
        .liveness_ms(ms(LIVENESS_MS))
        .stop_within_ms(ms(STOP_WITHIN_MS))
        .stops(StopPhase::Server)
}

/// A stand-in for the key service, whose thread serves at this priority. C25
/// has the real one, with an interface of its own.
fn keys(at: u8) -> Entry {
    Entry::server(KEYS, "key-service")
        .role(role::KEYS)
        .waits_for(ready(STORAGE))
        .thread(Thread::on(CORE).priority(at).budget_us(1_000, 100_000))
        .serves(KEYS, at)
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(MANAGER + 1),
            vec![allows(store::ID, store::MAJOR, None)],
        )
        .never_debug()
        .may_be_late()
        .lifecycle()
        // It uses storage, so it can't stop after it (the manifest's check 17).
        .stops(StopPhase::Server)
}

/// Production's table with storage, the key service at this priority and the
/// final row.
fn table(keys_at: u8) -> Vec<Entry> {
    [
        entries::entropy::entries(),
        entries::memory::entries(),
        entries::devices::watched(),
        entries::entropy::sources(),
        entries::bootfb::entries(),
        entries::storage::entries(),
        vec![keys(keys_at), names()],
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The checks take it, in the build and at the boot, for both root servers
/// and on each number of cores.
#[test]
fn the_final_row_passes() {
    let m = manifest(table(NAMES_AT));
    let mut programs = Programs::default();
    let mut names: Vec<String> = m.entries.iter().map(|e| e.executable.to_string()).collect();
    names.sort_unstable();
    names.dedup();
    for n in &names {
        let file = Writer::program().build();
        programs.add(n, &file).expect("a program");
    }
    for flavor in [Flavor::Production, Flavor::Test] {
        record(&m, flavor, &programs).unwrap_or_else(|e| panic!("{flavor:?}: {e}"));
        for n in 1..=MAX_CORES {
            let inputs = Inputs {
                executable: &|name| names.iter().any(|n| n == name),
                cores: Cores::Online(n),
                flavor,
                spawn: None,
            };
            check(&m, &inputs).unwrap_or_else(|e| panic!("{n} cores: {e:?}"));
        }
    }
}

/// A manager must serve at the priority that its client calls at, or above.
/// So the key service can't be at 120, where it was planned.
#[test]
fn the_key_service_serves_at_130_or_above() {
    for (at, taken) in [(120, false), (NAMES_AT - 1, false), (NAMES_AT, true)] {
        let m = manifest(table(at));
        let inputs = Inputs {
            executable: &|_| true,
            cores: Cores::Any,
            flavor: Flavor::Production,
            spawn: None,
        };
        match check(&m, &inputs) {
            Ok(_) => assert!(taken, "{at}"),
            Err(r) => {
                assert!(!taken, "{at}: {r:?}");
                assert_eq!(r.reason, Reason::ServedTooLow, "{at}");
                let entry = r.entry.and_then(|i| m.entries.iter().nth(i));
                assert_eq!(&*entry.expect("an entry").name, NAMES, "{at}");
            }
        }
    }
}

/// The row's limits are above what a change can take, and the node's reset is
/// above them.
#[test]
fn the_limits_hold_a_change() {
    let m = manifest(table(NAMES_AT));
    let e = m.entries.iter().find(|e| *e.name == *NAMES);
    let e = e.expect("the row");
    let turn = ms(LONGEST_TURN_MS);
    assert!(u64::from(turn) > CHANGE_MS);
    assert!(e.ready_within_ms > turn);
    let liveness = e.liveness_ms.expect("a liveness check");
    assert!(liveness > 2 * turn && u64::from(liveness) < WATCHDOG_MS);
    // The node resets after two timeouts of the watchdog (ADR 0082, rule 7).
    let watchdog = m.watchdog.as_ref().expect("a watchdog");
    assert_eq!(2 * u64::from(watchdog.timeout_ms), WATCHDOG_MS);
    // Storage's end is its own, and never the name service's.
    let with: Vec<_> = e.grants.iter().filter(|g| g.restart_with).collect();
    assert_eq!(with.len(), 1);
    assert_eq!(&*with[0].manager, STORAGE);
    assert!(!e.critical);
    assert_ne!(SEQUENCE, LIFECYCLE_OFFER.0);
    // Two managers have two numbers in the store.
    let mut roles: Vec<_> = m.entries.iter().collect();
    roles.retain(|e| e.grants.iter().any(|g| *g.manager == *STORAGE));
    assert_eq!(roles.len(), 2);
}

/// In a shutdown the name service stops first, then the key service, then
/// storage, and the entropy service last, so nobody loses a server that it
/// still calls.
#[test]
fn the_order_of_the_stops() {
    let m = manifest(table(NAMES_AT));
    let names: Vec<String> = m.entries.iter().map(|e| e.name.to_string()).collect();
    let mut order = Stops::of(&m, 1).begin(None, 0);
    let (mut asked, mut stopped) = (Vec::new(), Vec::new());
    for _ in 0..1_000 {
        match order.next(0) {
            Step::Ask { entry, until } => {
                asked.push((names[entry].as_str(), until));
                order.answered(entry, How::Finished);
            }
            Step::Stop { entry } => stopped.push(names[entry].as_str()),
            Step::Power => break,
            _ => {}
        }
    }
    let place = |of| stopped.iter().position(|n| *n == of).expect("a stop");
    assert!(place(NAMES) < place(KEYS), "{stopped:?}");
    assert!(place(KEYS) < place(STORAGE), "{stopped:?}");
    assert!(place(STORAGE) < place(ENTROPY), "{stopped:?}");
    let own = asked.iter().find(|a| a.0 == NAMES);
    assert_eq!(own, Some(&(NAMES, STOP_WITHIN_MS)));
}
