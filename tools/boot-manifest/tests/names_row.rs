// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service's row once its directories are stored (C23b; ADR 0078,
//! rule 11), before production has it: [`stored`], with a grant on the key
//! service (C25), which will say which authority the node has. The boot test's
//! tables have the row without that grant (`src/test_names.rs`).
//!
//! It holds the row to the manifest's checks, its limits to what
//! `aspis_names::kept` takes for a change, the order in which the service, the
//! key service and storage stop, and how often the service may end itself.

use aspis_boot::badge::Run;
use aspis_boot::check::{Cores, Flavor, Inputs, LIFECYCLE_OFFER, MAX_CORES, Reason, check};
use aspis_boot::env::MAX_RUN;
use aspis_boot::plan::{AskedFor, End, How as Ended, Policy, Verdict};
use aspis_boot::shutdown::{How, Step, Stops};
use aspis_boot::supervise::{DEFAULT_BOUND, Supervisor};
use aspis_elf::writer::Writer;
use aspis_interfaces::aspis::keys::v1 as signing;
use aspis_names::kept::{CHANGE_MS, LONGEST_TURN_MS, STOP_WITHIN_MS, WATCHDOG_MS};
use aspis_names::start::REST_MS;
use boot_manifest::{
    Programs, entries,
    entries::{
        entropy::ENTROPY,
        keys::{self, KEYS, KEYS_AT},
        names::{CORE, NAMES, NAMES_AT, SEQUENCE, stored},
        storage::STORAGE,
    },
    record,
    table::{Entry, Thread, allows, manifest},
};

fn ms(of: u64) -> u32 {
    of.try_into().expect("some seconds")
}

/// The row, with production's share of its core and a grant on the key
/// service.
fn names() -> Entry {
    stored(1_000, 100_000).grant(
        KEYS,
        KEYS,
        keys::ENDPOINT,
        None,
        vec![allows(signing::ID, signing::META.major, None)],
    )
}

/// Production's entries up to storage, the key service and this row of the
/// name service. The storage server offers its numbers, which the key service
/// takes.
fn table(names: Entry) -> Vec<Entry> {
    let mut storage = entries::storage::entries(entries::devices::VIRTIO_BLK);
    let server = storage.pop().expect("the storage server");
    storage.push(server.env(keys::SEQUENCE, "1"));
    [
        entries::entropy::entries(),
        entries::memory::entries(),
        entries::devices::watched(),
        entries::entropy::sources(),
        entries::bootfb::entries(),
        storage,
        vec![keys::server(), names],
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The checks take it, in the build and at the boot, for both root servers
/// and on each number of cores.
#[test]
fn the_final_row_passes() {
    let m = manifest(table(names()));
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
                data: &|_| true,
                cores: Cores::Online(n),
                flavor,
                spawn: None,
            };
            check(&m, &inputs).unwrap_or_else(|e| panic!("{n} cores: {e:?}"));
        }
    }
}

/// A manager must serve at the priority that its client calls at, or above.
/// So the key service isn't at 120, where it was planned, and the name service
/// can't go above it.
#[test]
fn the_key_service_serves_at_the_name_services_priority() {
    const { assert!(KEYS_AT >= NAMES_AT) };
    for (at, taken) in [(KEYS_AT, true), (KEYS_AT + 1, false)] {
        let row = names().thread(Thread::on(CORE).priority(at).budget_us(1_000, 100_000));
        let m = manifest(table(row));
        let inputs = Inputs {
            executable: &|_| true,
            data: &|_| true,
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
    let m = manifest(table(names()));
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
    let m = manifest(table(names()));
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

/// The policy of restarts (ADR 0082, rule 1) over the row, for an end of the
/// service that it makes itself: it was up, and exits with a status that isn't
/// 0.
struct Ends {
    policy: Supervisor,
    end: End,
}

impl Ends {
    fn new() -> Ends {
        let m = manifest(table(names()));
        let entry = m.entries.iter().position(|e| *e.name == *NAMES);
        let entry = entry.expect("the row");
        let e = m.entries.iter().nth(entry).expect("the row");
        // It has the bound that every entry has.
        assert!(e.restart_bound.is_none());
        Ends {
            policy: Supervisor::new(&m, 1),
            end: End {
                run: Run { entry, run: 0 },
                class: e.class,
                critical: e.critical,
                how: Ended::Exit(1),
                was_up: true,
                worked_ms: Some(0),
                asked: AskedFor::Nothing,
                with_manager: false,
                unanswered: false,
                spared: false,
                restored: false,
            },
        }
    }

    /// The next run ends at `now`, by itself or with storage. Whether there is
    /// another one.
    fn at(&mut self, now: u64, with_storage: bool) -> bool {
        self.end.run.run += 1;
        let how = if with_storage {
            Ended::Stopped
        } else {
            Ended::Exit(1)
        };
        let end = End {
            how,
            with_manager: with_storage,
            ..self.end
        };
        match self.policy.on_end(now, &end) {
            Verdict::Restart { .. } => true,
            Verdict::GoOn => false,
            Verdict::Reboot => panic!("a node doesn't reboot for its names"),
        }
    }
}

/// The service ends itself for a directory that can be read again, once in ten
/// minutes at the most. That never comes past the bound. **It is over after
/// 4,095 runs in one boot,** the most that an entry has, which is 28 days.
#[test]
fn an_end_every_ten_minutes_never_stops_the_service() {
    let mut ends = Ends::new();
    for n in 1..MAX_RUN {
        assert!(ends.at(u64::from(n) * REST_MS, false), "run {n}");
    }
    let last = u64::from(MAX_RUN) * REST_MS;
    assert!(!ends.at(last, false));
    assert_eq!(last / 86_400_000, 28);
}

/// Three commits in a minute of which nobody knows whether they were made are
/// within the bound, and the fourth stops the service.
#[test]
fn the_fourth_unknown_commit_in_a_minute_stops_the_service() {
    let window = u64::from(DEFAULT_BOUND.window_ms);
    for (apart, last) in [(1_000, false), (window / 3, false), (window / 3 + 1, true)] {
        let mut ends = Ends::new();
        for n in 1..=3 {
            assert!(ends.at(n * apart, false), "{n}, {apart} ms apart");
        }
        assert_eq!(ends.at(4 * apart, false), last, "{apart} ms apart");
    }
}

/// A commit is unknown because storage ended, or storage ends right after it.
/// In either order the two ends of the service count once at the most, so three
/// such pairs in a minute are within the bound.
#[test]
fn an_unknown_commit_with_storages_end_counts_once() {
    for storage_first in [false, true] {
        let mut ends = Ends::new();
        for pair in 0..3 {
            let now = 10_000 * (pair + 1);
            assert!(ends.at(now, storage_first), "{pair}");
            assert!(ends.at(now + 500, !storage_first), "{pair}");
        }
        assert!(!ends.at(45_000, false), "the fourth that counts");
    }
    // Storage's ends alone never count.
    let mut ends = Ends::new();
    assert!((0..100).all(|n| ends.at(n, true)));
}
