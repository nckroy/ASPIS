// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tool: the production table, what the table's constructors fill in,
//! the refusals, and the process `cargo xtask build` runs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aspis_boot::check::{Cores, Flavor, Inputs, MAX_CORES, MAX_PAGES, Reason, check};
use aspis_boot::manifest::types::{self, Manifest, OnLate};
use aspis_boot::{decode, env};
use aspis_elf::writer::{Writer, layout};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_interfaces::aspis::entropy::v1::{self as randomness, types::SourceKind};
use aspis_interfaces::aspis::{entropy::v1 as entropy, time::v1 as time, tree::v1 as tree};
use aspis_storage::calls::LONGEST_TURN_MS;
use boot_manifest::entries::devices;
use boot_manifest::table::{
    Allowed, Class, Entry, Memory, PHASES_MS, Resource, StopPhase, Systype, Thread, Wait, allows,
    condition, manifest, ready, role,
};
use boot_manifest::test_entries::{COUNTER_ID, FORGED, PDP, PROGRAM, STORE_ID, Table};
use boot_manifest::{
    Programs, entries, record, record_but, test_devices, test_display, test_input, test_pdp,
    test_rpc,
};
use idl_rt::view::Seq;

/// The packages that hold secrets, as `cargo xtask lint` knows them.
#[path = "../../../xtask/src/secret_packages.rs"]
mod secret_packages;

/// Programs of the names `names`, each the ELF writer's small program.
fn programs<'n>(names: impl IntoIterator<Item = &'n str>) -> Programs {
    let mut p = Programs::default();
    for n in names {
        p.add(n, &Writer::program().build()).expect("a program");
    }
    p
}

fn allowed(major: u16) -> Allowed<'static> {
    allows(aspis_boot::manifest::ID, major, Some(&["read"]))
}

/// A table that uses every constructor.
fn table() -> Vec<Entry> {
    vec![
        Entry::server("store", "server")
            .role(role::CATALOG)
            .thread(
                Thread::on(0)
                    .priority(100)
                    .max_priority(120)
                    .calls_at(90)
                    .budget_us(1_000, 25_000),
            )
            .serves("main", 100)
            .serves_on_another_thread("other", 120)
            .table_bits(10)
            .keep_slots(5)
            .keep_pages(4)
            .condition("open", 1)
            .env("log", "debug")
            .env("level", "2"),
        Entry::server("driver", "server")
            .on_request()
            .waits_for(ready("store"))
            .thread(Thread::on(1)),
        Entry::server("client", "other")
            .thread(Thread::on(1).priority(90))
            .share(1, 2_000, 20_000)
            .waits_for(ready("driver"))
            .waits_for(condition("open"))
            .grant("files", "store", "main", Some(7), vec![allowed(1)])
            .restart_with()
            .namespace("/", "files")
            .namespace("/tmp", "files")
            .systype(Systype::Posix)
            .offered("session", "store", 0, aspis_boot::manifest::ID, 1)
            .route("seed", Resource::Seed)
            .sched_control("control", 1)
            .pages(300, 600)
            .pieces(20, 19)
            .ready_within_ms(9_000)
            .stop_within_ms(1_500)
            .restart_bound(3, 60_000, 100)
            .serves("life", 90)
            .lifecycle()
            .liveness_ms(4_000)
            .may_be_late(),
        Entry::server("gate", "other")
            .without_previous()
            .thread(Thread::on(2))
            .class(Class::Reboot)
            .never_debug(),
        Entry::server("last", "other")
            .thread(Thread::on(2))
            .serves("dog", 127)
            .watches(60_000)
            .critical(),
    ]
}

fn find<'m>(m: &Manifest<'m>, name: &str) -> types::Entry<'m> {
    m.entries.iter().find(|e| &*e.name == name).expect(name)
}

/// A program that holds secrets is `never_debug` in every table that has it,
/// in production's and in each of the tests': then nobody reads its memory,
/// and of its panics only the place is said (C74a). And whoever is
/// `never_debug` in production is on that list, so it logs fixed words only.
#[test]
fn who_holds_secrets_is_never_debugged() {
    let tests = Table::ALL.iter().map(|t| (t.name(), t.manifest()));
    let pis = |flavor| {
        (
            "a Raspberry Pi 4's",
            manifest(entries::raspberry_pi_4(flavor)),
        )
    };
    let all: Vec<_> = [
        ("production", manifest(entries::production())),
        pis(Flavor::Production),
        pis(Flavor::Test),
    ]
    .into_iter()
    .chain(tests)
    .collect();
    for (table, m) in &all {
        for e in m.entries.iter() {
            let holds = secret_packages::PROGRAMS.contains(&&*e.executable);
            assert!(!holds || e.never_debug, "{table}: {:?}", e.name);
            if *table == "production" {
                assert!(holds || !e.never_debug, "{:?} isn't on the list", e.name);
            }
        }
    }
    for program in secret_packages::PROGRAMS {
        let folder = format!("programs/{program}");
        assert!(secret_packages::PACKAGES.contains(&&*folder));
        let has =
            |(_, m): &&(_, Manifest<'_>)| m.entries.iter().any(|e| &*e.executable == *program);
        let count = all.iter().filter(has).count();
        if *program == entries::devices::VIRTIO_INPUT {
            // The boot test's two alone, until production serves what it calls.
            assert_eq!(count, 2);
            continue;
        }
        assert!(count > 1, "{program} is in no table");
    }
    for file in secret_packages::FILES {
        let (package, _) = file.split_once("/src/").expect("a package's source");
        assert!(!secret_packages::PACKAGES.contains(&package), "{file}");
    }
}

/// Production's table passes for both root servers, each entry's
/// executable stood in for by a small program: the build checks the real
/// ones.
#[test]
fn the_production_table_passes() {
    let m = manifest(entries::production());
    let names: Vec<String> = m.entries.iter().map(|e| e.executable.to_string()).collect();
    let mut unique: Vec<&str> = names.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    let p = programs(unique);
    for flavor in [Flavor::Production, Flavor::Test] {
        let (octets, sums) = record(&m, flavor, &p).expect("passes");
        assert_eq!(decode(&octets).expect("decodes"), m);
        assert!(sums.pages <= MAX_PAGES);
        // As the root server checks it, on each number of cores.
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

/// The longest that each server of production, and the key service, took over
/// its `stop` in QEMU on a laptop, in milliseconds, over every run of C72's
/// last steps, and of those since that have the time service, the IP server and
/// the key service too, with other work on the machine. A longer time that
/// somebody sees belongs here. Storage's was in a test image.
const LONGEST_STOPS_MS: [(&str, u32); 10] = [
    ("keys", 953),
    ("network-time", 222),
    ("ip-server", 910),
    ("time", 882),
    ("names", 405),
    ("bootfb", 519),
    ("storage", 1_431),
    ("virtio-blk", 57),
    ("pcie", 327),
    ("entropy", 318),
];

/// Every limit of a shutdown has room for a machine that is 1.6 times slower,
/// three times over. So has each phase, for all who are asked in it.
#[test]
fn a_shutdowns_limits_fit_the_times_that_were_measured() {
    let m = Table::Full.manifest();
    let needs = |ms: u32| ms * 48 / 10;
    let mut phases = PHASES_MS;
    let asked = m.entries.iter().filter(|e| e.lifecycle);
    for e in asked.filter(|e| e.stops != StopPhase::Last) {
        let measured = LONGEST_STOPS_MS.iter().find(|(name, _)| &*e.name == *name);
        let (name, longest) = *measured.unwrap_or_else(|| panic!("{} wasn't measured", &*e.name));
        let (needs, has) = (needs(longest), e.stop_within_ms);
        assert!(needs <= has, "{name} needs {needs} ms, and has {has}");
        let left = &mut phases[e.stops as usize - 1];
        let fits = left.checked_sub(needs);
        *left = fits.unwrap_or_else(|| panic!("{name}'s phase is too short"));
    }
}

/// Who is asked whether it still takes calls, how often, and what the node
/// can't go on without. The watchdog guards a production image, and no table of
/// the boot tests' whose clients arm it themselves.
#[test]
fn productions_watch_over_itself() {
    let m = manifest(entries::production());
    let of = |name| {
        let e = find(&m, name);
        (e.critical, e.lifecycle, e.liveness_ms)
    };
    assert_eq!(of("memory"), (true, true, Some(20_000)));
    assert_eq!(of("entropy"), (true, true, Some(20_000)));
    assert_eq!(of("pcie"), (true, true, Some(20_000)));
    assert_eq!(of("virtio-blk"), (true, true, Some(40_000)));
    assert_eq!(of("storage"), (true, true, Some(100_000)));
    assert_eq!(of("bootfb"), (false, true, Some(100_000)));
    assert_eq!(of("names"), (false, true, Some(20_000)));
    assert_eq!(of("device-manager"), (true, false, None));
    assert_eq!(of("watchdog"), (true, false, None));
    for name in ["virtio-net", "virtio-rng", "rng200", "power-key"] {
        assert_eq!(of(name), (false, false, None), "{name}");
    }
    let watch = m.watchdog.as_ref().expect("a watch");
    assert_eq!(
        (&*watch.by.to_string(), watch.timeout_ms),
        ("watchdog", 60_000)
    );
    let watched = |t: Table| t.manifest().watchdog.is_some();
    assert!(!watched(Table::Devices) && !watched(Table::Faults));
}

/// What a node with one core starts fits there, by the real check, in a test
/// build's image, which takes the most. The network server doesn't, so it is
/// left out, and nothing else is.
#[test]
fn a_node_with_one_core_has_room() {
    let left_out: Vec<String> = manifest(entries::production())
        .entries
        .iter()
        .filter(|e| e.fewest_cores > 1)
        .map(|e| format!("{} {}", &*e.name, e.fewest_cores))
        .collect();
    assert_eq!(left_out, ["network-server 2"]);
    // Whether it fits with `rest` more.
    let fits = |rest: u32| {
        let stand_in = |share| {
            Entry::server("rest", "server")
                .thread(Thread::on(0).budget_us(share * 1_000, 1_000_000))
        };
        let more = [rest].into_iter().filter(|&share| share > 0).map(stand_in);
        let m = manifest(entries::production().into_iter().chain(more).collect());
        let one = Inputs {
            executable: &|_| true,
            cores: Cores::Online(1),
            flavor: Flavor::Test,
            spawn: None,
        };
        check(&m, &one).map(drop).map_err(|r| r.reason)
    };
    assert_eq!(fits(0), Ok(()));
    // What is left, in tenths of a percent. It is told, not held to: the
    // test prints what is taken when all goes by the plans.
    let left = (1..=1_000).take_while(|&n| fits(n).is_ok());
    let left = left.last().unwrap_or(0);
    let past = fits(left + 1).expect_err("a core has an end");
    assert_eq!(past, Reason::CoreFull { core: 0, cores: 1 });
    let taken = 1_000 - left;
    println!(
        "Production takes {}.{}% of one core",
        taken / 10,
        taken % 10
    );
}

/// The power key's driver tells the root server of a press, so it has the route
/// for that, and runs until the power goes: a second press turns that off (ADR
/// 0081, rules 3 and 4.6). Nobody else has the route in production, and no
/// other driver is left once the devices have stopped, but the watchdog's.
#[test]
fn the_power_keys_row() {
    for m in [entries::production(), Table::KeyTwice.entries()].map(manifest) {
        let to_power = |e: &types::Entry<'_>| {
            let is_key = |r: &types::Route<'_>| r.resource == types::Resource::PowerKey;
            e.routes.iter().any(|r| is_key(&r) && &*r.name == "power")
        };
        let who: Vec<String> = m
            .entries
            .iter()
            .filter(|e| to_power(e))
            .map(|e| e.name.to_string())
            .collect();
        assert_eq!(who, ["power-key"]);
        assert_eq!(find(&m, "power-key").stops, StopPhase::Last);
    }
    let m = manifest(entries::production());
    let last = m.entries.iter().filter(|e| e.stops == StopPhase::Last);
    let last: Vec<String> = last.map(|e| e.name.to_string()).collect();
    assert_eq!(last, ["memory", "watchdog", "power-key"]);
}

/// The boot test's tables pass for every number of cores. `short` alone
/// needs its exception.
#[test]
fn the_boot_tests_tables_pass() {
    let all = [
        PROGRAM,
        FORGED,
        test_devices::PROGRAM,
        "device-manager",
        "pcie",
        "virtio-blk",
        "virtio-net",
        "virtio-rng",
        "rng200",
        "watchdog",
        "power-key",
        entries::memory::PROGRAM,
        "entropy-service",
        entries::bootfb::BOOTFB,
        test_display::PROGRAM,
        test_display::PICTURE,
        entries::devices::VIRTIO_INPUT,
        test_input::PROGRAM,
        PDP,
        "test-tree",
        "ip-server",
        entries::net::NETWORK_SERVER,
        test_rpc::PROGRAM,
        entries::time::TIME_SERVICE,
        "pl031",
        entries::net::NETWORK_TIME,
        entries::names::PROGRAM,
    ];
    // An image has the storage server's program and the key service's exactly
    // when its table has their entries.
    let keyed = [entries::storage::PROGRAM, entries::keys::PROGRAM];
    let p = programs(all);
    let with_storage = programs(all.into_iter().chain([keyed[0]]));
    let with_keys = programs(all.into_iter().chain(keyed));
    for t in Table::ALL {
        let m = t.manifest();
        let p = match keyed.map(|k| m.entries.iter().any(|e| *e.executable == *k)) {
            [false, false] => &p,
            [true, false] => &with_storage,
            [_, true] => &with_keys,
        };
        let short = |name: &str| t.may_be_short(name);
        let (octets, _) = record_but(&m, Flavor::Test, p, Cores::Any, &short)
            .unwrap_or_else(|e| panic!("{}: {e}", t.name()));
        assert_eq!(decode(&octets).expect("decodes"), m);
    }
    let m = Table::Failures.manifest();
    let why = record(&m, Flavor::Test, &p).expect_err("refused");
    assert!(
        why.starts_with("the entry short reserves too few pages"),
        "{why}"
    );
}

/// A driver has 20 seconds to get ready, wherever its entry is: with the 5 of
/// an ordinary entry, a boot under load called `virtio-rng` late. The PCIe
/// driver, which they all need, has 30, and took 8.4 of its first 10 once. The
/// device manager, which starts them, was late with 5 as well.
#[test]
fn a_driver_has_time_to_get_ready_under_load() {
    let tables = [
        entries::production(),
        Table::Devices.entries(),
        Table::Faults.entries(),
    ];
    let mut seen = 0;
    for m in tables.map(manifest) {
        for e in m.entries.iter().filter(|e| e.name.starts_with("virtio-")) {
            assert_eq!(e.ready_within_ms, 20_000, "{}", &*e.name);
            seen += 1;
        }
        for name in ["watchdog", "power-key"] {
            assert_eq!(find(&m, name).ready_within_ms, 20_000, "{name}");
        }
        assert_eq!(find(&m, "pcie").ready_within_ms, 30_000);
        assert_eq!(find(&m, "device-manager").ready_within_ms, 20_000);
    }
    for m in [entries::production(), Table::Clock.entries()].map(manifest) {
        assert_eq!(find(&m, "pl031").ready_within_ms, 20_000);
    }
    let of = [
        entries::production(),
        Table::DisplayNone.entries(),
        Table::Display.entries(),
        Table::DisplayHold.entries(),
        Table::DisplayBusy.entries(),
        Table::DisplayTree.entries(),
        Table::DisplaySpeed.entries(),
        Table::InputShow.entries(),
    ];
    for m in [Table::Input, Table::InputShow].map(|t| manifest(t.entries())) {
        for name in ["virtio-input-0", "virtio-input-1"] {
            assert_eq!(find(&m, name).ready_within_ms, 20_000, "{name}");
        }
    }
    for m in of.map(manifest) {
        assert_eq!(find(&m, "bootfb").ready_within_ms, 20_000);
    }
    assert!(seen >= 2 + 4 + 4, "{seen}");
}

/// No system server has only the 5 s of an ordinary entry, which two of them
/// missed on a busy host.
#[test]
fn a_system_server_has_more_than_the_usual_time() {
    let m = manifest(entries::production());
    for e in m.entries.iter() {
        let within = e.ready_within_ms;
        assert!(within >= 10_000, "{}: {within}", &*e.name);
    }
    assert_eq!(find(&m, "memory").ready_within_ms, 20_000);
}

/// The name service's start needs processor time alone, and its share gives it
/// that at a known rate, on the fastest machine too. Its limit is at least
/// three times as long, for a host that doesn't give it all of its share.
#[test]
fn the_name_services_share_fits_its_limit() {
    use entries::names::{NAMES, START_US};
    let mut tables = vec![entries::production()];
    tables.extend([Table::Names, Table::NamesSlow, Table::Full].map(Table::entries));
    for m in tables.into_iter().map(manifest) {
        let e = find(&m, NAMES);
        let share = e.jobs.shares.iter().next().unwrap();
        let start = START_US * u64::from(share.period_us) / u64::from(share.budget_us);
        let within = 1_000 * u64::from(e.ready_within_ms);
        assert!(within >= 3 * start, "{start} us of {within}");
    }
}

/// The program has a module of each behavior's name, and does what the
/// module says for it.
#[test]
fn each_entry_has_a_behavior() {
    // The tables whose clients are another program than `test-entry`. They
    // name each entry after its module.
    let others = [
        (Table::Devices, "test-device"),
        (Table::Faults, "test-device"),
        (Table::DisplayNone, "test-display"),
        (Table::Display, "test-display"),
        (Table::DisplayHold, "test-display"),
        (Table::DisplayBusy, "test-display"),
        (Table::DisplayTree, "test-picture"),
        (Table::DisplaySpeed, "test-display"),
        (Table::Net, "test-device"),
        (Table::Rpc, "test-rpc"),
    ];
    let known = |program: &str, does: &str| {
        let file = format!("{}.rs", does.replace('-', "_"));
        programs_dir().join(program).join("src").join(file).exists()
    };
    for (table, program) in others {
        let m = table.manifest();
        for (name, _) in table.whole() {
            assert!(known(program, name), "{name}");
            assert_eq!(&*find(&m, name).executable, program, "{name}");
        }
    }
    let main = programs_dir().join("test-entry/src/main.rs");
    let main = std::fs::read_to_string(main).expect("read");
    // One program is every behavior of the server of the input devices.
    let input = programs_dir().join("test-input/src/main.rs");
    let input = std::fs::read_to_string(input).expect("read");
    let inputs = [(Table::Input, "order"), (Table::InputShow, "show")];
    for (table, want) in inputs {
        let m = table.manifest();
        let e = find(&m, test_input::PROGRAM);
        let does = env::get(&e.environment, "does");
        assert_eq!(does, Some(want.as_bytes()));
        assert!(input.contains(&format!("Some(\"{want}\")")), "{want}");
    }
    let is_other = |t: &Table| inputs.iter().any(|(i, _)| i == t);
    let tables = Table::ALL
        .into_iter()
        .filter(|t| !is_other(t) && others.iter().all(|(o, _)| o != t));
    for m in tables.map(Table::manifest) {
        // The servers and drivers that some of the tables have too.
        let is_other = |e: &types::Entry<'_>| !e.executable.starts_with("test-entry");
        for e in m.entries.iter().filter(|e| !is_other(e)) {
            let does = env::get(&e.environment, "BEHAVIOR").expect("a behavior");
            let does = std::str::from_utf8(does).expect("text");
            if &*e.executable == test_devices::PROGRAM {
                assert!(known(test_devices::PROGRAM, does), "{does}");
                continue;
            }
            assert!(known("test-entry", does) || does == "forged", "{does}");
            assert!(
                main.contains(&format!("b\"{does}\"")) || does == "forged",
                "{does}"
            );
        }
    }
}

/// The root server says only the place of a panic in an entry that holds
/// secrets, and knows it by the mark (`aspis_boot::last_words`).
#[test]
fn the_entries_with_secrets_are_marked_in_every_table() {
    let secret = ["entropy-service", entries::storage::PROGRAM];
    let mut seen = std::collections::BTreeSet::new();
    let production = manifest(entries::production());
    for m in Table::ALL
        .into_iter()
        .map(Table::manifest)
        .chain([production])
    {
        for e in m
            .entries
            .iter()
            .filter(|e| secret.contains(&&*e.executable))
        {
            assert!(e.never_debug, "{}", &*e.name);
            seen.insert(e.executable.to_string());
        }
    }
    assert_eq!(seen.len(), secret.len());
}

/// An entry that is told its place in the table is told the right one: its
/// grant's number follows from it.
#[test]
fn a_place_in_the_table_is_the_real_one() {
    let mut seen = 0;
    for m in Table::ALL.into_iter().map(Table::manifest) {
        for (n, e) in m.entries.iter().enumerate() {
            if let Some(place) = env::get(&e.environment, "ENTRY") {
                assert_eq!(place, n.to_string().as_bytes(), "{}", &*e.name);
                seen += 1;
            }
        }
    }
    assert_eq!(seen, 2);
}

fn programs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../programs")
}

/// The memory server looks for what its row gives by the row's names, and
/// has the threads that the row's share is for.
#[test]
fn the_memory_servers_row() {
    let m = manifest(entries::production());
    let e = find(&m, "memory");
    let main = programs_dir().join("memory-server/src");
    let text = std::fs::read_to_string(main.join("helper.rs")).expect("read");
    let routes = e.routes.iter().map(|r| r.name.to_string());
    let served = e.serves.iter().map(|s| s.name.to_string());
    let names: Vec<String> = routes.chain(served).collect();
    assert_eq!(names, ["pool", "log", "manage", "memory"]);
    for name in names {
        assert!(text.contains(&format!(": &str = \"{name}\";")), "{name}");
    }
    // It never borrows.
    assert_eq!(e.jobs.pages, e.jobs.limit_pages);
    // Three threads of 1 ms in 20 ms, and one of 1 ms in 50 ms.
    let share = e.jobs.shares.iter().next().expect("one");
    let (budget, period) = (u64::from(share.budget_us), u64::from(share.period_us));
    assert_eq!(budget * 100, period * (3 * 5 + 2));
}

/// The name service looks for its endpoint by the row's name, and has no
/// other capability of its own. In production only what keeps the date and what
/// needs a network come after it, and it starts once the entropy gate is open.
#[test]
fn the_name_services_row() {
    let program = entries::names::PROGRAM;
    let production = manifest(entries::production());
    let order: Vec<_> = production
        .entries
        .iter()
        .map(|e| e.name.to_string())
        .collect();
    let at = order.len().checked_sub(6).expect("six at least");
    let after = [
        entries::names::NAMES,
        "time",
        "pl031",
        "ip-server",
        "network-time",
        "network-server",
    ];
    assert_eq!(order[at..], after);
    let last = find(&production, entries::names::NAMES);
    let gate = condition(entries::entropy::GATE);
    assert!(last.waits.iter().any(|w| w == gate));

    // The boot test has the same row but for that wait, and one of its tables
    // the same share.
    let m = Table::NamesSlow.manifest();
    let e = find(&m, entries::names::NAMES);
    assert!(e.waits.is_empty());
    let same = types::Entry {
        waits: last.waits.clone(),
        ..e.clone()
    };
    assert_eq!(same, last);
    assert_eq!(*e.executable, *program);
    let main = programs_dir().join(program).join("src/main.rs");
    let text = std::fs::read_to_string(main).expect("read");
    let served: Vec<String> = e.serves.iter().map(|s| s.name.to_string()).collect();
    assert_eq!(served, [entries::names::ENDPOINT]);
    assert!(text.contains("const ENDPOINT: &str = \"names\";"));
    let routes: Vec<String> = e.routes.iter().map(|r| r.name.to_string()).collect();
    assert_eq!(routes, ["log"]);
    assert!(e.grants.is_empty() && e.namespace.is_empty());
    // The boot goes on without it, and so does the node.
    assert!(!e.critical && e.lifecycle);
}

/// The root server's calls for one client's start have the service's
/// `ready_within_ms` together (`entries::names::server`). A `mint` is one, and
/// so is an `allow` for each interface.
#[test]
fn a_client_of_the_name_service_costs_six_calls() {
    for t in [Table::Names, Table::NamesSlow] {
        let m = t.manifest();
        let calls = |e: types::Entry| {
            let grants = e.grants.iter();
            grants.map(|g| 1 + g.allows.iter().count()).sum::<usize>()
        };
        let most = m.entries.iter().map(calls).max();
        assert_eq!(most, Some(6), "{t:?}");
    }
}

/// The checks let a manager have 16 grants, but these servers have room for
/// fewer. A grant too many would be refused at the boot, and its client never
/// started.
#[test]
fn a_server_has_room_for_its_grants() {
    let names = aspis_names::server::LIMITS.grants;
    let storage = aspis_storage::wire::LIMITS.grants;
    let network = aspis_ip_server::serving::LIMITS.grants;
    let keys = aspis_key_sessions::wire::LIMITS.grants;
    let time = aspis_time::service::LIMITS.grants;
    let tables = Table::ALL.map(|t| (t.name(), t.manifest()));
    let production = [("production", manifest(entries::production()))];
    for (table, m) in production.into_iter().chain(tables) {
        for e in m.entries.iter() {
            let room = match &*e.executable {
                entries::names::PROGRAM => names,
                entries::storage::PROGRAM => storage,
                entries::net::IP_SERVER => network,
                entries::keys::PROGRAM => keys,
                entries::time::TIME_SERVICE => time,
                _ => continue,
            };
            let clients = m.entries.iter();
            let of = |c: types::Entry<'_>| c.grants.iter().filter(|g| g.manager == e.name).count();
            let grants: usize = clients.map(of).sum();
            assert!(
                grants <= usize::from(room),
                "{table}: {} has {grants} grants, and room for {room}",
                &*e.name
            );
        }
    }
}

/// The name service, the manifest's checks and the boot test's table mean the
/// same grant by the role that leads to `//`.
#[test]
fn the_role_of_the_network_root() {
    let role = aspis_boot::check::NETWORK_ROLE;
    assert_eq!(role, aspis_names::server::NETWORK_ROLE);
    let m = Table::Names.manifest();
    let e = find(&m, "names-b");
    let g = e.grants.iter().find(|g| &*g.name == "network");
    assert_eq!(g.expect("a grant").role, Some(role));
}

/// The storage server looks for what its row gives by the row's names. A
/// production image has it, after the drivers and before the name service, and
/// it draws from the entropy service there.
#[test]
fn the_storage_servers_row() {
    let production = manifest(entries::production());
    let program = entries::storage::PROGRAM;
    let row = find(&production, "storage");
    assert_eq!(*row.executable, *program);
    let place = |name: &str| production.entries.iter().position(|e| &*e.name == name);
    assert!(place("entropy") < place("storage") && place("virtio-rng") < place("storage"));
    assert!(place("memory") < place("storage") && place("storage") < place("names"));

    // The boot test has the same row where it has the entropy service, but for
    // a cache that borrows nothing, and for the entry before it.
    let m = Table::StoreStart.manifest();
    let e = find(&m, "storage");
    let mut same = e.clone();
    assert_ne!(same.jobs, row.jobs);
    same.jobs = row.jobs.clone();
    let waits = |e: &types::Entry<'static>| e.waits.iter().skip(1).collect::<Vec<_>>();
    assert_eq!(waits(&same).len(), 2, "the disk's driver and the gate");
    assert_eq!(waits(&same), waits(&row));
    same.waits = row.waits.clone();
    assert_eq!(same, row);
    assert_eq!(*e.executable, *program);
    let main = programs_dir().join(program).join("src/main.rs");
    let text = std::fs::read_to_string(main).expect("read");
    let grants = e.grants.iter().map(|g| g.name.to_string());
    let served = e.serves.iter().map(|s| s.name.to_string());
    let names: Vec<String> = grants.chain(served).collect();
    assert_eq!(names, ["disk", "entropy", "store"]);
    for name in names {
        assert!(text.contains(&format!("p.named(\"{name}\")")), "{name}");
    }
    assert!(e.critical && e.lifecycle);
    // It has all that it may hold from the start.
    assert_eq!((e.jobs.pages, e.jobs.limit_pages), (1_024, 1_024));
    // Its cache may hold as many, so its clear may take longer than a small one's.
    assert_eq!(aspis_boot::shutdown::slow_clear_ms(&e), 500 + 2 * 1_024);
    // The page with the disk's key, which the root server clears once the
    // server's memory is.
    let key = e.routes.iter().filter(|r| r.resource == Resource::DiskKey);
    let key: Vec<String> = key.map(|r| r.name.to_string()).collect();
    assert_eq!(key, [entries::storage::DISK_KEY]);
    assert!(text.contains(&format!("(\"{}\")", entries::storage::DISK_KEY)));
    assert!(e.never_debug && e.stops == StopPhase::Storage);
}

/// It starts once the entropy gate is open, and has one grant on that service:
/// for its numbers and its keys, and in the role of a seed that the last run
/// kept. A table without the service has neither.
#[test]
fn the_storage_server_draws_from_the_entropy_service() {
    let gate = condition(entries::entropy::GATE);
    let mut tables = vec![manifest(entries::production())];
    tables.extend(Table::ALL.map(Table::manifest));
    let (mut with, mut without) = (0, 0);
    for m in &tables {
        let is_storage = |e: &types::Entry<'_>| *e.executable == *entries::storage::PROGRAM;
        let Some(e) = m.entries.iter().find(is_storage) else {
            continue;
        };
        let waits = e.waits.iter().any(|w| w == gate);
        let grant = e.grants.iter().find(|g| &*g.manager == "entropy");
        let has = m.entries.iter().any(|e| &*e.name == "entropy");
        assert_eq!((waits, grant.is_some()), (has, has));
        let Some(g) = grant else {
            without += 1;
            continue;
        };
        with += 1;
        assert_eq!((&*g.name, &*g.endpoint), ("entropy", "main"));
        assert_eq!(g.role, Some(SourceKind::PERSISTED_SEED.0.into()));
        assert!(!g.restart_with, "the service's end is the node's");
        let allows: Vec<_> = g.allows.iter().collect();
        let ids: Vec<_> = allows.iter().map(|a| a.interface).collect();
        assert_eq!(ids, [randomness::ID, source::ID]);
        let groups = allows[0].groups.as_ref().expect("not all of them");
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        assert_eq!(groups, ["draw", "keys"]);
        assert!(allows[1].groups.is_none());
    }
    // Production's, `store-start`, the four with stored names, `servers`,
    // `key`, `full`, `nts-kept` and the key service's three; and those that
    // measure, with the time service's `time-kept`.
    assert_eq!((with, without), (13, 5));
}

/// The key service's row (C25; ADR 0086): what a node with its keys can't do
/// without, and that nobody else reaches the genesis slot. No production
/// image has it yet, since nothing seals that slot.
#[test]
fn the_key_services_row() {
    use aspis_interfaces::aspis::store::genesis::v1 as genesis;
    use aspis_key_sessions::wire;
    use aspis_keys::world::TURN_LIMIT;

    let m = manifest(entries::production());
    let program = entries::keys::PROGRAM;
    assert!(m.entries.iter().all(|e| *e.executable != *program));
    assert_eq!(m.trusted_core, None);
    assert_eq!(entries::keys::ROLE, aspis_storage::genesis::ROLE);

    let source = programs_dir().join(program).join("src");
    let text = ["server.rs", "record.rs"].map(|f| std::fs::read_to_string(source.join(f)).unwrap());
    let text = text.concat();
    let test_page = std::fs::read_to_string(source.join("test_page.rs")).unwrap();
    let mut seen = 0;
    for t in Table::ALL {
        let m = t.manifest();
        // Whoever has the node's keys in the open passes them in no other way.
        for e in m.entries.iter() {
            for g in e.grants.iter() {
                let slot = g.allows.iter().any(|a| a.interface == genesis::ID);
                assert!(
                    !slot || *e.executable == *program,
                    "{}: {:?}",
                    t.name(),
                    e.name
                );
            }
        }
        if !m.entries.iter().any(|e| *e.executable == *program) {
            assert_eq!(m.trusted_core, None);
            continue;
        }
        seen += 1;
        let e = find(&m, "keys");
        assert_eq!(m.trusted_core, Some(e.thread.core));
        assert_eq!(e.thread.core, 3);
        assert!(e.critical && e.lifecycle && e.never_debug && e.class == Class::Restart);
        assert_eq!(e.stops, StopPhase::Server);
        assert_eq!(e.jobs.pages, e.jobs.limit_pages);
        // Its heaps, its long answers' buffers and its two stacks, and 1,056
        // KiB for all else. Whoever makes one larger adds as many pages.
        let heaps = aspis_keys::SERVER_HEAP + aspis_keys::SEARCH_HEAP;
        let buffers = usize::from(wire::SHARES.total) * wire::BUFFER;
        let all = heaps + buffers + ((640 + 512 + 1_056) << 10);
        assert_eq!(e.jobs.pages as usize * 4_096, all);
        // It hears a question only between its turns.
        let turn = TURN_LIMIT / 1_000_000;
        let within = u64::from(e.liveness_ms.expect("is asked"));
        assert!((2 * turn + 10_000..120_000).contains(&within), "{within}");
        // Its `stop` may have to change the slot: a checkpoint, which took up
        // to 0.8 s, on a machine that is 4 times slower, and the pieces.
        assert!(e.stop_within_ms >= 5_000, "{}", e.stop_within_ms);
        let of_storage = e.grants.iter().find(|g| *g.name == *"store").unwrap();
        assert!(of_storage.restart_with);
        assert_eq!(of_storage.role, Some(aspis_storage::genesis::ROLE));
        for name in e.grants.iter().map(|g| g.name.to_string()) {
            assert!(text.contains(&format!("p.named(\"{name}\")")), "{name}");
        }
        // The page with the slot's key, once, and to nobody else. The program
        // doesn't use it yet: only a test build looks which page it got.
        let of = |e: &types::Entry<'_>| {
            let mine = e.routes.iter().filter(|r| r.resource == Resource::SlotKey);
            mine.map(|r| r.name.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(of(&e), [entries::keys::SLOT_KEY]);
        assert_eq!(m.entries.iter().map(|e| of(&e).len()).sum::<usize>(), 1);
        assert_eq!(of_storage.manager, find(&m, "storage").name);
        for r in e.routes.iter() {
            let is_read = text.contains(&format!("p.named(\"{}\")", &*r.name));
            assert_eq!(is_read, r.resource != Resource::SlotKey, "{:?}", r.name);
        }
        let looks = format!("p.start.cap(\"{}\")", entries::keys::SLOT_KEY);
        assert!(!text.contains(&looks) && test_page.contains(&looks));
        // The keys go through both of these in the open.
        for name in ["storage", devices::VIRTIO_BLK] {
            assert!(find(&m, name).never_debug, "{name}");
        }
        let storage = find(&m, "storage");
        let is = |name| env::get(storage.environment.as_ref(), name);
        assert_eq!(is("SEQUENCE"), Some(&b"1"[..]));
        assert_eq!(is("NO_TEST_AUTHORITY"), Some(&b"1"[..]));
    }
    assert_eq!(seen, 4);
}

/// The boot test's client with every purpose has one grant for each, whose
/// role is the purpose's number, and one for the management. No other table
/// gives anybody the keys for tokens or for sessions (C25, L4).
#[test]
fn a_grant_for_each_purpose() {
    use aspis_interfaces::aspis::keys::{manage::v1 as manage, v1 as keys};
    use aspis_keys::Purpose;

    let m = Table::KeysPurposes.manifest();
    let all = find(&m, "purposes");
    let of = |interface| {
        let grants = all.grants.iter();
        let has = grants.filter(|g| g.allows.iter().any(|a| a.interface == interface));
        has.map(|g| g.role).collect::<Vec<_>>()
    };
    let numbers = Purpose::ALL.map(|p| Some(u32::from(p.number().0)));
    assert_eq!(of(keys::ID), numbers);
    assert_eq!(of(manage::ID), [None]);
    assert_eq!(all.grants.iter().count(), 7);

    let new = [Purpose::Token, Purpose::Session].map(|p| Some(u32::from(p.number().0)));
    let tables = Table::ALL.into_iter().filter(|&t| t != Table::KeysPurposes);
    let tables = tables.map(|t| (t.name(), t.manifest()));
    for (table, m) in tables.chain([("production", manifest(entries::production()))]) {
        for e in m.entries.iter() {
            for g in e
                .grants
                .iter()
                .filter(|g| &*g.manager == entries::keys::KEYS)
            {
                assert!(!new.contains(&g.role), "{table}: {:?}", e.name);
            }
        }
    }
}

/// The boot stub asks for the disk's passphrase when the image has the
/// storage server's program, so an image with the program and no entry of it
/// is refused, and one with the entry and no program too.
#[test]
fn the_storage_servers_program_and_its_entry_go_together() {
    let storage = entries::storage::PROGRAM;
    let production = manifest(entries::production());
    let names: std::collections::BTreeSet<String> = production
        .entries
        .iter()
        .map(|e| e.executable.to_string())
        .collect();
    let all = programs(names.iter().map(String::as_str));
    record(&production, Flavor::Production, &all).expect("passes");
    let less = names.iter().filter(|n| *n != storage);
    let less = programs(less.map(String::as_str));
    let why = record(&production, Flavor::Production, &less).expect_err("refused");
    assert_eq!(
        why,
        "the entry storage names an executable that the image doesn't have"
    );
    let without = manifest(without_storage());
    record(&without, Flavor::Production, &less).expect("passes");
    let why = record(&without, Flavor::Production, &all).expect_err("refused");
    assert_eq!(
        why,
        "the image has storage-server, and no entry that gets the page with the disk's key"
    );
    let empty = manifest(Vec::new());
    record(&empty, Flavor::Test, &programs([storage])).expect_err("refused");

    let m = Table::StoreStart.manifest();
    let others = [
        PROGRAM,
        "device-manager",
        "pcie",
        "virtio-blk",
        "virtio-rng",
        "entropy-service",
    ];
    let why = record(&m, Flavor::Test, &programs(others)).expect_err("refused");
    assert_eq!(
        why,
        "the entry storage names an executable that the image doesn't have"
    );
    let all = programs(others.into_iter().chain([storage]));
    record(&m, Flavor::Test, &all).expect("passes");
}

/// Production's table without the storage server's row.
fn without_storage() -> Vec<Entry> {
    let mut all = entries::production();
    let before = all.len();
    all.retain(|e| {
        manifest(vec![e.clone()])
            .entries
            .iter()
            .all(|e| &*e.name != "storage")
    });
    assert_eq!(all.len(), before - 1);
    all
}

/// Whether a production image asks for a passphrase follows from its table
/// alone. The build's check passes for production's, and the stub's own
/// decision on the image that the build would make is to ask. An image whose
/// table has no storage row asks nobody.
#[test]
fn a_production_image_asks_if_its_table_has_the_storage_row() {
    let storage = entries::storage::PROGRAM;
    let asks = |table: Vec<Entry>| {
        let m = manifest(table);
        let (octets, _) = record(&m, Flavor::Production, &programs_of(&m)).expect("passes");
        let has = m.entries.iter().any(|e| *e.executable == *storage);
        // No production table has the key service yet, so no such boot stub
        // makes a page for one.
        let (asks, keys) = stub_decides(&m, octets);
        assert!(!keys);
        (has, asks)
    };
    assert_eq!(asks(entries::production()), (true, true));
    assert_eq!(asks(without_storage()), (false, false));
}

/// The programs of a table's entries.
fn programs_of(m: &Manifest<'_>) -> Programs {
    programs(names_of(m).iter().map(String::as_str))
}

fn names_of(m: &Manifest<'_>) -> std::collections::BTreeSet<String> {
    m.entries.iter().map(|e| e.executable.to_string()).collect()
}

/// What the boot stub decides on the image that the build would make of a
/// table: whether it asks for a passphrase, and whether it makes the key
/// service's page.
fn stub_decides(m: &Manifest<'_>, record: Vec<u8>) -> (bool, bool) {
    let mut image = initfs::Builder::new(initfs::MIN_ALIGNMENT);
    image.manifest(record);
    let names = names_of(m);
    let root = initfs::ROOT_SERVER_NAME;
    for name in names.iter().map(String::as_str).chain([root]) {
        let added = image.add(name, initfs::Kind::Executable, Writer::program().build());
        added.expect("a program");
    }
    let octets = image.build().expect("an image");
    let image = initfs::Image::parse(&octets).expect("parses");
    let decided = [aspis_unlock::asks, aspis_unlock::has_key_service].map(|f| f(&image));
    (decided[0], decided[1])
}

/// Each page with a key that the boot stub makes has an entry that gets it, in
/// every table there is, and no entry has a route for a page that no stub makes.
#[test]
fn the_stub_makes_the_pages_that_a_table_has_routes_for() {
    let mut seen = std::collections::BTreeSet::new();
    let production = manifest(entries::production());
    let production = [("production", production, Flavor::Production, None)];
    let tests = Table::ALL.map(|t| (t.name(), t.manifest(), Flavor::Test, Some(t)));
    for (name, m, flavor, table) in production.into_iter().chain(tests) {
        let short = |entry: &str| table.is_some_and(|t| t.may_be_short(entry));
        let made = record_but(&m, flavor, &programs_of(&m), Cores::Any, &short);
        let (octets, _) = made.expect(name);
        let has = |r| {
            let mut entries = m.entries.iter();
            entries.any(|e| e.routes.iter().any(|route| route.resource == r))
        };
        let routes = (has(Resource::DiskKey), has(Resource::SlotKey));
        assert_eq!(stub_decides(&m, octets), routes, "{name}");
        seen.insert(routes);
    }
    // Never the slot's key alone.
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [(false, false), (true, false), (true, true)]
    );
}

/// As for the storage server, an image where the key service and its entry
/// don't go together is refused, whichever of the two is missing.
#[test]
fn the_key_services_program_and_its_entry_go_together() {
    let keys = entries::keys::PROGRAM;
    let made = |m: &Manifest<'_>, programs: &Programs| record(m, Flavor::Test, programs).map(drop);
    let with = Table::Keys.manifest();
    let names = names_of(&with);
    assert!(names.contains(keys));
    let less = names.iter().filter(|n| *n != keys);
    let less = programs(less.map(String::as_str));
    made(&with, &programs_of(&with)).expect("passes");
    assert_eq!(
        made(&with, &less).expect_err("refused"),
        "the entry keys names an executable that the image doesn't have"
    );
    let without = Table::StoreStart.manifest();
    let names = names_of(&without);
    let more = programs(names.iter().map(String::as_str).chain([keys]));
    made(&without, &programs_of(&without)).expect("passes");
    assert_eq!(
        made(&without, &more).expect_err("refused"),
        "the image has key-service, and no entry that gets the page with the slot's key"
    );
    // A row without its route, which the manifest's own check refuses.
    let mut entries: Vec<_> = with.entries.iter().collect();
    let row = entries.iter_mut().find(|e| *e.executable == *keys);
    row.expect("the row").routes = Seq::default();
    let broken = Manifest {
        entries: Seq::Slice(&entries),
        ..with.clone()
    };
    assert_eq!(
        made(&broken, &programs_of(&with)).expect_err("refused"),
        "the entry keys is the key service, and doesn't get the page with the slot's key"
    );
}

/// The boot stub asks for the passphrase only if the store is on the disk that
/// the storage server gets. That is the one whose driver the server waits for,
/// and the device manager's table says which function it drives.
#[test]
fn the_stub_and_the_device_manager_mean_one_disk() {
    let production = manifest(entries::production());
    let storage = production.entries.iter();
    let storage = storage.into_iter().find(|e| &*e.name == "storage");
    let waits = storage.expect("its row").waits;
    let rules = aspis_devices::roles::RULES.iter();
    let of: Vec<_> = rules
        .filter(|r| {
            let is = |w| matches!(w, Wait::Ready(n) if &*n == r.entry);
            waits.iter().any(is)
        })
        .map(|r| ((r.vendor, r.device), r.nth))
        .collect();
    assert_eq!(of, [(aspis_unlock::STORAGE_DISK, 0)]);
}

/// The display driver looks for what its row gives by the row's names. Two of
/// its routes may be absent, so it never takes them for granted. Production
/// has it wait for the drivers that are asked for, and the boot test, which
/// has none of them, hasn't.
#[test]
fn the_display_drivers_row() {
    let src = programs_dir().join("bootfb/src");
    let read = |file: &str| std::fs::read_to_string(src.join(file)).expect("read");
    let (main, screen, copier) = (read("main.rs"), read("screen.rs"), read("copier.rs"));
    let waits = |e: &types::Entry<'_>| -> Vec<String> {
        let names = e.waits.iter().map(|w| match w {
            Wait::Ready(n) => n.to_string(),
            Wait::Condition(n) => format!("condition {}", &*n),
        });
        names.collect()
    };
    let production = manifest(entries::production());
    let test = manifest(Table::DisplayNone.entries());
    let quick = [
        Table::Display,
        Table::DisplayHold,
        Table::DisplayBusy,
        Table::DisplayTree,
        Table::DisplaySpeed,
    ];
    let [display, hold, busy, tree, speed] = quick.map(|t| manifest(t.entries()));
    let all = [&production, &test, &display, &hold, &busy, &tree, &speed];
    let rows = all.map(|m| find(m, "bootfb"));
    for e in &rows {
        let served: Vec<String> = e.serves.iter().map(|s| s.name.to_string()).collect();
        assert_eq!(served, ["main"]);
        assert!(main.contains("giving::start(p, \"main\", &SERVED)"));
        let routes: Vec<String> = e.routes.iter().map(|r| r.name.to_string()).collect();
        // The log is `aspis-driver`'s to find.
        assert_eq!(routes, ["log", "framebuffer", "boot_framebuffer"]);
        for name in &routes[1..] {
            assert!(screen.contains(&format!("start.cap(\"{name}\")")), "{name}");
        }
        assert!(!main.contains(".named(") && !screen.contains(".named("));
        // The row's one share is both threads' together, and the copier's
        // part of it is what the variable says. It runs beside the main
        // thread, which waits for it.
        let shares: Vec<_> = e.jobs.shares.iter().collect();
        let ([share], t) = (&shares[..], &e.thread) else {
            panic!("{shares:?}");
        };
        assert_eq!((share.core, share.period_us), (t.core, t.period_us));
        let part = share.budget_us - t.budget_us;
        assert!(t.budget_us >= 1_000 && part >= 1_000, "{share:?}");
        let told = env::get(e.environment.as_ref(), "COPIER").expect("told");
        assert_eq!(told, format!("{part}/{}", t.period_us).as_bytes());
        for line in [
            format!("const PRIORITY: u8 = {};", t.priority),
            format!("const CORE: u16 = {};", t.core),
            "const SHARE: &str = \"COPIER\";".to_owned(),
        ] {
            assert!(copier.contains(&line), "{line}");
        }
        // No later phase uses it (ADR 0081, rule 4), and it holds no boot.
        assert_eq!((e.stops, e.critical), (StopPhase::Server, false));
    }
    let [production, test, display, hold, busy, tree, speed] = rows;
    assert_eq!(waits(&production), ["device-manager", "pcie", "virtio-rng"]);
    assert_eq!(waits(&test), [""; 0]);
    // A test that draws has production's row but for the waits and the share.
    // The first has a copier that is slow enough for a client to catch it.
    let quick = (1_000, 3_000, 10_000);
    for (e, share) in [
        (&display, (2_000, 3_000, 20_000)),
        (&hold, quick),
        (&busy, quick),
        (&tree, quick),
        (&speed, quick),
    ] {
        let both = e.jobs.shares.iter().next().expect("one").budget_us;
        assert_eq!((e.thread.budget_us, both, e.thread.period_us), share);
        let (jobs, shares) = (test.jobs.clone(), e.jobs.shares.clone());
        let mut same = (*e).clone();
        same.thread = test.thread.clone();
        same.jobs = types::Jobs { shares, ..jobs };
        assert_eq!(same.jobs, e.jobs);
        same.jobs = test.jobs.clone();
        same.environment = test.environment.clone();
        assert_eq!(same, test);
    }
}

/// Whether `m` has a client of the display driver, and the driver too small a
/// share for one. It answers nothing while it copies, and the root server ends
/// it if a new client's grant waits longer than `ready_within_ms`, 20 s. The
/// longest turn is the first frame of the driver's life, in as many strips as a
/// client may name, from an object with a page missing. One of 1024x768 took
/// 3.7 s in QEMU on a laptop when each of the driver's two threads had 5%, so it
/// takes 15 s on a host that is 4 times slower. This is the least that is safe.
/// A login needs more, which the row says.
fn draws_too_slowly(m: &Manifest<'_>) -> bool {
    let of_it = |e: types::Entry<'_>| {
        let mut grants = e.grants.iter();
        grants.any(|g| &*g.manager == entries::bootfb::BOOTFB)
    };
    let has_client = m.entries.iter().any(of_it);
    let driver = find(m, entries::bootfb::BOOTFB);
    let main = driver.thread.budget_us;
    let both = driver.jobs.shares.iter().next().expect("one").budget_us;
    let least = main.min(both - main);
    has_client && u64::from(least) * 20 < u64::from(driver.thread.period_us)
}

/// Nobody draws in production before C45. Whoever changes that gives the
/// driver a larger share, which its row in `entries/bootfb.rs` says why. This
/// speaks for a screen of up to 1024x768: a larger one needs more.
#[test]
fn a_display_client_needs_a_driver_with_a_share_for_it() {
    assert!(!draws_too_slowly(&manifest(entries::production())));
    for t in [
        Table::Display,
        Table::DisplayHold,
        Table::DisplayBusy,
        Table::DisplayTree,
        Table::DisplaySpeed,
    ] {
        assert!(!draws_too_slowly(&manifest(t.entries())), "{}", t.name());
    }
    // Production with one of the clients, and nothing else changed.
    let client = test_display::none().into_iter().map(|(_, e)| e);
    let with = entries::production().into_iter().chain(client);
    assert!(draws_too_slowly(&manifest(with.collect())));
}

/// The threads that a display client makes itself get what its row leaves
/// them beside the main thread, on the main thread's core. A client that ends
/// waits for its turn, and the boot for its end.
#[test]
fn the_display_clients_second_threads_have_a_share() {
    let m = manifest(Table::Display.entries());
    for name in ["draw", "revoke", "end"] {
        let e = find(&m, name);
        assert_eq!((e.class, e.on_late), (Class::Once, types::OnLate::Hold));
        let share = e.jobs.shares.iter().next().expect("one");
        assert_eq!(share.core, e.thread.core, "{name}");
        assert_eq!(share.period_us, e.thread.period_us, "{name}");
        let left = share.budget_us - e.thread.budget_us;
        let file = programs_dir().join(format!("test-display/src/{name}.rs"));
        let text = std::fs::read_to_string(file).expect("read");
        let digits = |n: u32| format!("{}_{:03}", n / 1_000, n % 1_000);
        let asks = format!(
            "const SHARE: Share = Share {{\n    core: {},\n    budget_us: {},\n    period_us: {},\n}};",
            share.core,
            digits(left),
            digits(share.period_us),
        );
        assert_eq!(text.contains(&asks), left > 0, "{name}: {asks}");
        assert_eq!(text.contains("thread::start("), left > 0, "{name}");
    }
}

/// The IP server looks for what its row gives by the row's names, never
/// borrows, and runs above its clients and below the driver that it calls.
#[test]
fn the_ip_servers_row() {
    let m = manifest(entries::production());
    let e = find(&m, "ip-server");
    let source = programs_dir().join("ip-server/src");
    let read = |file: &str| std::fs::read_to_string(source.join(file)).expect("read");
    let text = read("main.rs") + &read("random.rs");
    let grants: Vec<String> = e.grants.iter().map(|g| g.name.to_string()).collect();
    assert_eq!(grants, ["net", "entropy"]);
    for name in grants {
        assert!(text.contains(&format!("p.named(\"{name}\")")), "{name}");
    }
    assert_eq!(e.jobs.pages, e.jobs.limit_pages);
    assert_eq!(e.jobs.keep_pages, 1);
    let at = |name: &str| find(&m, name).thread.priority;
    assert!(at("ip-server") > 127 && at("ip-server") < at("virtio-net"));
    // Only its two clients come after it, and it doesn't hold the boot or the
    // node.
    let after = m.entries.iter().skip_while(|e| &*e.name != "ip-server");
    let after: Vec<String> = after.map(|e| e.name.to_string()).collect();
    assert_eq!(after, ["ip-server", "network-time", "network-server"]);
    assert_eq!(e.on_late, OnLate::GoOn);
    assert!(!e.critical && e.class == types::Class::Restart);
    // The root server asks it, and gives it more than twice its longest turn.
    assert!(e.lifecycle && e.liveness_ms.is_some_and(|ms| ms > 2 * 14_000));
}

/// The network server looks for what its row gives by the row's names, never
/// borrows, runs below the servers that it calls, and has the shares that its
/// threads ask for.
#[test]
fn the_network_servers_row() {
    use aspis_interfaces::aspis::{entropy::v1 as entropy, net::udp::v1 as udp, time::v1 as time};
    use aspis_network_server::serving::{ASKER, CORE, ENGINE, MAIN, NET, WORKER, WORKERS};
    let m = manifest(entries::production());
    let e = find(&m, "network-server");
    let file = programs_dir().join("network-server/src/main.rs");
    let text = std::fs::read_to_string(file).expect("read");
    // It reads what strangers send, so it may do no more than it needs. None
    // means every group, such as the keys of the entropy service.
    let role = aspis_net::policy::NETWORK_SERVER.role;
    let (draw, read) = (["draw"], ["read"]);
    let expected: [(_, _, _, _, Option<&[&str]>); 3] = [
        ("net", "ip-server", Some(role), udp::META.id, None),
        ("entropy", "entropy", None, entropy::META.id, Some(&draw)),
        ("time", "time", None, time::META.id, Some(&read)),
    ];
    assert_eq!(e.grants.iter().count(), expected.len());
    for (g, (name, manager, role, interface, groups)) in e.grants.iter().zip(expected) {
        assert_eq!((&*g.name, &*g.manager, g.role), (name, manager, role));
        assert!(text.contains(&format!("p.named(\"{name}\")")), "{name}");
        assert!(!g.remote && g.object.is_none(), "{name}");
        let allowed = g.allows.iter().next().expect("one");
        assert_eq!(g.allows.iter().count(), 1, "{name}");
        assert_eq!((allowed.interface, allowed.major), (interface, 1), "{name}");
        let named = allowed.groups.as_ref();
        let named = named.map(|all| all.iter().map(|g| g.to_string()).collect::<Vec<_>>());
        let groups = groups.map(|all| all.iter().map(|g| g.to_string()).collect::<Vec<_>>());
        assert_eq!(named, groups, "{name}");
    }

    assert_eq!((e.jobs.pages, e.jobs.limit_pages), (3_840, 3_840));
    assert_eq!(e.jobs.table_bits, 10);
    assert!(e.never_debug && !e.critical);
    assert_eq!(e.on_late, OnLate::GoOn);

    let at = |name: &str| find(&m, name).thread.priority;
    let first = MAIN.priority;
    assert_eq!((e.thread.priority, e.thread.max_priority), (first, first));
    assert!(
        [ENGINE, NET, WORKER, ASKER]
            .iter()
            .all(|s| s.priority <= first)
    );
    assert!(first < at("ip-server"), "it calls the IP server");
    assert!(ASKER.priority < at("entropy") && ASKER.priority < at("time"));

    // The kernel refuses a thread more than what the others leave.
    let share = e.jobs.shares.iter().next().expect("a share");
    let threads = [MAIN, ENGINE, NET, ASKER].into_iter();
    let threads = threads.chain([WORKER; WORKERS]);
    let all: u32 = threads
        .map(|s| s.budget_us * (share.period_us / s.period_us))
        .sum();
    assert_eq!((share.core, share.budget_us), (CORE, all));
}

/// The test's row differs from production's in the asker's share, which signs
/// there, and in the grants for other nodes. The program names each.
#[test]
fn the_network_servers_test_row() {
    use aspis_network_server::serving::{ASKER, GRANTS, PERIOD_US, TEST_ASKER};
    let (test, real) = (Table::Rpc.manifest(), manifest(entries::production()));
    let (test, mut real) = (find(&test, "network-server"), find(&real, "network-server"));
    let share = |e: &types::Entry<'_>| e.jobs.shares.iter().next().expect("a share").budget_us;
    let part = |s: aspis_network_server::serving::Share| s.budget_us * (PERIOD_US / s.period_us);
    assert_eq!(share(&test) - share(&real), part(TEST_ASKER) - part(ASKER));

    let file = programs_dir().join("network-server/src/test_identity.rs");
    let text = std::fs::read_to_string(file).expect("read");
    let (far, own): (Vec<_>, Vec<_>) = test.grants.iter().partition(|g| g.remote);
    assert_eq!(own, real.grants.iter().collect::<Vec<_>>());
    assert_eq!(far.len(), GRANTS);
    for (n, g) in far.iter().enumerate() {
        assert_eq!(&*g.name, format!("peer_{n}"));
        assert!(text.contains(&format!("\"{}\"", &*g.name)), "{}", &*g.name);
    }
    // Its stack and its heap are larger, too.
    assert!(test.jobs.pages > real.jobs.pages);
    // Its table has room for it on one core.
    assert_eq!((test.fewest_cores, real.fewest_cores), (1, 2));
    // And in nothing else.
    real.fewest_cores = test.fewest_cores;
    real.jobs = test.jobs.clone();
    real.grants = test.grants.clone();
    real.waits = test.waits.clone();
    assert_eq!(test, real);
}

/// No manager of a production node is open to other nodes yet, and none takes
/// what comes from them (ADR 0093, proposed).
#[test]
fn production_gives_nothing_to_other_nodes() {
    for e in manifest(entries::production()).entries.iter() {
        assert!(e.grants.iter().all(|g| !g.remote), "{:?}", e.name);
        assert!(e.serves.iter().all(|s| !s.remote), "{:?}", e.name);
    }
}

/// The program that asks time servers looks for what its row gives by the
/// row's names, runs below all that it calls with the share that the row
/// has, and is given the two flows that the IP server has for it.
#[test]
fn the_network_times_row() {
    let m = manifest(entries::production());
    let e = find(&m, "network-time");
    let main = programs_dir().join("network-time/src/main.rs");
    let text = std::fs::read_to_string(main).expect("read");
    assert!(text.contains("run_unbound(start, \"network-time\","));
    let grants: Vec<String> = e.grants.iter().map(|g| g.name.to_string()).collect();
    assert_eq!(
        grants,
        ["datagrams", "segments", "time", "control", "entropy"]
    );
    for name in &grants {
        assert!(text.contains(&format!("{name}: p.named(\"{name}\"),")));
    }
    let served = e.serves.iter().map(|s| (s.name.to_string(), s.serves_at));
    assert_eq!(served.collect::<Vec<_>>(), [("lifecycle".to_owned(), 100)]);
    assert!(text.contains("const ENDPOINT: &str = \"lifecycle\";"));

    // Whom it may call, for what, and as whom.
    let may: Vec<_> = e
        .grants
        .iter()
        .map(|g| {
            let allowed = g.allows.iter().next().expect("one");
            assert_eq!(g.allows.iter().count(), 1);
            let groups = allowed.groups.as_ref().expect("names its groups");
            let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
            (g.manager.to_string(), g.role, groups.join(" "))
        })
        .collect();
    let of = |manager: &str, role, group: &str| (manager.to_owned(), role, group.to_owned());
    assert_eq!(
        may,
        [
            of("ip-server", Some(4), "use"),
            of("ip-server", Some(5), "use"),
            of("time", None, "read"),
            of("time", None, "network"),
            of("entropy", None, "draw"),
        ]
    );
    // This tool builds without the flows, so the numbers are read there.
    let policy = programs_dir().join("../crates/net/src/policy.rs");
    let policy = std::fs::read_to_string(policy).expect("read");
    for (row, role) in [("TIME_DATAGRAMS", 4), ("TIME_SEGMENTS", 5)] {
        let has = format!("pub const {row}: Row = Row {{\n    role: {role},");
        assert!(policy.contains(&has), "{row}");
    }

    // It holds neither the boot nor the node.
    assert_eq!(e.on_late, OnLate::GoOn);
    assert!(!e.critical && e.class == types::Class::Restart);
    // It never borrows, and keeps nothing.
    assert_eq!(e.jobs.pages, e.jobs.limit_pages);
    assert_eq!(e.jobs.keep_pages, 0);

    // Its share is what the program says, and it runs below every server that
    // it calls.
    let t = &e.thread;
    assert_eq!((t.budget_us, t.period_us), (2_000, 100_000));
    for says in [
        "core: 3,",
        "budget_us: 2_000,",
        "period_us: 100_000,",
        "priority: 100,",
    ] {
        assert!(text.contains(says), "{says}");
    }
    for called in ["ip-server", "time", "entropy"] {
        assert!(t.priority < find(&m, called).thread.priority, "{called}");
    }
}

/// The root server gives `network-time` more than twice its longest turn. The
/// library says how long that is, and this tool can't build it, since what it
/// turns on in the cryptography belongs to that program alone.
#[test]
fn the_network_time_has_time_to_answer() {
    let library = programs_dir().join("../crates/network-time/src");
    let read = |file: &str| std::fs::read_to_string(library.join(file)).expect("read");
    let number = |text: &str, of: &str| -> u64 {
        let (_, after) = text.split_once(of).unwrap_or_else(|| panic!("no {of}"));
        let digits: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(|c| *c != '_')
            .collect();
        digits.parse().expect("a number")
    };
    let second = |n: u64| n * 1_000;
    let program = read("program.rs");
    let turn = second(number(&program, "pub const TURN: u64 = "));
    let seed = number(&read("dice.rs"), "pub const SEED_MS: u64 = ");
    let m = manifest(entries::production());
    let e = find(&m, "network-time");
    let given = u64::from(e.liveness_ms.expect("is asked"));
    // What it computes itself, with 2 ms in 100: twice the longest turn that
    // the boot test measured, waits included.
    let computes = second(13);
    assert!(given > 2 * (turn + seed + second(1) + computes), "{given}");
    assert!(e.lifecycle);
}

/// The time service's row says what the service itself expects.
#[test]
fn the_time_services_row() {
    let m = manifest(entries::production());
    let e = find(&m, "time");
    let source = programs_dir().join("time-service/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    assert!(text.contains("with(start, \"time\","));
    assert!(text.contains("announced(p, ENDPOINT, &SERVED, LIMITS)"));
    let served = e.serves.iter().next().expect("an endpoint");
    assert_eq!(&*served.name, aspis_time::service::ENDPOINT);
    // It serves above every client, and below the drivers.
    let below = find(&m, "virtio-net").thread.priority;
    assert!(e.thread.priority > 127 && e.thread.priority < below);
    assert_eq!((e.thread.budget_us, e.thread.period_us), (1_000, 100_000));
    // A production node has no UUID yet (C25), so it keeps nothing. It holds up
    // neither the boot nor the node.
    assert_eq!(e.grants.iter().count(), 0);
    assert_eq!(e.on_late, OnLate::GoOn);
    assert!(!e.critical);
}

/// With a storage server the row has one grant on it, under the number of the
/// interface, and room for the keeper's thread. All else is production's.
#[test]
fn the_row_of_a_time_service_that_keeps_its_record() {
    let m = Table::TimeKept.manifest();
    let e = find(&m, "time");
    let source = programs_dir().join("time-service/src/keeping.rs");
    let text = std::fs::read_to_string(source).expect("read");
    let says = |what: &str| assert!(text.contains(what), "{what}");
    says("pub const STORE: &str = \"store\";");
    says("const AT: u8 = 100;");
    says("const CORE: u16 = 0;");
    says("const BUDGET_US: u64 = 1_000;");
    says("const PERIOD_US: u64 = 500_000;");
    let share = e.jobs.shares.iter().next().expect("one");
    assert_eq!(e.jobs.shares.iter().count(), 1);
    // Both threads', and not a microsecond more.
    let main = (e.thread.budget_us, e.thread.period_us);
    assert_eq!(main, (1_000, 100_000));
    assert_eq!((share.core, share.period_us), (0, 100_000));
    assert_eq!(share.budget_us, 1_000 + 1_000 * 100_000 / 500_000);
    assert!(e.thread.priority > 100);

    let grant = e.grants.iter().next().expect("one");
    assert_eq!(e.grants.iter().count(), 1);
    assert_eq!((&*grant.name, &*grant.manager), ("store", "storage"));
    assert_eq!((&*grant.endpoint, grant.role), ("store", Some(0x0218)));
    // Its grant has it wait for storage at the boot, and nothing else does.
    let waits: Vec<Wait<'_>> = e.waits.iter().collect();
    assert_eq!(waits, [Wait::Ready("storage".into())]);
    let plain = manifest(vec![entries::time::time()]);
    let same = types::Entry {
        grants: find(&plain, "time").grants.clone(),
        jobs: find(&plain, "time").jobs.clone(),
        waits: find(&plain, "time").waits.clone(),
        ..e.clone()
    };
    assert_eq!(same, find(&plain, "time"));
    // Storage goes on after the service has ended.
    assert!(e.stops < find(&m, "storage").stops);
}

/// The hardware clock's driver may hand in readings, as a clock, and nothing
/// else. The device manager asks for it by this name, and nothing waits for
/// it. The boot test has production's row.
#[test]
fn the_hardware_clocks_row() {
    let m = manifest(entries::production());
    let e = find(&m, "pl031");
    assert_eq!(e, find(&Table::Clock.manifest(), "pl031"));
    let source = programs_dir().join("pl031/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    assert!(text.contains("with(start, \"pl031\", run)"));
    let grant = e.grants.iter().next().expect("one");
    assert_eq!(e.grants.iter().count(), 1);
    assert!(text.contains(&format!("const GROUP: &str = \"{}\";", &*grant.name)));
    assert_eq!((&*grant.manager, grant.role), ("time", Some(1)));
    let allowed = grant.allows.iter().next().expect("one");
    assert_eq!(grant.allows.iter().count(), 1);
    let groups = allowed.groups.as_ref().expect("names its groups");
    let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
    assert_eq!(groups, ["source"]);

    assert_eq!(e.serves.iter().count(), 0);
    let t = &e.thread;
    assert_eq!((t.budget_us, t.period_us), (1_000, 200_000));
    assert!(t.priority < find(&m, "time").thread.priority);
    // It stops with the service, and so before it.
    assert_eq!(e.stops, find(&m, "time").stops);
    assert_eq!(e.on_late, OnLate::GoOn);
    assert!(!e.critical);
    let waits_for_it = |w: &Wait<'_>| matches!(w, Wait::Ready(n) if &**n == "pl031");
    assert!(
        !m.entries
            .iter()
            .any(|e| e.waits.iter().any(|w| waits_for_it(&w)))
    );
}

/// The Raspberry Pi 4's random number generator is a source of the entropy
/// service as virtio's is, but for the kind that its grant says, and it calls
/// nobody else. The device manager asks for it by this name, and nothing waits
/// for it.
#[test]
fn the_raspberry_pis_generators_row() {
    let m = manifest(entries::production());
    let e = find(&m, "rng200");
    let source = programs_dir().join("rng200/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    assert!(text.contains("with(start, \"rng200\", run)"));
    let grants = |e: &types::Entry<'static>| e.grants.iter().collect::<Vec<_>>();
    let [grant] = &grants(&e)[..] else {
        panic!("one grant");
    };
    assert_eq!(grant.role, Some(SourceKind::PI4_RNG.0.into()));
    let virtual_one = find(&m, "virtio-rng");
    let mut same = grants(&virtual_one)
        .into_iter()
        .find(|g| &*g.name == "source")
        .expect("a source");
    assert_eq!(same.role, Some(SourceKind::VIRTIO_RNG.0.into()));
    same.role = grant.role;
    // What the service's log calls it.
    same.label = grant.label.clone();
    assert_eq!(same, *grant);

    assert_eq!(e.thread, virtual_one.thread);
    assert_eq!(e.stops, virtual_one.stops);
    assert_eq!(e.routes.iter().count(), 1, "the log's");
    assert_eq!(e.serves.iter().count(), 0);
    assert_eq!(e.on_late, OnLate::GoOn);
    let waits_for_it = |w: &Wait<'_>| matches!(w, Wait::Ready(n) if &**n == "rng200");
    assert!(
        !m.entries
            .iter()
            .any(|e| e.waits.iter().any(|w| waits_for_it(&w)))
    );
}

/// The Raspberry Pi 4's table is production's without what that board has no device
/// for, but that the storage server's disk is the SD card. Its driver is as the boot disk's, without the PCIe driver and
/// without memory that a device reaches.
#[test]
fn the_raspberry_pi_4s_table() {
    let (usual, pis) = (
        manifest(entries::production()),
        manifest(entries::raspberry_pi_4(Flavor::Production)),
    );
    let names = |m: &types::Manifest<'static>| -> Vec<_> {
        m.entries.iter().map(|e| e.name.to_string()).collect()
    };
    let mut without = names(&pis);
    without.retain(|n| !["emmc2", "usb-console", "unlock", "update"].contains(&n.as_str()));
    // Storage waits for a person there, and nobody waits for storage.
    let absent = entries::NOT_ON_A_RASPBERRY_PI_4;
    for name in absent {
        assert!(names(&usual).iter().any(|n| n == name), "{name}");
    }
    let mut last = names(&usual);
    last.retain(|n| n != "storage" && !absent.contains(&&**n));
    last.push("storage".into());
    assert_eq!(without, last);
    // Nobody waits for an entry that isn't there, or has a grant of it.
    let there = names(&pis);
    for e in pis.entries.iter() {
        for w in e.waits.iter() {
            assert!(!matches!(&w, Wait::Ready(n) if !there.contains(&n.to_string())));
        }
        let mut managers = e.grants.iter().map(|g| g.manager.to_string());
        assert!(managers.all(|m| there.contains(&m)), "{}", &*e.name);
    }
    for name in names(&usual)
        .into_iter()
        .filter(|n| !absent.contains(&&**n))
    {
        let same = find(&usual, &name) == find(&pis, &name);
        // An entry that came after storage, or comes after another one here, waits for
        // that.
        assert_eq!(
            same,
            !["storage", "names", "bootfb"].contains(&&*name),
            "{name}"
        );
    }

    let (disk, card) = (find(&usual, "virtio-blk"), find(&pis, "emmc2"));
    assert_eq!((&card.thread, card.critical), (&disk.thread, true));
    assert_eq!(card.liveness_ms, disk.liveness_ms);
    assert_eq!((card.on_late, card.stops), (disk.on_late, disk.stops));
    assert!(card.serves.iter().eq(disk.serves.iter()));
    assert_eq!((card.grants.iter().count(), card.jobs.keep_pages), (0, 0));

    let store = find(&pis, "storage");
    let on = |g: types::Grant<'_>| (g.name.to_string(), g.manager.to_string());
    let grants: Vec<_> = store.grants.iter().map(on).collect();
    assert!(grants.contains(&("disk".into(), "emmc2".into())));
    assert!(!grants.iter().any(|(_, manager)| manager == "virtio-blk"));
    // Who has the card, in which place, and who of them may write (ADR 0111).
    let role = Some(aspis_driver::blk::STORE);
    let mut on_the_card = Vec::new();
    for e in pis.entries.iter() {
        for g in e.grants.iter().filter(|g| *g.manager == *"emmc2") {
            let all = g.allows.iter().next().expect("an interface").groups;
            let writes = all.is_none_or(|all| all.iter().any(|g| *g == *"write"));
            on_the_card.push((e.name.to_string(), g.role, writes));
        }
    }
    let boot = Some(aspis_driver::blk::BOOT);
    let expected = [
        ("unlock", role, false),
        ("update", boot, true),
        ("storage", role, true),
    ];
    assert_eq!(
        on_the_card,
        expected.map(|(n, role, w)| (n.to_string(), role, w))
    );
    // The other disk's driver takes any role, and its clients have none.
    let store = find(&usual, "storage");
    let disk = store.grants.iter().find(|g| *g.name == *"disk");
    assert_eq!(disk.expect("a grant").role, None);
    // A buffer for each place, beside the stack.
    let pages = 2 * (aspis_driver::blk::BUFFER as u32 / 4_096) + (512 << 10) / 4_096;
    assert!(card.jobs.pages >= pages + 64, "{}", card.jobs.pages);
    let source = programs_dir().join("emmc2/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    assert!(text.contains("with(start, \"emmc2\", run)"));

    // A production root server takes it, and a test build's, whose monitor has a
    // share of core 0 too.
    for flavor in [Flavor::Production, Flavor::Test] {
        record_pis(&pis, flavor, &programs_of(&pis)).unwrap_or_else(|e| panic!("{flavor:?}: {e}"));
    }
}

/// The record of a table for that board.
fn record_pis(m: &Manifest<'_>, flavor: Flavor, p: &Programs) -> Result<(), String> {
    record_but(m, flavor, p, entries::RASPBERRY_PI_4_CORES, &|_| false).map(drop)
}

/// Its console on the USB-C port, which a test build's shows the log at too, and
/// the unlock service, for which its storage waits. A production root server
/// refuses a test build's.
#[test]
fn the_raspberry_pi_4s_console_and_unlock_service() {
    let (pis, tests) = (
        manifest(entries::raspberry_pi_4(Flavor::Production)),
        manifest(entries::raspberry_pi_4(Flavor::Test)),
    );
    let others = |m: &Manifest<'static>| {
        let all = m.entries.iter().filter(|e| *e.name != *"usb-console");
        all.collect::<Vec<_>>()
    };
    assert_eq!(others(&tests), others(&pis));
    let routes = |m| {
        let e = find(m, "usb-console");
        assert_eq!((e.serves.iter().count(), e.grants.iter().count()), (1, 0));
        assert!(e.critical);
        e.routes.iter().map(|r| r.resource).collect::<Vec<_>>()
    };
    assert_eq!(routes(&pis), [Resource::LogWrite]);
    assert_eq!(
        routes(&tests),
        [
            Resource::LogWrite,
            Resource::LogRead,
            Resource::MonitorInput
        ]
    );
    let source = programs_dir().join("usb-console/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    for name in ["records", "typed"] {
        assert!(text.contains(&format!("(\"{name}\")")), "{name}");
    }

    let e = find(&pis, "unlock");
    let on = |name: &str| {
        let g = e.grants.iter().find(|g| *g.name == *name).expect(name);
        let groups = g.allows.iter().next().and_then(|a| a.groups);
        let groups = groups.map(|g| g.iter().map(|g| g.to_string()).collect::<Vec<_>>());
        (g.manager.to_string(), g.role, groups)
    };
    // It can't write to the disk.
    let store = Some(aspis_driver::blk::STORE);
    assert_eq!(
        on("disk"),
        ("emmc2".into(), store, Some(vec!["read".into()]))
    );
    let role = Some(aspis_driver::console::UNLOCK);
    assert_eq!(on("console"), ("usb-console".into(), role, None));
    assert_eq!(on("entropy").2, Some(vec!["draw".into()]));
    assert!(e.critical && e.never_debug);
    let text = std::fs::read_to_string(programs_dir().join("unlock/src/main.rs")).expect("read");
    assert!(text.contains("const HEAP_PAGES: u64 = (288 << 20) / 4_096;"));
    let last = pis.entries.iter().last().expect("an entry");
    assert_eq!(&*last.name, "storage");

    let programs = programs_of(&tests);
    record_pis(&tests, Flavor::Test, &programs).expect("a test build's");
    record_pis(&pis, Flavor::Production, &programs_of(&pis)).expect("a production build's");
    let refused = record_pis(&tests, Flavor::Production, &programs).expect_err("production's");
    assert!(refused.contains("log ring"), "{refused}");
}

/// Nobody waits for the update program, and a node that gives it up goes on. The other
/// tables have neither it nor what it waits for.
#[test]
fn the_raspberry_pi_4s_update_program() {
    let pis = manifest(entries::raspberry_pi_4(Flavor::Production));
    let e = find(&pis, "update");
    assert!(!e.critical && e.on_late == OnLate::GoOn);
    assert!(e.serves.iter().next().is_none() && e.liveness_ms.is_none());
    let waited_for = |w: &Wait<'_>| matches!(w, Wait::Ready(n) if **n == *"update");
    for other in pis.entries.iter() {
        assert!(
            !other.waits.iter().any(|w| waited_for(&w)),
            "{}",
            &*other.name
        );
    }
    // Its calls to the card's driver come after storage's.
    let store = find(&pis, "storage");
    assert!(e.thread.max_priority < store.thread.priority);
    let routes: Vec<_> = e.routes.iter().map(|r| r.resource).collect();
    assert_eq!(
        routes,
        [
            Resource::LogWrite,
            Resource::BootInformation,
            Resource::NodeWorks
        ]
    );
    let source = programs_dir().join("update/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    let grants = e.grants.iter().map(|g| g.name.to_string());
    for name in grants.chain(["information".into(), "works".into()]) {
        assert!(text.contains(&format!("p.named(\"{name}\")")), "{name}");
    }

    // One question each at least in the time that the node has to work.
    let asked = pis.entries.iter().filter(|e| e.critical);
    let longest = asked.filter_map(|e| e.liveness_ms).max();
    assert!(u64::from(longest.expect("one that is asked")) / 4 < aspis_boot::works::WORKS_MS);

    let tests = Table::ALL.map(|t| t.manifest());
    for m in tests.into_iter().chain([manifest(entries::production())]) {
        for e in m.entries.iter() {
            let gets = e.routes.iter().any(|r| r.resource == Resource::NodeWorks);
            assert!(!gets && *e.executable != *"update", "{}", &*e.name);
        }
    }
}

/// Whom the test's grants let do what: the role alone makes a clock.
#[test]
fn the_time_services_clients() {
    let groups = |g: &types::Grant<'_>| {
        let mut all = Vec::new();
        for allowed in g.allows.iter() {
            let named = allowed.groups.as_ref().expect("names its groups");
            all.extend(named.iter().map(|g| g.to_string()));
        }
        all
    };
    let m = Table::Time.manifest();
    let of = |name: &str| -> Vec<(Option<u32>, Vec<String>)> {
        let e = find(&m, name);
        e.grants.iter().map(|g| (g.role, groups(&g))).collect()
    };
    let read = (None, vec!["read".to_owned()]);
    for name in ["t-wait", "t-read", "t-flood"] {
        assert_eq!(of(name), std::slice::from_ref(&read), "{name}");
    }
    assert_eq!(of("t-no-role"), [(None, vec!["source".to_owned()])]);
    let network = (None, vec!["network".to_owned()]);
    assert_eq!(of("t-network"), [read.clone(), network]);
    let m = Table::Clock.manifest();
    let e = find(&m, "t-clock");
    let person = (None, vec!["confirm".to_owned()]);
    assert_eq!(
        e.grants
            .iter()
            .map(|g| (g.role, groups(&g)))
            .collect::<Vec<_>>(),
        [read, person]
    );
}

fn test_entry() -> PathBuf {
    programs_dir().join("test-entry")
}

/// The tables name the interfaces as their files do.
#[test]
fn the_test_interfaces_ids() {
    for (name, id) in [("store", STORE_ID), ("counter", COUNTER_ID)] {
        let file = test_entry().join(format!("interfaces/org/example/{name}/v1.idl"));
        let text = std::fs::read_to_string(&file).expect("read");
        assert!(text.contains(&format!("object_id({id})")), "{name}");
    }
    let file = programs_dir().join("test-tree/interfaces/org/example/orders/v1.idl");
    let text = std::fs::read_to_string(&file).expect("read");
    assert!(text.contains(&format!("object_id({})", test_pdp::ORDERS_ID)));
}

/// The policy decision point's row says what the program itself expects, and
/// its clients in the boot test have the roles that the test build knows.
#[test]
fn the_policy_decision_points_row() {
    // No node has an authorization service yet.
    let m = manifest(entries::production());
    assert!(m.entries.iter().all(|e| *e.executable != *PDP));

    let read = |file: &str| {
        let file = programs_dir().join(file);
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    };
    let main = read("../std-programs/pdp/src/server.rs");
    let entropy = read("../std-programs/pdp/src/entropy.rs");
    let says = |text: &str, what: &str| assert!(text.contains(what), "{what}");
    says(&main, "const ENDPOINT: &str = \"pdp\";");
    says(&main, "const TREE: &str = \"tree\";");
    says(&main, "const TIME: &str = \"time\";");
    says(&entropy, "pub const GRANT: &str = \"entropy\";");
    says(&main, "const GRANTS: usize = 8;");
    // The longest turn that a test build lets pass. The root server may not
    // take a server for hung that is within it.
    let peaks = read("../std-programs/pdp/src/peaks.rs");
    says(&peaks, "const TURN: Duration = Duration::from_secs(10);");
    const TURN_MS: u32 = 10_000;
    let who = read("test-tree/src/who.rs");
    for (name, role) in [
        ("MAY_SEARCH", test_pdp::MAY_SEARCH),
        ("MAY_NOT_SEARCH", test_pdp::MAY_NOT_SEARCH),
        ("UNKNOWN_ROLE", test_pdp::UNKNOWN_ROLE),
    ] {
        let thousands = format!("{}_{:03}", role / 1_000, role % 1_000);
        says(&who, &format!("pub const {name}: u32 = {thousands};"));
    }

    for table in [
        Table::PdpServes,
        Table::PdpSizes,
        Table::PdpRestore,
        Table::PdpProduction,
    ] {
        let m = table.manifest();
        let e = find(&m, PDP);
        let names: Vec<_> = e.grants.iter().map(|g| g.name.to_string()).collect();
        assert_eq!(names, ["entropy", "time", "tree"]);
        assert_eq!(
            e.grants.iter().map(|g| g.role).collect::<Vec<_>>(),
            [None, None, Some(32)]
        );
        // What it may do through each, and no more.
        let allowed: Vec<_> = (e.grants.iter())
            .map(|g| {
                let all = g.allows.iter().map(|a| {
                    let groups = a.groups.map(|all| {
                        let all = all.iter().map(|g| g.to_string());
                        all.collect::<Vec<_>>()
                    });
                    (a.interface, a.major, groups)
                });
                all.collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            allowed,
            [
                vec![(entropy::ID, 1, Some(vec!["draw".to_owned()]))],
                vec![(time::ID, 1, Some(vec!["read".to_owned()]))],
                vec![(tree::ID, 1, None)],
            ],
            "{}",
            table.name()
        );
        // `pdp-production` asks more often, to see an answer.
        if !matches!(table, Table::PdpProduction) {
            assert!(e.liveness_ms.is_some_and(|ms| ms >= 4 * TURN_MS));
        }
        // It outlives a run of each of them.
        assert!(e.grants.iter().all(|g| !g.restart_with));
        assert!(
            e.waits
                .iter()
                .any(|w| w == condition(entries::entropy::GATE))
        );
        assert_eq!((e.thread.budget_us, e.thread.period_us), (8_000, 20_000));
        assert_eq!(
            (e.class, e.critical, e.lifecycle),
            (Class::Restart, false, true)
        );
        assert_eq!(e.jobs.limit_pages, 14_336);
        // Whoever it calls serves at its priority or above, and no client is
        // above it.
        for g in e.grants.iter() {
            assert!(find(&m, &g.manager).thread.priority >= e.thread.priority);
        }
        let clients = m.entries.iter();
        let clients = clients.filter(|c| c.grants.iter().any(|g| &*g.manager == PDP));
        let above: Vec<bool> = clients
            .map(|c| c.thread.priority > e.thread.priority)
            .collect();
        assert_eq!(above, [false], "{}", table.name());
    }
}

#[test]
fn a_manifest_with_no_entries_passes() {
    let m = manifest(Vec::new());
    let (octets, sums) = record(&m, Flavor::Production, &Programs::default()).expect("passes");
    let back = decode(&octets).expect("decodes");
    assert!(back.entries.is_empty() && back.conditions.is_empty());
    assert_eq!(sums.bank, 0);
    assert_eq!(sums.pages, u64::from(Memory::default().headroom_pages));
}

/// An entry whose program has Rust's `std` waits for the entropy service's
/// gate. A trial with the key that everybody knows needn't, in a test build's
/// manifest without the service (ADR 0090, rule 3).
#[test]
fn a_program_with_std_waits_for_the_gate() {
    use boot_manifest::entries::entropy::{ENTROPY_SERVICE, GATE, entropy};
    use boot_manifest::{FIXED_KEY_MARKER, STD_MARKER};

    let with = |markers: &[&[u8]]| {
        let mut w = Writer::program();
        for (n, marker) in markers.iter().enumerate() {
            w.patch(layout::RELRO + 0x40 * (n as u64 + 1), marker);
        }
        w.build()
    };
    let mut p = programs(["other", ENTROPY_SERVICE]);
    for (name, markers) in [
        ("std", &[STD_MARKER][..]),
        ("trial", &[STD_MARKER, FIXED_KEY_MARKER]),
        ("key-alone", &[FIXED_KEY_MARKER]),
    ] {
        p.add(name, &with(markers)).expect("a program");
    }
    let entry = |program: &str| Entry::server("asks", program).thread(Thread::on(1));
    let waiting = |program: &str| entry(program).waits_for(condition(GATE));
    let refusal = "the entry asks has Rust's std, and doesn't wait for the condition gate of the \
                   entropy service";
    let judge = |entries: Vec<Entry>, flavor| record(&manifest(entries), flavor, &p).map(drop);
    let (test, production) = (Flavor::Test, Flavor::Production);
    let is = |entries: &dyn Fn() -> Vec<Entry>, in_test: bool, in_production: bool| {
        for (flavor, passes) in [(test, in_test), (production, in_production)] {
            let want = if passes {
                Ok(())
            } else {
                Err(refusal.to_owned())
            };
            assert_eq!(judge(entries(), flavor), want, "{flavor:?}");
        }
    };

    for program in ["std", "trial"] {
        // With the service: it waits, or is refused, the trial too. The wait
        // for the service to be ready isn't enough: it is ready before its
        // gate opens.
        is(&|| vec![entropy(), waiting(program)], true, true);
        is(&|| vec![entropy(), entry(program)], false, false);
        is(
            &|| vec![entropy(), waiting(program).on_request()],
            true,
            true,
        );
        is(
            &|| vec![entropy(), entry(program).on_request()],
            false,
            false,
        );
        // A condition of another entry's that is called the same.
        let other = || Entry::server("other", "other").condition(GATE, 1);
        is(
            &|| vec![other(), waiting(program)],
            program == "trial",
            false,
        );
    }
    // Without the service only the trial starts, and in a test build alone.
    is(&|| vec![entry("std")], false, false);
    is(&|| vec![entry("trial")], true, false);
    // A program without `std` waits for nothing.
    for program in ["other", "key-alone"] {
        is(&|| vec![entropy(), entry(program)], true, true);
        is(&|| vec![entry(program)], true, true);
    }
}

/// The two markers are those that the programs have.
#[test]
fn the_markers_are_the_programs_own() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (marker, file) in [
        (
            boot_manifest::STD_MARKER,
            "third_party/rust-std/aspis/pal.rs",
        ),
        (
            boot_manifest::FIXED_KEY_MARKER,
            "std-programs/pdp/src/fixed.rs",
        ),
    ] {
        let text = std::fs::read_to_string(root.join(file)).expect("read");
        let marker = std::str::from_utf8(marker).expect("text");
        assert!(text.contains(&format!("*b\"{marker}\"")), "{file}");
    }
}

/// The record states what the table leaves out: the wait for the in-order
/// entry before, the share, and the priorities.
#[test]
fn defaults_are_written_out() {
    let made = manifest(table());
    let (octets, _) = record(&made, Flavor::Test, &programs(["server", "other"])).expect("passes");
    // The same table gives the same octets.
    let again = record(
        &manifest(table()),
        Flavor::Test,
        &programs(["server", "other"]),
    );
    assert_eq!(again.expect("passes").0, octets);

    let m = decode(&octets).expect("decodes");
    let waits = |name: &str| -> Vec<String> {
        find(&m, name)
            .waits
            .iter()
            .map(|w| match w {
                Wait::Ready(n) => n.to_string(),
                Wait::Condition(n) => format!("condition {}", &*n),
            })
            .collect()
    };
    assert_eq!(waits("store"), [""; 0]);
    assert_eq!(waits("driver"), ["store"]);
    // `driver` starts on request, so the in-order entry before is `store`.
    assert_eq!(waits("client"), ["store", "driver", "condition open"]);
    assert_eq!(waits("gate"), [""; 0]);
    assert_eq!(waits("last"), ["gate"]);

    let share = |name: &str| -> Vec<(u16, u32, u32)> {
        let e = find(&m, name);
        let s = e.jobs.shares.iter();
        s.map(|s| (s.core, s.budget_us, s.period_us)).collect()
    };
    assert_eq!(share("store"), [(0, 1_000, 25_000)]);
    assert_eq!(share("client"), [(1, 2_000, 20_000)]);

    let t = find(&m, "store").thread;
    assert_eq!((t.priority, t.max_priority, t.calls_at), (100, 120, 90));
    let t = find(&m, "client").thread;
    assert_eq!((t.priority, t.max_priority, t.calls_at), (90, 90, 90));

    let environment = find(&m, "store").environment;
    assert_eq!(&*environment, b"log=debug\0level=2\0");
    assert_eq!(env::get(&environment, "level"), Some(&b"2"[..]));

    let c = m.conditions.iter().next().expect("a condition");
    assert_eq!((&*c.name, &*c.entry, c.detail), ("open", "store", 1));
    let gate = find(&m, "gate");
    assert!(gate.critical && gate.never_debug);
    assert!(!find(&m, "store").critical);
    assert_eq!(
        &*find(&m, "client").grants.iter().next().unwrap().label,
        "client"
    );
    let client = find(&m, "client");
    let prefixes: Vec<(Vec<u8>, String)> = client
        .namespace
        .iter()
        .map(|p| (p.path.to_vec(), p.grant.to_string()))
        .collect();
    let files = |path: &str| (path.as_bytes().to_vec(), "files".to_owned());
    assert_eq!(prefixes, [files("/"), files("/tmp")]);
    assert_eq!(client.systype, Some(Systype::Posix));
    let grants = |e: types::Entry<'_>| -> Vec<bool> {
        let grants = e.grants.iter();
        grants.map(|g| g.restart_with).collect()
    };
    assert_eq!(grants(client.clone()), [true]);
    let bound = client.restart_bound.expect("its own bound");
    assert_eq!(
        (bound.restarts, bound.window_ms, bound.backoff_ms),
        (3, 60_000, 100)
    );
    assert_eq!((client.lifecycle, client.liveness_ms), (true, Some(4_000)));
    let watchdog = m.watchdog.expect("a watchdog");
    assert_eq!((&*watchdog.by, watchdog.timeout_ms), ("last", 60_000));
    assert!(gate.namespace.is_empty() && gate.systype.is_none());
}

/// A refusal names the entry and says why.
#[test]
fn refusals_name_the_entry() {
    let why = |entries, programs: &Programs| {
        record(&manifest(entries), Flavor::Production, programs).expect_err("refused")
    };
    let p = programs(["server"]);
    assert_eq!(
        why(vec![Entry::server("a", "absent")], &p),
        "the entry a names an executable that the image doesn't have"
    );
    // What the program's own spawn writes, which only the tool checks.
    let few = why(vec![Entry::server("a", "server").pages(2, 1_024)], &p);
    let needed: u32 = few
        .strip_prefix("the entry a reserves too few pages: its spawn needs ")
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{few}"));
    let with = |pages| vec![Entry::server("a", "server").pages(pages, 1_024)];
    why(with(needed - 1), &p);
    record(&manifest(with(needed)), Flavor::Production, &p).expect("enough pages");
    assert_eq!(
        why(vec![Entry::server("a", "server").pieces(19, 12)], &p),
        "the entry a has an instance piece too small for its spawn"
    );
    assert_eq!(
        why(
            vec![Entry::server("a", "server").namespace("/", "files")],
            &p
        ),
        "the entry a has a path prefix for a grant that it doesn't have"
    );
}

#[test]
#[should_panic(expected = "a: log is set twice")]
fn a_variable_set_twice() {
    manifest(vec![
        Entry::server("a", "s").env("log", "1").env("log", "2"),
    ]);
}

#[test]
fn a_program_that_is_not_one() {
    let mut p = Programs::default();
    assert!(p.add("a", b"not an ELF file").is_err());
    p.add("a", &Writer::program().build()).expect("a program");
    assert_eq!(
        p.add("a", &Writer::program().build()),
        Err("a: given twice".to_owned())
    );
}

// The process.

/// A directory of this test's own, in Cargo's directory for tests' files.
fn dir(test: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&d).expect("made");
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_boot-manifest"))
        .args(args)
        .output()
        .expect("runs")
}

#[test]
fn two_runs_write_the_same_octets() {
    let d = dir("two-runs");
    let elf = d.join("root-server.elf");
    std::fs::write(&elf, Writer::program().build()).expect("written");
    let program = format!("root-server={}", elf.display());
    for flags in [&["--empty"][..], &["--empty", "--test"]] {
        let files = ["a", "b"].map(|n| d.join(n));
        for f in &files {
            let mut args = flags.to_vec();
            args.extend(["--out", f.to_str().unwrap(), &program]);
            let o = run(&args);
            let said = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(o.status.success(), "{said}");
            assert!(
                said.contains("0 entries; service pieces 0 KiB of 16384"),
                "{said}"
            );
        }
        let [a, b] = files.map(|f| std::fs::read(f).expect("written"));
        assert_eq!(a, b);
        assert_eq!(decode(&a).expect("decodes"), manifest(Vec::new()));
    }
}

/// The broken manifest decodes, and both root servers refuse it for its one
/// reason, whatever the image holds.
#[test]
fn the_broken_manifest_is_refused() {
    let d = dir("broken");
    let elf = d.join("root-server.elf");
    std::fs::write(&elf, Writer::program().build()).expect("written");
    let program = format!("root-server={}", elf.display());
    let out = d.join("out");
    let o = run(&[
        "--broken",
        "--test",
        "--out",
        out.to_str().unwrap(),
        &program,
    ]);
    assert!(o.status.success(), "{o:?}");
    let octets = std::fs::read(&out).expect("written");
    let m = decode(&octets).expect("decodes");
    for flavor in [Flavor::Production, Flavor::Test] {
        assert_eq!(
            record(&m, flavor, &programs(["root-server"])).expect_err("refused"),
            "the entry broken names an executable that the image doesn't have"
        );
    }
}

/// What a shutdown reads: the defaults, what the methods change, and the
/// phases' times, whose sum the harness and the watchdog count on.
#[test]
fn a_shutdowns_part_is_written_out() {
    let m = manifest(vec![
        Entry::server("disk", "server")
            .serves("main", 127)
            .stops(StopPhase::Device)
            .lifecycle(),
        Entry::server("names", "server"),
    ]);
    let (octets, _) = record(&m, Flavor::Test, &programs(["server"])).expect("passes");
    let m = decode(&octets).expect("decodes");
    let disk = find(&m, "disk");
    assert_eq!((disk.stops, disk.lifecycle), (StopPhase::Device, true));
    let names = find(&m, "names");
    assert_eq!((names.stops, names.lifecycle), (StopPhase::Server, false));
    // Nothing is supervised in a way that the table doesn't say.
    assert!(m.watchdog.is_none());
    assert!(names.restart_bound.is_none() && names.liveness_ms.is_none());
    let ms: Vec<u32> = m.shutdown.phase_ms.iter().collect();
    assert_eq!(ms, PHASES_MS);
    assert_eq!(ms.iter().sum::<u32>(), 95_000);
}

#[test]
fn bad_arguments_fail() {
    let d = dir("bad-arguments");
    let out = d.join("out");
    let _ = std::fs::remove_file(&out);
    let out_ = out.to_str().unwrap();
    for (args, why) in [
        (&["--empty"][..], "--out FILE is missing"),
        (&["--out"], "--out needs a file"),
        (&["--out", out_, "server"], "what is server?"),
        (&["--out", out_, "--broken"], "--broken is for a test build"),
        (
            &["--out", out_, "--broken", "--test", "--empty"],
            "--broken is for a test build",
        ),
        (
            &["--out", out_, "--table", "main"],
            "--table is for a test build",
        ),
        (
            &["--out", out_, "--table", "other"],
            "--table needs one of main, failures, hold, devices, faults, ",
        ),
        (&["--out", out_, "--what=x"], "what is --what=x?"),
        (
            &["--out", out_, "a=/there/is/no/such/file"],
            "/there/is/no/such/file: ",
        ),
    ] {
        let o = run(args);
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success(), "{args:?}");
        assert!(said.contains(why), "{args:?}: {said}");
    }
    assert!(!out.exists(), "a failed run writes nothing");
}

/// The storage server is critical (ADR 0082, rule 2), and so is what it can't
/// start without. The check refuses production's table when any of the three
/// drivers isn't, and names the critical entry that needs that one: the server
/// itself, or a driver on its way. The entropy service reboots the node, so it
/// is critical by another check.
#[test]
fn what_the_storage_server_needs_is_critical() {
    let inputs = Inputs {
        executable: &|_| true,
        cores: Cores::Online(4),
        flavor: Flavor::Test,
        spawn: None,
    };
    let m = manifest(entries::production());
    assert!(check(&m, &inputs).is_ok());
    for (unmarked, client) in [
        (devices::DEVICE_MANAGER, "pcie"),
        ("pcie", devices::VIRTIO_BLK),
        (devices::VIRTIO_BLK, entries::storage::STORAGE),
    ] {
        let mut marked: Vec<_> = m.entries.iter().collect();
        let place = |name: &str| marked.iter().position(|e| &*e.name == name);
        let (at, needs) = (place(unmarked).expect(unmarked), place(client));
        assert!(marked[at].critical, "{unmarked}");
        marked[at].critical = false;
        let mut m = m.clone();
        m.entries = Seq::Slice(&marked);
        let refused = check(&m, &inputs)
            .map(drop)
            .map_err(|r| (r.entry, r.reason));
        assert_eq!(refused, Err((needs, Reason::NeedsUncritical)), "{unmarked}");
    }
    // It is asked whether it hangs, and its longest turn is no reason to end
    // it.
    let limit = find(&m, entries::storage::STORAGE).liveness_ms;
    assert!(limit.is_some_and(|ms| u64::from(ms) > 2 * LONGEST_TURN_MS));
}
