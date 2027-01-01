// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tool: the production table, what the table's constructors fill in,
//! the refusals, and the process `cargo xtask build` runs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aspis_boot::check::{
    Cores, Flavor, IMAGE_READERS, Inputs, LOG_READERS, MAX_CLEARED_PAGES,
    MAX_CLEARED_PAGES_OF_TESTS, MAX_CORES, MAX_PAGES, Reason, check, service_limit,
};
use aspis_boot::manifest::types::{self, Manifest, OnLate};
use aspis_boot::programs::PROGRAMS_PROGRAM;
use aspis_boot::shutdown::{LONGEST_MS, WORK_MS, times};
use aspis_boot::{decode, env};
use aspis_display_svg::shares::{ENDPOINT, FEWEST_CORES};
use aspis_elf::writer::{Writer, layout};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_interfaces::aspis::entropy::v1::{self as randomness, types::SourceKind};
use aspis_interfaces::aspis::pad::v1 as pad;
use aspis_interfaces::aspis::{entropy::v1 as entropy, time::v1 as time, tree::v1 as tree};
use aspis_process_manager::limits::PROGRAMS;
use aspis_shell::shares;
use aspis_storage::calls::LONGEST_TURN_MS;
use boot_manifest::entries::bootfb::{BOOTFB, bootfb_with};
use boot_manifest::entries::display_svg::{DISPLAY_SVG, display_svg};
use boot_manifest::entries::fonts::FONTS;
use boot_manifest::entries::time::TIME;
use boot_manifest::entries::{authz, devices, node, pdp, provider};
use boot_manifest::table::{
    Allowed, Class, Entry, Memory, PHASES_MS, Resource, StopPhase, Systype, Thread, Wait, allows,
    condition, manifest, manifest_with, phases_of, ready, role,
};
use boot_manifest::test_entries::{COUNTER_ID, FORGED, PDP, PROGRAM, STORE_ID, Table};
use boot_manifest::{
    Programs, entries, record, record_but, test_chain, test_devices, test_display, test_dm,
    test_input, test_login, test_login_window, test_pdp, test_people, test_rpc, test_screen,
    test_shell,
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
    let all: Vec<_> = [("production", manifest(entries::production()))]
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
        let tables: Vec<_> = all.iter().filter(has).map(|(name, _)| *name).collect();
        if *program == entries::devices::VIRTIO_INPUT {
            // The boot test's alone, until production serves what it calls.
            assert_eq!(
                tables,
                [
                    "input",
                    "input-show",
                    "screen-input",
                    "full-screen",
                    "dm",
                    "dm-clients",
                    "login-window",
                    "login-hostile"
                ]
            );
            continue;
        }
        if *program == entries::display_svg::DISPLAY_SVG {
            // The boot test's alone, until there is a login.
            assert_eq!(
                tables,
                [
                    "screen",
                    "screen-memory",
                    "screen-input",
                    "gpu-screen",
                    "full-screen",
                    "dm",
                    "dm-clients",
                    "login-window",
                    "login-hostile"
                ]
            );
            continue;
        }
        if *program == entries::shell::SHELL {
            assert_eq!(tables, ["shell", "shell-node"]);
            continue;
        }
        if *program == entries::ceremony::PROGRAM {
            // That of a node that founds its realm, and no everyday one.
            assert_eq!(tables, ["founding"]);
            continue;
        }
        if *program == entries::provider::PROVIDER {
            // The boot test's alone, until a realm that lasts can be founded.
            assert_eq!(tables, ["login", "login-window", "login-hostile"]);
            continue;
        }
        if [entries::dm::DM, PROGRAMS_PROGRAM].contains(program) {
            assert_eq!(
                tables,
                ["dm", "dm-clients", "login-window", "login-hostile"]
            );
            continue;
        }
        assert!(tables.len() > 1, "{program} is in no table");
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
                data: &|_| true,
                cores: Cores::Online(n),
                flavor,
                spawn: None,
            };
            check(&m, &inputs).unwrap_or_else(|e| panic!("{n} cores: {e:?}"));
        }
    }
}

/// Display SVG, the display driver's larger share and both input drivers pass the
/// real check beside every server that a node has so far: production's, those
/// with the key service, and those with the authorization service and the policy
/// decision point too. **Production has none of the display's** until there is a
/// window manager (C45a, step D4). Whoever puts them there needs what this test
/// shows:
///
/// - The servers' phase of a shutdown needs the 3 s that Display SVG may take,
///   since all of it is given out: 2 s are the network server's to come. So do
///   the authorization service and the policy decision point, each with 5 s, with
///   or without Display SVG. [`phases_of`] gives a table all of them.
/// - On one core, which leaves Display SVG out, there is no room for the
///   driver's larger share. So the driver has to be left out there too. The
///   policy decision point needs three cores.
#[test]
fn display_svgs_row_fits_beside_all_servers() {
    let with = |servers: Vec<Entry>, display: &dyn Fn() -> [Entry; 4]| -> Vec<Entry> {
        let mut all = Vec::new();
        for e in servers {
            if e.is(BOOTFB) {
                all.extend(display());
                let drivers = test_input::drivers(DISPLAY_SVG, ENDPOINT);
                all.extend(drivers.map(|e| e.fewest_cores(FEWEST_CORES as u8)));
            } else {
                all.push(e);
            }
        }
        all
    };
    let everywhere = || {
        [
            entries::fonts::font_service(),
            entries::virtio_gpu::virtio_gpu(),
            bootfb_with(test_display::QUICK),
            display_svg(),
        ]
    };
    let behind = |servers: Vec<Entry>, more: &[Entry]| -> Vec<Entry> {
        let each = |e: Entry| match e.is(TIME) {
            true => [vec![e], more.to_vec()].concat(),
            false => vec![e],
        };
        servers.into_iter().flat_map(each).collect()
    };
    // What stands behind the time service, how many milliseconds the servers'
    // phase has for it, and on how many cores it fits.
    let pdp = pdp::pdp(authz::AUTHZ, authz::ENDPOINT);
    for (table, servers, more, more_ms, cores) in [
        ("production", entries::production(), vec![], 0, 1),
        ("full", Table::Full.entries(), vec![], 0, 1),
        (
            "with authz",
            Table::Full.entries(),
            vec![authz::server()],
            5_000,
            2,
        ),
        (
            "with pdp",
            Table::Full.entries(),
            vec![authz::server(), pdp],
            10_000,
            3,
        ),
    ] {
        let servers = behind(servers, &more);
        let mut phases = PHASES_MS;
        phases[StopPhase::Server as usize - 1] += 3_000 + more_ms;
        let names: Vec<_> = [
            FONTS,
            "virtio-gpu",
            BOOTFB,
            DISPLAY_SVG,
            "virtio-input-0",
            "virtio-input-1",
        ]
        .into_iter()
        .chain([authz::AUTHZ, pdp::PDP].into_iter().take(more.len()))
        .collect();
        let checks = |entries: Vec<Entry>, cores, flavor| {
            assert_eq!(phases_of(&entries), phases, "{table}");
            let m = manifest(entries);
            for name in &names {
                find(&m, name);
            }
            let inputs = Inputs {
                executable: &|_| true,
                data: &|_| true,
                cores: Cores::Online(cores),
                flavor,
                spawn: None,
            };
            check(&m, &inputs).map(|_| ()).map_err(|e| e.reason)
        };
        for flavor in [Flavor::Production, Flavor::Test] {
            for n in cores..=MAX_CORES {
                let all = with(servers.clone(), &test_screen::display);
                assert_eq!(
                    checks(all, n, flavor),
                    Ok(()),
                    "{table}, {flavor:?}, {n} cores"
                );
            }
            let all = with(servers.clone(), &everywhere);
            let one = checks(all, 1, flavor);
            assert_eq!(one, Err(Reason::CoreFull { core: 0, cores: 1 }), "{table}");
        }
    }
    // Without the 3 s, with the key service.
    let all = with(Table::Full.entries(), &test_screen::display);
    let m = manifest_with(all, Memory::default(), &PHASES_MS);
    let inputs = Inputs {
        executable: &|_| true,
        data: &|_| true,
        cores: Cores::Online(4),
        flavor: Flavor::Test,
        spawn: None,
    };
    let why = check(&m, &inputs).expect_err("refused").reason;
    assert!(matches!(why, Reason::StopsTooLong), "{why:?}");
}

/// The longest that each server of production, and the key service, took over
/// its `stop` in QEMU on a laptop, in milliseconds, over every run of C72's
/// last steps, and of those since that have the time service, the IP server and
/// the key service too, with other work on the machine. A longer time that
/// somebody sees belongs here. Storage's was in a test image.
const LONGEST_STOPS_MS: [(&str, u32); 13] = [
    ("keys", 953),
    ("network-time", 222),
    ("ip-server", 910),
    ("time", 882),
    ("names", 405),
    ("bootfb", 519),
    ("display-svg", 45),
    // No run saw more than 0. Its thread has a share only every 20 ms, so it may
    // take two of them.
    ("fonts", 40),
    ("virtio-gpu", 97),
    ("storage", 1_431),
    ("virtio-blk", 57),
    ("pcie", 327),
    ("entropy", 318),
];

/// The most that a shutdown's own work took there beside those, in milliseconds,
/// with the display server at each of its limits (the boot test `full-screen`).
const LONGEST_WORK_MS: u64 = 6_067;

/// Every limit of a shutdown has room for a machine that is 1.6 times slower,
/// three times over. So has each phase, for all who are asked in it. The work
/// beside the questions has twice that machine's.
#[test]
fn a_shutdowns_limits_fit_the_times_that_were_measured() {
    for (table, limits) in [
        (Table::Full, PHASES_MS),
        (Table::FullScreen, phases_of(&Table::FullScreen.entries())),
    ] {
        let m = table.manifest();
        assert_eq!(times(&m), limits, "{table:?}");
        let needs = |ms: u32| ms * 48 / 10;
        let mut phases = limits;
        let asked = m.entries.iter().filter(|e| e.lifecycle);
        for e in asked.filter(|e| e.stops != StopPhase::Last) {
            let measured = LONGEST_STOPS_MS.iter().find(|(name, _)| &*e.name == *name);
            let (name, longest) =
                *measured.unwrap_or_else(|| panic!("{} wasn't measured", &*e.name));
            let (needs, has) = (needs(longest), e.stop_within_ms);
            assert!(needs <= has, "{name} needs {needs} ms, and has {has}");
            let left = &mut phases[e.stops as usize - 1];
            let fits = left.checked_sub(needs);
            *left = fits.unwrap_or_else(|| panic!("{name}'s phase is too short"));
        }
    }
    const { assert!(LONGEST_WORK_MS * 32 / 10 <= WORK_MS) };
}

/// The font service reads what other people made, so a font that gets hold of it
/// finds nothing: the initial image, the log and a page of its own. No production
/// image has it yet.
#[test]
fn the_font_services_row() {
    let production = manifest(entries::production());
    assert!(production.entries.iter().all(|e| &*e.name != FONTS));
    for table in [
        Table::ScreenMemory,
        Table::ScreenInput,
        Table::GpuScreen,
        Table::FullScreen,
    ] {
        let m = table.manifest();
        let e = find(&m, FONTS);
        assert!(e.grants.is_empty(), "{table:?}");
        let routes: Vec<String> = e.routes.iter().map(|r| r.name.to_string()).collect();
        assert_eq!(routes, ["image", "log"], "{table:?}");
        assert_eq!((e.critical, e.on_late), (false, OnLate::GoOn), "{table:?}");
        // Before whoever draws, who waits for neither its start nor its fonts.
        let place = |name: &str| m.entries.iter().position(|e| &*e.name == name);
        let (fonts, draws) = (place(FONTS), place(DISPLAY_SVG));
        assert!(fonts < draws, "{table:?}");
        let grants = find(&m, DISPLAY_SVG).grants;
        let grant = grants
            .iter()
            .find(|g| &*g.manager == FONTS)
            .expect("a grant");
        assert!(grant.start_without && !grant.restart_with, "{table:?}");
        let allows: Vec<_> = grant.allows.iter().collect();
        let [allowed] = &allows[..] else {
            panic!("{allows:?}");
        };
        let groups = allowed.groups.as_ref().expect("not all");
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        assert_eq!(groups, ["read"], "{table:?}");
    }
}

/// What a shutdown may take in all, before the deadline scale: production's
/// today, that of a node with every server but a login's, that of the node on whose
/// screen people log in, and that of a production image with all that a login
/// needs. ADR 0081 has the same numbers. A step of a phase that grows shows here.
///
/// The last one isn't a table yet. It is every server that a node has so far,
/// with the display server, and the authorization service, the policy decision
/// point, the provider and the node manager.
#[test]
fn what_a_shutdown_may_take_in_all() {
    // The provider can't start without the three before it, so they are critical,
    // as in the table `login`.
    let login = || {
        let mut all = Vec::new();
        // Without the stand-in for the window manager, which takes most of a core.
        let servers = test_screen::full().into_iter();
        for e in servers.filter(|e| !e.is(test_screen::PROGRAM)) {
            if !e.is(TIME) {
                all.push(e);
                continue;
            }
            all.extend([
                e.critical(),
                authz::server().critical(),
                pdp::pdp(authz::AUTHZ, authz::ENDPOINT).critical(),
                provider::provider(&[test_login::PAD]),
            ]);
        }
        // It asks the IP server too, which comes later than the clock.
        all.push(node::node_manager(1_000, 20_000));
        all
    };
    let phases = |entries: &[Entry]| {
        phases_of(entries)
            .iter()
            .copied()
            .map(u64::from)
            .sum::<u64>()
    };
    let production = phases(&entries::production());
    assert_eq!((production, production + WORK_MS), (95_000, 115_000));
    let largest = phases(&Table::FullScreen.entries());
    assert_eq!((largest, largest + WORK_MS), (98_000, 118_000));

    // The authorization service 5 s, the decision point 5, the display server 3,
    // the provider 2 and the node manager 2.
    let with_login = phases(&login());
    assert_eq!((with_login, with_login + WORK_MS), (112_000, 132_000));
    assert_eq!(LONGEST_MS - (with_login + WORK_MS), 108_000);
    let people = phases(&Table::LoginWindow.entries());
    // And a second for the driver of the disk that people load fonts from.
    assert_eq!(people, with_login + 1_000);
    // With twice the longest that the work may take with the display server's
    // memory and the provider's: see the comment on `WORK_MS`.
    let more_work = 40_000;
    assert_eq!(LONGEST_MS - (with_login + more_work), 88_000);

    // Its questions fit in their phases, by the real check, which counts them
    // last but for the cores. What it refuses first in production is what the
    // provider may hold: `MAX_CLEARED_PAGES` has to grow with that entry. A test
    // build may have more to clear.
    let m = manifest(login());
    let why = |m: &Manifest<'_>, flavor| {
        let inputs = Inputs {
            executable: &|_| true,
            data: &|_| true,
            cores: Cores::Online(MAX_CORES),
            flavor,
            spawn: None,
        };
        check(m, &inputs).map(drop).map_err(|e| e.reason)
    };
    assert_eq!(why(&m, Flavor::Production), Err(Reason::TooMuchToClear));
    assert_eq!(why(&m, Flavor::Test), Ok(()));
    let small = |e: Entry| match e.is(provider::PROVIDER) {
        true => e.pages(1_024, 1_024),
        false => e,
    };
    let m = manifest(login().into_iter().map(small).collect());
    // In a production build too: the node manager is one of the two programs that
    // may read the log there.
    for flavor in [Flavor::Production, Flavor::Test] {
        assert_eq!(why(&m, flavor), Ok(()), "{flavor:?}");
    }
}

/// What a shutdown may have to clear with every server that a node has so far,
/// and what the window manager's entries need beside that. **They don't fit,** so
/// no production image can have them all before something changes. ADR 0081 and the
/// comment on [`MAX_CLEARED_PAGES`] have the same numbers. Whoever adds an entry
/// with secrets, or finds room, corrects all three.
#[test]
fn a_full_nodes_secrets_leave_too_little_for_the_window_manager() {
    use boot_manifest::entries::{dm, node, process_manager as processes};
    let m = Table::FullScreen.manifest();
    // As the check counts: what a service job may hold, the memory that a driver
    // keeps for its next run too, but not the job's piece.
    let pages = |e: types::Entry<'_>| {
        let piece = (1u64 << e.jobs.service_piece_bits) / 4_096;
        service_limit(&e) - piece
    };
    let secret = m.entries.iter().filter(|e| e.never_debug);
    let all: u64 = secret.map(pages).sum();
    // 136 MiB and 196 pages.
    assert_eq!(all, 136 * 256 + 196);
    // 23.2 MiB.
    assert_eq!(MAX_CLEARED_PAGES - all, 5_948);

    // dm, the process manager with its shells, and the node manager, by their own
    // rows. A login's servers come on top.
    let pads = aspis_dm::shares::ENDPOINT;
    let windows = manifest(vec![
        dm::dm(),
        node::node_manager(1_000, 20_000),
        processes::process_manager(PROGRAMS, dm::DM, pads),
    ]);
    assert!(windows.entries.iter().all(|e| e.never_debug));
    let one = |name| pages(find(&windows, name));
    assert_eq!(
        [dm::DM, node::NODE, processes::PROCESSES].map(one),
        [6_912, 768, 4_352]
    );
    let more: u64 = windows.entries.iter().map(pages).sum();
    // 47 MiB, so 23.8 MiB are missing.
    assert_eq!(more, 47 * 256);
    assert_eq!(all + more - MAX_CLEARED_PAGES, 6_084);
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
            data: &|_| true,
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
        entries::display_svg::DISPLAY_SVG,
        entries::virtio_gpu::VIRTIO_GPU,
        test_screen::PROGRAM,
        entries::shell::SHELL,
        entries::process_manager::PROGRAM,
        test_shell::PROGRAM,
        test_shell::WITH_KEYS,
        entries::dm::DM,
        PDP,
        "test-tree",
        "node-manager",
        "ip-server",
        entries::net::NETWORK_SERVER,
        test_rpc::PROGRAM,
        entries::time::TIME_SERVICE,
        "pl031",
        entries::net::NETWORK_TIME,
        entries::names::PROGRAM,
        entries::authz::PROGRAM,
        entries::ceremony::PROGRAM,
        entries::provider::PROVIDER,
        entries::fonts::FONT_SERVICE,
    ];
    // An image has the storage server's program and the key service's exactly
    // when its table has their entries.
    let keyed = [entries::storage::PROGRAM, entries::keys::PROGRAM];
    let p = programs(all);
    let with_storage = programs(all.into_iter().chain([keyed[0]]));
    let with_keys = programs(all.into_iter().chain(keyed));
    for t in Table::ALL {
        let m = t.manifest();
        let mut p = match keyed.map(|k| m.entries.iter().any(|e| *e.executable == *k)) {
            [false, false] => p.clone(),
            [true, false] => with_storage.clone(),
            [_, true] => with_keys.clone(),
        };
        // `xtask` puts all the fonts into the images that have any.
        if !data_of(&m).is_empty() {
            let has = [
                Table::Main,
                Table::ScreenMemory,
                Table::ScreenInput,
                Table::GpuScreen,
                Table::FullScreen,
                Table::Dm,
                Table::DmClients,
                Table::LoginWindow,
                Table::LoginHostile,
            ];
            assert!(has.contains(&t), "xtask/src/boot_test.rs has its images");
            for name in aspis_fonts::shipped::FILES {
                p.add_data(name).expect("one of each");
            }
        }
        let short = |name: &str| t.may_be_short(name);
        let (octets, _) = record_but(&m, Flavor::Test, &p, &short)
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
    let of_keys = [
        Table::Input,
        Table::InputShow,
        Table::ScreenInput,
        Table::FullScreen,
    ];
    for m in of_keys.map(|t| manifest(t.entries())) {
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
        (Table::Gpu, "test-display"),
        (Table::Net, "test-device"),
        (Table::Rpc, "test-rpc"),
        (Table::Shell, "test-dm"),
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
    // So is the stand-in for the window manager.
    let screen = programs_dir().join("test-screen/src/main.rs");
    let screen = std::fs::read_to_string(screen).expect("read");
    let screens = [
        (Table::Screen, "draw"),
        (Table::ScreenMemory, "draw"),
        (Table::ScreenInput, "type"),
        (Table::GpuScreen, "draw"),
        (Table::FullScreen, "fill"),
    ];
    for (table, does) in screens {
        let m = table.manifest();
        let e = find(&m, test_screen::PROGRAM);
        let is = env::get(&e.environment, "does");
        assert_eq!(is, Some(does.as_bytes()));
        assert!(screen.contains(&format!("\"{does}\" =>")));
    }
    for (table, want) in inputs {
        let m = table.manifest();
        let e = find(&m, test_input::PROGRAM);
        let does = env::get(&e.environment, "does");
        assert_eq!(does, Some(want.as_bytes()));
        assert!(input.contains(&format!("Some(\"{want}\")")), "{want}");
    }
    let is_other = |t: &Table| {
        let its = [screens.as_slice(), &inputs].concat();
        its.iter().any(|(i, _)| i == t)
    };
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

/// A document whose numbers a test holds to the tables.
fn document(name: &str) -> String {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    std::fs::read_to_string(docs.join(name)).expect(name)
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
    let authz = aspis_authz_sessions::wire::LIMITS.grants;
    let provider = aspis_provider_sessions::wire::LIMITS.grants;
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
                entries::authz::PROGRAM => authz,
                entries::provider::PROVIDER => provider,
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

/// Each server that storage offers its counters to has a copy of one session,
/// and the root server has the session itself. A copy too many is refused at the
/// boot, and that server never started. One is left for a server that starts
/// again.
#[test]
fn the_counters_are_for_every_server_that_has_any() {
    let room = usize::from(aspis_storage::wire::LIMITS.badges_per_session);
    let mut most = 0;
    for t in Table::ALL {
        let m = t.manifest();
        let entries = m.entries.iter();
        let has = |e: &types::Entry<'_>| {
            let offers = e.routes.iter().filter_map(|r| r.offer);
            offers.filter(|o| *o.by == *"storage").count()
        };
        most = most.max(entries.map(|e| has(&e)).sum());
    }
    assert_eq!(most, 4, "the most copies in one table");
    assert!(
        most + 2 <= room,
        "{most} copies, and room for {room} badges"
    );
}

/// The name service, the manifest's checks and the boot test's table mean the
/// same grant by the role that leads to `//`, and by the one that leads to `/`
/// without a token.
#[test]
fn the_role_of_the_network_root() {
    let role = aspis_boot::check::NETWORK_ROLE;
    assert_eq!(role, aspis_names::server::NETWORK_ROLE);
    let trusted = aspis_boot::check::TRUSTED_ROLE;
    assert_eq!(trusted, aspis_names::server::TRUSTED_ROLE);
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
    // `key`, `full`, `full-screen`, `nts-kept`, the key service's four, the
    // authorization service's two, `chain`, `login`, dm's two, `login-window`,
    // `login-hostile`, the two in which the name service checks people and the
    // ceremony's three; and those that measure, with the time service's `time-kept`.
    assert_eq!((with, without), (28, 5));
}

/// The key service's row (C25; ADR 0086): what a node with its keys can't do
/// without, and that nobody else reaches the genesis slot. No production
/// image has it yet (`entries::keys`).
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
    let files = ["server.rs", "record.rs", "slot_key.rs"];
    let text = files.map(|f| std::fs::read_to_string(source.join(f)).unwrap());
    let text = text.concat();
    let test_page = std::fs::read_to_string(source.join("test_page.rs")).unwrap();
    let mut seen = 0;
    for t in Table::ALL {
        let m = t.manifest();
        // The slot goes to nobody but the program that can open it.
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
        // reads it, and a test build looks besides which page it got.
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
        assert!(text.contains(&looks) && test_page.contains(&looks));
        // The rows go through both of these, and the storage server has the
        // disk's key.
        for name in ["storage", devices::VIRTIO_BLK] {
            assert!(find(&m, name).never_debug, "{name}");
        }
        let storage = find(&m, "storage");
        let is = |name| env::get(storage.environment.as_ref(), name);
        assert_eq!(is("SEQUENCE"), Some(&b"1"[..]));
        assert_eq!(is("NO_TEST_AUTHORITY"), Some(&b"1"[..]));
    }
    assert_eq!(seen, 15);
}

/// The authorization service's row (C30a): that no production image has it,
/// that it signs with the tree's key alone and sees no more of the key service
/// than what that does, and that the root server waits long enough for it.
#[test]
fn the_authorization_services_row() {
    use aspis_authz::limits::LONGEST_TURN_MS;
    use aspis_interfaces::aspis::keys::{manage::v1 as manage, record::v1::types::Purpose};
    use aspis_object_id::well_known;

    let program = entries::authz::PROGRAM;
    let production = manifest(entries::production());
    assert!(production.entries.iter().all(|e| *e.executable != *program));

    let m = Table::Authz.manifest();
    let e = find(&m, "authz");
    assert_eq!(*e.executable, *program);
    assert!(!e.critical && e.lifecycle && e.class == Class::Restart);
    assert_eq!((e.stops, e.thread.core), (StopPhase::Server, 2));
    let thread = (e.thread.priority, e.thread.calls_at);
    assert_eq!(thread, (130, 130));
    let share = e.jobs.shares.iter().next().expect("a share");
    assert_eq!(share.budget_us * 10, share.period_us);
    // A `mint` waits for the turn under way, and the question whether it
    // hangs for two.
    assert!(u64::from(e.ready_within_ms) > LONGEST_TURN_MS);
    let within = u64::from(e.liveness_ms.expect("is asked"));
    assert!((2 * LONGEST_TURN_MS + 5_000..120_000).contains(&within));

    let grant = |name: &str| e.grants.iter().find(|g| *g.name == *name).expect("a grant");
    let role = |name| grant(name).role;
    assert_eq!(role("store"), Some(well_known::AUTHZ.into()));
    assert_eq!(role("tree_key"), Some(Purpose::TREE.0.into()));
    let restarts = e.grants.iter().filter(|g| g.restart_with);
    let restarts: Vec<_> = restarts.map(|g| g.manager.to_string()).collect();
    assert_eq!(restarts, ["storage"]);
    let status = grant("key_status");
    let allowed = status.allows.iter().next().expect("something");
    assert_eq!((status.allows.len(), allowed.interface), (1, manage::ID));
    let groups = allowed.groups.as_ref().expect("not all of them");
    let groups: Vec<_> = groups.iter().map(|g| g.to_string()).collect();
    assert_eq!(groups, ["watch"]);

    // The program knows each by the row's name.
    let source = programs_dir().join(program).join("src/serve.rs");
    let text = std::fs::read_to_string(source).expect("read");
    let grants = e.grants.iter().map(|g| g.name.to_string());
    let served = e.serves.iter().map(|e| e.name.to_string());
    for name in grants.chain(served).chain(["numbers".into()]) {
        assert!(text.contains(&format!(": &str = \"{name}\";")), "{name}");
    }
}

/// The provider's row, which the tables of a login alone have: `login`,
/// `login-window` and `login-hostile`. All that it can't start without is critical
/// too, on a node with the cores for it, and nobody
/// else is made so for it.
#[test]
fn the_providers_row() {
    use aspis_interfaces::aspis::{
        authz::v1::{self as authz, types::Role},
        keys::{manage::v1 as manage, record::v1::types::Purpose},
        pdp::v1 as pdp,
        time::control::v1 as control,
    };
    use entries::provider::PROVIDER;

    let production = manifest(entries::production());
    assert!(
        production
            .entries
            .iter()
            .all(|e| *e.executable != *PROVIDER)
    );

    let m = Table::Login.manifest();
    let e = find(&m, PROVIDER);
    assert!(e.critical && e.lifecycle && e.never_debug && e.class == Class::Restart);
    assert_eq!((e.stops, e.thread.core), (StopPhase::Server, 1));
    let share = e.jobs.shares.iter().next().expect("a share");
    assert_eq!(share.budget_us * 10, share.period_us);
    let gate = condition(entries::entropy::GATE);
    assert!(e.waits.iter().any(|w| w == gate));
    // Its hash has its memory from the start, whatever the others take.
    let hash = aspis_provider::numbers::COST_KIB / 4;
    assert!(e.jobs.pages >= hash && e.jobs.limit_pages > e.jobs.pages);

    let grant = |name: &str| e.grants.iter().find(|g| *g.name == *name).expect("a grant");
    let role = |name| grant(name).role;
    let grants: Vec<_> = e.grants.iter().map(|g| g.name.to_string()).collect();
    let want = ["store", "tree", "keys", "pdp", "time", "control", "entropy"];
    assert_eq!(grants, want);
    assert_eq!(role("store"), Some(aspis_provider::rows::MANAGER));
    assert_eq!(role("tree"), Some(Role::PROVIDER.0 | Role::REPLICA.0));
    assert_eq!(role("keys"), Some(Purpose::TOKEN.0.into()));
    assert_eq!(role("pdp"), Some(aspis_policy::roles::PROVIDER));
    // The narrowest that will do.
    let groups = |name: &str, interface| {
        let allows = grant(name).allows;
        let allowed = allows.iter().find(|a| a.interface == interface);
        let groups = allowed.expect("allowed").groups.expect("not all of them");
        groups.iter().map(|g| g.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(groups("keys", manage::ID), ["watch", "replace"]);
    assert_eq!(groups("control", control::ID), ["confirm"]);
    assert_eq!(groups("time", time::ID), ["read"]);
    assert_eq!(groups("pdp", pdp::ID), ["decide", "follow"]);
    assert_eq!(groups("entropy", entropy::ID), ["draw"]);
    let both: Vec<_> = grant("tree").allows.iter().map(|a| a.interface).collect();
    assert_eq!(both, [authz::ID, tree::ID]);
    let restarts = e.grants.iter().filter(|g| g.restart_with);
    let restarts: Vec<_> = restarts.map(|g| g.manager.to_string()).collect();
    assert_eq!(restarts, ["storage"]);

    // Each program has the role that the variable says, with one interface.
    let programs = env::get(&e.environment, "PROGRAMS").expect("the programs");
    let programs = std::str::from_utf8(programs).expect("a text");
    let programs = aspis_provider::Program::list(programs).expect("a list");
    assert_eq!(programs, [test_login::PAD]);
    let user = find(&m, test_login::USER);
    let pad = user
        .grants
        .iter()
        .find(|g| *g.name == *"pad")
        .expect("a pad");
    assert_eq!(
        (&*pad.manager, pad.role),
        (PROVIDER, Some(programs[0].role))
    );

    // Whoever it calls serves above it, and its clients are below.
    for g in e.grants.iter() {
        let manager = find(&m, &g.manager);
        assert!(manager.critical, "{}", &*g.manager);
        assert!(
            manager.thread.calls_at > e.thread.priority,
            "{}",
            &*g.manager
        );
    }
    assert!(user.thread.priority < e.thread.priority);

    // The program knows each by the row's name.
    let text = programs_dir().join(PROVIDER).join("src/serve.rs");
    let text = std::fs::read_to_string(text).expect("read");
    let served = e.serves.iter().map(|e| e.name.to_string());
    let grants = grants.into_iter().chain(served);
    for name in grants.chain(["numbers", "PROGRAMS"].map(String::from)) {
        assert!(text.contains(&format!(": &str = \"{name}\";")), "{name}");
    }
}

/// A login takes four cores. A node with fewer leaves out all that logs
/// somebody in, though it is critical, and starts the rest of the realm.
#[test]
fn a_login_runs_on_four_cores_and_more() {
    let m = Table::Login.manifest();
    for cores in 1..=MAX_CORES {
        assert_eq!(checked(&m, cores, Flavor::Test), Ok(()), "{cores} cores");
        let left_out = m.entries.iter();
        let left_out = left_out.filter(|e| usize::from(e.fewest_cores) > cores);
        let left_out: Vec<_> = left_out.map(|e| e.name.to_string()).collect();
        let want: &[&str] = match cores {
            1..=3 => &[
                PDP,
                entries::provider::PROVIDER,
                test_chain::SHOP,
                test_login::USER,
            ],
            _ => &[],
        };
        assert_eq!(left_out, want, "{cores} cores");
    }
}

/// A realm's root key is for the ceremony (C35), and for two clients of one
/// table of the boot test (C35). Each has the management in the same grant. No
/// other table gives it to anybody, a founded node's everyday one and
/// production's least of all. The file of a root key goes through
/// both disks' drivers, so no debugger attaches to them.
#[test]
fn a_realms_root_key_is_for_the_ceremony_and_two_clients() {
    use aspis_interfaces::aspis::keys::{manage::v1 as manage, root::v1 as root};

    let tables = Table::ALL.map(|t| (t.name(), t.manifest()));
    let mut seen = Vec::new();
    for (table, m) in tables
        .into_iter()
        .chain([("production", manifest(entries::production()))])
    {
        for e in m.entries.iter() {
            for g in e.grants.iter() {
                let of: Vec<_> = g.allows.iter().map(|a| a.interface).collect();
                if of.contains(&root::ID) {
                    assert_eq!(of, [manage::ID, root::ID], "{table}: {}", &*e.name);
                    assert_eq!((&*g.manager, g.role), ("keys", None));
                    seen.push(format!("{table}: {}", &*e.name));
                }
            }
        }
    }
    let want = [
        "keys-root: leaves",
        "keys-root: roots",
        "founding: founding",
    ];
    assert_eq!(seen, want);
    for m in [Table::KeysRoot, Table::Founding].map(Table::manifest) {
        for name in [devices::VIRTIO_BLK, "virtio-blk-1"] {
            assert!(find(&m, name).never_debug, "{name}");
        }
    }
}

/// The ceremony's row (C35): what it may call, and as whom. The program knows
/// each grant by the row's name. It runs to its end once, and nobody waits for
/// it. An everyday table has neither it nor its disk.
#[test]
fn the_ceremonys_row() {
    use aspis_interfaces::aspis::authz::v1::types::Role;
    use aspis_interfaces::aspis::keys::record::v1::types::Purpose;
    use aspis_object_id::well_known;
    use entries::ceremony::{CEREMONY, DISK_SERIAL, DRIVE, PROGRAM};

    let m = Table::Founding.manifest();
    let e = find(&m, CEREMONY);
    assert_eq!((&*e.executable, e.class), (PROGRAM, Class::Once));
    assert!(e.never_debug && !e.critical && e.serves.is_empty());
    let mut all = m.entries.iter();
    assert!(all.all(|e| e.waits.iter().all(|w| w != ready(CEREMONY))));

    let grants: Vec<_> = e
        .grants
        .iter()
        .map(|g| (g.name.to_string(), g.manager.to_string(), g.role))
        .collect();
    let want = [
        ("manage", "keys", None),
        ("rpc_ca", "keys", Some(Purpose::RPC_CA.0.into())),
        ("https_ca", "keys", Some(Purpose::HTTPS_CA.0.into())),
        ("authz", "authz", Some(Role::CEREMONY.0)),
        ("time", "time", None),
        ("clock", "time", None),
        ("store", "storage", Some(well_known::LOGIN.into())),
        ("entropy", "entropy", None),
        ("block", DRIVE, None),
    ];
    let want = want.map(|(name, by, role)| (name.to_owned(), by.to_owned(), role));
    assert_eq!(grants, want);

    let folder = programs_dir().join(PROGRAM).join("src/node");
    let mut text = String::new();
    for file in ["mod", "keys", "authz", "time", "store", "drive"] {
        let file = folder.join(format!("{file}.rs"));
        text += &std::fs::read_to_string(file).expect("read");
    }
    let names = grants.into_iter().map(|(name, ..)| name);
    for name in names.chain(["numbers".into(), "DISK_SERIAL".into()]) {
        assert!(text.contains(&format!(": &str = \"{name}\";")), "{name}");
    }
    // What a disk's serial number can hold.
    let serial = env::get(&e.environment, "DISK_SERIAL").expect("a serial number");
    assert_eq!(serial, DISK_SERIAL.as_bytes());
    assert!(serial.len() <= 20);

    // The everyday tables are the same without the two.
    let names = |m: &Manifest<'_>| -> Vec<String> {
        m.entries.iter().map(|e| e.name.to_string()).collect()
    };
    let mut founded = names(&Table::Founded.manifest());
    let asked = names(&Table::FoundedAsked.manifest());
    assert_eq!(
        asked.strip_suffix(&["asked".to_owned()]),
        Some(&founded[..])
    );
    founded.extend([DRIVE.to_owned(), CEREMONY.to_owned()]);
    assert_eq!(names(&m), founded);
}

/// The boot test's client with every purpose has one grant for each, whose
/// role is the purpose's number, and one for the management. Where people log
/// in the provider has the key for tokens, and a program the one for its
/// sessions. No other table gives anybody either of them (C25, L4).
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
    let mut seen = Vec::new();
    for (table, m) in tables.chain([("production", manifest(entries::production()))]) {
        for e in m.entries.iter() {
            for g in e
                .grants
                .iter()
                .filter(|g| &*g.manager == entries::keys::KEYS && new.contains(&g.role))
            {
                seen.push((table, e.name.to_string(), g.role));
            }
        }
    }
    let [token, session] = new;
    let want = [
        ("login", "provider".into(), token),
        ("login", "user".into(), session),
        ("login-window", "dm".into(), session),
        ("login-window", "provider".into(), token),
        ("login-hostile", "dm".into(), session),
        ("login-hostile", "provider".into(), token),
    ];
    assert_eq!(seen, want);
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
    let mut p = programs(names_of(m).iter().map(String::as_str));
    for name in data_of(m) {
        p.add_data(&name).expect("one of each");
    }
    p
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
        let made = record_but(&m, flavor, &programs_of(&m), &short);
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

/// The names of data that a manifest's routes have.
fn data_of(m: &Manifest<'_>) -> Vec<String> {
    let mut all = Vec::new();
    for e in m.entries.iter() {
        for names in e.routes.iter().filter_map(|r| r.data) {
            all.extend(names.iter().map(|n| n.to_string()));
        }
    }
    all
}

/// An image has the data that its manifest's routes name, and no other. In
/// production one program may have such a route.
#[test]
fn data_goes_with_its_routes() {
    let table = |program: &str| {
        let e = Entry::server("reads", program).image_data("image", &["a.ttf", "b.ttf"]);
        manifest(vec![e])
    };
    let image = |program, data: &[&str]| {
        let mut p = programs([program]);
        for name in data {
            p.add_data(name).expect("once");
        }
        p
    };
    let service = IMAGE_READERS[0];
    let on = |flavor, program, data: &[&str]| {
        record(&table(program), flavor, &image(program, data)).map(|_| ())
    };
    let both = ["b.ttf", "a.ttf"];
    for flavor in [Flavor::Production, Flavor::Test] {
        assert_eq!(on(flavor, service, &both), Ok(()));
        let why = on(flavor, service, &["a.ttf"]).expect_err("one is missing");
        assert_eq!(
            why,
            "the entry reads names data that the image doesn't have, or that is no data there"
        );
        // Its own program is there, and is no data.
        let own = Entry::server("reads", service).image_data("image", &[service]);
        let why = record(&manifest(vec![own]), flavor, &image(service, &[]));
        assert!(why.is_err_and(|e| e.contains("is no data there")));
        let why = on(flavor, service, &["a.ttf", "b.ttf", "c.ttf"]).expect_err("nobody's");
        assert_eq!(why, "the image has c.ttf, and no entry that reads it");
    }
    assert_eq!(on(Flavor::Test, "server", &both), Ok(()));
    let why = on(Flavor::Production, "server", &both).expect_err("another program");
    assert!(why.contains("which its program may do in a test build alone"));
    assert!(image("server", &["a.ttf"]).add_data("a.ttf").is_err());
    // No production image has fonts yet.
    assert!(data_of(&manifest(entries::production())).is_empty());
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
            let is = |w| matches!(w, Wait::Ready(n) if Some(&*n) == r.entry);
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
        assert!(main.contains("giving::start_with(p, \"main\", &SERVED"));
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

/// The driver of a virtio GPU looks for what its row gives by the row's names.
/// It starts in its turn, after the PCIe driver, and all of its worker's share is
/// in its row. Production hasn't got it yet.
#[test]
fn the_virtio_gpus_row() {
    let src = programs_dir().join("virtio-gpu/src");
    let read = |file: &str| std::fs::read_to_string(src.join(file)).expect("read");
    let (main, port) = (read("main.rs"), read("port.rs"));
    let production = manifest(entries::production());
    let gpu = entries::virtio_gpu::VIRTIO_GPU;
    assert!(production.entries.iter().all(|e| &*e.executable != gpu));
    let m = Table::Gpu.manifest();
    let e = find(&m, gpu);
    assert_eq!(e.start, types::Start::InOrder);
    let waits: Vec<String> = e
        .waits
        .iter()
        .filter_map(|w| match w {
            Wait::Ready(n) => Some(n.to_string()),
            Wait::Condition(_) => None,
        })
        .collect();
    assert_eq!(waits, ["device-manager", "pcie"]);
    let served: Vec<String> = e.serves.iter().map(|s| s.name.to_string()).collect();
    assert_eq!(served, ["main"]);
    assert!(main.contains("giving::start_with(p, \"main\", &SERVED"));
    let grants: Vec<String> = e.grants.iter().map(|g| g.name.to_string()).collect();
    assert_eq!(grants, ["pci"]);
    assert!(main.contains("Function::bind(p, \"pci\")"));
    let role = e.grants.iter().next().and_then(|g| g.role);
    assert_eq!(role, Some(aspis_devices::roles::role::GPU));
    let routes: Vec<String> = e.routes.iter().map(|r| r.name.to_string()).collect();
    // The log is `aspis-driver`'s to find.
    assert_eq!(routes, ["log", "framebuffer", "boot_framebuffer"]);
    assert!(port.contains("cap(\"boot_framebuffer\")"));
    assert_eq!(e.ready_within_ms, 20_000);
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
        Table::Screen,
        Table::ScreenMemory,
        Table::ScreenInput,
        Table::GpuScreen,
        Table::FullScreen,
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
    ] {
        assert!(!draws_too_slowly(&manifest(t.entries())), "{}", t.name());
    }
    // Production with one of the clients, and nothing else changed.
    let client = test_display::none().into_iter().map(|(_, e)| e);
    let with = entries::production().into_iter().chain(client);
    assert!(draws_too_slowly(&manifest(with.collect())));
}

/// Where Display SVG is the server of the keyboards' drivers, they stop before
/// it, and it before the display's. No other entry has a grant for keys there,
/// so each comes from a device.
#[test]
fn the_keyboards_drivers_are_display_svgs_clients() {
    for table in [
        Table::ScreenInput,
        Table::FullScreen,
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
    ] {
        drivers_are_display_svgs_clients(&table.manifest());
    }
}

fn drivers_are_display_svgs_clients(m: &Manifest<'_>) {
    let id = aspis_interfaces::aspis::input::source::v1::ID;
    let gives = |e: &types::Entry<'_>| {
        let mut grants = e.grants.iter();
        grants.any(|g| g.allows.iter().any(|a| a.interface == id))
    };
    let drivers = m.entries.iter().filter(|e| gives(e));
    let drivers: Vec<_> = drivers.map(|e| e.name.to_string()).collect();
    assert_eq!(drivers, ["virtio-input-0", "virtio-input-1"]);
    let names: Vec<_> = m.entries.iter().map(|e| e.name.to_string()).collect();
    let at = |name: &str| names.iter().position(|n| n == name).expect("an entry");
    let server = find(m, "display-svg");
    for name in &drivers {
        let e = find(m, name);
        assert_eq!(
            (e.stops, server.stops),
            (StopPhase::Server, StopPhase::Server)
        );
        assert!(
            at(name) > at("display-svg"),
            "of one phase, the later first"
        );
        let of = e.grants.iter().find(|g| &*g.name == "source").expect("one");
        assert_eq!(&*of.manager, "display-svg");
    }
}

/// Display SVG looks for what its row gives by the row's names, has the share
/// that its four threads take, and stops within the time that they need. One
/// entry alone may read the kernel's log, and nobody may debug it.
#[test]
fn display_svgs_row() {
    let m = Table::Screen.manifest();
    let e = find(&m, "display-svg");
    let src = programs_dir().join("display-svg/src");
    let keys = std::fs::read_to_string(src.join("keys.rs")).expect("read");
    let routes = e.routes.iter().map(|r| r.name.to_string());
    // The log is `aspis-driver`'s to find.
    for name in routes.filter(|name| name != "log") {
        assert!(keys.contains(&format!("p.named(\"{name}\")")), "{name}");
    }
    // The drivers of displays by their grants, the virtio GPU's first. Not every
    // table has that one.
    assert!(keys.contains("const DRIVERS: [&str; 2] = [\"display\", \"display_boot\"];"));
    let drivers = |t: Table| -> Vec<(String, String)> {
        let m = t.manifest();
        let e = find(&m, "display-svg");
        let of = |g: types::Grant<'_>| (g.name.to_string(), g.manager.to_string());
        let mut all: Vec<_> = e.grants.iter().map(of).collect();
        all.sort();
        all
    };
    let boots = ("display_boot".to_string(), "bootfb".to_string());
    let gpus = ("display".to_string(), "virtio-gpu".to_string());
    // The font service, which it never waits for.
    let fonts = ("fonts".to_string(), "fonts".to_string());
    let grant = std::fs::read_to_string(src.join("fonts.rs")).expect("read");
    assert!(grant.contains("pub const GRANT: &str = \"fonts\";"));
    assert_eq!(drivers(Table::Screen), std::slice::from_ref(&boots));
    assert_eq!(drivers(Table::ScreenMemory), [boots.clone(), fonts.clone()]);
    for t in [
        Table::ScreenInput,
        Table::GpuScreen,
        Table::FullScreen,
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
    ] {
        let all = [gpus.clone(), boots.clone(), fonts.clone()];
        assert_eq!(drivers(t), all, "{t:?}");
        // The driver outlives whoever draws, and ends before the bus's.
        let m = t.manifest();
        let stops = |name| find(&m, name).stops;
        assert_eq!(stops("display-svg"), StopPhase::Server);
        assert_eq!(stops("virtio-gpu"), StopPhase::Device);
        assert_eq!(stops("pcie"), StopPhase::Device);
        assert_eq!(find(&m, "virtio-gpu").fewest_cores, 4);
        // Each table that a person's window boots has memory for every size that the
        // GPU's driver has. The one with every limit reached hasn't: ADR 0081 says why.
        let mib = find(&m, "display-svg").jobs.limit_pages / 256;
        assert_eq!(mib, if t == Table::FullScreen { 96 } else { 138 }, "{t:?}");
    }
    assert!(keys.contains("p.text(\"level\")"));
    let reads = |e: &types::Entry<'_>| e.routes.iter().any(|r| r.resource == Resource::LogRead);
    assert!(reads(&e) && e.never_debug);
    // It and the node manager are the programs that may read the log in production.
    assert_eq!(LOG_READERS, [&*e.executable, node::PROGRAM]);

    let shares: Vec<_> = e.jobs.shares.iter().collect();
    let [share] = &shares[..] else {
        panic!("{shares:?}");
    };
    // 14% for the keys, 35% to draw, 5% to fetch letters and 0.5% for the log's
    // waker.
    assert_eq!(
        (share.core, share.budget_us, share.period_us),
        (3, 10_900, 20_000)
    );
    assert_eq!((e.critical, e.on_late), (false, types::OnLate::GoOn));
    assert_eq!(e.stops, StopPhase::Server);
    // Its clients stop before it, and its driver as late as it: a frame on its
    // way still gets there.
    assert_eq!(find(&m, "test-screen").stops, StopPhase::Workload);
    assert_eq!(find(&m, "bootfb").stops, StopPhase::Server);
    // Both are left out together (ADR 0073, rule 39).
    let cores = |name| find(&m, name).fewest_cores;
    assert_eq!(
        (cores("display-svg"), cores("test-screen"), cores("bootfb")),
        (4, 4, 1)
    );
    // No production image has it before the window manager.
    let production = manifest(entries::production());
    assert!(
        production
            .entries
            .iter()
            .all(|e| &*e.name != "display-svg" && !reads(&e))
    );
}

/// The shell's row has what its program looks for, and gives its threads what
/// they share. **Its one right is a grant on dm.** Whatever a command needs comes
/// from there, with the rights of whoever is logged in.
#[test]
fn the_shells_row() {
    let m = Table::Shell.manifest();
    let e = find(&m, entries::shell::SHELL);
    let grants: Vec<_> = e.grants.iter().collect();
    let [grant] = &grants[..] else {
        panic!("{grants:?}");
    };
    assert_eq!((&*grant.name, &*grant.manager), ("pad", test_shell::DM));
    let allows: Vec<_> = grant.allows.iter().collect();
    let [allowed] = &allows[..] else {
        panic!("{allows:?}");
    };
    assert_eq!(allowed.interface, pad::ID);
    let groups = allowed.groups.as_ref().expect("not all of dm's groups");
    let groups: Vec<_> = groups.iter().map(|g| g.to_string()).collect();
    assert_eq!(groups, ["program", "shell"]);
    let routes: Vec<_> = e.routes.iter().map(|r| r.resource).collect();
    assert_eq!(routes, [Resource::LogWrite]);
    assert!(e.never_debug && !e.critical);

    let shares: Vec<_> = e.jobs.shares.iter().collect();
    let [share] = &shares[..] else {
        panic!("{shares:?}");
    };
    assert_eq!(
        (share.core, share.budget_us, share.period_us),
        (shares::CORE, 5_000, 100_000)
    );
    // It ends with dm. As an entry it is given up as any other: the process
    // manager alone isn't.
    assert!(!e.never_given_up && grant.restart_with);
    for table in Table::ALL {
        for other in table.manifest().entries.iter() {
            let is_it = &*other.executable == PROGRAMS_PROGRAM;
            assert_eq!(other.never_given_up, is_it, "{}", &*other.name);
        }
    }
    assert_eq!(e.on_late, types::OnLate::GoOn);
    // It stops before the servers whose sessions it has.
    assert_eq!(e.stops, StopPhase::Workload);
    let production = manifest(entries::production());
    let mut all = production.entries.iter();
    assert!(all.all(|e| &*e.name != entries::shell::SHELL));
}

/// dm gives a pad to whoever asks for one, and a shell is started only for a pad
/// that is there. So the programs that flood, are silent, are hostile and play the
/// login start when a run asks for them, and not before.
#[test]
fn bad_programs_come_when_a_run_asks() {
    let posers = [test_login_window::POSER];
    for (table, names) in [
        (Table::DmClients, &test_dm::CLIENTS[..]),
        (Table::LoginHostile, &posers),
    ] {
        let m = table.manifest();
        for name in names {
            assert_eq!(find(&m, name).start, types::Start::OnRequest, "{name}");
        }
    }
}

/// The process manager's row has what its program looks for: the grants, the
/// control of its programs' core, the shares of its threads and its programs, and a
/// piece that has room for all of them. **Its programs are no entries.**
#[test]
fn the_process_managers_row() {
    use aspis_process_manager::{limits, shares};
    use entries::process_manager::{PROCESSES, PROGRAM, SHOWN};

    for (table, count) in [
        (Table::Dm, limits::PROGRAMS),
        (Table::DmClients, 2),
        (Table::LoginWindow, limits::PROGRAMS),
        (Table::LoginHostile, 1),
    ] {
        let m = table.manifest();
        let e = find(&m, PROCESSES);
        assert_eq!(*e.executable, *PROGRAM);
        let said = env::get(&e.environment, shares::PROGRAMS);
        assert_eq!(said, Some(count.to_string().as_bytes()));
        // It ends with dm, and nobody else holds it up.
        let grants = e.grants.iter().map(|g| {
            let manager = g.manager.to_string();
            (g.name.to_string(), manager, g.restart_with, g.start_without)
        });
        let want = [
            ("dm", "dm", true, false),
            ("entropy", "entropy", false, true),
        ];
        let want = want.map(|(n, m, a, b)| (n.to_string(), m.to_string(), a, b));
        assert_eq!(grants.collect::<Vec<_>>(), want);
        assert!(e.never_given_up && e.never_debug && !e.critical && e.lifecycle);
        assert_eq!(e.stops, StopPhase::Workload);
        let routes: Vec<_> = e.routes.iter().map(|r| r.name.to_string()).collect();
        assert_eq!(routes, ["log", "control_1"]);

        let own: Vec<_> = e.jobs.shares.iter().collect();
        let [own] = &own[..] else { panic!("{own:?}") };
        let whole = (shares::CORE, shares::WHOLE_US, shares::PERIOD_US);
        assert_eq!((own.core, own.budget_us, own.period_us), whole);
        let programs = e.jobs.programs.as_ref().expect("a job for programs");
        let theirs: Vec<_> = programs.shares.iter().collect();
        let [theirs] = &theirs[..] else {
            panic!("{theirs:?}")
        };
        let rooms = limits::ROOMS as u64;
        let whole = (limits::ROOM_CORE, rooms * limits::ROOM_BUDGET_US);
        assert_eq!((theirs.core, theirs.budget_us.into()), whole);
        assert_eq!(u64::from(theirs.period_us), limits::ROOM_PERIOD_US);
        assert_eq!(u64::from(programs.pages), rooms * limits::ROOM_PAGES);
        // Nobody reads which programs run but the node manager, and that one goes on
        // without.
        let node = find(&m, entries::node::NODE);
        let shown = node.grants.iter().find(|g| *g.manager == *PROCESSES);
        let shown = shown.expect("the node manager's grant");
        assert!(shown.start_without && *shown.name == *SHOWN);
        assert_eq!(SHOWN, aspis_node_manager::behind::PROGRAMS);
        let shells = m.entries.iter();
        let mut shells = shells.filter(|e| *e.executable == *shares::SHELL);
        assert!(shells.next().is_none());
    }
    let production = manifest(entries::production());
    assert!(production.entries.iter().all(|e| *e.executable != *PROGRAM));
}

/// dm's two rows: every right that it has, and nothing of the log but its own
/// lines. The console's text comes to it as a surface of Display SVG's. **Where
/// people log in it waits for nobody but the screen and the time.**
#[test]
fn dms_rows() {
    use aspis_dm::shares::{BINDER, BINDER_OF_TRIAL};

    dms_row(
        Table::Dm,
        BINDER_OF_TRIAL,
        &[
            "screen of display-svg",
            "time of time",
            "names of names",
            "node of node",
        ],
        &[],
    );
    dms_row(
        Table::LoginWindow,
        BINDER,
        &[
            "screen of display-svg",
            "time of time",
            "login of provider",
            "key of keys",
            "names of names",
            "node of node",
            "people of provider",
        ],
        &["login", "key", "names", "node", "people"],
    );
    let m = Table::LoginWindow.manifest();
    let e = find(&m, entries::dm::DM);
    let grant = |name: &str| e.grants.iter().find(|g| *g.name == *name).expect("a grant");
    // It is a program of the provider's, and has the key for sessions.
    let programs = find(&m, entries::provider::PROVIDER).environment;
    let programs = env::get(&programs, "PROGRAMS").expect("the programs");
    let programs = std::str::from_utf8(programs).expect("a text");
    assert_eq!(programs, entries::dm::PROGRAM.to_string());
    assert_eq!(grant("login").role, Some(entries::dm::PROGRAM.role));
    let session = aspis_interfaces::aspis::keys::record::v1::types::Purpose::SESSION;
    assert_eq!(grant("key").role, Some(session.0.into()));
    // Where a person's tokens are shown they may be longer than a message.
    let shows = e.grants.iter().filter(|g| g.shows_credentials);
    let shows: Vec<_> = shows.map(|g| g.name.to_string()).collect();
    assert_eq!(shows, ["names", "node", "people"]);
}

fn dms_row(table: Table, binder: aspis_dm::shares::Share, has: &[&str], without: &[&str]) {
    use aspis_dm::shares as of_dm;

    let m = table.manifest();
    let e = find(&m, entries::dm::DM);
    let grants = e
        .grants
        .iter()
        .map(|g| format!("{} of {}", &*g.name, &*g.manager));
    let grants: Vec<_> = grants.collect();
    assert_eq!(grants, has);
    let starts = e.grants.iter().filter(|g| g.start_without);
    let starts: Vec<_> = starts.map(|g| g.name.to_string()).collect();
    assert_eq!(starts, without);
    let routes: Vec<_> = e.routes.iter().map(|r| r.resource).collect();
    assert_eq!(routes, [Resource::LogWrite]);
    assert!(e.never_debug && !e.critical);
    let shares: Vec<_> = e.jobs.shares.iter().collect();
    let [share] = &shares[..] else {
        panic!("{shares:?}");
    };
    assert_eq!(
        (share.core, share.budget_us, share.period_us),
        (of_dm::CORE, of_dm::whole_us(binder), of_dm::PERIOD_US)
    );
    // Both arenas fit into what it may have.
    let heap: usize = of_dm::HEAP.iter().sum();
    assert!(heap as u64 / 4_096 < u64::from(e.jobs.limit_pages));
    assert_eq!(e.stops, StopPhase::Workload);
    let production = manifest(entries::production());
    let mut all = production.entries.iter();
    assert!(all.all(|e| &*e.name != entries::dm::DM));
}

/// One authority is the founder's in all three servers of the table `dm`, each
/// of which reads it in its own form. And what needs dm or a screen isn't started
/// without them.
#[test]
fn dms_table_is_one_node() {
    let m = Table::Dm.manifest();
    let said = |entry: &str, name: &str| {
        let e = find(&m, entry);
        let value = env::get(&e.environment, name);
        let value = value.unwrap_or_else(|| panic!("{entry} has no {name}"));
        String::from_utf8(value.to_vec()).expect("text")
    };
    let founder = said("storage", "AUTHORITY");
    assert_eq!(said("node", "test-node").replace('-', ""), founder);
    assert_eq!(said("names", "test-node").replace('-', ""), founder);
    assert_eq!(said("tree", "REALM"), "founded");
    for name in ["tree", "pdp", "names", "node", "dm", "processes"] {
        assert_eq!(find(&m, name).fewest_cores, 4, "{name}");
    }
    assert!(m.entries.len() <= 32);
}

/// The node on whose screen people log in: **every server is a real one**, each
/// with the row that production has or is to have, but for what the module's text
/// names. Four of them are told which node it is, and no store has an authority
/// of a test's.
#[test]
fn the_login_windows_table() {
    use entries::{authz, keys, provider, time};

    let m = Table::LoginWindow.manifest();
    assert!(m.entries.len() <= 32, "{}", m.entries.len());
    let stand_ins = m
        .entries
        .iter()
        .filter(|e| e.executable.starts_with("test-"));
    assert_eq!(stand_ins.count(), 0);
    let variable = |entry: &str, name: &str| {
        let e = find(&m, entry);
        env::get(&e.environment, name).map(|v| String::from_utf8(v.to_vec()).expect("text"))
    };
    assert_eq!(
        variable("storage", "NO_TEST_AUTHORITY").as_deref(),
        Some("1")
    );
    assert_eq!(variable("storage", "AUTHORITY"), None);
    for argument in test_login_window::ARGUMENTS {
        let mut parts = argument.split('.');
        assert_eq!(parts.next(), Some("root"));
        let entry = parts.next().expect("an entry");
        // The argument says it, and nothing else.
        assert_eq!(variable(entry, "test-node"), None, "{entry}");
        assert_eq!(parts.next(), Some("test-node"));
    }
    // Without the provider nobody can log in, and it needs these.
    for name in [
        time::TIME,
        authz::AUTHZ,
        PDP,
        provider::PROVIDER,
        keys::KEYS,
        "storage",
    ] {
        assert!(find(&m, name).critical, "{name}");
    }
    for name in [entries::dm::DM, "processes", "node", "names"] {
        assert!(!find(&m, name).critical, "{name}");
    }
    for cores in 1..=MAX_CORES {
        assert_eq!(checked(&m, cores, Flavor::Test), Ok(()), "{cores} cores");
    }
    let all: Vec<_> = m.entries.iter().collect();
    let four = sums(&all, 4);
    // In thousandths, and 20 more on core 0 for a test's monitor. Section 5 of
    // node-components.md quotes them.
    assert_eq!(four, [857, 920, 970, 720]);
    let percent = |core: &u64| format!("{}.{}%", core / 10, core % 10);
    let mut quoted: Vec<_> = four.iter().map(percent).collect();
    let last = quoted.pop().expect("four");
    let quoted = format!("Its cores have {} and {last}.", quoted.join(", "));
    assert!(
        document("design/node-components.md").contains(&quoted),
        "{quoted}"
    );
}

/// Only a node with dm on a screen of any size may have more to clear than
/// production, and how much the one with the provider has is said here.
#[test]
fn only_a_persons_node_clears_more_than_production_may() {
    let persons = [
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
    ];
    let clears =
        |e: &types::Entry<'_>| service_limit(e) - (1u64 << e.jobs.service_piece_bits) / 4_096;
    for table in Table::ALL {
        let m = table.manifest();
        let secret = m.entries.iter().filter(|e| e.never_debug);
        let all: u64 = secret.map(|e| clears(&e)).sum();
        if persons.contains(&table) {
            assert!(all > MAX_CLEARED_PAGES && all <= MAX_CLEARED_PAGES_OF_TESTS);
        } else {
            assert!(all <= MAX_CLEARED_PAGES, "{}: {all}", table.name());
        }
        if table == Table::LoginWindow {
            // ADR 0081 quotes these, in whole MiB.
            let mib = |name: &str| clears(&find(&m, name)) / 256;
            let (provider, display, dm) = (mib("provider"), mib("display-svg"), mib("dm"));
            let quoted = format!(
                "their limits together are {}: the provider's {provider}, Display SVG's {display}, \
                 dm's {dm} and",
                all / 256
            );
            let record = document("decisions/0081-shutdown-reboot-and-power.md");
            assert!(record.contains(&quoted), "{quoted}");
        }
    }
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

/// The Raspberry Pi 4's table is production's, but that the storage server's disk
/// is the SD card. Its driver is as the boot disk's, without the PCIe driver and
/// without memory that a device reaches.
#[test]
fn the_raspberry_pi_4s_table() {
    let (usual, pis) = (
        manifest(entries::production()),
        manifest(entries::raspberry_pi_4()),
    );
    let names = |m: &types::Manifest<'static>| -> Vec<_> {
        m.entries.iter().map(|e| e.name.to_string()).collect()
    };
    let mut without = names(&pis);
    without.retain(|n| n != "emmc2");
    assert_eq!(without, names(&usual));
    for name in names(&usual) {
        let same = find(&usual, &name) == find(&pis, &name);
        assert_eq!(same, name != "storage", "{name}");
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
    let source = programs_dir().join("emmc2/src/main.rs");
    let text = std::fs::read_to_string(source).expect("read");
    assert!(text.contains("with(start, \"emmc2\", run)"));

    // A production root server takes it, and a test build's, whose monitor has a
    // share of core 0 too.
    for flavor in [Flavor::Production, Flavor::Test] {
        record(&pis, flavor, &programs_of(&pis)).unwrap_or_else(|e| panic!("{flavor:?}: {e}"));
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
    for (name, id) in [
        ("store", STORE_ID),
        ("counter", COUNTER_ID),
        ("founder", test_chain::FOUNDER_ID),
    ] {
        let file = test_entry().join(format!("interfaces/org/example/{name}/v1.idl"));
        let text = std::fs::read_to_string(&file).expect("read");
        assert!(text.contains(&format!("object_id({id})")), "{name}");
    }
    let file = programs_dir().join("test-tree/interfaces/org/example/orders/v1.idl");
    let text = std::fs::read_to_string(&file).expect("read");
    assert!(text.contains(&format!("object_id({})", test_pdp::ORDERS_ID)));
    let file = programs_dir().join("../crates/idl/tests/data/interfaces/org/example/shelf/v1.idl");
    let text = std::fs::read_to_string(&file).expect("read");
    assert!(text.contains(&format!("object_id({})", test_pdp::SHELF_ID)));
}

/// The node manager's row says what the program itself expects (C39a), and that
/// the program may do no more than its interface needs.
#[test]
fn the_node_managers_row() {
    // It needs the policy decision point, which no production table has.
    let m = manifest(entries::production());
    assert!(m.entries.iter().all(|e| *e.executable != *"node-manager"));

    let m = Table::Node.manifest();
    let e = find(&m, node::NODE);
    let main = programs_dir().join("node-manager/src/main.rs");
    let main = std::fs::read_to_string(main).expect("read");
    let grants = e.grants.iter().map(|g| g.name.to_string());
    let names = grants.chain(e.routes.iter().map(|r| r.name.to_string()));
    for name in names.filter(|name| name != "log") {
        assert!(main.contains(&format!("p.named(\"{name}\")")), "{name}");
    }
    assert!(main.contains(&format!("endpoint: p.named(\"{}\")", node::ENDPOINT)));

    // Whom it may call, for what, and as whom.
    let may = e.grants.iter().map(|g| {
        let allowed = g.allows.iter().next().expect("one");
        assert_eq!(g.allows.iter().count(), 1);
        let groups = allowed.groups.as_ref().expect("names its groups");
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        (g.manager.to_string(), g.role, groups.join(" "))
    });
    let of = |manager: &str, role, groups: &str| (manager.to_owned(), role, groups.to_owned());
    assert_eq!(
        may.collect::<Vec<_>>(),
        [
            of("pdp", Some(node::ROLE), "decide follow"),
            of("time", None, "read"),
            of("time", None, "confirm"),
            of("ip-server", None, "observe"),
            of("entropy", None, "draw"),
        ]
    );
    let roles = programs_dir().join("../crates/policy/src/roles.rs");
    let roles = std::fs::read_to_string(roles).expect("read");
    let row = format!("pub const NODE_MANAGER: u32 = {};", node::ROLE);
    assert!(roles.contains(&row));
    assert_eq!(node::LIVENESS_MS, aspis_node_manager::serve::LIVENESS_MS);
    // It reads the log, so nothing may read its memory.
    assert!(e.never_debug);
    // Whoever it calls serves above it.
    for g in e.grants.iter() {
        assert!(find(&m, &g.manager).thread.priority > e.thread.priority);
    }
}

/// The name service that checks people has the row of the one with stored
/// directories, and what the check takes. Servers below the bootstrap line have
/// the role that needs no token, and the people's program has none (C39a).
#[test]
fn the_checked_name_services_row() {
    let main = programs_dir().join("name-service/src/people.rs");
    let main = std::fs::read_to_string(main).expect("read");
    let roles = programs_dir().join("../crates/policy/src/roles.rs");
    let roles = std::fs::read_to_string(roles).expect("read");
    let row = format!("pub const NAME_SERVICE: u32 = {};", test_people::ROLE);
    assert!(roles.contains(&row));

    for (table, kept, core) in [
        (Table::NamesPeople, Table::NamesKept, 1),
        (
            Table::NamesPeopleSlow,
            Table::NamesKeptSlow,
            entries::names::CORE,
        ),
    ] {
        let (m, kept) = (table.manifest(), kept.manifest());
        let e = find(&m, entries::names::NAMES);
        let before = find(&kept, entries::names::NAMES);
        let thread = types::Thread {
            core,
            ..before.thread.clone()
        };
        assert_eq!(e.thread, thread);
        assert_eq!(e.liveness_ms, before.liveness_ms);
        assert!(!e.critical && e.lifecycle);
        let new: Vec<_> = (e.grants.iter())
            .filter(|g| before.grants.iter().all(|b| b.name != g.name))
            .map(|g| {
                let allowed = g.allows.iter().next().expect("one");
                let groups = allowed.groups.as_ref().expect("names its groups");
                let groups: Vec<_> = groups.iter().map(|g| g.to_string()).collect();
                assert!(main.contains(&format!("&str = \"{}\";", &*g.name)));
                assert!(g.start_without, "{}", &*g.name);
                (g.manager.to_string(), g.role, groups.join(" "))
            })
            .collect();
        let of = |manager: &str, role, groups: &str| (manager.to_owned(), role, groups.to_owned());
        assert_eq!(
            new,
            [
                of(PDP, Some(test_people::ROLE), "decide follow place"),
                of("time", None, "read"),
            ]
        );
        for runs in test_people::SERVICES.split(',') {
            find(&m, runs);
        }
        // The servers that check people come after it, so that a node has its
        // names without them. None of those that it needs has a grant on it.
        let place = |name: &str| m.entries.iter().position(|e| *e.name == *name);
        for g in e.grants.iter() {
            let called = find(&m, &g.manager);
            assert_eq!(g.start_without, place(&g.manager) > place(&e.name));
            assert!(called.grants.iter().all(|g| *g.manager != *e.name));
            assert!(called.thread.priority >= e.thread.priority);
        }
        let on_it = m.entries.iter().flat_map(|client| {
            let on_it = client.grants.iter().filter(|g| *g.manager == *e.name);
            let on_it = on_it.map(|g| (client.name.to_string(), g.role));
            on_it.collect::<Vec<_>>()
        });
        let trusted = Some(aspis_names::server::TRUSTED_ROLE);
        let want = [("t-names".into(), trusted), ("p-names".into(), None)];
        assert_eq!(on_it.collect::<Vec<_>>(), want);
    }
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
        ("MAY_PLACE", test_pdp::MAY_PLACE),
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
        Table::Enforce,
        Table::Chain,
        Table::Node,
        Table::Login,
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
        // It is critical where people log in.
        let is_critical = table == Table::Login;
        assert_eq!(
            (e.class, e.critical, e.lifecycle),
            (Class::Restart, is_critical, true)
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
        // Three of the tables have a manager and its client, and the last the
        // provider too.
        let count = match table {
            Table::Login => 3,
            Table::Enforce | Table::Chain => 2,
            _ => 1,
        };
        let all = vec![false; count];
        assert_eq!(above, all, "{}", table.name());
    }
}

/// Checks a manifest for a test build on a node with so many cores.
fn checked(m: &Manifest<'_>, cores: usize, flavor: Flavor) -> Result<(), Reason> {
    let inputs = Inputs {
        executable: &|_| true,
        data: &|_| true,
        cores: Cores::Online(cores),
        flavor,
        spawn: None,
    };
    check(m, &inputs).map(drop).map_err(|r| r.reason)
}

/// The decision point with the real authorization service (`chain`) runs on
/// three cores and more. A node with fewer leaves it and its clients out, and
/// starts all else, the founder too.
#[test]
fn the_chain_runs_on_three_cores_and_more() {
    let m = Table::Chain.manifest();
    for cores in 1..=MAX_CORES {
        assert_eq!(checked(&m, cores, Flavor::Test), Ok(()), "{cores} cores");
        let left_out = m.entries.iter();
        let left_out = left_out.filter(|e| usize::from(e.fewest_cores) > cores);
        let left_out: Vec<_> = left_out.map(|e| e.name.to_string()).collect();
        let want: &[&str] = match cores {
            1 | 2 => &[PDP, test_chain::SHOP, test_chain::BUYS],
            _ => &[],
        };
        assert_eq!(left_out, want, "{cores} cores");
    }
    // That is this table's own choice, `login` needs one more, `node`,
    // `shell-node` and the two in which the name service checks people ask for
    // two, and `dm`, `login-window` and the two with programs beside those for the
    // four of their screen. The row says nothing of cores, and with the stand-in one
    // is enough elsewhere.
    let choose = [
        Table::Chain,
        Table::Login,
        Table::Node,
        Table::ShellNode,
        Table::NamesPeople,
        Table::NamesPeopleSlow,
        Table::Dm,
        Table::DmClients,
        Table::LoginWindow,
        Table::LoginHostile,
    ];
    for t in Table::ALL.into_iter().filter(|t| !choose.contains(t)) {
        let m = t.manifest();
        let mut all = m.entries.iter().filter(|e| *e.name == *PDP);
        assert!(all.all(|e| e.fewest_cores <= 1), "{}", t.name());
    }
    // Two would be too few with these shares.
    let mut entries = Table::Chain.entries();
    for e in &mut entries {
        *e = e.clone().fewest_cores(1);
    }
    let m = manifest(entries);
    for cores in [1, 2] {
        let full = checked(&m, cores, Flavor::Test);
        assert!(matches!(full, Err(Reason::CoreFull { .. })), "{full:?}");
    }
}

/// What a first login on one node takes of its cores, by today's rows.
mod first_login {
    use super::*;
    use aspis_display_svg::shares::ENDPOINT;
    use entries::display_svg::{DISPLAY_SVG, display_svg};
    use entries::process_manager::process_manager;
    use entries::{authz, bootfb, devices, dm, keys, names, node, pdp, provider};

    /// The node manager's and the name service's, in microseconds of a period:
    /// 5% of core 1 each (the project owner, 2026-12-30). Production's name
    /// service, which checks nobody, has 1% of core 2 until then.
    const FOR_PEOPLE: (u32, u32) = (5_000, 100_000);
    /// What the boot tests give the key service for its sessions, 12%.
    /// `keys::server` says 4% for production.
    const SIGNS_US: u32 = 6_000;
    /// What the row of `bootfb` says that a login needs.
    const DRAWS: bootfb::Parts = bootfb::Parts {
        main: 1_000,
        copier: 2_000,
        period: 10_000,
    };

    /// Those that production lacks, or has with a smaller share.
    pub fn more() -> Manifest<'static> {
        let input = |name| devices::virtio_input(name, 0, DISPLAY_SVG, ENDPOINT);
        let names = Thread::on(1).priority(names::NAMES_AT);
        let names = names.budget_us(FOR_PEOPLE.0, FOR_PEOPLE.1);
        let rows = [
            bootfb::bootfb_with(DRAWS),
            display_svg(),
            names::stored(FOR_PEOPLE.0, FOR_PEOPLE.1).thread(names),
            node::node_manager(FOR_PEOPLE.0, FOR_PEOPLE.1),
            keys::server_with(SIGNS_US),
            authz::server(),
            pdp::pdp(authz::AUTHZ, authz::ENDPOINT),
            dm::dm(),
            provider::provider(&[test_login::PAD]),
            process_manager(PROGRAMS, dm::DM, aspis_dm::shares::ENDPOINT),
        ];
        let inputs = ["virtio-input-0", "virtio-input-1"].map(input);
        manifest(rows.into_iter().chain(inputs).collect())
    }
}

/// Each core's sum in thousandths, by the shares that the entries' jobs and their
/// programs get, and the root server's in production.
fn sums(entries: &[types::Entry<'_>], cores: usize) -> Vec<u64> {
    use aspis_boot::check::{DEVICES_SHARE, ROOT_SHARES, SHUTDOWN_SHARE};
    use aspis_boot::programs::service_share_on;
    let root = ROOT_SHARES
        .into_iter()
        .chain(DEVICES_SHARE)
        .chain(SHUTDOWN_SHARE);
    let root: Vec<_> = root.map(|(b, p)| (u64::from(b), u64::from(p))).collect();
    let on = |core| {
        let entries = entries.iter();
        let entries = entries.filter_map(|e| service_share_on(e, core, cores));
        let root = root.iter().copied().filter(|_| core == 0);
        // In millionths, so that no rounding adds up.
        let all: u64 = entries.chain(root).map(|(b, p)| b * 1_000_000 / p).sum();
        all.div_ceil(1_000)
    };
    (0..cores).map(on).collect()
}

/// **A first login fits on four cores, and not on three. With the network server
/// too, dm can't stay on the core that its row names.** That is core 2, for the
/// boot test's tables, and there production has the key service, a larger share for
/// the authorization service, and the network server. Where dm goes is open. The
/// other cores all fit, and so does everything with dm on core 0 or 3. On three
/// cores, core 0 would have too much, so Display SVG's row asks for four. The test
/// prints the sums, which are told and not held to, so that a row's share may
/// change.
///
/// **Whoever finds dm a core takes the exception away.**
#[test]
fn a_first_login_fits_on_four_cores_but_for_dms_own() {
    let production = manifest(entries::production());
    let more = first_login::more();
    let is_there = |e: &types::Entry<'_>| more.entries.iter().any(|m| *m.name == *e.name);
    let mut all: Vec<_> = production.entries.iter().filter(|e| !is_there(e)).collect();
    assert_eq!(all.len() + 2, production.entries.len(), "bootfb and names");
    all.extend(more.entries.iter());
    for what in ["with", "without"] {
        // A node logs somebody in without the calls to other nodes.
        if what == "without" {
            all.retain(|e| *e.executable != *entries::net::NETWORK_SERVER);
        }
        let of_4 = sums(&all, 4);
        println!("Four cores {what} the network server, in thousandths: {of_4:?}");
        let dms = usize::from(aspis_dm::shares::CORE);
        for (core, sum) in of_4.iter().enumerate() {
            let too_much = what == "with" && core == dms;
            assert_eq!(*sum > 1_000, too_much, "{of_4:?}");
        }
        let dm = [all.iter().find(|e| *e.name == *"dm").expect("dm").clone()];
        let dm = sums(&dm, 4)[dms] - sums(&[], 4)[dms];
        let fits = (0..4).filter(|&c| c != dms && of_4[c] + dm <= 1_000);
        assert!(of_4[dms] - dm <= 1_000, "{of_4:?}");
        assert_eq!(fits.collect::<Vec<_>>(), [0, 3], "{of_4:?}");
        let of_3 = sums(&all, 3);
        println!("Three cores: {of_3:?}");
        assert!(of_3[0] > 1_000, "{of_3:?}");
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
        data: &|_| true,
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
    // A copy of its memory opens the whole disk, so it is erased sooner than
    // others (ADR 0098, rule 11). That goes by this name.
    assert_eq!(aspis_crash_copy::OPENS_A_DISK, entries::storage::STORAGE);
    // It is asked whether it hangs, and its longest turn is no reason to end
    // it.
    let limit = find(&m, entries::storage::STORAGE).liveness_ms;
    assert!(limit.is_some_and(|ms| u64::from(ms) > 2 * LONGEST_TURN_MS));
}
