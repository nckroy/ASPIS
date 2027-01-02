// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's state machine, one behavior at a time. `simulation.rs` runs
//! it on random manifests with random events.

mod common;

use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering::{Acquire, Release};
use std::time::{Duration, Instant};

use aspis_boot::badge::Run;
use aspis_boot::cells::{Asker, Mark, Want};
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::prefixes::Gate;
use aspis_boot::supervise::{DEFAULT_BOUND, Supervisor};
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_object_id::well_known;
use common::boot::*;
use common::*;
use idl_rt::view::Seq;

/// A manager, and a client with a grant of it that allows two interfaces.
fn manager_and_client() -> Vec<Entry<'static>> {
    let mut store = after("store", &[]);
    store.serves = seq(vec![served("main", 100)]);
    let mut client = after("client", &["store"]);
    client.grants = seq(vec![Grant {
        allows: seq(vec![allowed(1, 1, None), allowed(2, 1, None)]),
        ..grant("files", "store", "main")
    }]);
    vec![store, client]
}

/// The same, and the client also uses a session that the store offers.
fn with_an_offer() -> Vec<Entry<'static>> {
    let mut e = manager_and_client();
    e[1].routes = seq(vec![
        route("log", Resource::LogWrite),
        offered("session", "store", 0, 3),
    ]);
    e
}

#[test]
fn an_empty_manifest_is_a_boot() {
    let mut b = Boot::new(vec![]);
    assert_eq!(b.go(), None);
    assert_eq!(b.lines(), ["boot complete: 0 entries"]);
    assert_eq!(b.go(), None);
    assert!(b.lines().is_empty(), "it is said once");
}

#[test]
fn entries_start_in_order_each_when_the_last_is_ready() {
    let mut b = Boot::new(vec![
        after("a", &[]),
        after("b", &["a"]),
        // It doesn't wait for the one before it.
        after("c", &[]),
        after("d", &["b", "c"]),
    ]);
    b.pass(100);
    assert_eq!(
        b.lines(),
        ["started a run 1 spawn 1, which logs as user:84"]
    );
    b.ready("a");
    assert_eq!(
        b.lines(),
        [
            "ready a run 1",
            "started b run 1 spawn 2, which logs as user:85",
            "started c run 1 spawn 3, which logs as user:86",
        ]
    );
    b.ready("c");
    assert_eq!(b.lines(), ["ready c run 1"]);
    b.ready("b");
    assert_eq!(
        b.lines(),
        [
            "ready b run 1",
            "started d run 1 spawn 4, which logs as user:87",
        ]
    );
    b.ready("d");
    assert_eq!(b.lines(), ["ready d run 1", "boot complete: 4 entries"]);
    assert_eq!(b.plan.started().collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert_eq!(b.go(), None, "nothing is left to wait for");
}

/// The steps of a start of the client of [`with_an_offer`].
fn client_start(run: u16, spawn: u64) -> Vec<Step> {
    let c = r(1, run);
    vec![
        Step::Check { entry: 1 },
        Step::MakeJob {
            run: c,
            first: run == 1,
        },
        Step::Adopt(c),
        Step::Lend(c),
        Step::Issue(c),
        Step::Mint {
            client: 1,
            grant: 0,
            manager: 0,
            at: 100,
            within_ms: 5_000,
        },
        allow(0),
        allow(1),
        Step::Duplicate {
            client: 1,
            route: 1,
            by: 0,
            within_ms: 5_000,
        },
        Step::Spawn { run: c, spawn },
    ]
}

fn allow(allow: usize) -> Step {
    Step::Allow {
        client: 1,
        grant: 0,
        allow,
        manager: 0,
        at: 100,
        within_ms: 5_000,
    }
}

const CLOSE: Step = Step::CloseSession {
    client: 1,
    route: 1,
    by: 0,
    within_ms: 1_000,
};
const END_SESSIONS: Step = Step::EndSessionsAt {
    client: 1,
    grant: 0,
    manager: 0,
    at: 100,
    within_ms: 1_000,
};

#[test]
fn a_start_and_an_end_go_step_by_step() {
    let mut b = Boot::new(with_an_offer());
    b.go();
    b.took();
    b.ready("store");
    assert_eq!(b.took(), client_start(1, 2));
    assert_eq!(client_start(1, 2)[5].grant_number(), Some(0x101));
    b.ready("client");
    b.fault("client");
    let c = r(1, 1);
    // K stopped the job when it saw the fault.
    let end = [
        Step::Release(c),
        Step::ReadExit(c),
        Step::EndSessions(c),
        CLOSE,
        END_SESSIONS,
        Step::Teardown(c),
        Step::EndJob(c),
    ];
    assert_eq!(b.took(), end);
    assert_eq!(b.plan.started().collect::<Vec<_>>(), [0]);

    // The next run: the executable was checked, and the grant is there.
    b.ask("client", Want::Restart);
    let again: Vec<Step> = client_start(2, 3)
        .into_iter()
        .filter(|s| {
            !matches!(
                s,
                Step::Check { .. } | Step::Mint { .. } | Step::Allow { .. }
            )
        })
        .collect();
    assert_eq!(b.took(), again);
    // Stopped by request, B stops the job itself.
    b.ask("client", Want::Stop);
    assert_eq!(
        b.took()[..2],
        [Step::StopJob(r(1, 2)), Step::Release(r(1, 2))]
    );
    assert_eq!(b.state("client"), State::Stopped(How::Stopped));
}

/// The priority of a call to a grant minter, with the grant's number.
fn asked_at(s: &Step) -> Option<(u32, u8)> {
    match *s {
        Step::Mint { at, .. } | Step::Allow { at, .. } | Step::EndSessionsAt { at, .. } => {
            Some((s.grant_number()?, at))
        }
        _ => None,
    }
}

/// B asks a grant minter at the priority of the endpoint that it serves on,
/// whatever the client calls at: for a start, for an end, and for a client
/// that runs while the manager starts again.
#[test]
fn a_minter_is_asked_at_its_endpoints_priority() {
    let mut e = manager_and_client();
    (e[0].thread.priority, e[0].thread.max_priority) = (130, 130);
    e[0].serves = seq(vec![served("main", 130)]);
    let mut b = Boot::new(e);
    b.go();
    b.ready("store");
    b.ready("client");
    let all: Vec<_> = b.took().iter().filter_map(asked_at).collect();
    assert_eq!(all, [(0x101, 130); 3], "mint and two allows");

    b.fault("store");
    b.ask("store", Want::Restart);
    b.took();
    b.ready("store");
    assert_eq!(b.state("client"), State::Running);
    let all: Vec<_> = b.took().iter().filter_map(asked_at).collect();
    assert_eq!(all, [(0x101, 130); 3], "the same, for one that runs");

    // The first answer doesn't come, so the call is made again later.
    b.answer = Box::new(|s| match s {
        Step::EndSessionsAt { .. } => Outcome::NoAnswer,
        s => well(s),
    });
    b.ask("client", Want::Stop);
    b.answer = Box::new(well);
    b.pass(2 * OWED_RETRY_MS);
    let all: Vec<_> = b.took().iter().filter_map(asked_at).collect();
    assert_eq!(all, [(0x101, 130); 2], "end_sessions, twice");
}

/// Each grant has the priority of its own endpoint, not the manager's highest
/// or its first.
#[test]
fn two_endpoints_of_a_manager_are_asked_at_two_priorities() {
    let mut e = manager_and_client();
    (e[0].thread.priority, e[0].thread.max_priority) = (140, 140);
    e[0].serves = seq(vec![served("slow", 100), served("fast", 140)]);
    e[1].grants = seq(vec![
        grant("quick", "store", "fast"),
        grant("files", "store", "slow"),
    ]);
    let mut b = Boot::new(e);
    b.go();
    b.ready("store");
    b.ready("client");
    b.ask("client", Want::Stop);
    let all: Vec<_> = b.took().iter().filter_map(asked_at).collect();
    let (quick, files) = ((0x101, 140), (0x102, 100));
    assert_eq!(all, [quick, quick, files, files, quick, files]);
}

#[test]
fn what_an_entry_gets_for_good_is_dropped_once_it_runs() {
    let mut a = after("a", &[]);
    a.routes = seq(vec![route("seed", Resource::Seed)]);
    let mut b = Boot::new(vec![a, after("b", &[])]);
    b.go();
    let spawned = Step::Spawn {
        run: r(0, 1),
        spawn: 1,
    };
    let at = b.steps.iter().position(|s| *s == spawned).unwrap();
    assert_eq!(b.steps[at + 1], Step::DropGiven { entry: 0 });
    // Before the next start.
    assert_eq!(b.steps[at + 2], Step::Check { entry: 1 });
}

/// The page with the disk's key isn't given for good: every run of the storage
/// server gets it, however the last one ended, and the root server keeps its
/// own capability for the next.
#[test]
fn the_page_with_the_disks_key_is_there_in_each_run() {
    const RUNS: u16 = 40;
    let mut storage = after("storage", &[]);
    storage.executable = s(aspis_boot::check::DISK_KEY_PROGRAM);
    storage.never_debug = true;
    storage.stops = StopPhase::Storage;
    storage.routes = seq(vec![
        route("disk_key", Resource::DiskKey),
        route("log", Resource::LogWrite),
    ]);
    let mut b = Boot::new(vec![storage]);
    b.go();
    for run in 1..=RUNS {
        assert_eq!(b.run_of("storage"), run);
        let took = b.took();
        let this = Step::Spawn {
            run: r(0, run),
            spawn: run.into(),
        };
        assert_eq!(took.last(), Some(&this), "nothing follows the spawn");
        assert!(!took.iter().any(|s| matches!(s, Step::DropGiven { .. })));
        b.ready("storage");
        match run % 3 {
            0 => b.fault("storage"),
            1 => b.ask("storage", Want::Stop),
            _ => {}
        }
        if run < RUNS {
            b.ask("storage", Want::Restart);
        }
    }
    let took = b.took();
    assert!(!took.iter().any(|s| matches!(s, Step::DropGiven { .. })));
}

/// Nor is the page with the slot's key: every run of the key service gets it,
/// however the last one ended, and also when it starts again with the storage
/// server. Neither page is ever dropped.
#[test]
fn the_page_with_the_slots_key_is_there_in_each_run() {
    const RUNS: u16 = 40;
    let mut b = Boot::new(vec![
        storage_server("storage", &[]),
        key_service("keys", "storage"),
    ]);
    b.go();
    b.ready("storage");
    let mut with_storage = 0;
    for run in 1..=RUNS {
        assert_eq!(b.run_of("keys"), run);
        let took = b.took();
        let spawns = took.iter().filter_map(|s| match s {
            Step::Spawn { run, .. } if run.entry == 1 => Some(run.run),
            _ => None,
        });
        assert_eq!(spawns.collect::<Vec<_>>(), [run], "one start");
        let last = took.last().expect("a start");
        assert!(matches!(last, Step::Spawn { .. }), "nothing follows it");
        assert!(!took.iter().any(|s| matches!(s, Step::DropGiven { .. })));
        b.ready("keys");
        if run == RUNS {
            break;
        }
        // Long enough that no fault counts any more when the next one comes.
        b.pass(u64::from(DEFAULT_BOUND.window_ms));
        match run % 4 {
            0 => b.fault("keys"),
            1 => b.ask("keys", Want::Stop),
            2 => {
                // The key service's run ends with the storage server's.
                b.ask("storage", Want::Restart);
                b.ready("storage");
                with_storage += 1;
                continue;
            }
            _ => {}
        }
        b.ask("keys", Want::Restart);
    }
    assert_eq!(with_storage, RUNS / 4);
    let took = b.took();
    assert!(!took.iter().any(|s| matches!(s, Step::DropGiven { .. })));
}

/// What undoes the first `n` steps of the client's start.
fn undo(n: usize) -> Vec<Step> {
    let c = r(1, 1);
    let mut undo = Vec::new();
    if n > 1 {
        undo.push(Step::StopJob(c));
    }
    if n > 2 {
        undo.push(Step::Release(c));
    }
    if n > 4 {
        undo.push(Step::EndSessions(c));
    }
    if n > 8 {
        undo.push(CLOSE);
    }
    if n > 1 {
        undo.push(Step::EndJob(c));
    }
    undo
}

#[test]
fn a_start_that_fails_at_any_step_is_undone() {
    let all = client_start(1, 2);
    for (n, bad) in all.iter().copied().enumerate() {
        let mut b = Boot::new(with_an_offer());
        b.answer = Box::new(move |s| match s {
            s if *s == bad => Outcome::Failed(9),
            s => well(s),
        });
        b.go();
        b.ready("store");
        b.lines();
        let all_steps = b.took();
        let client: Vec<Step> = all_steps.into_iter().filter(|s| s.entry() == 1).collect();
        assert_eq!(client, [&all[..=n], &undo(n)[..]].concat(), "{bad:?}");
        let how = How::NotStarted(Why::Step(bad, 9));
        assert_eq!(b.state("client"), State::Stopped(how));

        // It starts by hand when what was wrong is over. What a manager
        // was asked before isn't asked twice.
        b.answer = Box::new(well);
        b.ask("client", Want::Restart);
        assert!(matches!(b.state("client"), State::Running));
        let mints = b
            .took()
            .iter()
            .filter(|s| matches!(s, Step::Mint { .. }))
            .count();
        assert_eq!(mints, usize::from(n <= 5), "{bad:?}");
    }
}

#[test]
fn a_failed_start_says_why() {
    let mut e = with_an_offer();
    e[1] = once(e[1].clone());
    let mut b = Boot::new(e);
    b.answer = Box::new(|s| match s {
        Step::Allow { allow: 1, .. } => Outcome::Failed(3),
        s => well(s),
    });
    b.go();
    b.ready("store");
    assert_eq!(
        b.lines()[2..],
        [
            "not started client: allowing interface 1 of its grant files at store failed with \
             error 3",
            "boot complete: 1 entries",
        ]
    );
}

#[test]
fn a_late_entry_holds_the_boot_and_can_resume_it() {
    let mut b = Boot::new(vec![after("a", &[]), after("b", &["a"]), after("c", &[])]);
    b.pass(4_999);
    b.lines();
    b.pass(1);
    assert_eq!(
        b.lines(),
        ["late a run 1: not ready in time, holding the boot"]
    );
    // It says what it waits for, so it isn't given up.
    b.report("a", Status::WAITING, 0);
    b.pass(29_999);
    assert!(b.lines().is_empty());
    b.pass(30_001);
    assert_eq!(
        b.lines(),
        [
            "holding for a run 1: not ready after 35 s",
            "holding for a run 1: not ready after 65 s",
        ]
    );
    b.ready("a");
    assert_eq!(b.lines().len(), 3, "a is ready, and b and c start");
    assert_eq!(b.state("c"), State::Running);
}

#[test]
fn a_late_entry_holds_even_what_doesnt_wait_for_it() {
    // b waits for a condition, so its turn is there when a gets late.
    let mut e = vec![after("a", &[]), after("gate", &[]), after("b", &[])];
    e[2].waits = seq(vec![Wait::Condition(s("open"))]);
    let mut b = Boot::new(e);
    b.go();
    b.ready("gate");
    b.pass(5_000);
    b.meet("gate");
    assert_eq!(b.state("b"), State::Waiting);
    b.ready("a");
    assert_eq!(b.state("b"), State::Running);
}

#[test]
fn the_boot_goes_on_without_an_entry_that_may_be_late() {
    let mut b = Boot::new(vec![go_on(after("a", &[])), after("b", &["a"])]);
    b.pass(5_000);
    assert_eq!(
        b.lines()[1..],
        [
            "late a run 1: not ready in time, going on",
            "starting b without a, which isn't ready",
            "started b run 1 spawn 2, which logs as user:85",
        ]
    );
    b.report("a", Status::WAITING, 0);
    b.ready("b");
    assert_eq!(b.lines()[1], "boot complete: 1 entries");
    b.pass(120_000);
    assert!(b.lines().is_empty(), "no line repeats");
    b.ready("a");
    assert_eq!(b.lines(), ["ready a run 1"]);
}

#[test]
fn the_deadline_scale_multiplies_every_deadline() {
    let m = manifest_of(with_an_offer());
    let mut b = Boot::scaled(m, 3);
    b.pass(14_999);
    b.lines();
    b.pass(1);
    assert_eq!(b.lines().len(), 1, "15 s, not 5");
    b.ready("store");
    b.ask("client", Want::Stop);
    let within = |s: &Step| match *s {
        Step::Mint { within_ms, .. }
        | Step::Allow { within_ms, .. }
        | Step::Duplicate { within_ms, .. } => Some((within_ms, 15_000)),
        Step::CloseSession { within_ms, .. } | Step::EndSessionsAt { within_ms, .. } => {
            Some((within_ms, 3_000))
        }
        _ => None,
    };
    let all: Vec<(u64, u64)> = b.took().iter().filter_map(within).collect();
    assert_eq!(all.len(), 6);
    assert!(all.iter().all(|(is, should)| is == should), "{all:?}");
}

/// `gate` makes the condition `open`, and `client` waits for it alone.
fn gate_and_client() -> Vec<Entry<'static>> {
    let mut client = after("client", &["gate"]);
    client.waits = seq(vec![Wait::Condition(s("open"))]);
    vec![after("gate", &[]), client]
}

#[test]
fn a_condition_holds_until_its_run_ends() {
    let mut b = Boot::new(gate_and_client());
    b.go();
    b.ready("gate");
    b.pass(100);
    assert_eq!(b.state("client"), State::Waiting);
    // Before it is met, being ready isn't enough. After it, nothing the
    // gate says takes it back.
    b.meet("gate");
    assert_eq!(b.state("client"), State::Running);

    // A new run has yet to meet it.
    b.ask("gate", Want::Restart);
    b.ask("client", Want::Restart);
    assert_eq!((b.run_of("gate"), b.run_of("client")), (2, 1));
    assert_eq!(b.state("client"), State::Waiting);
    b.ready("gate");
    assert_eq!(b.state("client"), State::Waiting);
    b.meet("gate");
    assert_eq!(b.state("client"), State::Running);
}

/// The gate is the condition of the entry with the entropy service's role,
/// as long as its run lasts.
#[test]
fn the_gate_is_the_entropy_services_condition() {
    let mut b = Boot::new(gate_and_client());
    b.go();
    b.ready("gate");
    b.meet("gate");
    assert_eq!(b.plan.gate(), Gate::None, "no entry has the role");
    let mut entries = gate_and_client();
    entries[1].role = Some(well_known::ENTROPY_SERVICE);
    let b = Boot::new(entries);
    assert_eq!(b.plan.gate(), Gate::None, "it makes no condition");

    let mut entries = gate_and_client();
    entries[0].role = Some(well_known::ENTROPY_SERVICE);
    let mut b = Boot::new(entries);
    assert_eq!(b.plan.gate(), Gate::Closed);
    b.go();
    b.ready("gate");
    assert_eq!(b.plan.gate(), Gate::Closed);
    b.meet("gate");
    assert_eq!(b.plan.gate(), Gate::Open);
    b.ask("gate", Want::Restart);
    assert_eq!(b.plan.gate(), Gate::Closed, "the new run hasn't met it");
    b.ready("gate");
    b.meet("gate");
    assert_eq!(b.plan.gate(), Gate::Open);
}

#[test]
fn a_condition_that_is_late_holds_and_says_so() {
    let mut b = Boot::new(gate_and_client());
    b.go();
    b.ready("gate");
    b.lines();
    b.pass(60_000);
    assert_eq!(
        b.lines(),
        [
            "waiting to start client for the condition open: not met after 30 s",
            "waiting to start client for the condition open: not met after 60 s",
        ]
    );
    b.meet("gate");
    assert_eq!(b.state("client"), State::Running);
}

#[test]
fn no_entry_starts_before_its_condition_even_where_the_boot_goes_on() {
    let mut e = gate_and_client();
    e[0].on_late = OnLate::GoOn;
    e.push(after("last", &["client"]));
    let mut b = Boot::new(e);
    b.go();
    b.ready("gate");
    b.lines();
    b.pass(30_000);
    assert_eq!(
        b.lines(),
        [
            "not started client: the condition open doesn't hold",
            "client starts once the condition open holds",
            "starting last without client, which isn't ready",
            "started last run 1 spawn 2, which logs as user:86",
        ]
    );
}

/// Nothing can meet the condition any more, so neither its waiter nor the
/// boot waits for it, though the gate is one that holds the boot.
#[test]
fn a_condition_whose_entry_is_gone_isnt_waited_for() {
    let boot = || {
        let mut e = gate_and_client();
        e.push(after("last", &[]));
        let mut b = Boot::of(manifest_of(e), 1, Stays);
        b.go();
        b
    };
    let given_up = |b: &mut Boot<Stays>, gate_ends: &str| {
        let lines = b.lines();
        let at = lines.iter().position(|l| l.starts_with(gate_ends));
        let at = at.unwrap_or_else(|| panic!("{lines:?}"));
        assert_eq!(
            lines[at + 1],
            "not started client: the condition open doesn't hold"
        );
        assert_eq!(lines[at + 2], "client starts once the condition open holds");
        assert!(lines[at + 3].starts_with("started last run 1"), "{lines:?}");
        assert_eq!(b.state("last"), State::Running);
    };
    let mut b = boot();
    b.ready("gate");
    b.fault("gate");
    given_up(&mut b, "ended gate run 1: fault");
    // It met the condition, and ended well before B looked.
    let mut b = boot();
    b.ready("gate");
    b.meet_quietly("gate");
    b.exit("gate", 0);
    given_up(&mut b, "ended gate run 1: exit status 0");
    // Somebody stopped it.
    let mut b = boot();
    b.ask("gate", Want::Stop);
    given_up(&mut b, "ended gate run 1: stopped");
    // It never ran.
    let mut e = gate_and_client();
    e.push(after("last", &[]));
    let mut b = Boot::of(manifest_of(e), 1, Stays);
    b.answer = Box::new(|s| match s {
        Step::Check { entry: 0 } => Outcome::Failed(1),
        s => well(s),
    });
    b.go();
    given_up(&mut b, "not started gate");

    // The gate starts again by hand, and the client with it.
    b.answer = Box::new(well);
    b.ask("gate", Want::Restart);
    b.meet("gate");
    assert_eq!(b.state("client"), State::Running);
}

#[test]
fn a_condition_whose_entry_starts_again_is_waited_for() {
    let mut b = Boot::of(manifest_of(gate_and_client()), 1, Again(vec![]));
    b.go();
    b.ready("gate");
    b.fault("gate");
    b.pass(999);
    assert_eq!(b.state("client"), State::Waiting);
    b.pass(1);
    assert_eq!((b.run_of("gate"), b.state("client")), (2, State::Waiting));
    b.meet("gate");
    assert_eq!(b.state("client"), State::Running);
}

#[test]
fn a_condition_that_ends_during_a_start_stops_it() {
    let mut b = Boot::new(gate_and_client());
    b.go();
    b.ready("gate");
    b.meet_quietly("gate");
    // The gate faults while the client's job is made.
    for _ in 0..MOST {
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(s @ Step::MakeJob { .. }) => {
                b.table.row(0).unwrap().end(1, FAULT);
                b.plan.done(b.now, well(&s));
                break;
            }
            Action::Step(s) => b.plan.done(b.now, well(&s)),
            Action::Log(_) => {}
            Action::Wait { .. } => panic!("the client starts"),
        }
    }
    b.go();
    let why = How::NotStarted(Why::Condition(0));
    assert_eq!(b.state("client"), State::Stopped(why));
    // The gate's end went first.
    let ends = b.lines();
    assert!(
        ends[2].starts_with("ended gate run 1: fault 2 at 0x1000"),
        "{ends:?}"
    );
    assert_eq!(
        ends[3],
        "not started client: the condition open doesn't hold"
    );
}

#[test]
fn an_entry_that_nobody_asks_for_is_named() {
    let mut b = Boot::new(vec![
        on_request(after("driver", &[])),
        after("disk", &["driver"]),
    ]);
    b.pass(5_000);
    assert_eq!(
        b.lines(),
        ["waiting to start disk for driver: never requested after 5 s"]
    );
    assert_eq!(b.state("driver"), State::Idle);
    // Asked for late, it still starts, and the boot resumes.
    b.pass(10_000);
    b.ask("driver", Want::Start);
    assert_eq!(b.state("driver"), State::Running);
    b.ready("driver");
    assert_eq!(b.state("disk"), State::Running);
    b.ready("disk");
    let lines = b.lines();
    // The driver has no place in the boot's order.
    assert_eq!(lines.last().unwrap(), "boot complete: 1 entries");
    // Asked for again, nothing happens.
    b.ask("driver", Want::Start);
    assert!(b.lines().is_empty());
}

#[test]
fn a_driver_that_isnt_needed_can_be_passed_over() {
    let mut b = Boot::new(vec![
        go_on(on_request(after("driver", &[]))),
        after("disk", &["driver"]),
    ]);
    b.pass(5_000);
    assert_eq!(
        b.lines()[0],
        "starting disk without driver, which isn't ready"
    );
    assert_eq!(b.state("disk"), State::Running);
}

#[test]
fn a_request_waits_for_what_the_entry_needs() {
    let mut b = Boot::new(vec![
        after("a", &[]),
        on_request(after("driver", &["a"])),
        after("b", &["a"]),
    ]);
    b.go();
    b.ask("driver", Want::Start);
    assert_eq!(b.state("driver"), State::Waiting);
    b.ready("a");
    assert_eq!(b.state("driver"), State::Running);
}

#[test]
fn the_boot_goes_on_past_an_entry_that_ends() {
    let mut b = Boot::new(vec![once(after("crash", &[])), after("last", &["crash"])]);
    b.go();
    b.fault("crash");
    assert_eq!(
        b.lines()[1..],
        [
            "ended crash run 1: fault 2 at 0x1000, syndrome 0x92",
            "starting last without crash, which isn't ready",
            "started last run 1 spawn 2, which logs as user:85",
        ]
    );
}

#[test]
fn an_end_that_k_sees_before_the_start_returns_is_kept() {
    let mut b = Boot::new(vec![after("a", &[]), after("b", &["a"])]);
    for _ in 0..MOST {
        b.plan.read(b.now, &b.table);
        let Action::Step(step) = b.plan.next(b.now) else {
            panic!("a starts")
        };
        if let Step::Spawn { run, .. } = step {
            b.table.row(0).unwrap().end(run.run, FAULT);
            // Even B, looking before it says that the spawn is done.
            b.plan.read(b.now, &b.table);
            b.plan.done(b.now, Outcome::Done);
            break;
        }
        b.plan.done(b.now, well(&step));
    }
    b.go();
    let lines = b.lines();
    assert!(lines[0].starts_with("started a run 1"), "{lines:?}");
    assert!(lines[1].starts_with("ended a run 1: fault"), "{lines:?}");
}

#[test]
fn a_task_that_ends_well_is_success() {
    for status in [0, 1] {
        let mut task = critical(after("task", &[]));
        task.class = Class::Once;
        let mut b = Boot::new(vec![task, after("b", &["task"])]);
        b.go();
        b.exit("task", status);
        let lines = b.lines();
        assert_eq!(lines[1], format!("ended task run 1: exit status {status}"));
        if status == 0 {
            // It isn't gone without: what b waited for is there.
            assert!(lines[2].starts_with("started b run 1"), "{lines:?}");
            b.ready("b");
            assert_eq!(b.lines()[1], "boot complete: 2 entries");
        } else {
            assert!(lines[2].starts_with("boot stopped: task is critical"));
            let why = How::NotStarted(Why::NoMoreStarts);
            assert_eq!(b.state("b"), State::Stopped(why));
        }
    }
}

#[test]
fn nothing_starts_after_a_critical_end() {
    let mut b = Boot::new(vec![
        reboots(after("a", &[])),
        on_request(after("driver", &[])),
        after("b", &["a"]),
    ]);
    b.go();
    b.fault("a");
    assert_eq!(
        b.lines()[2],
        "boot stopped: a is critical, and nothing more starts"
    );
    b.ask("driver", Want::Start);
    b.ask("a", Want::Restart);
    assert_eq!(
        b.lines(),
        [
            "can't start driver: nothing starts any more",
            "can't restart a: nothing starts any more",
        ]
    );
    b.pass(100_000);
    assert!(b.lines().is_empty());
    let spawns = b
        .took()
        .iter()
        .filter(|s| matches!(s, Step::Spawn { .. }))
        .count();
    assert_eq!(spawns, 1);
}

#[test]
fn a_critical_end_undoes_the_start_under_way() {
    let mut b = Boot::new(vec![reboots(after("a", &[])), after("b", &[])]);
    // a faults while b's job is adopted.
    for _ in 0..MOST {
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(s) => {
                b.plan.done(b.now, well(&s));
                if s == Step::Adopt(r(1, 1)) {
                    b.table.row(0).unwrap().end(1, FAULT);
                    break;
                }
            }
            Action::Log(_) => {}
            Action::Wait { .. } => panic!("b starts"),
        }
    }
    b.go();
    let c = r(1, 1);
    let undone = [Step::StopJob(c), Step::Release(c), Step::EndJob(c)];
    assert!(b.took().ends_with(&undone));
    let why = How::NotStarted(Why::NoMoreStarts);
    assert_eq!(b.state("b"), State::Stopped(why));
}

#[test]
fn a_critical_entry_that_cant_start_stops_the_boot() {
    let mut b = Boot::new(vec![reboots(after("a", &[])), after("b", &[])]);
    b.answer = Box::new(|s| match s {
        Step::Check { .. } => Outcome::Failed(1),
        s => well(s),
    });
    b.go();
    assert_eq!(
        b.lines(),
        [
            "not started a: checking its executable failed with error 1",
            "boot stopped: a is critical, and nothing more starts",
        ]
    );
}

#[test]
fn a_manager_that_doesnt_answer_is_ended_and_its_client_not_started() {
    for bad in ["mint", "allow", "duplicate"] {
        let mut e = with_an_offer();
        e.push(after("last", &["client"]));
        let mut b = Boot::new(e);
        b.answer = Box::new(move |s| match (s, bad) {
            (Step::Mint { .. }, "mint")
            | (Step::Allow { .. }, "allow")
            | (Step::Duplicate { .. }, "duplicate") => Outcome::NoAnswer,
            (s, _) => well(s),
        });
        b.go();
        b.ready("store");
        let lines = b.lines();
        assert_eq!(lines[2], "no answer from store run 1 in time, ending it");
        assert!(lines[3].starts_with("not started client: "), "{lines:?}");
        assert!(lines[3].ends_with(" wasn't answered in time"), "{lines:?}");
        assert_eq!(lines[4], "client starts once store is ready");
        assert_eq!(lines[5], "ended store run 1: it didn't answer in time");
        assert!(lines[7].starts_with("started last"), "{lines:?}");
        // The one that didn't answer isn't asked for anything more.
        let calls = |s: &&Step| matches!(s, Step::CloseSession { .. } | Step::EndSessionsAt { .. });
        assert_eq!(b.took().iter().filter(calls).count(), 0);

        // Its next instance has an empty table, so the same number does.
        b.answer = Box::new(well);
        b.pass(100);
        assert_eq!(b.run_of("store"), 2);
        b.ready("store");
        assert_eq!(b.state("client"), State::Running);
        let mints = b.took();
        assert!(mints.contains(&client_start(1, 1)[5]));
        assert!(mints.contains(&allow(0)) && mints.contains(&allow(1)));
    }
}

#[test]
fn a_client_whose_manager_isnt_up_isnt_started() {
    // The client's own wait is for something else.
    let mut e = manager_and_client();
    e[0].on_late = OnLate::GoOn;
    e[1].waits = Seq::default();
    let mut b = Boot::new(e);
    b.pass(4_999);
    assert_eq!(b.state("client"), State::Waiting);
    b.pass(1);
    let why = How::NotStarted(Why::Manager(0));
    assert_eq!(b.state("client"), State::Stopped(why));
    let line = "not started client: it needs store, which isn't ready";
    assert_eq!(b.lines()[2], line);
}

/// The end of a production table with the IP server in it (C75): `pcie`, the
/// card's driver, which starts on request and may be late, with the time that
/// it has there, the IP server, whose grant is the driver's, and a client of
/// the IP server.
fn with_the_ip_server() -> Boot {
    let mut card = go_on(on_request(after("virtio-net", &["pcie"])));
    card.ready_within_ms = 20_000;
    card.serves = seq(vec![served("main", 100)]);
    let mut ip = go_on(after("ip-server", &["pcie"]));
    ip.ready_within_ms = 10_000;
    ip.grants = seq(vec![grant("net", "virtio-net", "main")]);
    ip.serves = seq(vec![served("udp", 100)]);
    let mut client = go_on(entry("client"));
    client.grants = seq(vec![grant("udp", "ip-server", "udp")]);
    let mut b = Boot::new(vec![after("pcie", &[]), card, ip, client]);
    b.go();
    b
}

const NO_CARD: &str = "not started ip-server: it needs virtio-net, which isn't ready";

/// The card's driver has its 20 s, however late it is asked for, and the IP
/// server starts when it is ready.
#[test]
fn the_ip_server_waits_for_the_cards_driver() {
    for ms in [4_000, 19_000] {
        let mut b = with_the_ip_server();
        b.ask("virtio-net", Want::Start);
        b.ready("pcie");
        b.pass(ms);
        assert_eq!(b.state("ip-server"), State::Waiting, "after {ms} ms");
        b.ready("virtio-net");
        assert_eq!(b.state("ip-server"), State::Running, "after {ms} ms");
        b.ready("ip-server");
        b.ready("client");
        let lines = b.lines();
        assert!(!lines.iter().any(|l| l.starts_with("late ")), "{lines:?}");
        assert_eq!(lines.last().unwrap(), "boot complete: 3 entries");
    }
}

/// A card that comes too late, or that nobody has, or whose driver ends,
/// costs the boot the IP server and its clients, and nothing else. The log
/// says so, and once the card is there the IP server starts by hand.
#[test]
fn the_boot_goes_on_without_a_network_card() {
    type Case = (&'static str, fn(&mut Boot));
    let cases: [Case; 3] = [
        ("ready after 21 s", |b| {
            b.ask("virtio-net", Want::Start);
            b.ready("pcie");
            b.pass(21_000);
        }),
        ("never asked for", |b| {
            b.ready("pcie");
            b.pass(21_000);
        }),
        ("ended before it was ready", |b| {
            b.ask("virtio-net", Want::Start);
            b.ready("pcie");
            b.pass(1_000);
            b.fault("virtio-net");
            b.pass(20_000);
        }),
    ];
    for (what, card) in cases {
        let mut b = with_the_ip_server();
        card(&mut b);
        b.pass(20_000);
        let lines = b.lines();
        for line in [
            NO_CARD,
            "not started client: it needs ip-server, which isn't ready",
        ] {
            assert!(lines.contains(&line.into()), "{what}: {lines:?}");
        }
        let last = lines.last().unwrap();
        assert!(last.starts_with("boot complete: "), "{what}: {lines:?}");

        b.ask("virtio-net", Want::Restart);
        b.ready("virtio-net");
        b.ask("ip-server", Want::Restart);
        let lines = b.lines();
        assert_eq!(b.state("ip-server"), State::Running, "{what}: {lines:?}");
    }
}

/// A client that starts on request, of a manager that is late, with the entry
/// `last` that needs the client.
fn late_manager_and_driver(last: Entry<'static>) -> Vec<Entry<'static>> {
    let mut e = manager_and_client();
    e[0] = go_on(on_request(e[0].clone()));
    e[1] = on_request(e[1].clone());
    e[1].waits = Seq::default();
    e.push(last);
    e
}

/// A manager that is only slow doesn't cost the boot its clients: one that
/// starts on request starts once the manager is ready, and an entry that
/// needs that client is held as if the client were slow.
#[test]
fn a_client_on_request_waits_for_a_late_manager() {
    let mut b = Boot::new(late_manager_and_driver(after("disk", &["client"])));
    b.ask("store", Want::Start);
    b.go();
    b.pass(3_000);
    // The manager asks for it before it is ready, as `pcie` does.
    b.ask("client", Want::Start);
    b.pass(2_000);
    let lines = b.lines();
    for line in [
        "late store run 1: not ready in time, going on",
        "waiting to start client for store: not ready after 2 s",
    ] {
        assert!(lines.contains(&line.into()), "{lines:?}");
    }
    // It waits for something itself, and says so. Else it would be ended.
    b.report("store", Status::WAITING, 0);
    for _ in 0..10 {
        b.pass(60_000);
        assert_eq!(b.state("client"), State::Waiting);
        assert_eq!(b.state("disk"), State::Waiting);
    }
    b.ready("store");
    assert_eq!(b.state("client"), State::Running);
    b.ready("client");
    assert_eq!(b.state("disk"), State::Running);
}

/// It waits no longer than its manager can still come: not for one that has
/// ended, or that nobody asked for.
#[test]
fn a_client_on_request_doesnt_wait_for_a_manager_that_is_gone() {
    let why = State::Stopped(How::NotStarted(Why::Manager(0)));
    let mut b = Boot::new(late_manager_and_driver(after("last", &[])));
    b.ask("store", Want::Start);
    b.go();
    b.ask("client", Want::Start);
    b.pass(8_000);
    assert_eq!(b.state("client"), State::Waiting);
    b.ask("store", Want::Stop);
    b.go();
    assert_eq!(b.state("client"), why);

    let mut b = Boot::new(late_manager_and_driver(after("last", &[])));
    b.ask("client", Want::Start);
    b.pass(4_999);
    assert_eq!(b.state("client"), State::Waiting);
    b.pass(1);
    assert_eq!(b.state("client"), why);
}

/// A manager whose turn is still to come isn't gone: on a slow machine the
/// entries before it may take longer than it has to get ready.
#[test]
fn a_client_on_request_waits_for_its_managers_turn() {
    let mut e = vec![after("first", &[]), after("second", &["first"])];
    e.extend(late_manager_and_driver(after("last", &[])));
    e[2].start = Start::InOrder;
    let mut b = Boot::new(e);
    b.go();
    b.ask("client", Want::Start);
    for _ in 0..10 {
        b.pass(60_000);
        b.report("first", Status::WAITING, 0);
        assert_eq!(b.state("store"), State::Idle);
        assert_eq!(b.state("client"), State::Waiting);
    }
    b.ready("first");
    b.ready("second");
    b.ready("store");
    assert_eq!(b.state("client"), State::Running);
}

/// A manager that is late and starts again still gets its client.
#[test]
fn a_client_on_request_outlasts_a_late_managers_restart() {
    let mut b = Boot::new(late_manager_and_driver(after("last", &[])));
    b.ask("store", Want::Start);
    b.go();
    b.ask("client", Want::Start);
    b.pass(8_000);
    b.ask("store", Want::Restart);
    b.go();
    assert_eq!(b.state("client"), State::Waiting);
    b.ready("store");
    assert_eq!(b.state("client"), State::Running);
}

/// A start that loses its manager on the way is given up, and comes back when
/// the manager does. Nobody has to ask for it, as the device manager once did
/// for `pcie`.
#[test]
fn a_client_whose_start_lost_its_manager_starts_once_it_is_back() {
    let mut b = Boot::new(late_manager_and_driver(after("last", &[])));
    b.ask("store", Want::Start);
    b.go();
    b.ready("store");
    b.ask("client", Want::Start);
    b.ready("client");
    // The manager is asked to start again while the client's second start is
    // under way.
    let table = b.table.clone();
    b.answer = Box::new(move |s| {
        if matches!(s, Step::MakeJob { run, .. } if run.entry == 1) {
            let store = table.row(0).unwrap();
            store.ask(Asker::Monitor, Want::Restart);
        }
        well(s)
    });
    b.lines();
    b.ask("client", Want::Restart);
    b.answer = Box::new(well);
    let line = "not started client: it needs store, which isn't ready";
    let lines = b.lines();
    assert!(lines.contains(&line.into()), "{lines:?}");
    let why = State::Stopped(How::NotStarted(Why::Manager(0)));
    assert_eq!((b.state("client"), b.run_of("client")), (why, 2));
    b.pass(3_000);
    assert_eq!(b.state("client"), why, "the store isn't ready yet");
    b.ready("store");
    assert_eq!((b.state("client"), b.run_of("client")), (State::Running, 3));
    // And a new run of the store that comes later is no reason for another.
    b.ready("client");
    b.ask("store", Want::Restart);
    b.ready("store");
    b.pass(60_000);
    assert_eq!((b.state("client"), b.run_of("client")), (State::Running, 3));
}

#[test]
fn a_manager_that_starts_again_gets_its_grants_again() {
    let mut e = manager_and_client();
    let mut other = e[1].clone();
    other.name = s("other");
    e.push(other);
    let mut b = Boot::new(e);
    b.go();
    b.ready("store");
    b.ready("client");
    b.ready("other");
    b.ask("other", Want::Stop);
    b.took();
    b.ask("store", Want::Restart);
    let mint = client_start(1, 1)[5];
    assert!(!b.took().contains(&mint), "it isn't ready yet");
    b.ready("store");
    // For the client that runs. The other's next start does its own.
    assert_eq!(b.took(), [mint, allow(0), allow(1)]);
    assert_eq!(b.state("client"), State::Running);
    b.ask("other", Want::Restart);
    let mints = b.took();
    let own = |s: &&Step| {
        matches!(
            s,
            Step::Mint { client: 2, .. } | Step::Allow { client: 2, .. }
        )
    };
    assert_eq!(mints.iter().filter(own).count(), 3);
}

/// The names of a node: a server that checks people with `judge`, and starts
/// without it, and one that `judge` needs, which needs the names.
fn names_and_their_judge() -> Vec<Entry<'static>> {
    let mut names = after("names", &[]);
    names.serves = seq(vec![served("main", 100)]);
    let mut ask = grant("ask", "judge", "main");
    ask.start_without = true;
    names.grants = seq(vec![ask]);
    let mut tree = after("tree", &["names"]);
    tree.grants = seq(vec![grant("root", "names", "main")]);
    let mut judge = after("judge", &["tree"]);
    judge.serves = seq(vec![served("main", 100)]);
    judge.on_late = OnLate::GoOn;
    vec![names, tree, judge]
}

const MINT_OWN: Step = Step::MintOwn {
    client: 0,
    grant: 0,
    manager: 2,
    first: true,
};

/// Whether each has one run, and only one.
fn first_runs(b: &Boot, all: &[usize]) -> bool {
    all.iter().all(|&i| {
        let view = b.plan.view(i).unwrap();
        (view.state, view.run) == (State::Running, 1)
    })
}

/// **An entry with a `start_without` grant starts before its manager,** which
/// may need it. It has the capability from its start on, and the manager is
/// asked for the grant once it is up, in each of its runs.
#[test]
fn a_start_without_a_manager() {
    let mut b = Boot::new(names_and_their_judge());
    b.go();
    let asked = |s: &&Step| s.grant_number().is_some();
    let steps = b.took();
    assert_eq!(steps.iter().filter(asked).collect::<Vec<_>>(), [&MINT_OWN]);
    b.ready("names");
    b.ready("tree");
    // The manager's endpoint is there already.
    let its = Step::MakeJob {
        run: r(2, 1),
        first: false,
    };
    assert!(b.took().contains(&its));
    let minted = |b: &mut Boot| {
        let mine = |s: &Step| s.entry() == 0 && matches!(s, Step::Mint { .. });
        b.took().into_iter().filter(mine).count()
    };
    assert_eq!(minted(&mut b), 0);
    b.ready("judge");
    assert_eq!(minted(&mut b), 1);
    b.ask("judge", Want::Restart);
    b.ready("judge");
    assert_eq!(minted(&mut b), 1);
    // Another run of the client's has the same capability.
    b.ask("names", Want::Restart);
    let again = b.took();
    assert!(!again.iter().any(|s| matches!(s, Step::MintOwn { .. })));
    assert_eq!(b.state("names"), State::Running);
}

/// Neither a manager that is never ready, nor one that is past its bound, nor
/// one that answers nothing keeps the client, and whoever needs that, from
/// their first run.
#[test]
fn a_start_without_a_manager_that_fails() {
    // It is never ready, and is ended for that until it is past its bound.
    let mut b = Boot::new(names_and_their_judge());
    b.go();
    b.ready("names");
    b.ready("tree");
    b.pass(3_600_000);
    assert!(matches!(b.state("judge"), State::Stopped(_)));
    assert!(first_runs(&b, &[0, 1]));
    // A run of the client's that begins then needs it no more than the first.
    b.ask("names", Want::Restart);
    b.ready("names");
    assert_eq!(b.state("names"), State::Running);

    // Each of its runs is ready, and answers no question for a grant. The
    // client may have one restart.
    let mut e = names_and_their_judge();
    e[0].restart_bound = Some(RestartBound {
        restarts: 1,
        ..DEFAULT_BOUND
    });
    let mut b = Boot::new(e);
    b.answer = Box::new(|s| match s {
        Step::Mint { manager: 2, .. } => Outcome::NoAnswer,
        s => well(s),
    });
    b.go();
    b.ready("names");
    b.ready("tree");
    while b.state("judge") == State::Running {
        b.ready("judge");
        b.pass(100_000);
    }
    assert!(matches!(b.state("judge"), State::Stopped(_)));
    assert!(first_runs(&b, &[0, 1]));

    // It refuses, while the client starts.
    let mut b = Boot::new(names_and_their_judge());
    b.go();
    for name in ["names", "tree", "judge"] {
        b.ready(name);
    }
    b.answer = Box::new(|s| match s {
        Step::Mint { manager: 2, .. } => Outcome::Failed(4),
        s => well(s),
    });
    b.ask("judge", Want::Restart);
    b.ready("judge");
    b.ask("names", Want::Restart);
    b.ready("names");
    assert_eq!(b.state("names"), State::Running);
}

#[test]
fn a_grant_that_cant_be_given_again_is_said_once() {
    let mut b = Boot::new(manager_and_client());
    b.go();
    b.ready("store");
    b.ready("client");
    b.ask("store", Want::Restart);
    b.answer = Box::new(|s| match s {
        Step::Mint { .. } => Outcome::Failed(4),
        s => well(s),
    });
    b.lines();
    b.ready("store");
    assert_eq!(
        b.lines(),
        [
            "ready store run 2",
            "client: minting its grant files at store failed with error 4",
        ]
    );
    b.pass(100_000);
    assert!(b.lines().is_empty());
}

#[test]
fn an_unanswered_end_of_sessions_is_tried_once_before_the_next_run() {
    let mut b = Boot::new(with_an_offer());
    b.go();
    b.ready("store");
    b.ready("client");
    let deaf = |s: &Step| match s {
        Step::CloseSession { .. } | Step::EndSessionsAt { .. } => Outcome::NoAnswer,
        s => well(s),
    };
    b.answer = Box::new(deaf);
    b.lines();
    b.took();
    b.ask("client", Want::Stop);
    assert_eq!(
        b.lines(),
        [
            "client: closing its session session at store wasn't answered in time",
            "client: ending the sessions of its grant files at store wasn't answered in time",
            "ended client run 1: stopped",
        ]
    );
    // The manager isn't taken for failed: these can be asked again.
    assert_eq!(b.state("store"), State::Running);
    b.took();

    // Before anything of the next run, and only once.
    b.ask("client", Want::Restart);
    let steps = b.took();
    assert_eq!(steps[..2], [CLOSE, END_SESSIONS]);
    assert!(!steps[2..].contains(&CLOSE) && !steps[2..].contains(&END_SESSIONS));
    assert_eq!(b.state("client"), State::Running);

    // What a manager that has ended was owed is owed no more.
    b.ask("client", Want::Stop);
    b.answer = Box::new(well);
    b.ask("store", Want::Restart);
    b.ready("store");
    b.took();
    b.ask("client", Want::Restart);
    let steps = b.took();
    assert!(!steps.contains(&CLOSE) && !steps.contains(&END_SESSIONS));
}

#[test]
fn what_an_ended_client_owes_is_tried_again_though_it_never_starts() {
    let deaf = |s: &Step| match s {
        Step::CloseSession { .. } | Step::EndSessionsAt { .. } => Outcome::NoAnswer,
        s => well(s),
    };
    let entries = || {
        let mut e = with_an_offer();
        e[1] = once(e[1].clone());
        e
    };
    // How often neither call has an answer, after the end itself.
    for misses in [0, 1, 2, 30] {
        let mut b = Boot::new(entries());
        b.go();
        b.ready("store");
        b.ready("client");
        b.answer = Box::new(deaf);
        b.fault("client");
        b.took();
        b.lines();
        for n in 0..=misses {
            b.pass(OWED_RETRY_MS - 1);
            assert!(b.took().is_empty(), "too soon");
            if n == misses {
                b.answer = Box::new(well);
            }
            b.pass(1);
            assert_eq!(b.took(), [CLOSE, END_SESSIONS], "try {n}");
            assert_eq!(b.lines().len(), if n == misses { 0 } else { 2 });
        }
        // Once each has its answer, nothing is owed.
        b.pass(10 * OWED_RETRY_MS);
        assert!(b.took().is_empty() && b.lines().is_empty());
        assert_eq!(b.state("store"), State::Running);
    }

    // One that has its answer isn't asked again with the other.
    let mut b = Boot::new(entries());
    b.go();
    b.ready("store");
    b.ready("client");
    b.answer = Box::new(deaf);
    b.fault("client");
    b.took();
    b.answer = Box::new(|s| match s {
        Step::EndSessionsAt { .. } => Outcome::NoAnswer,
        s => well(s),
    });
    b.pass(OWED_RETRY_MS);
    assert_eq!(b.took(), [CLOSE, END_SESSIONS]);
    b.pass(OWED_RETRY_MS);
    assert_eq!(b.took(), [END_SESSIONS]);
    // A server that ends meanwhile is owed nothing.
    b.fault("store");
    b.took();
    b.pass(10 * OWED_RETRY_MS);
    assert!(!b.took().contains(&END_SESSIONS));

    // Nor is one that had ended before.
    let mut b = Boot::new(entries());
    b.go();
    b.ready("store");
    b.ready("client");
    b.answer = Box::new(deaf);
    b.fault("client");
    b.fault("store");
    b.took();
    b.pass(10 * OWED_RETRY_MS);
    let steps = b.took();
    assert!(!steps.contains(&CLOSE) && !steps.contains(&END_SESSIONS));
    assert!(b.run_of("store") > 1, "it came back meanwhile");
}

/// A manager that answers each call just in time, but not all of them in the
/// time that it has for one, has failed.
#[test]
fn the_calls_of_one_start_share_their_managers_time() {
    // `mint`, two `allow`s and a duplicate, 5 s for all.
    for (each, starts) in [(1_250, true), (1_700, false), (4_900, false)] {
        let mut b = Boot::new(with_an_offer());
        b.go();
        let row = b.table.row(0).unwrap();
        for mark in [Mark::Announced, Mark::Offer(0), Mark::Ready] {
            row.latch(1, mark);
        }
        let mut left = 5_000u64;
        let began = b.now;
        for _ in 0..MOST {
            b.plan.read(b.now, &b.table);
            match b.plan.next(b.now) {
                Action::Step(step) => {
                    if let Step::Issue(run) = step {
                        b.table.row(run.entry).unwrap().open(run.run);
                    }
                    let outcome = match step {
                        Step::Mint { within_ms, .. }
                        | Step::Allow { within_ms, .. }
                        | Step::Duplicate { within_ms, .. } => {
                            assert_eq!(within_ms, left.max(1));
                            let took = within_ms.min(each);
                            b.now += took;
                            left -= took.min(left);
                            if took < each {
                                Outcome::NoAnswer
                            } else {
                                Outcome::Done
                            }
                        }
                        s => well(&s),
                    };
                    b.plan.done(b.now, outcome);
                }
                Action::Log(line) => b.log.push(line.text(&b.m).to_string()),
                Action::Wait { .. } => break,
            }
        }
        assert!(b.now - began <= 5_000, "{} ms", b.now - began);
        assert_eq!(b.state("client") == State::Running, starts, "{:?}", b.log);
        let failed = b
            .log
            .iter()
            .any(|l| l.starts_with("no answer from store run 1"));
        assert_eq!(failed, !starts);
    }
}

#[test]
fn a_wish_that_makes_no_sense_yet_is_refused() {
    let mut b = Boot::new(vec![
        after("a", &[]),
        after("b", &["a"]),
        after("c", &["b"]),
        on_request(after("driver", &[])),
    ]);
    b.go();
    b.lines();
    b.ask("a", Want::Start);
    b.ask("c", Want::Restart);
    b.ask("c", Want::Stop);
    b.ask("driver", Want::Stop);
    assert_eq!(
        b.lines(),
        [
            "can't start a: it starts in its turn",
            "can't restart c: it hasn't been started",
            "can't stop c: it hasn't been started",
            "can't stop driver: it hasn't been started",
        ]
    );
    // One that waits can be stopped, and the boot goes on past it.
    assert_eq!(b.state("b"), State::Waiting);
    b.ask("b", Want::Stop);
    assert_eq!(b.state("b"), State::Stopped(How::Stopped));
    assert_eq!(b.state("c"), State::Running);
    b.ask("driver", Want::Restart);
    assert_eq!(b.state("driver"), State::Running);
}

#[test]
fn a_wish_ends_a_critical_entry_without_a_reboot() {
    let mut b = Boot::new(vec![reboots(after("a", &[]))]);
    b.go();
    b.ready("a");
    b.ask("a", Want::Restart);
    assert_eq!((b.state("a"), b.run_of("a")), (State::Running, 2));
    // A fault that came first is a critical end all the same.
    b.table.row(0).unwrap().end(2, FAULT);
    b.ask("a", Want::Restart);
    assert_eq!(b.state("a"), State::Stopped(How::Fault(FAULT)));
    assert!(b.lines().iter().any(|l| l.starts_with("boot stopped")));
    // A stop by hand is what somebody wants.
    let mut b = Boot::new(vec![reboots(after("a", &[]))]);
    b.go();
    b.ask("a", Want::Stop);
    assert_eq!(b.state("a"), State::Stopped(How::Stopped));
    assert!(!b.lines().iter().any(|l| l.starts_with("boot stopped")));
}

/// An asker that saw a run end and asks for the next one gets it, however
/// its two news fall between B's own reads. Another thread writes the end
/// and then the wish, while B looks as fast as it can.
#[test]
fn a_wish_that_follows_an_end_is_never_taken_for_the_run_before() {
    const BOOTS: usize = 4;
    const RUNS: u16 = 4_000;
    /// For all of it: far more than the slowest machine needs.
    const MOST_TIME: Duration = Duration::from_secs(60);
    let begun = Instant::now();
    // Waits for the word to be `run`. False if it is [`RUNS`]: no more.
    let comes = |word: &AtomicU16, run: u16| {
        for turn in 0u64.. {
            match word.load(Acquire) {
                RUNS => return false,
                is if is == run => return true,
                _ if turn.is_multiple_of(1 << 10) => {
                    assert!(begun.elapsed() < MOST_TIME, "the other thread is gone");
                    std::thread::yield_now();
                }
                _ => std::hint::spin_loop(),
            }
        }
        false
    };
    for _ in 0..BOOTS {
        let mut b = Boot::new(vec![on_request(after("driver", &[]))]);
        b.ask("driver", Want::Start);
        let table = b.table.clone();
        // The run that is to end, and the last whose news are all there.
        let (end, told) = (AtomicU16::new(0), AtomicU16::new(0));
        let lost = std::thread::scope(|s| {
            s.spawn(|| {
                let row = table.row(0).unwrap();
                for run in (1..RUNS).take_while(|&run| comes(&end, run)) {
                    row.end(run, FAULT);
                    row.ask(Asker::Devices, Want::Start);
                    told.store(run, Release);
                }
            });
            let lost = (1..RUNS).find(|&run| {
                end.store(run, Release);
                while told.load(Acquire) != run && begun.elapsed() < MOST_TIME {
                    b.go();
                }
                b.go();
                b.lines();
                b.took();
                (b.run_of("driver"), b.state("driver")) != (run + 1, State::Running)
            });
            end.store(RUNS, Release);
            lost
        });
        assert_eq!(lost, None, "the wish after this run's end is lost");
    }
}

/// Nothing starts again: what the root server's policy says of an entry that
/// is past its bound.
struct Stays;

impl Policy for Stays {
    fn on_end(&mut self, _: u64, end: &End) -> Verdict {
        assert!(!end.critical);
        Verdict::GoOn
    }
}

/// Starts everything again, after a second.
struct Again(Vec<End>);

impl Policy for Again {
    fn on_end(&mut self, _: u64, end: &End) -> Verdict {
        self.0.push(*end);
        Verdict::Restart { after_ms: 1_000 }
    }
}

#[test]
fn a_policy_can_start_an_entry_again() {
    let m = manifest_of(vec![after("a", &[]), after("b", &["a"])]);
    let mut b = Boot::of(m, 1, Again(vec![]));
    b.go();
    b.fault("a");
    // b goes on waiting: a is to come back.
    b.pass(999);
    assert_eq!(b.state("b"), State::Waiting);
    assert_eq!(b.run_of("a"), 1);
    b.pass(1);
    assert_eq!((b.state("a"), b.run_of("a")), (State::Running, 2));
    b.ready("a");
    assert_eq!(b.state("b"), State::Running);
    b.ready("b");
    b.fault("a");
    // A stop calls the restart off.
    b.ask("a", Want::Stop);
    b.pass(10_000);
    assert!(matches!(b.state("a"), State::Stopped(_)));
}

#[test]
fn the_runs_of_an_entry_end_at_the_last_epoch() {
    let mut m = manifest_of(vec![after("a", &[])]);
    m.conditions = Seq::default();
    let mut b = Boot::of(m, 1, Again(vec![]));
    b.go();
    for run in 1..4_095 {
        assert_eq!(b.run_of("a"), run);
        b.fault("a");
        b.pass(1_000);
        b.lines();
        b.took();
    }
    assert_eq!((b.state("a"), b.run_of("a")), (State::Running, 4_095));
    b.fault("a");
    b.pass(100_000);
    let why = How::NotStarted(Why::RunsUsedUp);
    assert_eq!((b.state("a"), b.run_of("a")), (State::Stopped(why), 4_095));
    assert_eq!(b.lines().last().unwrap(), "boot complete: 0 entries");
    assert_eq!(b.go(), None);
}

#[test]
fn a_shutdown_starts_nothing_more() {
    let mut b = Boot::new(vec![after("a", &[]), after("b", &["a"]), after("c", &[])]);
    b.go();
    b.ready("a");
    b.ask("a", Want::Restart);
    assert_eq!(b.plan.started().collect::<Vec<_>>(), [1, 2, 0]);
    b.plan.no_more_starts();
    b.lines();
    b.ask("b", Want::Stop);
    b.ask("b", Want::Restart);
    assert_eq!(
        b.lines(),
        [
            "ended b run 1: stopped",
            "can't restart b: nothing starts any more",
        ]
    );
    assert_eq!(b.plan.started().collect::<Vec<_>>(), [2, 0]);
}

#[test]
fn a_step_is_given_until_it_is_done() {
    let mut b = Boot::new(vec![after("a", &[])]);
    let step = b.plan.next(0);
    assert_eq!(step, Action::Step(Step::Check { entry: 0 }));
    assert_eq!(b.plan.next(7), step);
    b.plan.done(7, Outcome::Done);
    assert_ne!(b.plan.next(7), step);
    // An outcome that nobody waits for changes nothing.
    let mut empty = Boot::new(vec![]);
    empty.plan.done(0, Outcome::Failed(1));
    assert_eq!(empty.go(), None);
}

#[test]
fn a_line_is_logged_before_the_next_step() {
    // b can start the moment a is late. A step may take long, and a may be
    // ready by the end of it: the line comes first, or it would be wrong.
    let mut b = Boot::new(vec![go_on(after("a", &[])), after("b", &["a"])]);
    b.go();
    b.now = 5_000;
    b.plan.read(b.now, &b.table);
    let first = b.plan.next(b.now);
    let late = Line::Late {
        run: r(0, 1),
        hold: false,
    };
    assert_eq!(first, Action::Log(late));
    let without = Line::Without { entry: 1, needs: 0 };
    assert_eq!(b.plan.next(b.now), Action::Log(without));
    let step = Step::Check { entry: 1 };
    assert_eq!(b.plan.next(b.now), Action::Step(step));
}

#[test]
fn trouble_in_an_end_is_logged_and_the_end_goes_on() {
    let mut b = Boot::new(vec![after("a", &[])]);
    b.go();
    b.lines();
    b.took();
    b.answer = Box::new(|_| Outcome::Failed(5));
    b.ask("a", Want::Stop);
    let lines = b.lines();
    assert_eq!(lines[0], "a: stopping its job failed with error 5");
    assert_eq!(lines[5], "a: ending its job failed with error 5");
    assert_eq!(b.took().len(), 6, "each step once");
}

#[test]
fn a_plan_needs_names_that_are_there() {
    let mut e = vec![after("a", &[]), after("b", &["a"])];
    e[1].waits = seq(vec![Wait::Ready(s("nobody"))]);
    let plan = |m: &Manifest<'static>, scale| Plan::new(m, scale, Supervisor::new(m, scale));
    assert!(plan(&manifest_of(e), 1).is_none());
    // The manifest that uses every part of the record.
    assert!(plan(&manifest(), 1).is_some());
    assert!(plan(&manifest(), 0).is_some(), "no scale is 1");
}

#[test]
fn a_plan_fits_the_boot_threads_stack() {
    // Of 256 KiB (`aspis_startup_block::layout::DEFAULT_STACK`).
    let size = size_of::<Plan>();
    println!("{size} octets");
    // C73's step 5 gave it the watchdog's state, and the time since when each
    // entry's run is to end.
    assert!(size <= 32 << 10, "{size}");
}

#[test]
fn a_process_can_be_made_to_fault() {
    let mut b = Boot::new(vec![
        after("a", &[]),
        after("b", &["a"]),
        on_request(after("driver", &[])),
    ]);
    b.go();
    // Nothing that has no process can.
    b.ask("b", Want::Fault);
    b.ask("driver", Want::Fault);
    assert_eq!(
        b.lines()[1..],
        [
            "can't fault b: it has no process that runs",
            "can't fault driver: it has no process that runs",
        ]
    );
    b.took();
    b.ask("a", Want::Fault);
    let run = Run {
        entry: b.at("a"),
        run: 1,
    };
    assert_eq!(b.took(), [Step::Fault(run)]);
    // It is one more fault for K, and nothing else says that it was asked
    // for. It isn't asked for twice.
    b.pass(100);
    assert!(b.took().is_empty() && b.lines().is_empty());
    b.fault("a");
    assert_eq!(
        b.lines()[0],
        "ended a run 1: fault 2 at 0x1000, syndrome 0x92"
    );
    b.ask("a", Want::Fault);
    assert_eq!(
        b.lines().last().unwrap(),
        "can't fault a: it has no process that runs"
    );

    // One that can't be made to is logged.
    b.answer = Box::new(|s| match s {
        Step::Fault(_) => Outcome::Failed(7),
        s => well(s),
    });
    b.ask("a", Want::Restart);
    b.ask("a", Want::Fault);
    let lines = b.lines();
    assert_eq!(
        lines.last().unwrap(),
        "a: making it fault failed with error 7"
    );
    assert_eq!(b.state("a"), State::Running);
}

#[test]
fn what_an_entry_waits_for_can_be_seen() {
    let mut client = after("client", &["b"]);
    client.waits = seq(vec![Wait::Ready(s("b")), Wait::Condition(s("gate-open"))]);
    let mut m = manifest_of(vec![
        after("a", &[]),
        after("b", &["a"]),
        client,
        after("last", &["client"]),
        on_request(after("driver", &["b"])),
    ]);
    m.conditions = seq(vec![condition("gate-open", "a")]);
    let mut b = Boot::scaled(m, 1);
    let waits = |b: &Boot, name: &str| b.plan.view(b.at(name)).unwrap().waits_on;
    let (a, second) = (b.at("a"), b.at("b"));
    b.go();
    assert_eq!(waits(&b, "a"), None);
    assert_eq!(waits(&b, "b"), Some(On::Ready(a)));
    // Its turn hasn't come, or nobody asked for it.
    assert_eq!(waits(&b, "client"), None);
    assert_eq!(waits(&b, "driver"), None);
    assert!(b.plan.view(b.at("driver")).unwrap().on_request);
    b.ask("driver", Want::Start);
    assert_eq!(waits(&b, "driver"), Some(On::Ready(second)));
    b.ready("a");
    assert_eq!(waits(&b, "client"), Some(On::Ready(second)));
    b.ready("b");
    assert_eq!(waits(&b, "client"), Some(On::Condition(0)));
    // The driver is late, and holds the boot: the next turn waits for it.
    b.pass(5_000);
    let driver = b.at("driver");
    b.meet("a");
    assert_eq!(b.state("client"), State::Waiting);
    assert_eq!(waits(&b, "client"), Some(On::Ready(driver)));
    b.ready("driver");
    b.ready("client");
    assert_eq!(b.state("last"), State::Running);
    assert_eq!(waits(&b, "last"), None);
}

/// Every end is seen once at least, before the next run ends, and none is seen
/// as another run's. A start that failed was a run, and an entry that couldn't
/// be started had none.
#[test]
fn how_the_last_run_ended_can_be_seen() {
    let of = |entries| Boot::scaled(manifest_of(entries), 1);
    let ended = |b: &Boot, name: &str| b.plan.view(b.at(name)).unwrap().last_end;
    let runs_again = |b: &mut Boot, run: u16| {
        for _ in 0..600 {
            if b.run_of("a") == run && b.state("a") == State::Running {
                return b.ready("a");
            }
            b.pass(100);
        }
        panic!("run {run} never came");
    };
    let mut b = of(vec![after("a", &[]), after("b", &["a"])]);
    b.go();
    assert_eq!(ended(&b, "a"), None);
    b.ready("a");
    b.ready("b");
    b.exit("a", 7);
    assert_eq!(ended(&b, "a"), Some((1, How::Exit(7))));
    runs_again(&mut b, 2);
    assert_eq!(ended(&b, "a"), Some((1, How::Exit(7))));
    assert_eq!(ended(&b, "b"), None);
    b.ask("a", Want::Restart);
    runs_again(&mut b, 3);
    assert_eq!(ended(&b, "a"), Some((2, How::Stopped)));

    // The first run's process can't be spawned.
    let mut b = of(vec![after("a", &[])]);
    b.answer = Box::new(|s| match s {
        Step::MakeJob { run, .. } if run.run == 1 => Outcome::Failed(9),
        s => well(s),
    });
    b.go();
    let first = true;
    let step = Step::MakeJob {
        run: r(0, 1),
        first,
    };
    let why = Why::Step(step, 9);
    assert_eq!(ended(&b, "a"), Some((1, How::NotStarted(why))));

    // An entry that needs more cores than there are.
    let mut few = go_on(after("a", &[]));
    few.fewest_cores = 8;
    let mut b = of(vec![few]);
    b.plan.on_cores(1);
    b.go();
    assert_eq!(
        b.state("a"),
        State::Stopped(How::NotStarted(Why::TooFewCores(8)))
    );
    assert_eq!(ended(&b, "a"), None);
}
