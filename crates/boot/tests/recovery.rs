// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How entries come back (ADR 0082, rules 1 and 2), by hand. `plan.rs` has
//! the rest of what the plan does, and `simulation.rs` runs all of it at
//! random.

mod common;

use std::sync::Arc;

use aspis_boot::badge::Run;
use aspis_boot::cells::{Asker, Table, Want};
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::supervise::Supervisor;
use aspis_interfaces::aspis::manager::v1::types::Status;
use common::boot::*;
use common::*;
use idl_rt::view::Seq;

/// The store of these tests, and its client.
const STORE: usize = 0;
const CLIENT: usize = 1;

/// A manager, and a client with a grant and an offered session of it. Both
/// are critical, or neither.
fn pair(both_critical: bool) -> Vec<Entry<'static>> {
    let mut store = after("store", &[]);
    store.serves = seq(vec![served("main", 100)]);
    let mut client = after("client", &["store"]);
    client.grants = seq(vec![grant("files", "store", "main")]);
    client.routes = seq(vec![offered("session", "store", 0, 3)]);
    let mut e = vec![store, client];
    for e in &mut e {
        e.critical = both_critical;
    }
    e
}

/// The same, and the client starts again with the store. Its own bound is
/// one restart.
fn tied(both_critical: bool) -> Vec<Entry<'static>> {
    let mut e = pair(both_critical);
    let mut g = grant("files", "store", "main");
    g.restart_with = true;
    e[CLIENT].grants = seq(vec![g]);
    e[CLIENT].restart_bound = Some(RestartBound {
        restarts: 1,
        window_ms: 60_000,
        backoff_ms: 100,
    });
    e
}

impl<P: Policy> Boot<P> {
    /// Lets `ms` pass, in which each process that starts is ready at once.
    fn live(&mut self, ms: u64) {
        for _ in 0..ms.div_ceil(100) {
            self.pass(100);
            for i in 0..self.m.entries.len() {
                let view = self.plan.view(i).unwrap();
                if view.state == State::Running && !view.up {
                    let name = self.m.entries.iter().nth(i).unwrap().name.to_string();
                    self.ready(&name);
                }
            }
        }
    }

    fn runs(&self, name: &str) -> bool {
        self.state(name) == State::Running
    }

    fn said(&self, line: &str) -> bool {
        self.log.iter().any(|l| l.contains(line))
    }

    /// How often the log has a line with this.
    fn times(&self, line: &str) -> usize {
        self.log.iter().filter(|l| l.contains(line)).count()
    }
}

const HALTED: &str = "is critical, and nothing more starts";

/// The three calls that a start makes at a manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Mint,
    Allow,
    Duplicate,
}

const CALLS: [Call; 3] = [Call::Mint, Call::Allow, Call::Duplicate];

fn is(step: &Step, call: Call) -> bool {
    matches!(
        (step, call),
        (Step::Mint { .. }, Call::Mint)
            | (Step::Allow { .. }, Call::Allow)
            | (Step::Duplicate { .. }, Call::Duplicate)
    )
}

/// Every case with a call and with a critical pair or another.
fn cases() -> impl Iterator<Item = (Call, bool)> {
    let of = |c| [(c, false), (c, true)];
    CALLS.into_iter().flat_map(of)
}

/// The store's process ends now, as K says.
fn end_store(table: &Arc<Table>, run: u16) {
    table.row(STORE).unwrap().end(run, FAULT);
}

#[test]
fn a_manager_that_hangs_once_costs_its_client_a_run() {
    for (call, critical) in cases() {
        let mut b = Boot::new(pair(critical));
        let mut hangs = true;
        b.answer = Box::new(move |s| match is(s, call) && std::mem::take(&mut hangs) {
            true => Outcome::NoAnswer,
            false => well(s),
        });
        b.live(200);
        assert!(b.said("client starts once store is ready"), "{call:?}");
        b.live(5_000);
        assert!(b.runs("store") && b.runs("client"), "{call:?} {critical}");
        assert_eq!((b.run_of("store"), b.run_of("client")), (2, 2));
        assert!(!b.said(HALTED));
        // It was the store's fault: the client has all of its restarts yet.
        for _ in 0..3 {
            b.fault("client");
            b.live(1_000);
            assert!(b.runs("client"), "{call:?} {critical}");
        }
    }
}

/// The same of dm and the process manager, which is never given up (ADR 0082, rule 1). dm
/// misses one answer, whichever of those that a process manager's end or start needs, and
/// answers all else at once, also whether it is alive. It is ended for a grant that
/// it doesn't give, so its next run comes, and the process manager with it. So it never stays
/// stopped, however often that happens, as long as dm is within its own bound.
#[test]
fn one_answer_that_dm_misses_leaves_the_process_manager_running() {
    type Is = fn(&Step) -> bool;
    let calls: [(Is, bool); 3] = [
        (|s| matches!(s, Step::Mint { .. }), true),
        (|s| matches!(s, Step::Allow { .. }), true),
        (|s| matches!(s, Step::EndSessionsAt { .. }), false),
    ];
    for (nth, (is_it, ends_dm)) in calls.into_iter().enumerate() {
        let mut dm = after("dm", &[]);
        dm.serves = seq(vec![served("main", 100)]);
        let mut manager = after("programs", &["dm"]);
        manager.executable = s(aspis_boot::programs::PROGRAMS_PROGRAM);
        manager.never_given_up = true;
        let mut pad = grant("pad", "dm", "main");
        pad.restart_with = true;
        manager.grants = seq(vec![pad]);
        for e in [&mut dm, &mut manager] {
            e.lifecycle = true;
            e.liveness_ms = Some(20_000);
            e.stop_within_ms = 200;
            e.serves = seq(vec![served("main", 100)]);
        }
        let mut b = Boot::new(vec![dm, manager]);
        // Each run of dm's has to give the process manager's grant once, and keeps it when the
        // shell alone ends.
        let ends = if ends_dm { "dm" } else { "programs" };
        for n in 0..50 {
            let missed = std::rc::Rc::new(std::cell::Cell::new(false));
            let told = missed.clone();
            b.answer = Box::new(move |s| match is_it(s) && !told.replace(true) {
                true => Outcome::NoAnswer,
                false => well(s),
            });
            if b.runs(ends) {
                b.fault(ends);
            }
            b.live(5_000);
            assert!(b.runs("dm") && b.runs("programs"), "{nth} {n}: {:?}", b.log);
            // Nothing had to end a session before the first run had ended.
            assert!(missed.get() || n == 0, "{nth} {n}");
            b.live(70_000);
        }
        let line = "no answer from dm run ";
        assert_eq!(b.times(line) >= 50, ends_dm, "{nth}: {}", b.times(line));
    }
}

#[test]
fn a_manager_that_hangs_each_time_ends_at_the_bound() {
    for (call, critical) in cases() {
        let mut b = Boot::new(pair(critical));
        b.answer = Box::new(move |s| match is(s, call) {
            true => Outcome::NoAnswer,
            false => well(s),
        });
        b.live(30_000);
        assert!(!b.runs("client"), "{call:?} {critical}");
        assert_eq!(b.run_of("store"), 4, "{call:?} {critical}");
        assert_eq!(b.run_of("client"), 4, "{call:?} {critical}");
        // Its rows of failed starts are full.
        let line = "client failed to start 4 times in a row, and ";
        assert_eq!(b.times(line), 1, "{:?}", b.log);
        assert_eq!(b.said(HALTED), critical, "{call:?}");
        // And nothing comes back by itself.
        b.lines();
        b.took();
        b.live(600_000);
        assert_eq!(b.took(), [], "{call:?} {critical}");
        if critical {
            continue;
        }
        // Somebody who starts both by hand gets both.
        b.answer = Box::new(well);
        b.ask("store", Want::Restart);
        b.live(200);
        b.ask("client", Want::Restart);
        b.live(200);
        assert!(b.runs("store") && b.runs("client"), "{call:?}");
    }
}

/// K's news of the end is there before the call returns, or comes while the
/// start is undone, or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum News {
    Before,
    InTheUndoing,
    Late,
}

#[test]
fn a_manager_that_ends_inside_a_call_costs_its_client_a_run() {
    let refused = Outcome::Failed(7);
    for (call, critical) in cases() {
        for answer in [Outcome::NoAnswer, refused] {
            for news in [News::Before, News::InTheUndoing, News::Late] {
                let case = format!("{call:?} {critical} {answer:?} {news:?}");
                let mut b = Boot::new(pair(critical));
                let table = b.table.clone();
                let mut called = false;
                b.answer = Box::new(move |s| {
                    let first = is(s, call) && !called;
                    called |= first;
                    let undone = matches!(s, Step::EndJob(r) if *r == r_client(1));
                    if first && news == News::Before || undone && news == News::InTheUndoing {
                        end_store(&table, 1);
                    }
                    if first { answer } else { well(s) }
                });
                b.live(100);
                // Without an answer the store ends anyway.
                let counted = answer == refused && news == News::Late;
                assert_eq!(
                    b.said("client starts once store is ready"),
                    !counted,
                    "{case}: {:?}",
                    b.log
                );
                if counted {
                    b.fault("store");
                }
                b.live(5_000);
                assert!(b.runs("store") && b.runs("client"), "{case}");
                assert_eq!(b.run_of("store"), 2, "{case}");
                assert!(!b.said(HALTED), "{case}");
                // Three restarts are left to it, or two.
                for n in 1..=4 {
                    b.fault("client");
                    b.live(1_000);
                    let left = 3 - usize::from(counted);
                    assert_eq!(b.runs("client"), n <= left, "{case}: {n}");
                }
            }
        }
    }
}

fn r_client(run: u16) -> Run {
    r(CLIENT, run)
}

/// A client that runs, and has a plain grant of a store that takes long to
/// start: its ends are too far apart for its own window.
fn slow_store(both_critical: bool) -> Vec<Entry<'static>> {
    let mut e = pair(both_critical);
    e[STORE].ready_within_ms = 30_000;
    e[CLIENT].routes = Seq::default();
    e
}

impl Boot {
    /// For an hour, the store is ready 29 s after each of its starts.
    fn an_hour_of_slow_starts(&mut self) {
        for _ in 0..3_600 / 29 {
            self.pass(29_000);
            if self.runs("store") {
                self.ready("store");
            }
        }
    }
}

/// The store ends once, and none of its later runs gives the running client
/// its grant again. Nothing is wrong with the client, and yet the store can't
/// be ended for that for ever.
#[test]
fn a_manager_that_never_grants_again_is_ended_as_often_as_the_bound_says() {
    for call in [Call::Mint, Call::Allow] {
        for (critical, restarts) in [(false, 3), (true, 3), (false, 1), (true, 5)] {
            let case = format!("{call:?} {critical} {restarts}");
            let mut e = slow_store(critical);
            e[CLIENT].restart_bound = Some(RestartBound {
                restarts,
                window_ms: 60_000,
                backoff_ms: 100,
            });
            let mut b = Boot::new(e);
            b.live(200);
            assert!(b.runs("client"), "{case}");
            b.answer = Box::new(move |s| match is(s, call) {
                true => Outcome::NoAnswer,
                false => well(s),
            });
            b.fault("store");
            b.lines();
            b.an_hour_of_slow_starts();
            let hung = b.times("no answer from store");
            assert_eq!(hung, restarts as usize + 1, "{case}: {:?}", b.log);
            // The client is ended for it, once.
            assert_eq!(b.state("client"), State::Stopped(How::Ungranted(STORE)));
            assert_eq!(b.run_of("client"), 1, "{case}");
            assert!(b.said("ended client run 1: store never gave it its grants again"));
            let end = ["stays stopped", "is critical"][usize::from(critical)];
            let times = restarts + 1;
            let line =
                format!("client was left without its grants {times} times in a row, and {end}");
            assert_eq!(b.times(&line), 1, "{case}: {:?}", b.log);
            assert_eq!(b.said(HALTED), critical, "{case}");
            // And the store serves the others.
            assert_eq!(b.runs("store"), !critical, "{case}");
            if critical {
                continue;
            }
            b.answer = Box::new(well);
            b.ask("client", Want::Restart);
            b.live(200);
            assert!(b.runs("client"), "{case}");
        }
    }
}

/// Each run of the store answers one of its two clients, and hangs for the
/// other. So neither is without its grants twice in a row, and still no run
/// has served both.
#[test]
fn a_manager_that_hangs_for_one_client_after_the_other_is_no_way_out() {
    let mut e = slow_store(false);
    let mut second = e[CLIENT].clone();
    second.name = s("second");
    e.push(second);
    let mut b = Boot::new(e);
    b.live(200);
    assert!(b.runs("client") && b.runs("second"));
    let table = b.table.clone();
    b.answer = Box::new(move |s| {
        let Step::Mint { client, .. } = s else {
            return well(s);
        };
        // `client` is asked first. Runs with an odd number answer it.
        let run = (1..100).find(|&r| table.row(STORE).unwrap().latched(r).is_some());
        let odd = run.expect("a run of the store") % 2 == 1;
        match (*client == CLIENT) != odd {
            true => Outcome::NoAnswer,
            false => well(s),
        }
    });
    b.fault("store");
    b.an_hour_of_slow_starts();
    let hung = b.times("no answer from store");
    assert!((4..=8).contains(&hung), "{hung}: {:?}", b.log);
    assert!(b.runs("store"));
    assert!(!b.runs("client") || !b.runs("second"));
}

/// A run of the store that gives everything again ends the row.
#[test]
fn a_manager_that_grants_again_now_and_then_costs_no_client() {
    let mut b = Boot::new(slow_store(true));
    b.live(200);
    for _ in 0..20 {
        for hangs in [true, true, true, false] {
            b.answer = Box::new(move |s| match hangs && is(s, Call::Mint) {
                true => Outcome::NoAnswer,
                false => well(s),
            });
            if b.runs("store") && b.plan.view(STORE).unwrap().up {
                b.fault("store");
            }
            b.pass(29_000);
            b.ready("store");
        }
        assert!(b.runs("store") && b.runs("client"), "{:?}", b.log);
        // Its own window forgets.
        b.pass(100_000);
    }
    assert_eq!(b.run_of("client"), 1);
}

/// One that is up and says no is no other run's matter: the client's starts
/// fail, and count.
#[test]
fn a_manager_that_refuses_is_asked_as_often_as_the_bound_says() {
    for (call, critical) in cases() {
        let mut b = Boot::new(pair(critical));
        b.answer = Box::new(move |s| match is(s, call) {
            true => Outcome::Failed(4),
            false => well(s),
        });
        b.live(600_000);
        assert_eq!((b.run_of("store"), b.run_of("client")), (1, 4));
        assert!(b.runs("store") && !b.runs("client"));
        assert!(!b.said("client starts once"), "it waits for nothing");
        assert_eq!(b.said(HALTED), critical, "{call:?}");
        assert!(b.said("client ended 4 times in 60 s, and "));
    }
}

#[test]
fn a_client_ends_with_its_managers_run_and_starts_again_uncounted() {
    for critical in [false, true] {
        let mut b = Boot::new(tied(critical));
        b.live(200);
        for run in 1..10 {
            assert_eq!((b.run_of("store"), b.run_of("client")), (run, run));
            assert!(b.runs("client"));
            b.lines();
            b.took();
            b.fault("store");
            // It is stopped by then, and waits, however long that takes.
            assert_eq!(b.state("client"), State::Waiting);
            assert!(b.said(&format!("ended client run {run}: stopped")));
            // The store is rarely away long enough to be past its bound.
            b.live(25_000);
            // The new run has no grant for the old client.
            let mints = b.took();
            let mints = mints.iter().filter(|s| is(s, Call::Mint)).count();
            assert_eq!(mints, 1, "one start, one grant");
        }
        // One end of its own is within its bound, and two aren't.
        b.fault("client");
        b.live(500);
        assert!(b.runs("client"));
        b.fault("client");
        b.live(500);
        assert!(!b.runs("client"));
        assert_eq!(b.said(HALTED), critical);
    }
}

/// The client faults on a page of a store that has ended, and K tells of the
/// client first. B learns of the store before all of the client is undone.
#[test]
fn a_client_that_faults_before_the_news_of_its_managers_end_isnt_blamed() {
    for critical in [false, true] {
        let mut b = Boot::new(tied(critical));
        b.live(200);
        for run in 1..10 {
            assert_eq!((b.run_of("store"), b.run_of("client")), (run, run));
            let table = b.table.clone();
            b.answer = Box::new(move |s| {
                if *s == Step::Teardown(r_client(run)) {
                    end_store(&table, run);
                }
                well(s)
            });
            b.lines();
            b.fault("client");
            let end = format!("ended client run {run}: fault");
            assert!(b.log[0].starts_with(&end), "{:?}", b.log);
            b.live(25_000);
            assert!(b.runs("store") && b.runs("client"), "{:?}", b.log);
        }
    }
}

/// Its page faults end at their deadline, which is before the store is ended.
/// That end counts. Its next start finds out about the store, if it calls it.
/// A grant that the store's run gave holds for the entry's next run too, so
/// only an offered session needs a call.
#[test]
fn a_client_that_faults_while_its_manager_hangs_is_blamed_once() {
    for critical in [false, true] {
        for has_session in [false, true] {
            let mut e = tied(critical);
            if !has_session {
                e[CLIENT].routes = Seq::default();
            }
            let mut b = Boot::new(e);
            b.live(200);
            let table = b.table.clone();
            b.answer = Box::new(move |s| match s {
                // Nothing that the first run is asked is answered.
                Step::EndSessionsAt { .. } | Step::CloseSession { .. } | Step::Duplicate { .. }
                    if table.row(STORE).unwrap().latched(1).is_some() =>
                {
                    Outcome::NoAnswer
                }
                _ => well(s),
            });
            b.fault("client");
            b.live(5_000);
            if !has_session {
                assert_eq!((b.run_of("store"), b.run_of("client")), (1, 2));
                assert!(b.runs("client"), "it may fault again");
                b.fault("store");
                b.live(5_000);
            }
            assert!(b.runs("store") && b.runs("client"), "{:?}", b.log);
            assert_eq!((b.run_of("store"), b.run_of("client")), (2, 3));
            assert!(!b.said(HALTED));
            assert_eq!(b.said("client starts once store is ready"), has_session);
            // Its bound is one restart, so one more end is too many.
            b.fault("client");
            b.live(5_000);
            assert!(!b.runs("client"));
            assert_eq!(b.said(HALTED), critical);
        }
    }
}

/// Without the mark in its grant a client goes on, and is given a new grant.
#[test]
fn a_client_without_the_mark_outlives_its_manager() {
    let mut b = Boot::new(pair(false));
    b.live(200);
    b.took();
    b.fault("store");
    b.live(1_000);
    assert_eq!((b.run_of("store"), b.run_of("client")), (2, 1));
    assert!(b.took().iter().any(|s| is(s, Call::Mint)));
}

/// A stop goes before what its manager does to it.
#[test]
fn a_client_that_somebody_stops_stays_stopped() {
    let mut b = Boot::new(tied(false));
    b.live(200);
    // Both at once.
    let row = b.table.row(CLIENT).unwrap();
    row.ask(Asker::Monitor, Want::Stop);
    b.fault("store");
    b.live(30_000);
    assert!(b.runs("store") && !b.runs("client"));
    // Also one that comes after the client's own end, and before its restart.
    b.ask("client", Want::Restart);
    b.live(200);
    assert!(b.runs("client"));
    let table = b.table.clone();
    b.answer = Box::new(move |s| {
        if matches!(s, Step::EndJob(run) if run.entry == CLIENT) {
            let row = table.row(CLIENT).unwrap();
            row.ask(Asker::Monitor, Want::Stop);
        }
        well(s)
    });
    b.fault("client");
    b.live(30_000);
    assert!(!b.runs("client"));
}

#[test]
fn an_entry_starts_once_what_it_lacked_is_there() {
    // A manager that comes up late: the client's own wait is for something
    // else.
    let mut e = pair(false);
    e[STORE].on_late = OnLate::GoOn;
    e[CLIENT].waits = Seq::default();
    let mut b = Boot::new(e);
    b.pass(5_000);
    let lines = b.lines();
    let why = How::NotStarted(Why::Manager(STORE));
    assert_eq!(b.state("client"), State::Stopped(why));
    assert_eq!(
        lines[lines.len() - 3..],
        [
            "not started client: it needs store, which isn't ready",
            "client starts once store is ready",
            "boot complete: 0 entries",
        ]
    );
    b.ready("store");
    assert!(b.runs("client"));

    // Somebody who stops it calls that off.
    for wish in [None, Some(Want::Stop)] {
        let mut e = pair(false);
        e[STORE].on_late = OnLate::GoOn;
        e[CLIENT].waits = Seq::default();
        let mut b = Boot::new(e);
        b.pass(5_000);
        if let Some(want) = wish {
            b.ask("client", want);
        }
        b.ready("store");
        assert_eq!(b.runs("client"), wish.is_none());
    }

    // A condition.
    let mut waits = after("waits", &[]);
    waits.waits = seq(vec![Wait::Condition(s("open"))]);
    let mut m = manifest_of(vec![go_on(after("gate", &[])), waits]);
    m.conditions = seq(vec![condition("open", "gate")]);
    let policy = Supervisor::new(&m, 1);
    let mut b = Boot::of(m, 1, policy);
    b.go();
    b.ready("gate");
    b.pass(30_000);
    assert!(b.said("waits starts once the condition open holds"));
    assert!(!b.runs("waits"));
    b.meet("gate");
    assert!(b.runs("waits"));
}

#[test]
fn nothing_that_lacks_something_starts_after_a_reboot() {
    let mut e = pair(false);
    e[STORE].on_late = OnLate::GoOn;
    e[CLIENT].waits = Seq::default();
    e.push(critical(after("last", &[])));
    e[2].class = Class::Reboot;
    let mut b = Boot::new(e);
    b.pass(5_000);
    assert!(b.runs("last") && b.said("client starts once store is ready"));
    b.fault("last");
    assert!(b.said("boot stopped: last is critical, and nothing more starts"));
    b.ready("store");
    b.pass(100_000);
    assert!(!b.runs("client"));
}

/// A critical entry, the device manager after it, the power key's driver, and
/// another driver. What waits for `first` waits for the whole boot.
fn with_a_key() -> Vec<Entry<'static>> {
    let mut manager = critical(after("manager", &["first"]));
    manager.routes = seq(vec![route("authority", Resource::DeviceAuthority)]);
    let mut key = on_request(after("key", &[]));
    key.routes = seq(vec![route("power", Resource::PowerKey)]);
    key.stops = StopPhase::Last;
    vec![
        critical(after("first", &[])),
        manager,
        key,
        on_request(after("disk", &[])),
        after("last", &[]),
    ]
}

/// The first entry ends as often as it takes.
fn give_up(b: &mut Boot, name: &str) {
    for _ in 0..4 {
        b.fault(name);
        b.pass(1_000);
    }
    assert!(b.said("is critical, and nothing more starts"));
}

/// The device manager's turn never came, since it waits for the entry that
/// failed. It starts all the same, and then the power key's driver, which it
/// asks for. Nothing else does, and no end brings a second start.
#[test]
fn the_power_key_works_in_a_node_that_stays() {
    let mut b = Boot::new(with_a_key());
    b.go();
    give_up(&mut b, "first");
    // The node may still be about to reset.
    b.pass(1_000);
    assert!(!b.runs("manager"));
    b.ask("disk", Want::Start);
    assert!(b.said("can't start disk: nothing starts any more"));

    b.plan.stays(b.now);
    b.go();
    assert!(b.said("starting manager without first, which isn't ready"));
    assert!(b.runs("manager") && !b.runs("key"));
    b.ready("manager");
    for name in ["disk", "key", "first"] {
        b.ask(name, Want::Start);
    }
    b.ask("last", Want::Restart);
    b.ready("key");
    assert!(b.said("ready key run 1"));
    b.pass(1_000_000);
    let runs = |b: &Boot| ["first", "manager", "key", "disk", "last"].map(|n| b.runs(n));
    assert_eq!(runs(&b), [false, true, true, false, false]);

    // Each has had its start. The end of a critical one is no second stop.
    b.lines();
    b.fault("key");
    b.fault("manager");
    b.ask("key", Want::Start);
    b.pass(1_000_000);
    assert_eq!(runs(&b), [false; 5]);
    assert_eq!((b.run_of("manager"), b.run_of("key")), (1, 1));
    assert!(b.said("can't start key: nothing starts any more"));
    assert!(!b.said("is critical"));
}

/// The boot has stopped, and the root server hasn't said yet that the node
/// stays. The device manager asks for each driver once, so a request that comes
/// just then must not be lost.
#[test]
fn a_request_just_before_a_node_stays_isnt_lost() {
    for calls_it_off in [false, true] {
        let mut b = Boot::new(with_a_key());
        b.go();
        b.ready("first");
        b.ready("manager");
        give_up(&mut b, "first");
        b.ask("disk", Want::Start);
        b.ask("key", Want::Start);
        assert!(b.said("can't start key: nothing starts any more"));
        assert!(!b.runs("key"));
        if calls_it_off {
            b.ask("key", Want::Stop);
        }

        b.plan.stays(b.now);
        b.pass(1_000_000);
        assert_eq!((b.runs("key"), b.runs("disk")), (!calls_it_off, false));
        // Whoever asks after that has it.
        b.ask("key", Want::Start);
        assert!(b.runs("manager") && b.runs("key") && !b.runs("disk"));
        assert_eq!((b.run_of("manager"), b.run_of("key")), (1, 1));
    }
}

/// The usual case: both run when the node stops. Each has a start left for when
/// its run ends, however it ends, and only one.
#[test]
fn what_runs_in_a_node_that_stays_starts_once_more() {
    let up = || {
        let mut b = Boot::new(with_a_key());
        b.stays = true;
        b.go();
        b.ready("first");
        b.ready("manager");
        b.ask("key", Want::Start);
        b.ready("key");
        b
    };
    let mut b = up();
    give_up(&mut b, "first");
    b.pass(1_000_000);
    let runs = |b: &Boot| (b.run_of("manager"), b.run_of("key"));
    assert_eq!(runs(&b), (1, 1));
    // One that says that it failed is ended, since it can start again.
    b.report("key", Status::FAILED, 7);
    b.go();
    b.fault("manager");
    b.pass(1_000_000);
    assert_eq!(runs(&b), (2, 2));
    // The device manager's second run isn't ready, and goes on: nothing would
    // replace it.
    assert!(b.runs("key") && b.runs("manager"));
    b.fault("key");
    b.fault("manager");
    b.pass(1_000_000);
    assert_eq!(runs(&b), (2, 2));
    assert!(!b.runs("key") && !b.runs("manager"));

    // A run that never gets ready is ended as long as another can follow.
    let mut b = Boot::new(with_a_key());
    b.stays = true;
    b.go();
    b.ready("first");
    b.ready("manager");
    b.ask("key", Want::Start);
    give_up(&mut b, "first");
    b.pass(1_000_000);
    assert!(b.said("given up key run 1: not ready after") && b.runs("key"));
    assert_eq!(runs(&b), (1, 2));

    // Both ended before B saw that the boot stops.
    let mut b = up();
    for _ in 0..3 {
        b.fault("first");
        b.pass(1_000);
    }
    let table = b.table.clone();
    for (entry, run) in [(0, 4), (1, 1), (2, 1)] {
        table.row(entry).unwrap().end(run, FAULT);
    }
    b.pass(1_000_000);
    assert!(b.said("boot stopped: first is critical, and nothing more starts"));
    assert_eq!((runs(&b), b.runs("key")), ((2, 2), true));

    // One that somebody stops waits until somebody asks.
    let mut b = up();
    give_up(&mut b, "first");
    b.ask("key", Want::Stop);
    b.pass(1_000_000);
    assert!(!b.runs("key"));
    b.ask("key", Want::Start);
    assert_eq!((runs(&b), b.runs("key")), ((1, 2), true));

    // A stop, and then a start in the moment before the node stays.
    let mut b = up();
    for _ in 0..3 {
        b.fault("first");
        b.pass(1_000);
    }
    b.table.row(0).unwrap().end(4, FAULT);
    while !b.said("nothing more starts") {
        b.plan.read(b.now, &b.table);
        match b.plan.next(b.now) {
            Action::Step(step) => {
                let outcome = well(&step);
                b.plan.done(b.now, outcome);
            }
            Action::Log(line) => b.log.push(line.text(&b.m).to_string()),
            Action::Wait { .. } => panic!("the boot goes on"),
        }
    }
    for want in [Want::Stop, Want::Start] {
        b.table.row(2).unwrap().ask(Asker::Monitor, want);
        b.plan.read(b.now, &b.table);
    }
    b.plan.stays(b.now);
    b.pass(1_000_000);
    assert_eq!((runs(&b), b.runs("key")), ((1, 2), true));
}

/// The entry that the node stays for gets no other start. What runs goes on,
/// and a driver that waits to start again does.
#[test]
fn a_node_that_stays_for_its_device_manager_keeps_the_keys_driver() {
    for ends in [false, true] {
        let mut b = Boot::new(with_a_key());
        b.go();
        b.ready("first");
        b.ready("manager");
        b.ask("key", Want::Start);
        b.ready("key");
        for _ in 0..3 {
            b.fault("manager");
            b.pass(1_000);
        }
        if ends {
            b.fault("key");
            assert!(!b.runs("key"));
        }
        b.stays = true;
        b.fault("manager");
        b.pass(1_000_000);
        assert!(b.said("boot stopped: manager is critical, and nothing more starts"));
        assert!(b.runs("key") && !b.runs("manager"));
        assert_eq!(
            (b.run_of("manager"), b.run_of("key")),
            (4, 1 + u16::from(ends))
        );
    }
}

/// A start under way goes on, and a late entry that holds the boot holds
/// neither of the two.
#[test]
fn a_last_start_is_held_up_by_nobody() {
    let mut e = with_a_key();
    e.insert(1, after("holds", &[]));
    let mut b = Boot::new(e);
    b.go();
    // It is late, and the device manager's turn is held.
    b.pass(6_000);
    b.ready("first");
    assert!(b.said("late holds run 1: not ready in time, holding the boot"));
    assert!(!b.runs("manager"));
    b.stays = true;
    give_up(&mut b, "first");
    assert!(b.runs("manager") && b.runs("holds"));

    // The boot stops in the middle of the device manager's start.
    let mut b = Boot::new(with_a_key());
    b.stays = true;
    b.go();
    for _ in 0..3 {
        b.fault("first");
        b.pass(1_000);
    }
    let table = b.table.clone();
    b.answer = Box::new(move |step| {
        if let Step::Lend(Run { entry: 1, .. }) = step {
            table.row(0).unwrap().end(4, FAULT);
        }
        well(step)
    });
    b.took();
    b.ready("first");
    assert!(b.said("boot stopped: first is critical, and nothing more starts"));
    assert_eq!((b.runs("manager"), b.run_of("manager")), (true, 1));
    let steps = b.took();
    let at = |s: Step| steps.iter().position(|x| *x == s).expect("a step");
    let lent = at(Step::Lend(r(1, 1)));
    let ends = at(Step::EndJob(r(0, 4)));
    assert!(lent < ends && ends < at(Step::Issue(r(1, 1))));
}

#[test]
fn a_run_that_says_it_failed_is_ended() {
    let mut b = Boot::new(vec![after("a", &[])]);
    b.live(200);
    // Something milder before B looks doesn't take it back.
    b.report("a", Status::FAILED, 7);
    b.report("a", Status::DEGRADED, 1);
    b.go();
    let how = How::Failed(7);
    assert_eq!(b.state("a"), State::Stopped(how));
    assert!(b.said("ended a run 1: it reported that it failed, detail 7"));
    b.live(1_000);
    assert_eq!((b.runs("a"), b.run_of("a")), (true, 2));
    // What ended it by itself says more.
    b.report("a", Status::FAILED, 7);
    b.fault("a");
    assert!(matches!(b.state("a"), State::Stopped(How::Fault(_))));
}

/// A task says that it failed, and exits with 0. Whether B looks in between or
/// only after both, it has failed.
#[test]
fn a_task_that_says_it_failed_hasnt_succeeded_by_its_exit() {
    for critical_one in [false, true] {
        for looks in [true, false] {
            let mut task = after("task", &[]);
            (task.class, task.critical) = (Class::Once, critical_one);
            let mut b = Boot::new(vec![task, after("next", &["task"])]);
            b.go();
            assert!(b.runs("task") && !b.runs("next"));
            b.report("task", Status::FAILED, 7);
            if looks {
                b.go();
            }
            b.exit("task", 0);
            assert_eq!(b.state("task"), State::Stopped(How::Failed(7)));
            assert!(b.said("ended task run 1: it reported that it failed, detail 7"));
            assert_eq!(b.said(HALTED), critical_one, "{looks}: {:?}", b.log);
            assert_eq!(b.runs("next"), !critical_one);
        }
        // An exit that says more stays, and one without a report is a success.
        for (failed, status) in [(true, 9), (false, 0)] {
            let mut task = after("task", &[]);
            (task.class, task.critical) = (Class::Once, critical_one);
            let mut b = Boot::new(vec![task]);
            b.go();
            if failed {
                b.report("task", Status::FAILED, 7);
            }
            b.exit("task", status);
            assert_eq!(b.state("task"), State::Stopped(How::Exit(status)));
            assert_eq!(b.said(HALTED), critical_one && failed);
        }
    }
}

#[test]
fn a_run_whose_job_was_cut_off_is_ended() {
    let mut b = Boot::new(vec![after("a", &[]), after("b", &[])]);
    b.live(200);
    // Both before B looks.
    for entry in 0..2 {
        b.table.row(entry).unwrap().cut_off(1);
    }
    b.go();
    for name in ["a", "b"] {
        assert_eq!(b.state(name), State::Stopped(How::CutOff));
        let line = format!("ended {name} run 1: the memory server cut it off");
        assert!(b.said(&line), "{:?}", b.log);
    }
    b.live(1_000);
    for name in ["a", "b"] {
        assert_eq!((b.runs(name), b.run_of(name)), (true, 2));
    }
    // Also when nothing starts any more: it can't run without its memory.
    b.plan.no_more_starts();
    b.report("a", Status::FAILED, 7);
    b.table.row(1).unwrap().cut_off(2);
    b.go();
    assert!(
        b.runs("a"),
        "it would be for good, and it may do some of its work"
    );
    assert_eq!(b.state("b"), State::Stopped(How::CutOff));
}

#[test]
fn a_run_that_is_never_ready_is_given_up() {
    let mut b = Boot::new(vec![after("a", &[])]);
    b.pass(19_999);
    assert_eq!((b.runs("a"), b.run_of("a")), (true, 1));
    assert!(b.said("late a run 1"));
    b.pass(1);
    assert!(b.said("given up a run 1: not ready after 20 s, ending it"));
    assert_eq!(b.state("a"), State::Stopped(How::Unanswering));
    // Such starts come too far apart for the window, and fill the row.
    b.pass(300_000);
    assert_eq!(b.run_of("a"), 4);
    assert!(b.said("a failed to start 4 times in a row, and stays stopped"));
    assert!(!b.runs("a"));
}

#[test]
fn a_run_that_says_it_waits_has_its_time_after_that() {
    let mut b = Boot::new(vec![after("a", &[]), on_request(after("b", &[]))]);
    b.pass(10_000);
    b.report("a", Status::WAITING, 0);
    b.pass(1_000_000);
    assert_eq!((b.runs("a"), b.run_of("a")), (true, 1));
    // B looks when it says something else.
    b.report("a", Status::RUNNING, 0);
    b.go();
    b.pass(19_999);
    assert_eq!((b.runs("a"), b.run_of("a")), (true, 1));
    b.pass(1);
    assert_eq!(b.state("a"), State::Stopped(How::Unanswering));
}

#[test]
fn a_task_and_a_run_that_nothing_would_replace_have_their_time() {
    let mut task = after("task", &[]);
    task.class = Class::Once;
    let mut b = Boot::new(vec![go_on(task), after("a", &[])]);
    b.pass(10_000);
    b.plan.no_more_starts();
    b.pass(1_000_000);
    assert!(b.runs("task") && b.runs("a"));
}

#[test]
fn a_crash_loop_ends_at_the_bound() {
    for critical_one in [false, true] {
        let mut a = after("a", &[]);
        a.critical = critical_one;
        let mut b = Boot::new(vec![a]);
        for wait in [100, 200, 400] {
            b.go();
            b.ready("a");
            b.fault("a");
            b.pass(wait - 1);
            assert!(!b.runs("a"));
            b.pass(1);
            assert!(b.runs("a"), "after {wait} ms");
        }
        b.ready("a");
        b.fault("a");
        let end = ["stays stopped", "is critical"][usize::from(critical_one)];
        assert!(b.said(&format!("a ended 4 times in 60 s, and {end}")));
        assert_eq!(b.said(HALTED), critical_one);
        b.pass(1_000_000);
        assert_eq!((b.runs("a"), b.run_of("a")), (false, 4));
    }
}

/// A client that has an offered session of the store, and no grant of it.
fn offered_alone(class: Class) -> Vec<Entry<'static>> {
    let mut e = pair(false);
    e[CLIENT].grants = Seq::default();
    e[CLIENT].class = class;
    e
}

/// The next run of the server doesn't know the session, and nothing lets the
/// client bind again: only a start gives it another.
#[test]
fn a_client_with_an_offered_session_alone_starts_again_with_its_server() {
    let mut b = Boot::new(offered_alone(Class::Restart));
    b.live(200);
    for run in 2..5 {
        // Apart enough for the store's own bound.
        b.live(70_000);
        b.took();
        b.lines();
        b.fault("store");
        b.live(2_000);
        assert_eq!((b.run_of("store"), b.run_of("client")), (run, run));
        assert!(b.runs("store") && b.runs("client"));
        let steps = b.took();
        let ends = steps
            .iter()
            .position(|s| *s == Step::EndJob(r_client(run - 1)));
        let asks = steps.iter().position(|s| is(s, Call::Duplicate));
        assert!(ends.expect("it ends") < asks.expect("it gets another"));
        // The old one went with the store's run.
        let closed = |s: &Step| matches!(s, Step::CloseSession { .. });
        assert!(!steps.iter().any(closed));
        assert!(!b.said("client ended"), "it isn't blamed: {:?}", b.log);
    }
}

/// Its own end is one like any other, and the session is closed once.
#[test]
fn a_client_with_an_offered_session_alone_is_blamed_for_its_own_end() {
    let mut b = Boot::new(offered_alone(Class::Restart));
    b.live(200);
    b.took();
    for _ in 0..4 {
        b.fault("client");
        b.live(2_000);
    }
    assert!(b.said("client ended 4 times in 60 s, and stays stopped"));
    assert_eq!((b.run_of("store"), b.run_of("client")), (1, 4));
    let closed = |s: &&Step| matches!(s, Step::CloseSession { .. });
    assert_eq!(b.took().iter().filter(closed).count(), 4);
}

/// One with a grant that isn't `restart_with` binds again on it. And of a task,
/// or of an entry whose every end is a reboot, nothing would be started again.
#[test]
fn who_binds_again_or_isnt_started_again_outlives_an_offered_session() {
    let others = [Class::Once, Class::Reboot].map(|class| {
        let mut e = offered_alone(class);
        for e in e.iter_mut().filter(|_| class == Class::Reboot) {
            e.critical = true;
        }
        e
    });
    for entries in [pair(false)].into_iter().chain(others) {
        let mut b = Boot::new(entries);
        b.live(200);
        b.fault("store");
        b.live(5_000);
        assert_eq!((b.run_of("store"), b.run_of("client")), (2, 1));
        assert!(b.runs("store") && b.runs("client"));
    }
}
