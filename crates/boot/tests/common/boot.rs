// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A boot by hand, for the tests of the plan: one step, one end and one wish
//! at a time.

#![allow(dead_code)]

use std::sync::Arc;

use aspis_boot::badge::Run;
use aspis_boot::cells::{Asker, Fault, Mark, Report, Table, Want};
use aspis_boot::check::{Cores, DISK_KEY_PROGRAM, Flavor, Inputs, SLOT_KEY_PROGRAM, check};
use aspis_boot::manifest::types::*;
use aspis_boot::plan::*;
use aspis_boot::supervise::Supervisor;
use aspis_interfaces::aspis::manager::v1::types::Status;

use super::*;

/// More steps and lines than any test here makes without news.
pub const MOST: usize = 10_000;

pub type Answer = Box<dyn FnMut(&Step) -> Outcome>;

/// A boot whose steps all go well, unless `answer` says otherwise.
pub struct Boot<P: Policy = Supervisor> {
    pub m: Manifest<'static>,
    pub plan: Plan<P>,
    /// Shared with the threads that write to it, in one test.
    pub table: Arc<Table>,
    pub now: u64,
    /// The root server's count of restores.
    pub restores: u64,
    pub steps: Vec<Step>,
    pub log: Vec<String>,
    pub answer: Answer,
    /// Whether the node stays as it is where others reboot.
    pub stays: bool,
}

/// Every step's outcome when all goes well. The process ends by a fault.
pub fn well(step: &Step) -> Outcome {
    match step {
        Step::ReadExit(_) => Outcome::Exit(None),
        _ => Outcome::Done,
    }
}

impl Boot {
    pub fn new(entries: Vec<Entry<'static>>) -> Boot {
        Boot::scaled(manifest_of(entries), 1)
    }

    /// A boot with the root server's policy, whose deadlines are multiplied.
    pub fn scaled(m: Manifest<'static>, scale: u32) -> Boot {
        let policy = Supervisor::new(&m, scale);
        Boot::of(m, scale, policy)
    }
}

impl<P: Policy> Boot<P> {
    pub fn of(m: Manifest<'static>, scale: u32, policy: P) -> Boot<P> {
        let inputs = Inputs {
            executable: &|_| true,
            data: &|_| false,
            cores: Cores::Any,
            flavor: Flavor::Test,
            spawn: None,
        };
        check(&m, &inputs).expect("the manifest passes");
        let plan = Plan::new(&m, scale, policy).expect("every name is one");
        Boot {
            m,
            plan,
            table: Arc::new(Table::new()),
            now: 0,
            restores: 0,
            steps: Vec::new(),
            log: Vec::new(),
            answer: Box::new(well),
            stays: false,
        }
    }

    /// Does what the plan says until it waits, and returns until when.
    pub fn go(&mut self) -> Option<u64> {
        for _ in 0..MOST {
            self.plan.read(self.now, &self.table);
            self.plan.restored(self.restores);
            match self.plan.next(self.now) {
                Action::Step(step) => {
                    if let Step::Issue(run) = step {
                        self.table.row(run.entry).unwrap().open(run.run);
                    }
                    self.steps.push(step);
                    let outcome = (self.answer)(&step);
                    self.plan.done(self.now, outcome);
                }
                Action::Log(line) => {
                    self.log.push(line.text(&self.m).to_string());
                    if self.stays && matches!(line, Line::Halted { .. }) {
                        self.plan.stays(self.now);
                    }
                }
                Action::Wait { until } => return until,
            }
        }
        panic!("the plan never waits: {:?}", self.log);
    }

    /// Lets `ms` pass, and stops wherever the plan wants to look again.
    pub fn pass(&mut self, ms: u64) {
        let end = self.now + ms;
        for _ in 0..MOST {
            match self.go() {
                Some(at) if at <= end => {
                    assert!(at > self.now, "a wait that is over already");
                    self.now = at;
                }
                _ => {
                    self.now = end;
                    self.go();
                    return;
                }
            }
        }
        panic!("time stands still");
    }

    pub fn at(&self, name: &str) -> usize {
        let mut entries = self.m.entries.iter();
        entries.position(|e| &*e.name == name).expect("an entry")
    }

    pub fn run_of(&self, name: &str) -> u16 {
        self.plan.view(self.at(name)).unwrap().run
    }

    /// The entry says it is ready, after it handed over all it must.
    pub fn ready(&mut self, name: &str) {
        let row = self.table.row(self.at(name)).unwrap();
        let run = self.run_of(name);
        row.latch(run, Mark::Announced);
        for n in 0..3 {
            row.latch(run, Mark::Offer(n));
        }
        row.latch(run, Mark::Ready);
        self.go();
    }

    /// The entry meets the first condition.
    pub fn meet(&mut self, name: &str) {
        let run = self.run_of(name);
        self.table.row(self.at(name)).unwrap().meet(run, 1);
        self.go();
    }

    pub fn fault(&mut self, name: &str) {
        let run = self.run_of(name);
        let row = self.table.row(self.at(name)).unwrap();
        row.end(run, FAULT);
        self.go();
    }

    /// The entry reports this. B doesn't look yet.
    pub fn report(&mut self, name: &str, status: Status, detail: u32) {
        let row = self.table.row(self.at(name)).unwrap();
        row.report(self.run_of(name), Report::new(status, detail));
    }

    /// Its main thread exits, for K as a fault like any other.
    pub fn exit(&mut self, name: &str, status: u64) {
        let mut before = std::mem::replace(&mut self.answer, Box::new(well));
        self.answer = Box::new(move |s| match s {
            Step::ReadExit(_) => Outcome::Exit(Some(status)),
            _ => Outcome::Done,
        });
        self.fault(name);
        std::mem::swap(&mut self.answer, &mut before);
    }

    pub fn ask(&mut self, name: &str, want: Want) {
        let row = self.table.row(self.at(name)).unwrap();
        row.ask(Asker::Monitor, want);
        self.go();
    }

    /// The lines since the last call.
    pub fn lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    /// The steps since the last call.
    pub fn took(&mut self) -> Vec<Step> {
        std::mem::take(&mut self.steps)
    }

    pub fn state(&self, name: &str) -> State {
        self.plan.view(self.at(name)).unwrap().state
    }
}

pub const FAULT: Fault = Fault {
    kind: 2,
    pc: 0x1000,
    esr: 0x92,
};

/// An entry that waits for the ones named.
pub fn after(name: &str, waits: &[&str]) -> Entry<'static> {
    let mut e = entry(name);
    e.jobs.shares = seq(vec![share(1, 1_000, 50_000)]);
    e.thread.period_us = 50_000;
    e.waits = seq(waits.iter().map(|w| Wait::Ready(s(w))).collect());
    e
}

pub fn go_on(mut e: Entry<'static>) -> Entry<'static> {
    e.on_late = OnLate::GoOn;
    e
}

pub fn critical(mut e: Entry<'static>) -> Entry<'static> {
    e.critical = true;
    e
}

/// The storage server, which serves `main` and gets the page with the disk's
/// key, after the entries named.
pub fn storage_server(name: &str, waits: &[&str]) -> Entry<'static> {
    let mut e = critical(after(name, waits));
    e.executable = s(DISK_KEY_PROGRAM);
    e.serves = seq(vec![served("main", 100)]);
    e.never_debug = true;
    e.stops = StopPhase::Storage;
    e.routes = seq(vec![route("disk_key", Resource::DiskKey)]);
    e
}

/// The key service, as the boot test's tables have it: critical, with the page
/// with the slot's key, a grant on the storage server `store` with which it
/// starts again, and a session that one offers.
pub fn key_service(name: &str, store: &str) -> Entry<'static> {
    let mut e = critical(go_on(after(name, &[store])));
    e.executable = s(SLOT_KEY_PROGRAM);
    e.never_debug = true;
    e.stops = StopPhase::Server;
    let mut of_store = grant("store", store, "main");
    of_store.restart_with = true;
    e.grants = seq(vec![of_store]);
    e.routes = seq(vec![
        offered("numbers", store, 1, 5),
        route("slot_key", Resource::SlotKey),
    ]);
    e
}

/// One whose every end is a reboot.
pub fn reboots(mut e: Entry<'static>) -> Entry<'static> {
    e.class = Class::Reboot;
    critical(e)
}

/// A task: it isn't started again.
pub fn once(mut e: Entry<'static>) -> Entry<'static> {
    e.class = Class::Once;
    e
}

pub fn on_request(mut e: Entry<'static>) -> Entry<'static> {
    e.start = Start::OnRequest;
    e
}

/// `run` of the entry at `entry`.
pub fn r(entry: usize, run: u16) -> Run {
    Run { entry, run }
}

impl<P: Policy> Boot<P> {
    /// [`Boot::meet`], and B doesn't look yet.
    pub fn meet_quietly(&mut self, name: &str) {
        let run = self.run_of(name);
        self.table.row(self.at(name)).unwrap().meet(run, 1);
    }
}
