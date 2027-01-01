// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The cells between the root server's threads.
//!
//! The model below runs the crate's own cells, mailboxes and [`Keeper`]
//! through **every interleaving** of B, S and K over two runs of one
//! entry, with a process that faults twice, asks for memory, reports a
//! condition, or that it failed, and then takes the report back, at any
//! moment. A step is one
//! access of a shared word, or one call of the kernel. Every state is
//! reached once.
//!
//! What must hold in all of them:
//!
//! - news of the first run never counts for the second;
//! - K, stopped between its check and its call to the kernel, never acts
//!   on another run's job;
//! - an end that K sees before B's start returns is kept;
//! - B never reads a fault that K is writing;
//! - when B waits and nothing else moves, B has seen everything there is.
//!
//! The words have one order here, as if every access were sequentially
//! consistent. What the hardware may do more is held off by the release
//! and acquire orderings the module gives.
//!
//! A second model, further down, does the same for a [`Survey`], between B
//! and the boot monitor's thread, M.

mod common;

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

use aspis_boot::badge::{Message, Run};
use aspis_boot::cells::*;
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::{How, On, State, View};
use aspis_boot::shown::{Now, Shown};
use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_interfaces::aspis::status::v1::types::ServerState;
use common::*;

/// The entry of the model.
const ENTRY: usize = 5;
/// The runs of the model.
const RUNS: u16 = 2;
/// The condition that the report `running` meets.
const OPEN: u8 = 1 << 2;
/// More states than there are: a model that grows without end fails.
const MOST_STATES: usize = 5_000_000;

fn run(run: u16) -> Run {
    Run { entry: ENTRY, run }
}

/// Which design the model runs.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Design {
    /// K has its own copy of each job's capability, as the crate has it.
    OwnCopy,
    /// K uses the slot where B keeps the job, to show that the model sees
    /// what goes wrong then.
    SharedSlot,
}

/// B's next step, with the run it is about.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum B {
    MakeJob,
    AskAdopt,
    WaitAdopt(Asked),
    AskIssue,
    WaitIssue(Asked),
    Spawn,
    SpawnReturns,
    /// Read the eventcount.
    Count,
    ReadLatched,
    ReadFailed,
    ReadEnded,
    ReadFault,
    /// Wait for the count to pass what was read, or end the run unasked,
    /// as for a monitor's `stop`.
    Wait,
    AskDrop,
    WaitDrop(Asked),
    AskEnd,
    WaitEnd(Asked),
    EndJob,
    Finished,
}

/// K's next step.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum K {
    Idle,
    /// Copy the job's capability into K's slot.
    Copy(Run),
    Copied(Run),
    /// Delete K's copy.
    Delete,
    Answer(bool),
    /// Call the kernel to stop the job, for the fault with this number.
    StopJob(Run, u8),
    WriteFault(Run, u8),
    PublishEnd(Run, Fault),
    Advance,
    /// Call the kernel to lend to the job.
    Lend(Run),
}

/// S's next step.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum S {
    Idle,
    Answer,
    /// The second half of a report that the run failed.
    KeepLast(u16),
    /// Latch the conditions a report meets.
    Meet(u16, u8),
    Latch(u16),
    Advance,
}

/// What the process sends S.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Say {
    Running,
    Failed,
    Degraded,
    Ready,
}

/// What a process does, in order, as far as it gets. Its faults come from
/// two threads, at any moment.
type Says = &'static [Say];
const MEETS: Says = &[Say::Running, Say::Degraded, Say::Ready];
const FAILS: Says = &[Say::Failed, Say::Degraded];

/// The report that the run failed.
const FAILED: Report = Report::new(Status::FAILED, 3);

#[derive(Clone, PartialEq, Eq, Hash)]
struct World {
    // What the threads share.
    row: [u64; ROW_WORDS],
    k_box: [u64; 2],
    s_box: [u64; 2],
    count: u8,
    /// The badge of each message to K, with the fault's number.
    to_k: Vec<(u64, u8)>,
    to_s: Vec<(u16, Say)>,

    // The kernel's state: the run whose job is in B's slot, and in K's,
    // and the jobs that are stopped.
    b_slot: Option<u16>,
    k_slot: Option<u16>,
    stopped: [bool; RUNS as usize + 1],

    keeper: Keeper,
    b: B,
    k: K,
    s: S,
    /// B's run, the count it read, and what it saw of the run.
    run: u16,
    read: u8,
    saw: Latched,
    saw_failed: bool,

    // The process of B's run: whether it runs, what it has said, and how
    // often it has faulted and asked for memory.
    runs: bool,
    said: usize,
    faults: u8,
    asks: u8,

    // What really happened in B's run.
    met: bool,
    failed: bool,
    ready: bool,
    first_fault: Option<u8>,
}

impl World {
    fn new() -> World {
        World {
            row: Row::new().words(),
            k_box: Mailbox::new().words(),
            s_box: Mailbox::new().words(),
            count: 0,
            to_k: Vec::new(),
            to_s: Vec::new(),
            b_slot: None,
            k_slot: None,
            stopped: [false; RUNS as usize + 1],
            keeper: Keeper::default(),
            b: B::MakeJob,
            k: K::Idle,
            s: S::Idle,
            run: 1,
            read: 0,
            saw: Latched::open(1),
            saw_failed: false,
            runs: false,
            said: 0,
            faults: 0,
            asks: 0,
            met: false,
            failed: false,
            ready: false,
            first_fault: None,
        }
    }

    /// The row, for one step.
    fn row<R>(&mut self, f: impl FnOnce(&Row) -> R) -> R {
        let row = Row::of_words(self.row);
        let r = f(&row);
        self.row = row.words();
        r
    }

    fn mailbox<R>(words: &mut [u64; 2], f: impl FnOnce(&Mailbox) -> R) -> R {
        let mailbox = Mailbox::of_words(*words);
        let r = f(&mailbox);
        *words = mailbox.words();
        r
    }

    /// Whether the process of B's run can act.
    fn acts(&self) -> bool {
        self.runs && !self.stopped[usize::from(self.run)]
    }
}

/// What went wrong.
type Broken = String;

/// Every state one step after `w`.
fn steps(w: &World, design: Design, says: Says) -> Result<Vec<World>, Broken> {
    let mut next = Vec::new();
    process(w, says, &mut next);
    b(w, design, &mut next)?;
    k(w, design, &mut next)?;
    s(w, &mut next);
    Ok(next)
}

fn process(w: &World, says: Says, next: &mut Vec<World>) {
    if !w.acts() {
        return;
    }
    if w.faults < 2 {
        let mut n = w.clone();
        n.faults += 1;
        let badge = Message::Fault(run(w.run)).badge().unwrap();
        n.to_k.push((badge, n.faults));
        next.push(n);
    }
    if w.asks < 1 {
        let mut n = w.clone();
        n.asks += 1;
        let badge = Message::Memory(run(w.run)).badge().unwrap();
        n.to_k.push((badge, 0));
        next.push(n);
    }
    if let Some(&say) = says.get(w.said) {
        let mut n = w.clone();
        n.said += 1;
        n.to_s.push((w.run, say));
        next.push(n);
    }
}

fn b(w: &World, design: Design, next: &mut Vec<World>) -> Result<(), Broken> {
    let mut n = w.clone();
    let r = run(w.run);
    let ask = |words: &mut [u64; 2], work| World::mailbox(words, |m| m.ask(work, r));
    let answer = |words: &mut [u64; 2], asked| World::mailbox(words, |m| m.answer(asked));
    n.b = match w.b {
        B::MakeJob => {
            n.b_slot = Some(w.run);
            B::AskAdopt
        }
        B::AskAdopt => B::WaitAdopt(ask(&mut n.k_box, Work::Adopt)),
        B::WaitAdopt(asked) => match answer(&mut n.k_box, asked) {
            Some(true) => B::AskIssue,
            Some(false) => return Err("K refused to adopt".into()),
            None => return Ok(()),
        },
        B::AskIssue => B::WaitIssue(ask(&mut n.s_box, Work::Issue)),
        B::WaitIssue(asked) => match answer(&mut n.s_box, asked) {
            Some(_) => B::Spawn,
            None => return Ok(()),
        },
        B::Spawn => {
            n.runs = true;
            B::SpawnReturns
        }
        B::SpawnReturns => B::Count,
        B::Count => {
            n.read = w.count;
            B::ReadLatched
        }
        B::ReadLatched => {
            let l = n.row(|row| row.latched(w.run)).ok_or("no run is open")?;
            if l.met(2) && !w.met {
                return Err("a condition the run never met".into());
            }
            if l.has(Mark::Ready) && !w.ready {
                return Err("ready, and the run never said so".into());
            }
            if w.saw.met(2) && !l.met(2) {
                return Err("a condition was taken back".into());
            }
            n.saw = l;
            B::ReadFailed
        }
        B::ReadFailed => {
            let failed = n.row(|row| row.failed(w.run));
            if failed.is_some() && !w.failed {
                return Err("it failed, and the run never said so".into());
            }
            if failed.is_none() && w.saw_failed {
                return Err("a failure was taken back".into());
            }
            assert!(failed.is_none_or(|detail| detail == FAILED.detail));
            n.saw_failed = failed.is_some();
            B::ReadEnded
        }
        B::ReadEnded => match n.row(|row| row.has_ended(w.run)) {
            true if w.first_fault.is_none() => return Err("an end of another run".into()),
            true => B::ReadFault,
            false => B::Wait,
        },
        B::ReadFault => {
            if matches!(w.k, K::PublishEnd(..)) {
                return Err("B reads a fault that K is writing".into());
            }
            let fault = n.row(|row| row.read_fault());
            let is = Fault {
                kind: w.first_fault.unwrap(),
                pc: w.run.into(),
                esr: 7,
            };
            if fault != is {
                return Err(format!("B read {fault:?}, and it was {is:?}"));
            }
            n.row(|row| assert_eq!(row.ended(w.run), Some(is)));
            B::AskDrop
        }
        B::Wait => {
            // It may stop the run without being told to.
            let mut stop = w.clone();
            stop.stopped[usize::from(w.run)] = true;
            stop.b = B::AskDrop;
            next.push(stop);
            if w.count == w.read {
                return Ok(());
            }
            B::Count
        }
        B::AskDrop if design == Design::SharedSlot => B::AskEnd,
        B::AskDrop => B::WaitDrop(ask(&mut n.k_box, Work::Drop)),
        B::WaitDrop(asked) => match answer(&mut n.k_box, asked) {
            Some(true) => B::AskEnd,
            Some(false) => return Err("K had nothing to drop".into()),
            None => return Ok(()),
        },
        B::AskEnd => B::WaitEnd(ask(&mut n.s_box, Work::End)),
        B::WaitEnd(asked) => match answer(&mut n.s_box, asked) {
            Some(_) => B::EndJob,
            None => return Ok(()),
        },
        B::EndJob => {
            if w.k_slot.is_some() {
                return Err("K still holds the job that B ends".into());
            }
            n.b_slot = None;
            n.runs = false;
            (n.said, n.faults, n.asks) = (0, 0, 0);
            (n.met, n.ready, n.first_fault) = (false, false, None);
            (n.failed, n.saw_failed) = (false, false);
            if w.run == RUNS {
                B::Finished
            } else {
                n.run += 1;
                n.saw = Latched::open(n.run);
                B::MakeJob
            }
        }
        B::Finished => return Ok(()),
    };
    next.push(n);
    Ok(())
}

fn k(w: &World, design: Design, next: &mut Vec<World>) -> Result<(), Broken> {
    let mut n = w.clone();
    // The job K's calls reach.
    let slot = match design {
        Design::OwnCopy => w.k_slot,
        Design::SharedSlot => w.b_slot,
    };
    let reach = |r: Run| match slot {
        Some(job) if job == r.run => Ok(()),
        // An empty slot is an error that K logs, and nothing worse.
        None if design == Design::SharedSlot => Ok(()),
        job => Err(format!("K acts for run {} on the job of {job:?}", r.run)),
    };
    n.k = match w.k {
        K::Idle => {
            if let Some((work, r)) = World::mailbox(&mut n.k_box, |m| m.waiting()) {
                let mut n = w.clone();
                if design == Design::SharedSlot {
                    // B asks for no drop there, so the last run goes now.
                    n.keeper.release(run(r.run - 1));
                }
                n.k = match work {
                    Work::Adopt => match n.keeper.adopt(r) {
                        Some(_) if design == Design::OwnCopy => K::Copy(r),
                        Some(_) => K::Copied(r),
                        None => K::Answer(false),
                    },
                    Work::Drop => match n.keeper.release(r) {
                        true => K::Delete,
                        false => K::Answer(false),
                    },
                    other => return Err(format!("K was asked for {other:?}")),
                };
                next.push(n);
            }
            // The model lets K take either first.
            if w.to_k.is_empty() {
                return Ok(());
            }
            let (badge, fault) = n.to_k.remove(0);
            match n.keeper.message(badge) {
                Handling::End(job) => {
                    let r = job.run();
                    // From here the run has ended, for the model.
                    if r.run == w.run {
                        n.first_fault = Some(fault);
                    }
                    K::StopJob(r, fault)
                }
                Handling::Lend(job) => K::Lend(job.run()),
                Handling::Reply | Handling::Nothing => K::Idle,
            }
        }
        K::Copy(r) => {
            if w.b_slot != Some(r.run) {
                return Err("K copies another run's job".into());
            }
            n.k_slot = w.b_slot;
            K::Copied(r)
        }
        K::Copied(r) => {
            n.keeper.adopt(r).ok_or("K can't adopt")?.copied();
            K::Answer(true)
        }
        K::Delete => {
            n.k_slot = None;
            K::Answer(true)
        }
        K::Answer(ok) => {
            World::mailbox(&mut n.k_box, |m| m.done(ok));
            K::Idle
        }
        K::StopJob(r, fault) => {
            reach(r)?;
            n.stopped[usize::from(r.run)] = true;
            K::WriteFault(r, fault)
        }
        K::WriteFault(r, fault) => {
            let fault = Fault {
                kind: fault,
                pc: r.run.into(),
                esr: 7,
            };
            n.row(|row| drop(row.write_fault(fault)));
            K::PublishEnd(r, fault)
        }
        K::PublishEnd(r, fault) => {
            // The fault is there: writing the same again changes nothing.
            n.row(|row| row.write_fault(fault).publish(r.run));
            K::Advance
        }
        K::Advance => {
            n.count += 1;
            K::Idle
        }
        K::Lend(r) => {
            reach(r)?;
            K::Idle
        }
    };
    next.push(n);
    Ok(())
}

fn s(w: &World, next: &mut Vec<World>) {
    let mut n = w.clone();
    n.s = match w.s {
        S::Idle => {
            if let Some((work, r)) = World::mailbox(&mut n.s_box, |m| m.waiting()) {
                let mut n = w.clone();
                if work == Work::Issue {
                    n.row(|row| row.open(r.run));
                }
                n.s = S::Answer;
                next.push(n);
            }
            if w.to_s.is_empty() {
                return;
            }
            // S's sessions of an ended run are gone. The model lets its
            // messages through all the same: the cells hold on their own.
            let (r, say) = n.to_s.remove(0);
            let expected = Expected::default();
            match say {
                Say::Ready if n.row(|row| row.may(r, Mark::Ready, expected)).is_err() => S::Idle,
                Say::Ready => S::Latch(r),
                Say::Running => {
                    n.row(|row| row.report(r, Report::new(Status::RUNNING, 1)));
                    S::Meet(r, OPEN)
                }
                Say::Failed => {
                    n.row(|row| row.latch_failed(r, FAILED));
                    n.failed |= r == w.run;
                    S::KeepLast(r)
                }
                Say::Degraded => {
                    n.row(|row| row.report(r, Report::new(Status::DEGRADED, 2)));
                    S::Meet(r, 0)
                }
            }
        }
        S::KeepLast(r) => {
            n.row(|row| row.keep_last(r, FAILED));
            S::Advance
        }
        S::Meet(r, set) => {
            n.row(|row| row.meet(r, set));
            n.met |= r == w.run && set != 0;
            S::Advance
        }
        S::Latch(r) => {
            n.row(|row| row.latch(r, Mark::Ready));
            n.ready |= r == w.run;
            S::Advance
        }
        S::Advance => {
            n.count += 1;
            S::Idle
        }
        S::Answer => {
            World::mailbox(&mut n.s_box, |m| m.done(true));
            S::Idle
        }
    };
    next.push(n);
}

/// B waits, and nothing else can move: whether it has seen all there is.
fn missed(w: &World) -> Option<Broken> {
    let quiet = w.b == B::Wait
        && w.count == w.read
        && (w.k, w.s) == (K::Idle, S::Idle)
        && w.to_k.is_empty()
        && w.to_s.is_empty();
    if !quiet {
        return None;
    }
    if w.first_fault.is_some() {
        return Some("B sleeps through an end".into());
    }
    if w.met != w.saw.met(2) || w.ready != w.saw.has(Mark::Ready) || w.failed != w.saw_failed {
        return Some("B sleeps through what the run said".into());
    }
    None
}

/// What stands for a state among those seen: 128 bits of it, so that a
/// million of them take little memory. That two states share theirs is as
/// good as impossible.
fn print(w: &World) -> [u64; 2] {
    [1u8, 2].map(|key| {
        let mut h = DefaultHasher::new();
        key.hash(&mut h);
        w.hash(&mut h);
        h.finish()
    })
}

/// Goes through every state, and returns how many there are.
fn explore(design: Design, says: Says) -> Result<usize, Broken> {
    let start = World::new();
    let mut seen = HashSet::from([print(&start)]);
    let mut open = vec![start];
    let (mut finished, mut early_end) = (false, false);
    while let Some(w) = open.pop() {
        finished |= w.b == B::Finished;
        early_end |= w.b == B::SpawnReturns && w.k == K::Advance;
        if let Some(broken) = missed(&w) {
            return Err(broken);
        }
        let next = steps(&w, design, says)?;
        if next.is_empty() && w.b != B::Finished {
            return Err(format!("stuck at {:?}, {:?}, {:?}", w.b, w.k, w.s));
        }
        for n in next {
            if seen.insert(print(&n)) {
                open.push(n);
            }
        }
        assert!(seen.len() < MOST_STATES, "the model grows without end");
    }
    assert!(finished, "both runs can end");
    assert!(early_end, "K can see an end before B's start returns");
    Ok(seen.len())
}

#[test]
fn every_interleaving_of_two_runs_is_right() {
    for says in [MEETS, FAILS] {
        let states = explore(Design::OwnCopy, says).unwrap_or_else(|broken| panic!("{broken}"));
        println!("{states} states of {says:?}");
        assert!(
            states > 100_000,
            "the model is smaller than it was: {states}"
        );
    }
}

/// The model finds the fault it is there for: with one slot for B and K,
/// K, stopped between its check and its call, acts on the next run's job.
#[test]
fn the_model_sees_a_shared_slot_go_wrong() {
    let broken = explore(Design::SharedSlot, MEETS).expect_err("one slot for both");
    assert!(broken.starts_with("K acts for run 1"), "{broken}");
}

#[test]
fn a_run_says_each_thing_once_and_in_order() {
    let m = manifest();
    let store = Expected::of(&m, "store");
    let row = Row::new();
    // Nothing is open, so nobody says anything.
    assert_eq!(row.may(0, Mark::Ready, store), Err(NotNow::OldRun));
    assert_eq!(row.may(1, Mark::Ready, store), Err(NotNow::OldRun));
    assert_eq!(row.latched(0), None);

    row.open(1);
    // A client has a grant of it, and another a route to its offer.
    assert_eq!(row.may(1, Mark::Ready, store), Err(NotNow::Early));
    assert_eq!(row.may(1, Mark::Announced, store), Ok(()));
    row.latch(1, Mark::Announced);
    assert_eq!(row.may(1, Mark::Announced, store), Err(NotNow::Again));
    assert_eq!(row.may(1, Mark::Ready, store), Err(NotNow::Early));
    assert_eq!(row.may(1, Mark::Offer(0), store), Ok(()));
    row.latch(1, Mark::Offer(0));
    assert_eq!(row.may(1, Mark::Offer(0), store), Err(NotNow::Again));
    assert!(!row.latched(1).unwrap().is_up(store));
    assert_eq!(row.may(1, Mark::Ready, store), Ok(()));
    row.latch(1, Mark::Ready);
    assert!(row.latched(1).unwrap().is_up(store));
    // Ready again is harmless.
    assert_eq!(row.may(1, Mark::Ready, store), Ok(()));

    // Another entry needs none of it.
    let driver = Expected::of(&m, "driver");
    assert_eq!(driver, Expected::default());
    assert!(!Latched::open(1).is_up(driver));
    assert!(Latched::open(1).with(Mark::Ready).is_up(driver));

    // The next run starts from nothing, and the last one's are refused.
    row.open(2);
    assert_eq!(row.latched(1), None);
    assert_eq!(row.latched(2), Some(Latched::open(2)));
    assert_eq!(row.may(1, Mark::Announced, store), Err(NotNow::OldRun));
    row.latch(1, Mark::Ready);
    row.report(1, Report::new(Status::RUNNING, 1));
    row.meet(1, 0xff);
    assert_eq!(row.latched(2), Some(Latched::open(2)));
    assert_eq!(row.last(2), None);
}

#[test]
fn every_mark_and_condition_has_its_own_bit() {
    let marks = [
        Mark::Ready,
        Mark::Announced,
        Mark::Offer(0),
        Mark::Offer(1),
        Mark::Offer(2),
    ];
    for mark in marks {
        let l = Latched::open(4_095).with(mark);
        assert_eq!(l.run(), 4_095);
        for other in marks {
            assert_eq!(l.has(other), other == mark);
        }
        assert!((0..8).all(|c| !l.met(c)));
    }
    for c in 0..8 {
        let l = Latched::open(4_095).meeting(1 << c);
        assert_eq!(l.run(), 4_095);
        assert!(marks.iter().all(|&m| !l.has(m)));
        assert!((0..10).all(|o| l.met(o) == (o == c)));
    }
    // An offer that no route can expect.
    assert_eq!(Latched::open(1).with(Mark::Offer(3)), Latched::open(1));
    assert!(!Latched::open(1).meeting(0xff).has(Mark::Offer(9)));
}

#[test]
fn a_report_keeps_its_status_with_its_detail() {
    let row = Row::new();
    row.open(3);
    assert_eq!(row.last(3), None);
    row.report(3, Report::new(Status::DEGRADED, u32::MAX));
    assert_eq!(row.last(3), Some(Report::new(Status::DEGRADED, u32::MAX)));
    row.report(3, Report::new(Status::RUNNING, 0));
    assert_eq!(row.last(3), Some(Report::new(Status::RUNNING, 0)));
    assert_eq!(row.last(2), None);
    let waits = Report {
        waiting_for: Some(WaitingFor::OPERATOR),
        ..Report::new(Status(u8::MAX), 7)
    };
    row.report(3, waits);
    assert_eq!(row.last(3), Some(waits));
    row.open(4);
    assert_eq!((row.last(3), row.last(4)), (None, None));
}

/// B may be away for a minute in one call, and a server that failed may say
/// something milder after that.
#[test]
fn a_failure_outlasts_the_reports_after_it() {
    let row = Row::new();
    row.open(1);
    assert_eq!(row.failed(1), None);
    row.report(1, Report::new(Status::DEGRADED, 7));
    assert_eq!(row.failed(1), None);
    row.report(1, Report::new(Status::FAILED, u32::MAX));
    row.report(1, Report::new(Status::FAILED, 2));
    row.report(1, Report::new(Status::DEGRADED, 8));
    // B looks for the first time.
    assert_eq!(row.failed(1), Some(u32::MAX), "its first");
    assert_eq!(row.last(1), Some(Report::new(Status::DEGRADED, 8)));

    // A word of another run says nothing, on either side.
    row.open(2);
    assert_eq!((row.failed(2), row.failed(0)), (None, None));
    row.report(1, Report::new(Status::FAILED, 5));
    assert_eq!(row.failed(2), None);
    row.report(2, Report::new(Status::FAILED, 0));
    assert_eq!((row.failed(2), row.failed(1)), (Some(0), None));
}

/// The memory server names a job by its number, and S finds the run.
#[test]
fn a_job_that_was_cut_off_is_found_by_its_number() {
    let table = Table::new();
    let row = |entry| table.row(entry).unwrap();
    // As S does with each report.
    let report = |number| {
        let job = table.job(number);
        if let Some(run) = job {
            row(run.entry).cut_off(run.run);
        }
        job
    };
    // No row has a number yet, and 0 is none.
    assert_eq!((report(0), report(7)), (None, None));
    let last = aspis_boot::ENTRIES - 1;
    row(0).register(1, 7);
    row(3).register(4_095, u32::MAX);
    row(last).register(2, 9);
    assert_eq!((report(0), report(8)), (None, None));
    // Two of them before B looks. Each has its own cell.
    let run = |entry, run| Some(Run { entry, run });
    assert_eq!(report(9), run(last, 2));
    assert_eq!(report(u32::MAX), run(3, 4_095));
    assert!(row(last).is_cut_off(2) && row(3).is_cut_off(4_095));
    assert!((0..=last).all(|e| !row(e).is_cut_off(1)), "nobody else");
    assert!((0..=last).all(|e| !row(e).is_cut_off(0)), "no run is 0");

    // The next run's job has another number. The old one is nobody's.
    row(last).register(3, 10);
    assert!(!row(last).is_cut_off(3));
    assert_eq!(report(9), None);
    assert!(!row(last).is_cut_off(3));
    assert_eq!(report(10), run(last, 3));
    assert!(row(last).is_cut_off(3) && !row(last).is_cut_off(2));

    // One that was taken off the list has none, and 0 stays nobody's. A new
    // memory server may give the number again.
    row(last).register(3, 0);
    assert_eq!((report(10), report(0)), (None, None));
    row(5).register(1, 10);
    assert_eq!(report(10), run(5, 1));
}

/// The storage server's cache job has a number of its own (C22), and a
/// cut-off of it is one of the run.
#[test]
fn a_cache_job_that_was_cut_off_is_its_runs_too() {
    let table = Table::new();
    let row = table.row(ENTRY).unwrap();
    let run = |run| Some(Run { entry: ENTRY, run });
    row.register(1, 7);
    row.register_cache(1, 8);
    assert_eq!((table.job(7), table.job(8)), (run(1), run(1)));
    // The run's own job is taken off the list first, and the cache job's
    // number still stands.
    row.register(1, 0);
    assert_eq!((table.job(7), table.job(8)), (None, run(1)));
    row.register_cache(1, 0);
    assert_eq!((table.job(8), table.job(0)), (None, None));
    // The next run has other numbers, and a late look for an old one finds
    // nobody.
    row.register(2, 9);
    row.register_cache(2, 10);
    assert_eq!((table.job(8), table.job(10)), (None, run(2)));
}

#[test]
fn a_row_knows_the_run_that_was_opened_last() {
    let table = Table::new();
    let row = table.row(ENTRY).unwrap();
    assert_eq!(row.run(), 0);
    for run in [1, 2, 4_095] {
        row.open(run);
        assert_eq!(row.run(), run);
        row.report(run, Report::new(Status::DEGRADED, u32::MAX));
        assert_eq!(row.run(), run);
        row.report(run - 1, Report::new(Status::RUNNING, 0));
        assert_eq!(row.run(), run);
    }
}

/// S looks the number up and writes the run, while B goes on to the next run:
/// in every order, the next run isn't cut off, and the first is where S found
/// it.
#[test]
fn a_late_cut_off_never_counts_for_the_next_run() {
    // Which of the five steps are S's.
    let orders = (0u32..1 << 5).filter(|set| set.count_ones() == 2);
    let mut found = 0;
    for order in orders {
        let table = Table::new();
        let row = table.row(ENTRY).unwrap();
        row.open(1);
        row.register(1, 7);
        let (mut job, mut looked) = (None::<Run>, false);
        let mut b = 0;
        for step in 0..5 {
            if order >> step & 1 != 0 {
                if looked {
                    if let Some(r) = job {
                        row.cut_off(r.run);
                    }
                } else {
                    (job, looked) = (table.job(7), true);
                }
                continue;
            }
            match b {
                0 => row.register(2, 8),
                1 => row.open(2),
                _ => {}
            }
            b += 1;
            assert!(!row.is_cut_off(2), "order {order:#b}");
        }
        assert!(!row.is_cut_off(2), "order {order:#b}");
        assert_eq!(row.is_cut_off(1), job.is_some(), "order {order:#b}");
        found += usize::from(job.is_some());
    }
    assert!(found > 0 && found < 10, "some look in time: {found}");
}

#[test]
fn only_a_running_entrys_own_detail_meets_a_condition() {
    let m = manifest();
    let conditions = Conditions::of(&m);
    assert_eq!(conditions.met(GATE, Status::RUNNING, 1), 1);
    assert_eq!(conditions.met(GATE, Status::RUNNING, 2), 0);
    assert_eq!(conditions.met(GATE, Status::DEGRADED, 1), 0);
    assert_eq!(conditions.met(GATE, Status::FAILED, 1), 0);
    assert_eq!(conditions.met(STORE, Status::RUNNING, 1), 0);
    // Two conditions of one report, at their places.
    let mut m = m;
    m.conditions = seq(vec![
        condition("a", "store"),
        condition("b", "gate"),
        condition("c", "gate"),
    ]);
    assert_eq!(Conditions::of(&m).met(GATE, Status::RUNNING, 1), 0b110);
}

#[test]
fn an_offer_has_the_place_of_its_first_route() {
    let mut e = entries();
    e[DRIVER].routes = seq(vec![
        offered("a", "store", 7, 3),
        offered("b", "store", 4, 5),
    ]);
    e[CLIENT].routes = seq(vec![
        // The same offer to another client.
        offered("a", "store", 7, 3),
        offered("b", "driver", 7, 3),
        offered("c", "store", 9, 5),
    ]);
    let m = manifest_of(e);
    let place = |by, number, n| Offers::of(&m, by).place(number, &interface(n), 1);
    assert_eq!(place("store", 7, 3), Some(0));
    assert_eq!(place("store", 4, 5), Some(1));
    assert_eq!(place("store", 9, 5), Some(2));
    assert_eq!(place("driver", 7, 3), Some(0));
    // Another number, another interface, another major, another entry.
    assert_eq!(place("store", 8, 3), None);
    assert_eq!(place("store", 7, 4), None);
    assert_eq!(Offers::of(&m, "store").place(7, &interface(3), 2), None);
    assert_eq!(place("client", 7, 3), None);

    let expected = Expected::of(&m, "store");
    let gave = |n: u8| (0..n).fold(Latched::open(1), |l, i| l.with(Mark::Offer(i)));
    assert!(!gave(3).gave(expected), "its minter is missing");
    assert!(gave(3).with(Mark::Announced).gave(expected));
    assert!(!gave(2).with(Mark::Announced).gave(expected));
}

/// An entry with `lifecycle` hands over that session too, before it is
/// ready, whatever the routes name.
#[test]
fn the_lifecycle_session_is_an_offer() {
    use aspis_boot::check::LIFECYCLE_OFFER;
    let (number, id, major) = LIFECYCLE_OFFER;
    let mut e = entries();
    e[GATE].lifecycle = true;
    e[CLIENT].routes = seq(vec![offered("a", "gate", 7, 3)]);
    let m = manifest_of(e);
    let place = |by, number, id: &_, major| Offers::of(&m, by).place(number, id, major);
    assert_eq!(place("gate", number, &id, major), Some(0));
    assert_eq!(place("gate", 7, &interface(3), 1), Some(1));
    assert_eq!(place("gate", number, &id, major + 1), None);
    // The watchdog's session comes after it, and before a route's.
    let (dog, watchdog_id, watchdog_major) = aspis_boot::check::WATCHDOG_OFFER;
    let watched = Manifest {
        watchdog: watchdog("gate", 10_000),
        ..m.clone()
    };
    let all = Offers::of(&watched, "gate");
    assert_eq!(all.place(number, &id, major), Some(0));
    assert_eq!(all.place(dog, &watchdog_id, watchdog_major), Some(1));
    assert_eq!(all.place(7, &interface(3), 1), Some(2));
    assert_eq!(place("gate", dog, &watchdog_id, watchdog_major), None);
    let gave = |n: u8| (0..n).fold(Latched::open(1), |l, i| l.with(Mark::Offer(i)));
    let expected = Expected::of(&watched, "gate");
    assert!(!gave(2).gave(expected) && gave(3).gave(expected));
    // Nobody else's.
    assert_eq!(place("store", number, &id, major), None);
    let expected = Expected::of(&m, "gate");
    let one = Latched::open(1).with(Mark::Offer(1));
    assert!(!one.gave(expected));
    assert!(one.with(Mark::Offer(0)).gave(expected));
}

/// The entry with the pool hands over the session by which the root server
/// registers jobs. Its number leaves 0 for the other.
#[test]
fn the_memory_servers_session_is_an_offer() {
    use aspis_boot::check::{LIFECYCLE_OFFER, MANAGE_OFFER};
    use aspis_boot::manifest::types::Resource;
    let (number, id, major) = MANAGE_OFFER;
    assert_ne!(number, LIFECYCLE_OFFER.0);
    for lifecycle in [false, true] {
        let mut e = entries();
        e[GATE].routes = seq(vec![route("pool", Resource::Pool)]);
        e[GATE].lifecycle = lifecycle;
        e[CLIENT].routes = seq(vec![offered("a", "gate", 7, 3)]);
        let m = manifest_of(e);
        let place = |by, number, id: &_, major| Offers::of(&m, by).place(number, id, major);
        let first = u8::from(lifecycle);
        assert_eq!(place("gate", number, &id, major), Some(first));
        assert_eq!(place("gate", 7, &interface(3), 1), Some(first + 1));
        assert_eq!(place("gate", number, &id, major + 1), None);
        assert_eq!(place("gate", number + 1, &id, major), None);
        assert_eq!(place("store", number, &id, major), None);
        let expected = Expected::of(&m, "gate");
        let all = (0..first + 2).map(Mark::Offer);
        assert!(
            all.clone()
                .fold(Latched::open(1), Latched::with)
                .gave(expected)
        );
        let but = all.filter(|m| *m != Mark::Offer(first));
        assert!(!but.fold(Latched::open(1), Latched::with).gave(expected));
    }
}

#[test]
fn b_sees_each_wish_once() {
    let row = Row::new();
    let (mut monitor, mut devices) = (0, 0);
    assert_eq!(row.wanted(Asker::Monitor, &mut monitor), None);
    row.ask(Asker::Monitor, Want::Restart);
    row.ask(Asker::Devices, Want::Start);
    assert_eq!(
        row.wanted(Asker::Monitor, &mut monitor),
        Some(Want::Restart)
    );
    assert_eq!(row.wanted(Asker::Monitor, &mut monitor), None);
    assert_eq!(row.wanted(Asker::Devices, &mut devices), Some(Want::Start));
    // The same again is new, and a later wish replaces one not yet seen.
    row.ask(Asker::Monitor, Want::Restart);
    assert_eq!(
        row.wanted(Asker::Monitor, &mut monitor),
        Some(Want::Restart)
    );
    row.ask(Asker::Monitor, Want::Start);
    row.ask(Asker::Monitor, Want::Stop);
    assert_eq!(row.wanted(Asker::Monitor, &mut monitor), Some(Want::Stop));
    assert_eq!(row.wanted(Asker::Monitor, &mut monitor), None);
    assert_eq!(row.wanted(Asker::Devices, &mut devices), None);
    row.ask(Asker::Monitor, Want::Fault);
    assert_eq!(row.wanted(Asker::Monitor, &mut monitor), Some(Want::Fault));

    // The count goes round without becoming 0, which is nothing asked.
    let mut words = row.words();
    // Its word comes first of the askers', and the three of what is shown
    // after them.
    words[ROW_WORDS - 3 - ASKERS.len()] = u64::from(u32::MAX) << 32;
    let row = Row::of_words(words);
    let mut seen = u32::MAX;
    row.ask(Asker::Monitor, Want::Start);
    assert_eq!(row.wanted(Asker::Monitor, &mut seen), Some(Want::Start));
    assert_eq!(seen, 1);
}

#[test]
fn a_mailbox_answers_the_request_it_got() {
    let m = Mailbox::new();
    assert_eq!(m.waiting(), None);
    let last = Run {
        entry: aspis_boot::ENTRIES - 1,
        run: 4_095,
    };
    let works = [Work::Issue, Work::End, Work::Adopt, Work::Drop];
    for (n, work) in works.into_iter().enumerate() {
        let r = [run(1), last][n % 2];
        let asked = m.ask(work, r);
        assert_eq!(m.answer(asked), None);
        assert_eq!(m.waiting(), Some((work, r)));
        m.done(n < 2);
        assert_eq!(m.waiting(), None);
        assert_eq!(m.answer(asked), Some(n < 2));
    }
    // The count goes round.
    let m = Mailbox::of_words([u64::from(u32::MAX) << 32, u64::from(u32::MAX) << 32]);
    assert_eq!(m.waiting(), None);
    let asked = m.ask(Work::Adopt, run(1));
    assert_eq!(m.waiting(), Some((Work::Adopt, run(1))));
    m.done(true);
    assert_eq!(m.answer(asked), Some(true));
}

#[test]
fn k_takes_only_the_runs_it_adopted() {
    let mut k = Keeper::default();
    let fault = |r| Message::Fault(run(r)).badge().unwrap();
    let memory = |r| Message::Memory(run(r)).badge().unwrap();
    // Before the run is open.
    assert_eq!(k.message(fault(1)), Handling::Reply);
    assert_eq!(k.message(memory(1)), Handling::Nothing);
    // An adoption whose copy fails leaves nothing to drop.
    assert!(k.adopt(run(1)).is_some());
    assert!(!k.release(run(1)));
    k.adopt(run(1)).expect("free").copied();
    assert!(k.adopt(run(1)).is_none());
    assert!(k.adopt(run(2)).is_none(), "the slot is in use");
    assert!(matches!(k.message(memory(1)), Handling::Lend(j) if j.run() == run(1)));
    assert_eq!(k.message(fault(2)), Handling::Reply);
    assert_eq!(k.message(memory(2)), Handling::Nothing);
    // Only its first fault ends it, and nothing is lent to it after.
    assert!(matches!(k.message(fault(1)), Handling::End(j) if j.run() == run(1)));
    assert_eq!(k.message(fault(1)), Handling::Reply);
    assert_eq!(k.message(memory(1)), Handling::Nothing);
    assert!(!k.release(run(2)));
    assert!(k.release(run(1)));
    assert!(!k.release(run(1)));
    // No run comes back.
    assert!(k.adopt(run(1)).is_none());
    k.adopt(run(2)).expect("free").copied();
    assert_eq!(k.message(fault(1)), Handling::Reply);
    assert!(matches!(k.message(fault(2)), Handling::End(_)));
    // What isn't a badge of K's, and an entry there can't be.
    assert_eq!(k.message(0), Handling::Nothing);
    assert_eq!(k.message(u64::MAX), Handling::Nothing);
    let none = Run {
        entry: aspis_boot::ENTRIES,
        run: 1,
    };
    assert!(k.adopt(none).is_none());
    assert!(!k.release(none));
}

/// What the plan has of an entry that did nothing yet.
const IDLE: View = View {
    state: State::Idle,
    run: 0,
    up: false,
    late: false,
    on_request: false,
    waits_on: None,
    last_end: None,
};

/// A reader takes the word that B shows, and then the report of the run that it
/// names. A run that has ended meanwhile gives none, and never another's.
#[test]
fn what_is_shown_goes_with_its_own_runs_report() {
    let row = Row::new();
    assert_eq!(row.shown(), None);
    let first = View {
        state: State::Running,
        run: 1,
        up: true,
        ..IDLE
    };
    row.open(1);
    row.report(1, Report::new(Status::RUNNING, 1));
    row.show(first, 5);
    assert_eq!(row.shown(), Some(first.into()));
    assert_eq!(row.last(1), Some(Report::new(Status::RUNNING, 1)));
    row.open(2);
    row.report(2, Report::new(Status::FAILED, 2));
    assert_eq!(row.shown(), Some(first.into()));
    assert_eq!(row.last(first.run), None);
    // It touches no other cell, and no other cell touches it.
    let waits = View {
        state: State::Waiting,
        run: 2,
        waits_on: Some(On::Ready(3)),
        ..IDLE
    };
    let before = row.words();
    row.show(waits, 6);
    row.ask(Asker::Monitor, Want::Stop);
    row.end(2, Fault::default());
    assert_eq!(row.shown(), Some(waits.into()));
    assert_eq!(row.words()[..2], before[..2]);
}

/// The count is that of the first look at a state, however often B looks. A
/// reader that finds another state than B saw gets none.
#[test]
fn since_when_an_entry_is_in_its_state() {
    let row = Row::new();
    let since = |s| row.since(s);
    for s in 1..=15 {
        assert_eq!(since(ServerState(s)), None, "{s}");
    }
    row.show(IDLE, 10);
    row.show(IDLE, 20);
    assert_eq!(since(ServerState::NOT_STARTED), Some(10));
    assert_eq!(since(ServerState::STARTING), None);
    row.open(1);
    let starts = View {
        state: State::Starting,
        run: 1,
        ..IDLE
    };
    row.show(starts, 30);
    // It runs and isn't ready: the same state for whoever looks.
    let runs = View {
        state: State::Running,
        ..starts
    };
    row.show(runs, 40);
    assert_eq!(since(ServerState::NOT_STARTED), None);
    assert_eq!(since(ServerState::STARTING), Some(30));
    // What the run says of itself may change it, once B has looked.
    row.report(1, Report::new(Status::WAITING, 0));
    assert_eq!(since(ServerState::WAITING), None);
    row.show(runs, 50);
    assert_eq!(since(ServerState::WAITING), Some(50));
    // Another run begins anew, though B saw nothing between the two.
    let up = View { up: true, ..runs };
    row.report(1, Report::new(Status::RUNNING, 0));
    row.show(up, 60);
    row.open(2);
    row.show(View { run: 2, ..up }, 70);
    assert_eq!(since(ServerState::RUNNING), Some(70));
    // The most that fits.
    let most = (1 << 60) - 1;
    row.show(View { run: 3, ..up }, most);
    assert_eq!(since(ServerState::RUNNING), Some(most));
}

/// The end of a run stays while the next one starts and runs.
#[test]
fn the_last_end_stays() {
    let row = Row::new();
    row.show(IDLE, 1);
    assert_eq!(row.last_end(), None);
    let next = View {
        state: State::Running,
        run: 2,
        up: true,
        last_end: Some((1, How::Exit(3))),
        ..IDLE
    };
    row.show(next, 2);
    let ended = Shown {
        run: 1,
        now: Now::Exited(3),
    };
    assert_eq!(row.last_end(), Some(ended));
    assert_eq!(row.shown(), Some(next.into()));
}

#[test]
fn a_report_has_a_text() {
    assert_eq!(
        Report::new(Status::RUNNING, 1).to_string(),
        "running, detail 1"
    );
    let waits = Report {
        waiting_for: Some(WaitingFor::ENTROPY),
        ..Report::new(Status::WAITING, 0)
    };
    assert_eq!(waits.to_string(), "waiting, detail 0, for entropy");
    let odd = Report {
        waiting_for: Some(WaitingFor(99)),
        ..Report::new(Status(77), 5)
    };
    assert_eq!(odd.to_string(), "status 77, detail 5, for 99");
}

fn pages(n: u64) -> Pages {
    Pages {
        free: n,
        reserved: n + 1,
        borrowed: n + 2,
        limit: n + 3,
    }
}

#[test]
fn a_survey_answers_the_question_it_was_asked() {
    let s = Survey::new();
    assert_eq!(s.waiting(), None);
    let first = s.ask(3);
    assert_eq!(s.answer(first), None);
    let q = s.waiting().expect("a question");
    assert_eq!(q.entry, 3);
    // M gives up on it, and asks for something else before B answers.
    let second = s.ask(NODE);
    s.tell(q, [Some(pages(10)), Some(pages(20)), Some(pages(40)), None]);
    assert_eq!(s.answer(second), None);
    let q = s.waiting().expect("the second question");
    assert_eq!(q.entry, NODE);
    let is = [Some(pages(30)), None, Some(pages(50)), Some(pages(60))];
    s.tell(q, is);
    assert_eq!(s.answer(second), Some(is));
    assert_eq!(s.waiting(), None);
    // The count goes round.
    let round = u64::from(u32::MAX) << 32;
    let mut words = s.words();
    (words[0], words[1]) = (round, round);
    let s = Survey::of_words(words);
    assert_eq!(s.waiting(), None);
    let asked = s.ask(0);
    let q = s.waiting().expect("a question");
    s.tell(q, [None, Some(pages(1)), None, None]);
    assert_eq!(s.answer(asked), Some([None, Some(pages(1)), None, None]));
}

/// The questions of the survey's model, each for the entry of its number.
const QUESTIONS: u8 = 4;

/// B's next step in it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Answers {
    Look,
    Write(Question),
    Publish(Question),
}

/// M's.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Asks {
    Ask,
    /// Look for the answer, or give up on it.
    Look(Asked),
    /// The first and the last access of the numbers.
    Read([bool; 4]),
    HasRead,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Pair {
    words: SurveyWords,
    asked: u8,
    b: Answers,
    m: Asks,
    /// Answers M has read.
    read: u8,
}

/// What B says of the entry `n`: another number of jobs each time.
fn jobs(n: usize) -> Jobs {
    let first = Some(pages(10 * n as u64));
    let second = n.is_multiple_of(2).then_some(pages(10 * n as u64 + 1));
    let fourth = (n % 4 == 1).then_some(pages(10 * n as u64 + 3));
    [
        first,
        second,
        second.filter(|_| n.is_multiple_of(4)),
        fourth,
    ]
}

/// Every state after `w`. `names` is false for a B that answers whatever
/// question is there by then, as a [`Mailbox`] would.
fn survey_steps(w: &Pair, names: bool) -> Result<Vec<Pair>, Broken> {
    let survey = || Survey::of_words(w.words);
    let mut next = Vec::new();
    let mut step = |s: &Survey, b: Answers, m: Asks, asked: u8, read: u8| {
        let words = s.words();
        next.push(Pair {
            words,
            asked,
            b,
            m,
            read,
        });
    };
    let s = survey();
    match w.b {
        Answers::Look => {
            if let Some(q) = s.waiting() {
                step(&s, Answers::Write(q), w.m, w.asked, w.read);
            }
        }
        Answers::Write(q) => {
            if matches!(w.m, Asks::Read(_) | Asks::HasRead) {
                return Err("B writes numbers that M reads".into());
            }
            drop(s.write_numbers(q, jobs(q.entry)));
            step(&s, Answers::Publish(q), w.m, w.asked, w.read);
        }
        Answers::Publish(q) => {
            let latest = s.waiting().ok_or("the question is gone")?;
            let of = if names { q } else { latest };
            // The numbers are there: writing the same again changes nothing.
            let word = s.write_numbers(of, jobs(q.entry));
            word.publish();
            step(&s, Answers::Look, w.m, w.asked, w.read);
        }
    }
    let s = survey();
    match w.m {
        Asks::Ask => {
            if w.asked < QUESTIONS {
                let n = w.asked + 1;
                let asked = s.ask(n.into());
                step(&s, w.b, Asks::Look(asked), n, w.read);
            }
        }
        Asks::Look(asked) => {
            step(&s, w.b, Asks::Ask, w.asked, w.read);
            if let Some(there) = s.has_answer(asked) {
                step(&s, w.b, Asks::Read(there), w.asked, w.read);
            }
        }
        Asks::Read(there) => {
            let got = s.read_numbers(there);
            let want = jobs(w.asked.into());
            if got != want {
                return Err(format!("M read {got:?}, and asked for {want:?}"));
            }
            step(&s, w.b, Asks::HasRead, w.asked, w.read);
        }
        Asks::HasRead => step(&s, w.b, Asks::Ask, w.asked, w.read + 1),
    }
    Ok(next)
}

/// Goes through every state of the survey's model. Returns how many there
/// are.
fn explore_survey(names: bool) -> Result<usize, Broken> {
    let start = Pair {
        words: Survey::new().words(),
        asked: 0,
        b: Answers::Look,
        m: Asks::Ask,
        read: 0,
    };
    let mut seen = HashSet::from([start.clone()]);
    let mut open = vec![start];
    let mut all_read = false;
    while let Some(w) = open.pop() {
        all_read |= w.read == QUESTIONS;
        // M never waits for an answer that nobody will give.
        if let Asks::Look(asked) = w.m {
            let s = Survey::of_words(w.words);
            let comes = w.b != Answers::Look || s.waiting().is_some();
            assert!(comes || s.has_answer(asked).is_some(), "no answer comes");
        }
        for n in survey_steps(&w, names)? {
            if seen.insert(n.clone()) {
                open.push(n);
            }
        }
        assert!(seen.len() < MOST_STATES, "the model grows without end");
    }
    assert!(all_read, "every question can have its answer");
    Ok(seen.len())
}

#[test]
fn every_interleaving_of_a_survey_is_right() {
    let states = explore_survey(true).unwrap_or_else(|broken| panic!("{broken}"));
    println!("{states} states");
    assert!(states > 100, "the model is smaller than it was: {states}");
}

/// The model finds what an answer without its question's number would do:
/// M takes the numbers of a question that it gave up on.
#[test]
fn the_model_sees_an_answer_to_another_question() {
    let broken = explore_survey(false).expect_err("answers to any question");
    assert!(broken.starts_with("M read"), "{broken}");
}

/// A shutdown asks a server only if its run is there: not one that K saw end,
/// nor one that B ended, of which K hears nothing.
#[test]
fn a_run_that_b_ended_answers_nobody() {
    let row = Row::new();
    assert_eq!(row.answers(1), None);
    for run in 1..4 {
        row.open(run);
        assert_eq!(row.answers(1), None);
        row.latch(run, Mark::Offer(1));
        assert_eq!((row.answers(1), row.answers(0)), (Some(run), None));
        match run {
            2 => row.end(run, Fault::default()),
            _ => row.stops(run),
        }
        assert_eq!(row.answers(1), None);
        assert_eq!(row.has_ended(run), run == 2);
    }
}
