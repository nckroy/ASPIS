// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the root server's threads tell each other things (C19).
//!
//! **B** runs the boot ([`crate::plan`]), **S** serves `aspis.manager`, and
//! **K** takes the kernel's messages. S and K never wait for B, or for a
//! server. A test build's monitor, **M**, and the thread that serves the
//! device manager ask B for things.
//!
//! # News for B: a [`Row`] of cells for each entry
//!
//! | Cell | Written by | Holds |
//! |---|---|---|
//! | latched | S | the run, and what it has said: ready, announced, each offer, each condition |
//! | last | S | the run, and its last report |
//! | failed | S | the run's first report that it failed, by its detail, and the run |
//! | job | B | the number that the memory server gave the run's job, and the run |
//! | cache | B | the same of the run's cache job, if the entry has one |
//! | cut off | S | the run of which the memory server cut a job off |
//! | ended | K | the run's first fault, then the run |
//! | stopped | B | the run that B ended itself, of which K hears nothing |
//! | wanted | each [`Asker`] its own | what is asked of B |
//!
//! Some cells of the row go the other way. **Shown**, which B writes, holds
//! what the plan knows of the entry ([`Shown`]). The plan is B's alone. **Since**
//! says when that became so, and **last end** how the last run ended. P reads the
//! three for `aspis.status` ([`crate::status`]), and M the first. And S finds the
//! run of a job that was cut off by the number that B wrote into **job** or
//! **cache** ([`Table::job`]).
//!
//! There is no queue, so nothing overflows.
//!
//! - **Each word has one writer, and is stored whole.** The one record of
//!   several words, a fault, is written before the run that makes it
//!   valid, which is stored with release ordering and read with acquire
//!   ordering.
//! - **After it writes, a writer advances B's eventcount.** B reads the
//!   count, then the cells, then waits for the count to pass what it read,
//!   so no news falls between.
//! - **Old news never counts.** Every reader names the run it asks about,
//!   and gets nothing for another. A run's number is never used again.
//! - **What a run has said stays said until it ends.** A later report
//!   doesn't take a condition back, so B can't miss one while it is busy.
//!   Nor does it take back that the run failed: B may be away for a minute in
//!   one call, and the last report is all that **last** holds.
//!
//! # Work for S and K: a [`Mailbox`] each
//!
//! It has one place, since B is one thread and waits for the answer.
//!
//! # Numbers for M: a [`Survey`]
//!
//! M has no capability of an entry, so it can't read a job's accounts. It
//! asks B for one entry's at a time. The numbers are B's from the request
//! to the answer, and M's from the answer to its next request, so none is
//! read while it is written. **M may give up on an answer and ask for
//! something else.** So an answer names the request it is for.
//!
//! # K's copies of the jobs: [`Keeper`]
//!
//! K stops and lends to a job through its own copy of the job's
//! capability, which it makes and deletes itself when B asks
//! ([`Work::Adopt`], [`Work::Drop`]). B never touches K's slot, and K does
//! one thing at a time. So between K's check of a message's run and its
//! call to the kernel, the slot can't come to hold another run's job.

use core::fmt;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Acquire, Release};

use aspis_interfaces::aspis::manager::v1::types::{Status, WaitingFor};
use aspis_interfaces::aspis::status::v1::types::ServerState;
use idl_rt::wire::Id;

use crate::badge::{Message, Run};
use crate::check::MAX_OFFERS;
use crate::env::MAX_RUN;
use crate::manifest::consts::MAX_CONDITIONS;
use crate::manifest::types::Manifest;
use crate::plan::View;
use crate::shown::Shown;
use crate::status::{What, state};
use crate::{ENTRIES, PerEntry};

/// The bits of a word that hold its run: the lowest.
const RUN: u64 = 0xffff;
/// Where a cell has a number of 32 bits beside its run.
const NUMBER: u32 = 32;
const READY: u64 = 1 << 16;
const ANNOUNCED: u64 = 1 << 17;
/// Where the offers' bits start.
const OFFERS: u32 = 24;
/// Where the conditions' bits start.
const CONDITIONS: u32 = 32;

// The offers' bits end before the conditions', and those in the word.
const _: () = assert!(OFFERS as usize + MAX_OFFERS <= CONDITIONS as usize);
const _: () = assert!(CONDITIONS + MAX_CONDITIONS <= 64);
const _: () = assert!(MAX_RUN as u64 <= RUN);

/// The run a word is of.
const fn run_of(word: u64) -> u16 {
    (word & RUN) as u16
}

/// One thing a run says, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// It is ready.
    Ready,
    /// It handed over its grant minter.
    Announced,
    /// It handed over the session at this place ([`Offers::place`]).
    Offer(u8),
}

impl Mark {
    fn bit(self) -> u64 {
        match self {
            Mark::Ready => READY,
            Mark::Announced => ANNOUNCED,
            Mark::Offer(n) if usize::from(n) < MAX_OFFERS => 1 << (OFFERS + u32::from(n)),
            // No such place: a mark that no run ever has.
            Mark::Offer(_) => 0,
        }
    }
}

/// Everything a run has said, and the run: one word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Latched(u64);

impl Latched {
    /// A run that has said nothing yet.
    pub const fn open(run: u16) -> Latched {
        Latched(run as u64)
    }

    pub const fn run(self) -> u16 {
        run_of(self.0)
    }

    pub fn has(self, mark: Mark) -> bool {
        self.0 & mark.bit() != 0
    }

    /// Whether the run has met the condition at place `n` of the manifest.
    pub fn met(self, n: usize) -> bool {
        n < MAX_CONDITIONS as usize && self.0 >> CONDITIONS >> n & 1 != 0
    }

    #[must_use]
    pub fn with(self, mark: Mark) -> Latched {
        Latched(self.0 | mark.bit())
    }

    /// The same, with the conditions of a set ([`Conditions::met`]).
    #[must_use]
    pub fn meeting(self, conditions: u8) -> Latched {
        Latched(self.0 | u64::from(conditions) << CONDITIONS)
    }

    /// Whether the run has handed over all of `expected`.
    pub fn gave(self, expected: Expected) -> bool {
        self.0 & expected.0 == expected.0
    }

    /// Whether the entry is up: it is ready, and gave what is `expected`.
    pub fn is_up(self, expected: Expected) -> bool {
        self.has(Mark::Ready) && self.gave(expected)
    }
}

/// What an entry must hand over before it is ready: its grant minter if
/// another entry has a grant of it, and each session that a route or the root
/// server expects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expected(u64);

impl Expected {
    /// What the entry named `name` must hand over.
    pub fn of(m: &Manifest<'_>, name: &str) -> Expected {
        let mut e = Expected::default();
        for client in m.entries.iter() {
            if client.grants.iter().any(|g| *g.manager == *name) {
                e.0 |= ANNOUNCED;
            }
        }
        for place in 0..offers(m, name).count().min(MAX_OFFERS) {
            e.0 |= Mark::Offer(place as u8).bit();
        }
        e
    }
}

/// The offers expected of the entry named `by`, each number once: those that
/// it makes to the root server itself ([`crate::check::own_offers`]), then
/// those that the manifest's routes name, in the order of the routes.
fn offers<'m>(m: &'m Manifest<'_>, by: &'m str) -> impl Iterator<Item = (u16, Id, u16)> + 'm {
    let all = move || {
        let own = crate::check::own_offers(m, by);
        let routed = m
            .entries
            .iter()
            .flat_map(|e| (0..e.routes.len()).filter_map(move |r| e.routes.iter().nth(r)?.offer))
            .filter(move |o| *o.by == *by)
            .map(|o| (o.number, o.interface, o.major));
        own.chain(routed)
    };
    all()
        .enumerate()
        .filter(move |&(i, (n, _, _))| !all().take(i).any(|(earlier, _, _)| earlier == n))
        .map(|(_, o)| o)
}

/// The sessions that an entry is to offer, for S to compare each offer with.
/// A route's place among them is that of its number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offers([Option<(u16, Id, u16)>; MAX_OFFERS]);

impl Offers {
    /// Those that the manifest names for the entry named `by`.
    pub fn of(m: &Manifest<'_>, by: &str) -> Offers {
        let mut all = Offers::default();
        for (offer, place) in offers(m, by).zip(&mut all.0) {
            *place = Some(offer);
        }
        all
    }

    /// The place, from 0, of the offer with this number, interface and
    /// major. None if no route expects it.
    pub fn place(&self, number: u16, interface: &Id, major: u16) -> Option<u8> {
        let this = Some((number, *interface, major));
        let place = self.0.iter().position(|o| *o == this)?;
        u8::try_from(place).ok()
    }
}

/// The manifest's conditions, for S to compare each report with.
#[derive(Clone, Copy, Debug, Default)]
pub struct Conditions([Option<(usize, u32)>; MAX_CONDITIONS as usize]);

impl Conditions {
    pub fn of(m: &Manifest<'_>) -> Conditions {
        let mut all = Conditions::default();
        for (c, place) in m.conditions.iter().zip(&mut all.0) {
            let entry = m.entries.iter().position(|e| e.name == c.entry);
            *place = entry.map(|e| (e, c.detail));
        }
        all
    }

    /// The conditions that a report of the entry at `entry` meets, as a
    /// set. Only an entry that says it is `running` meets one: a detail of
    /// another status is another number.
    pub fn met(&self, entry: usize, status: Status, detail: u32) -> u8 {
        if status != Status::RUNNING {
            return 0;
        }
        let met = self.0.iter().map(|c| *c == Some((entry, detail)));
        met.enumerate()
            .fold(0, |set, (i, met)| set | u8::from(met) << i)
    }
}

/// Why S refuses what a run hands over or says, before it moves a
/// capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotNow {
    /// The run isn't the entry's current one.
    OldRun,
    /// It has handed over one already.
    Again,
    /// It says it is ready before it handed over what others wait for.
    Early,
}

/// A run's first fault. An exit is one too: its status is in the main
/// thread, which B reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Fault {
    /// The method's number in `aspis.kernel.fault`.
    pub kind: u8,
    pub pc: u64,
    /// The syndrome (`ESR_EL1`), or 0 for a fault that is no exception.
    pub esr: u64,
}

/// What a run said about itself, in `aspis.manager`'s `report`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Report {
    pub status: Status,
    /// A number of the entry's own.
    pub detail: u32,
    /// What it waits for, if it says so.
    pub waiting_for: Option<WaitingFor>,
}

impl Report {
    /// A report that names nothing it waits for.
    pub const fn new(status: Status, detail: u32) -> Report {
        Report {
            status,
            detail,
            waiting_for: None,
        }
    }

    /// The report in [`Row`]'s word, all but the run.
    fn word(self) -> u64 {
        let waits = self.waiting_for.map_or(0, |w| w.0);
        u64::from(self.detail) << 32 | u64::from(waits) << 24 | u64::from(self.status.0) << 16
    }

    /// The report in a word. None if the run has made none.
    fn of(word: u64) -> Option<Report> {
        let (status, waits) = ((word >> 16) as u8, (word >> 24) as u8);
        (status != 0).then_some(Report {
            status: Status(status),
            detail: (word >> 32) as u32,
            waiting_for: (waits != 0).then_some(WaitingFor(waits)),
        })
    }
}

/// As a log line has it: `running, detail 1`.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Status::RUNNING => f.write_str("running")?,
            Status::DEGRADED => f.write_str("degraded")?,
            Status::FAILED => f.write_str("failed")?,
            Status::WAITING => f.write_str("waiting")?,
            Status(n) => write!(f, "status {n}")?,
        }
        write!(f, ", detail {}", self.detail)?;
        match self.waiting_for {
            None => Ok(()),
            Some(what) => write!(f, ", for {}", What(what)),
        }
    }
}

/// What B can be asked to do with an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Want {
    /// Start an entry that starts on request.
    Start,
    /// End its process, and leave it stopped.
    Stop,
    /// End its process, and start it again.
    Restart,
    /// Make its main thread fault, as the monitor's `fault` does.
    Fault,
}

/// Each, for the reader of a word.
const WANTS: [Want; 4] = [Want::Start, Want::Stop, Want::Restart, Want::Fault];

/// Who asks. Each writes its own word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asker {
    /// The test build's boot monitor.
    Monitor,
    /// The thread that serves the device manager (C20b).
    Devices,
}

/// The askers, in the order B looks.
pub const ASKERS: [Asker; 2] = [Asker::Monitor, Asker::Devices];

/// Where an asker's count starts in its word, above what it wants.
const COUNT_SHIFT: u32 = 32;

/// One entry's cells (module docs).
#[derive(Debug, Default)]
pub struct Row {
    latched: AtomicU64,
    last: AtomicU64,
    failed: AtomicU64,
    job: AtomicU64,
    cache: AtomicU64,
    cut_off: AtomicU64,
    fault: [AtomicU64; 3],
    ended: AtomicU64,
    stopped: AtomicU64,
    wanted: [AtomicU64; ASKERS.len()],
    shown: AtomicU64,
    since: AtomicU64,
    last_end: AtomicU64,
}

impl Row {
    /// Cells that say nothing.
    pub const fn new() -> Row {
        Row {
            latched: AtomicU64::new(0),
            last: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            job: AtomicU64::new(0),
            cache: AtomicU64::new(0),
            cut_off: AtomicU64::new(0),
            fault: [const { AtomicU64::new(0) }; 3],
            ended: AtomicU64::new(0),
            stopped: AtomicU64::new(0),
            wanted: [const { AtomicU64::new(0) }; ASKERS.len()],
            shown: AtomicU64::new(0),
            since: AtomicU64::new(0),
            last_end: AtomicU64::new(0),
        }
    }
}

/// S's half.
impl Row {
    /// Opens a run: S does this before it issues the run's session, so the
    /// run can say nothing earlier.
    pub fn open(&self, run: u16) {
        self.last.store(run.into(), Release);
        self.latched.store(Latched::open(run).0, Release);
    }

    /// Whether the run may say `mark` now. S asks before it moves the
    /// capability that comes with it, and calls [`Row::latch`] after.
    pub fn may(&self, run: u16, mark: Mark, expected: Expected) -> Result<(), NotNow> {
        let l = self.latched(run).ok_or(NotNow::OldRun)?;
        match mark {
            Mark::Ready if !l.gave(expected) => Err(NotNow::Early),
            // Saying it again is harmless.
            Mark::Ready => Ok(()),
            Mark::Announced | Mark::Offer(_) if l.has(mark) => Err(NotNow::Again),
            Mark::Announced | Mark::Offer(_) => Ok(()),
        }
    }

    /// Records what [`Row::may`] allowed.
    pub fn latch(&self, run: u16, mark: Mark) {
        if let Some(l) = self.latched(run) {
            self.latched.store(l.with(mark).0, Release);
        }
    }

    /// Records a report. S then latches the conditions it meets, with
    /// [`Row::meet`].
    pub fn report(&self, run: u16, report: Report) {
        self.latch_failed(run, report);
        self.keep_last(run, report);
    }

    /// The first half of [`Row::report`]: the run's first report that it
    /// failed stays, whatever it reports after that.
    pub fn latch_failed(&self, run: u16, report: Report) {
        let first = self.latched(run).is_some() && self.failed(run).is_none();
        if first && report.status == Status::FAILED {
            let word = u64::from(report.detail) << NUMBER | u64::from(run);
            self.failed.store(word, Release);
        }
    }

    /// The second half of [`Row::report`].
    pub fn keep_last(&self, run: u16, report: Report) {
        if self.latched(run).is_some() {
            let word = report.word() | u64::from(run);
            self.last.store(word, Release);
        }
    }

    /// Records that the memory server cut a job of `run` off
    /// ([`Table::job`]).
    pub fn cut_off(&self, run: u16) {
        self.cut_off.store(run.into(), Release);
    }

    /// Latches the conditions of a set ([`Conditions::met`]).
    pub fn meet(&self, run: u16, conditions: u8) {
        if let Some(l) = self.latched(run) {
            self.latched.store(l.meeting(conditions).0, Release);
        }
    }
}

/// K's half.
impl Row {
    /// Records the first fault of a run ([`Handling::End`]): the fault, and
    /// then the run.
    pub fn end(&self, run: u16, fault: Fault) {
        self.write_fault(fault).publish(run);
    }

    /// The first half of [`Row::end`]: no reader looks at the fault yet.
    /// What it returns does the second half, so there is no other order.
    pub fn write_fault(&self, f: Fault) -> Written<'_> {
        for (cell, word) in self.fault.iter().zip([f.kind.into(), f.pc, f.esr]) {
            cell.store(word, Release);
        }
        Written(self)
    }
}

/// A fault that is in its cells, and that no reader looks at yet.
#[derive(Debug)]
#[must_use = "B sees the fault once it is published"]
pub struct Written<'r>(&'r Row);

impl Written<'_> {
    /// The second half of [`Row::end`]: B may see the fault from here.
    pub fn publish(self, run: u16) {
        self.0.ended.store(run.into(), Release);
    }
}

/// The askers' half.
impl Row {
    /// Asks B for something. An asker's later wish replaces its earlier
    /// one, if B hasn't seen that yet.
    ///
    /// [`Want::Start`] of an entry that runs is granted already, and does
    /// nothing. So an asker that wants a new run after an end must have
    /// learned of the end from these cells ([`Row::has_ended`]), and B then
    /// sees the end with the wish. One that learned of it elsewhere may be
    /// earlier than K, and asks for [`Want::Restart`].
    pub fn ask(&self, asker: Asker, want: Want) {
        let Some(cell) = self.wanted.get(asker as usize) else {
            return;
        };
        let count = (cell.load(Acquire) >> COUNT_SHIFT) as u32;
        // Never 0, which is nothing asked.
        let count = count.checked_add(1).unwrap_or(1);
        cell.store(u64::from(count) << COUNT_SHIFT | want as u64, Release);
    }
}

/// The half of the thread that shuts the node down.
impl Row {
    /// The entry's run that can be asked something on the session it handed
    /// over at the place `offer`. None if no run was opened, or the last one
    /// didn't hand it over, or K saw it end, or B ended it.
    pub fn answers(&self, offer: u8) -> Option<u16> {
        let l = Latched(self.latched.load(Acquire));
        let run = Some(l.run()).filter(|&run| run != 0)?;
        let over = self.has_ended(run) || self.stopped.load(Acquire) == u64::from(run);
        (l.has(Mark::Offer(offer)) && !over).then_some(run)
    }
}

/// B's half.
impl Row {
    /// B ends `run` itself, and says so before it stops the run's job. A
    /// session outlives its server, so a call on it would wait for its whole
    /// time.
    pub fn stops(&self, run: u16) {
        self.stopped.store(run.into(), Release);
    }

    /// What `run` has said.
    pub fn latched(&self, run: u16) -> Option<Latched> {
        Some(Latched(self.latched.load(Acquire))).filter(|l| l.run() == run && run != 0)
    }

    /// The run that S opened last, or 0.
    pub fn run(&self) -> u16 {
        run_of(self.last.load(Acquire))
    }

    /// The last report of `run`.
    pub fn last(&self, run: u16) -> Option<Report> {
        let word = self.last.load(Acquire);
        Report::of(word).filter(|_| run_of(word) == run)
    }

    /// The detail of the first report of `run` that it failed, if there is
    /// one.
    pub fn failed(&self, run: u16) -> Option<u32> {
        let word = self.failed.load(Acquire);
        (run != 0 && run_of(word) == run).then_some((word >> NUMBER) as u32)
    }

    /// Whether the memory server cut the job of `run` off, or its cache job.
    pub fn is_cut_off(&self, run: u16) -> bool {
        run != 0 && self.cut_off.load(Acquire) == u64::from(run)
    }

    /// Notes the number that the memory server gave the job of `run`. It
    /// gives none twice, and never 0. B does this before the run's process
    /// starts.
    pub fn register(&self, run: u16, number: u32) {
        let word = u64::from(number) << NUMBER | u64::from(run);
        self.job.store(word, Release);
    }

    /// The same for the run's cache job (ADR 0077, rule 7). A storage server
    /// that can't get pages for what it serves is of no use, so a cut-off of
    /// this job ends the run too.
    pub fn register_cache(&self, run: u16, number: u32) {
        let word = u64::from(number) << NUMBER | u64::from(run);
        self.cache.store(word, Release);
    }

    /// The first fault of `run`, if K saw one.
    pub fn ended(&self, run: u16) -> Option<Fault> {
        (self.has_ended(run)).then(|| self.read_fault())
    }

    /// The first half of [`Row::ended`].
    pub fn has_ended(&self, run: u16) -> bool {
        run != 0 && self.ended.load(Acquire) == u64::from(run)
    }

    /// The second half of [`Row::ended`]: it means something only after
    /// [`Row::has_ended`] did, for B's current run. K writes no other fault
    /// before B opens another run.
    pub fn read_fault(&self) -> Fault {
        let [kind, pc, esr] = &self.fault;
        Fault {
            kind: kind.load(Acquire) as u8,
            pc: pc.load(Acquire),
            esr: esr.load(Acquire),
        }
    }

    /// What `asker` wants, if it asked since B last looked. `seen` is B's
    /// own count, 0 at first.
    pub fn wanted(&self, asker: Asker, seen: &mut u32) -> Option<Want> {
        let word = self.wanted.get(asker as usize)?.load(Acquire);
        let count = (word >> COUNT_SHIFT) as u32;
        if count == *seen {
            return None;
        }
        *seen = count;
        WANTS.into_iter().find(|&w| w as u8 == word as u8)
    }

    /// Shows the entry as the plan has it at the count `at`. B does so each
    /// time it goes round.
    pub fn show(&self, view: View, at: u64) {
        let shown = Shown::from(view);
        let state = state(shown.now, self.last(shown.run));
        let is_new = self.shown().is_none_or(|s| s.run != shown.run);
        if is_new || self.since(state).is_none() {
            let word = at << STATE_BITS | u64::from(state.0);
            self.since.store(word, Release);
        }
        // The plan forgets it, and the cell doesn't.
        if let Some((run, how)) = view.last_end {
            let now = how.into();
            self.last_end.store(Shown { run, now }.word(), Release);
        }
        self.shown.store(shown.word(), Release);
    }

    /// Every word, for the tests to keep a state by.
    pub fn words(&self) -> [u64; ROW_WORDS] {
        let [a, b, c] = &self.fault;
        let [m, d] = &self.wanted;
        [
            &self.latched,
            &self.last,
            &self.failed,
            &self.job,
            &self.cache,
            &self.cut_off,
            a,
            b,
            c,
            &self.ended,
            &self.stopped,
            m,
            d,
            &self.shown,
            &self.since,
            &self.last_end,
        ]
        .map(|w| w.load(Acquire))
    }

    /// The row with these words ([`Row::words`]).
    pub fn of_words(words: [u64; ROW_WORDS]) -> Row {
        let [
            latched,
            last,
            failed,
            job,
            cache,
            cut_off,
            a,
            b,
            c,
            ended,
            stopped,
            m,
            d,
            shown,
            since,
            last_end,
        ] = words;
        Row {
            latched: latched.into(),
            last: last.into(),
            failed: failed.into(),
            job: job.into(),
            cache: cache.into(),
            cut_off: cut_off.into(),
            fault: [a.into(), b.into(), c.into()],
            ended: ended.into(),
            stopped: stopped.into(),
            wanted: [m.into(), d.into()],
            shown: shown.into(),
            since: since.into(),
            last_end: last_end.into(),
        }
    }
}

/// The words of a [`Row`].
pub const ROW_WORDS: usize = 14 + ASKERS.len();

/// The bits of the word `since` that name the state. The count has the rest:
/// at 1 GHz, the fastest that Armv8 has, it fits for 36 years.
const STATE_BITS: u32 = 4;

/// The half of whoever shows it: M, and P for `aspis.status`.
impl Row {
    /// What B last showed of the entry. None before it showed anything. A
    /// reader takes the run's report by the run that this names
    /// ([`Row::last`]), so the two are never of different runs.
    pub fn shown(&self) -> Option<Shown> {
        Shown::of_word(self.shown.load(Acquire))
    }

    /// The count at which B first saw the entry in `state`, if it is still in
    /// it for all that B knows. None while B hasn't looked since the state
    /// changed.
    pub fn since(&self, state: ServerState) -> Option<u64> {
        let word = self.since.load(Acquire);
        let is_it = word & ((1 << STATE_BITS) - 1) == u64::from(state.0);
        is_it.then_some(word >> STATE_BITS)
    }

    /// Its last run that ended, and how. None if none has.
    pub fn last_end(&self) -> Option<Shown> {
        Shown::of_word(self.last_end.load(Acquire))
    }
}

/// Every entry's cells: one static of the root server.
#[derive(Debug)]
pub struct Table([Row; ENTRIES]);

impl Table {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Table {
        Table([const { Row::new() }; ENTRIES])
    }

    /// The cells of the entry at `entry`.
    pub fn row(&self, entry: usize) -> Option<&Row> {
        self.0.get(entry)
    }

    /// S: the run whose job, or cache job, has the memory server's `number`,
    /// for [`Row::cut_off`]. None for a number that no entry's last jobs have:
    /// it is of an ended run, or of no entry.
    pub fn job(&self, number: u32) -> Option<Run> {
        if number == 0 {
            return None;
        }
        self.0.iter().enumerate().find_map(|(entry, row)| {
            [&row.job, &row.cache].into_iter().find_map(|cell| {
                let word = cell.load(Acquire);
                let run = run_of(word);
                ((word >> NUMBER) as u32 == number).then_some(Run { entry, run })
            })
        })
    }
}

/// What B asks of S or K, about one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Work {
    /// S: open the run, and make its manager session.
    Issue,
    /// S: end its sessions, and delete the minter and the offers it
    /// handed over.
    End,
    /// K: copy its job's capability, and take its messages
    /// ([`Keeper::adopt`]).
    Adopt,
    /// K: take none any more, and delete the copy ([`Keeper::release`]).
    Drop,
}

/// Work for S or K (module docs). Both words start at 0, and each request
/// counts one up. The answer holds the count of the request it answers.
#[derive(Debug, Default)]
pub struct Mailbox {
    /// B's word: a count, what to do, the entry and the run.
    request: AtomicU64,
    /// The other thread's: the count, and whether it was done.
    answer: AtomicU64,
}

/// A request B waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Asked(u32);

impl Mailbox {
    pub const fn new() -> Mailbox {
        Mailbox {
            request: AtomicU64::new(0),
            answer: AtomicU64::new(0),
        }
    }

    /// B: asks for `work`. Its last request must have its answer.
    pub fn ask(&self, work: Work, run: Run) -> Asked {
        let count = ((self.request.load(Acquire) >> 32) as u32).wrapping_add(1);
        let what = (work as u64) << 24 | (run.entry as u64 & 0xff) << 16 | u64::from(run.run);
        self.request.store(u64::from(count) << 32 | what, Release);
        Asked(count)
    }

    /// B: whether what it asked for was done. None until the answer is
    /// there.
    pub fn answer(&self, asked: Asked) -> Option<bool> {
        let word = self.answer.load(Acquire);
        ((word >> 32) as u32 == asked.0).then_some(word & 1 != 0)
    }

    /// S or K: the request that waits for an answer, if any.
    pub fn waiting(&self) -> Option<(Work, Run)> {
        let request = self.request.load(Acquire);
        if request >> 32 == self.answer.load(Acquire) >> 32 {
            return None;
        }
        let work = [Work::Issue, Work::End, Work::Adopt, Work::Drop]
            .into_iter()
            .find(|&w| w as u8 == (request >> 24) as u8)?;
        let run = Run {
            entry: usize::from((request >> 16) as u8),
            run: run_of(request),
        };
        Some((work, run))
    }

    /// S or K: answers the request that waits.
    pub fn done(&self, ok: bool) {
        let count = self.request.load(Acquire) >> 32;
        self.answer.store(count << 32 | u64::from(ok), Release);
    }

    /// Both words, for the tests to keep a state by.
    pub fn words(&self) -> [u64; 2] {
        [&self.request, &self.answer].map(|w| w.load(Acquire))
    }

    /// The mailbox with these words ([`Mailbox::words`]).
    pub fn of_words([request, answer]: [u64; 2]) -> Mailbox {
        Mailbox {
            request: request.into(),
            answer: answer.into(),
        }
    }
}

/// A job's accounts, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Pages {
    pub free: u64,
    pub reserved: u64,
    pub borrowed: u64,
    pub limit: u64,
}

/// The jobs that one answer of a [`Survey`] is about: an entry's service
/// job, the instance job of its run, and the run's cache job and its programs'.
/// None for one that there isn't.
pub type Jobs = [Option<Pages>; JOBS];
const JOBS: usize = 4;
/// A survey's words, for the tests.
pub type SurveyWords = [u64; 2 + 4 * JOBS];

/// The numbers M asks B for (module docs). All its words start at 0.
#[derive(Debug, Default)]
pub struct Survey {
    /// M's word: a count, and the entry.
    request: AtomicU64,
    /// B's: the count of the request that it answers, and which jobs there
    /// are, a bit each.
    answer: AtomicU64,
    /// B's, from the request to the answer.
    numbers: [[AtomicU64; 4]; JOBS],
}

/// A question of M's that B answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    asked: Asked,
    /// The place of the entry it is about. One past the last is the node
    /// itself, whose job is the root job.
    pub entry: usize,
}

/// What a [`Survey`] is asked for the root job.
pub const NODE: usize = ENTRIES;
const _: () = assert!(NODE <= u8::MAX as usize);

/// Numbers that are in their cells, and that M doesn't look at yet.
#[derive(Debug)]
#[must_use = "M sees the numbers once they are published"]
pub struct Told<'s> {
    survey: &'s Survey,
    word: u64,
}

impl Told<'_> {
    /// The second half of [`Survey::tell`].
    pub fn publish(self) {
        self.survey.answer.store(self.word, Release);
    }
}

impl Survey {
    pub const fn new() -> Survey {
        Survey {
            request: AtomicU64::new(0),
            answer: AtomicU64::new(0),
            numbers: [const { [const { AtomicU64::new(0) }; 4] }; JOBS],
        }
    }

    /// M: asks for the jobs of the entry at `entry`, or of [`NODE`]. M
    /// waits for no earlier question any more.
    pub fn ask(&self, entry: usize) -> Asked {
        let count = ((self.request.load(Acquire) >> 32) as u32).wrapping_add(1);
        let entry = entry.min(NODE) as u64;
        self.request.store(u64::from(count) << 32 | entry, Release);
        Asked(count)
    }

    /// M: the answer to `asked`, its last question. None until it is there.
    pub fn answer(&self, asked: Asked) -> Option<Jobs> {
        let there = self.has_answer(asked)?;
        Some(self.read_numbers(there))
    }

    /// The first half of [`Survey::answer`]: which jobs there are.
    pub fn has_answer(&self, asked: Asked) -> Option<[bool; JOBS]> {
        let word = self.answer.load(Acquire);
        ((word >> 32) as u32 == asked.0).then(|| core::array::from_fn(|n| word >> n & 1 != 0))
    }

    /// The second half of [`Survey::answer`].
    pub fn read_numbers(&self, there: [bool; JOBS]) -> Jobs {
        let [a, b, c, d] = &self.numbers;
        let read = |from: &[AtomicU64; 4], there: bool| {
            let [free, reserved, borrowed, limit] = from.each_ref().map(|w| w.load(Acquire));
            there.then_some(Pages {
                free,
                reserved,
                borrowed,
                limit,
            })
        };
        let [is_a, is_b, is_c, is_d] = there;
        [read(a, is_a), read(b, is_b), read(c, is_c), read(d, is_d)]
    }

    /// B: the question that has no answer yet.
    pub fn waiting(&self) -> Option<Question> {
        let request = self.request.load(Acquire);
        if request >> 32 == self.answer.load(Acquire) >> 32 {
            return None;
        }
        Some(Question {
            asked: Asked((request >> 32) as u32),
            entry: usize::from(request as u8),
        })
    }

    /// B: answers `question`, whatever M has asked since.
    pub fn tell(&self, question: Question, jobs: Jobs) {
        self.write_numbers(question, jobs).publish();
    }

    /// The first half of [`Survey::tell`].
    pub fn write_numbers(&self, question: Question, jobs: Jobs) -> Told<'_> {
        let mut word = u64::from(question.asked.0) << 32;
        for ((job, to), bit) in jobs.iter().zip(&self.numbers).zip([1, 2, 4, 8]) {
            let Some(p) = job else { continue };
            word |= bit;
            for (to, n) in to.iter().zip([p.free, p.reserved, p.borrowed, p.limit]) {
                to.store(n, Release);
            }
        }
        Told { survey: self, word }
    }

    /// Every word, for the tests to keep a state by.
    pub fn words(&self) -> SurveyWords {
        let own = [&self.request, &self.answer].into_iter();
        let mut all = own.chain(self.numbers.iter().flatten());
        core::array::from_fn(|_| all.next().map_or(0, |w| w.load(Acquire)))
    }

    /// The survey with these words ([`Survey::words`]).
    pub fn of_words(words: SurveyWords) -> Survey {
        let mut words = words.into_iter().map(AtomicU64::new);
        let mut next = || words.next().unwrap_or_default();
        Survey {
            request: next(),
            answer: next(),
            numbers: core::array::from_fn(|_| core::array::from_fn(|_| next())),
        }
    }
}

/// What K knows of an entry's job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Kept {
    /// The last run adopted, or 0.
    run: u16,
    /// Whether K's slot holds a copy of its job's capability.
    held: bool,
    /// Whether its first fault was seen.
    ended: bool,
}

/// K's copies of the instance jobs, one slot for each entry (module docs).
/// It is K's alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Keeper(PerEntry<Kept>);

/// Leave to use K's copy of a job. While K holds it, K can't take the next
/// request, so the slot goes on holding this run's job.
#[derive(Debug, PartialEq, Eq)]
pub struct JobCopy<'k> {
    run: Run,
    _keeper: core::marker::PhantomData<&'k mut Keeper>,
}

impl JobCopy<'_> {
    /// The run whose job it is. Its entry is the slot.
    pub fn run(&self) -> Run {
        self.run
    }
}

/// Leave to fill K's slot for an entry.
#[derive(Debug)]
pub struct Adoption<'k> {
    kept: &'k mut Kept,
    run: Run,
}

impl Adoption<'_> {
    /// The copy is in the slot: K takes the run's messages from here. An
    /// adoption that is dropped instead leaves the entry as it was.
    pub fn copied(self) {
        *self.kept = Kept {
            run: self.run.run,
            held: true,
            ended: false,
        };
    }
}

/// What K does with a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Handling<'k> {
    /// A run's first fault: stop the job, write the row ([`Row::end`]),
    /// advance B's eventcount, and reply.
    End(JobCopy<'k>),
    /// A fault that says nothing new, of a run that has ended or was
    /// dropped: reply. Its job was stopped, so the reply starts nothing.
    Reply,
    /// A memory request of a run that goes on: lend to the job, or refuse.
    Lend(JobCopy<'k>),
    /// A memory request of a run that has ended: no answer, since the
    /// job's end ends the wait. Or a badge that K never gave.
    Nothing,
}

impl Keeper {
    /// B asks for [`Work::Adopt`]. None if the slot is still in use, or the
    /// run isn't a later one than the last: B asked for something wrong,
    /// and K refuses.
    pub fn adopt(&mut self, run: Run) -> Option<Adoption<'_>> {
        let kept = self.0.get_mut(run.entry)?;
        if kept.held || run.run <= kept.run {
            return None;
        }
        Some(Adoption { kept, run })
    }

    /// B asks for [`Work::Drop`]. Closes the run, and says whether K has a
    /// copy to delete: it has none if the adoption failed.
    pub fn release(&mut self, run: Run) -> bool {
        match self.0.get_mut(run.entry) {
            Some(kept) if kept.held && kept.run == run.run => {
                kept.held = false;
                true
            }
            _ => false,
        }
    }

    /// What to do with a message that came with `badge`.
    pub fn message(&mut self, badge: u64) -> Handling<'_> {
        let Some(message) = Message::of(badge) else {
            return Handling::Nothing;
        };
        let (Message::Fault(run) | Message::Memory(run)) = message;
        let open = self
            .0
            .get_mut(run.entry)
            .filter(|k| k.held && k.run == run.run && !k.ended);
        let copy = JobCopy {
            run,
            _keeper: core::marker::PhantomData,
        };
        match (message, open) {
            (Message::Fault(_), Some(kept)) => {
                kept.ended = true;
                Handling::End(copy)
            }
            (Message::Fault(_), None) => Handling::Reply,
            (Message::Memory(_), Some(_)) => Handling::Lend(copy),
            (Message::Memory(_), None) => Handling::Nothing,
        }
    }
}
