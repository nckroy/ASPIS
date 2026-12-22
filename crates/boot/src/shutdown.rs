// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The order of an orderly shutdown (ADR 0081, rule 4; C72).
//!
//! [`Order`] says what to do next, one [`Step`] at a time. It has no clock
//! and calls nobody: whoever runs the shutdown says what time it is, does
//! the step, and says how a question went.
//!
//! | Phase | What happens |
//! |---|---|
//! | 1 Announce | A log line |
//! | 2 Workloads | Their jobs are stopped. None is asked |
//! | 3 Servers | Each is asked to finish, and stopped. One with changes to keep commits them now |
//! | 4 to 6 Storage | Each is asked once, for the turn under way, the seed and the checkpoint |
//! | 7 Devices | The drivers, and what they use, are asked and stopped |
//! | 8 Secrets | The same for what holds secrets. Then the jobs of every entry with `never_debug` are ended, so that the kernel clears their memory |
//! | 9 Power | The power object |
//!
//! - **Within a phase, entries go in the reverse of the manifest's order,**
//!   and an entry is stopped in every case, whatever it answered. The
//!   manifest's checks see to it that nobody stops before one of its
//!   clients.
//! - **A question** ([`Step::Ask`]) goes to an entry with `lifecycle`. Its
//!   deadline is the earlier of the entry's own time and the phase's end.
//! - **Phases 1 to 6 share what the request leaves them,** in order. One
//!   with no time left asks nobody, and still stops its entries.
//! - **Phases 7 to 9 keep their own times,** whatever the request says and
//!   whatever the phases before took. The checks hold their questions to
//!   their time, so each entry there gets all of its own.
//! - **An entry with `last` is never asked or stopped.** The power ends it.
//!   The checks refuse one with `never_debug`, whose job would end before.
//!
//! A shutdown makes nothing durable that no manager asked for: storage's
//! phases write nothing back that nobody committed. That is Claude's
//! default, not a decision of the project owner's (C72, choice 25).
//!
//! All times are milliseconds, and all of the manifest's and the request's
//! are multiplied by the deadline scale
//! ([`crate::env::DEADLINE_SCALE`]).

use core::fmt;

use crate::manifest::consts::PHASES;
use crate::manifest::types::{Manifest, StopPhase};
use crate::{ENTRIES, PerEntry};

/// What the steps themselves may take beside the questions, before the
/// scale: a job's stop for each entry, the ends of the jobs with secrets,
/// and a log line for each step. It is a guess until C72 measures it.
pub const WORK_MS: u64 = 2_000;

/// A phase, by its number in the record. Storage's stands for phases 4 to
/// 6. Phase 9 is [`Step::Power`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Phase {
    Announce = 1,
    Workloads = 2,
    Servers = 3,
    Storage = 4,
    Devices = 7,
    Secrets = 8,
}

impl Phase {
    /// The phases, in their order.
    pub const ALL: [Phase; 6] = [
        Phase::Announce,
        Phase::Workloads,
        Phase::Servers,
        Phase::Storage,
        Phase::Devices,
        Phase::Secrets,
    ];

    /// The phase that stops an entry. None for one that no phase stops.
    pub const fn of(stops: StopPhase) -> Option<Phase> {
        Some(match stops {
            StopPhase::Workload => Phase::Workloads,
            StopPhase::Server => Phase::Servers,
            StopPhase::Storage => Phase::Storage,
            StopPhase::Device => Phase::Devices,
            StopPhase::Secrets => Phase::Secrets,
            StopPhase::Last => return None,
        })
    }

    /// Whether its entries are asked to finish before they are stopped.
    pub const fn asks(self) -> bool {
        !matches!(self, Phase::Announce | Phase::Workloads)
    }

    /// Whether it keeps its time whatever the request says.
    pub const fn keeps_its_time(self) -> bool {
        matches!(self, Phase::Devices | Phase::Secrets)
    }

    /// The most time it may take, before the scale.
    pub fn ms(self, times: &Times) -> u64 {
        let [t1, t2, t3, t4, t5, t6, t7, t8, _] = times.map(u64::from);
        match self {
            Phase::Announce => t1,
            Phase::Workloads => t2,
            Phase::Servers => t3,
            Phase::Storage => t4 + t5 + t6,
            Phase::Devices => t7,
            Phase::Secrets => t8,
        }
    }

    fn next(self) -> Option<Phase> {
        Phase::ALL.into_iter().find(|&p| p > self)
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::Announce => "announce",
            Phase::Workloads => "workloads",
            Phase::Servers => "servers",
            Phase::Storage => "storage",
            Phase::Devices => "devices",
            Phase::Secrets => "secrets",
        })
    }
}

/// The manifest's `phase_ms`.
pub type Times = [u32; PHASES as usize];

/// The times of `m`'s phases. One that the manifest leaves out, which no
/// decoder lets it, is 0.
pub fn times(m: &Manifest<'_>) -> Times {
    let mut all = [0; PHASES as usize];
    for (ms, place) in m.shutdown.phase_ms.iter().zip(all.iter_mut()) {
        *place = ms;
    }
    all
}

/// The time that no request shortens: phases 7 to 9's.
fn floor(times: &Times) -> u64 {
    let [.., t7, t8, t9] = times.map(u64::from);
    t7 + t8 + t9
}

/// One thing to do. An entry is named by its place in the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A phase begins, and its questions end by `until`.
    Phase { phase: Phase, until: u64 },
    /// Ask the entry to finish, by a `stop` with the deadline `until`, then
    /// say how it went ([`Order::answered`]).
    Ask { entry: usize, until: u64 },
    /// Stop the entry's service job.
    Stop { entry: usize },
    /// End the entry's service job, so that the kernel clears its memory.
    Clear { entry: usize },
    /// Call the power object. It is the last step, and [`Order::next`]
    /// gives nothing else from here on.
    Power,
}

/// How a question went. Its [`fmt::Display`] is for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum How {
    /// The entry has finished.
    Finished,
    /// It couldn't finish all of it, and gave this number of its own.
    Unfinished(u32),
    /// It didn't answer by the deadline.
    NoAnswer,
    /// It answered with something else.
    BadAnswer,
    /// It has no process, never offered its session, or ended before it
    /// answered.
    NotRunning,
}

impl fmt::Display for How {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            How::Finished => "finished",
            How::Unfinished(n) => return write!(f, "unfinished {n}"),
            How::NoAnswer => "no answer",
            How::BadAnswer => "bad answer",
            How::NotRunning => "not running",
        })
    }
}

/// How many of the questions went each way, for the log's last line. A
/// question that nobody said the end of counts as `silent`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Answers {
    pub finished: usize,
    pub unfinished: usize,
    pub silent: usize,
    pub bad: usize,
    pub not_running: usize,
}

impl Answers {
    fn count(&mut self, how: How) {
        let n = match how {
            How::Finished => &mut self.finished,
            How::Unfinished(_) => &mut self.unfinished,
            How::NoAnswer => &mut self.silent,
            How::BadAnswer => &mut self.bad,
            How::NotRunning => &mut self.not_running,
        };
        *n = n.saturating_add(1);
    }
}

/// What a shutdown needs of an entry.
#[derive(Clone, Copy, Debug)]
struct Row {
    /// None for one with `last`.
    phase: Option<Phase>,
    /// How long it may take to answer. None for one that isn't asked.
    ask_ms: Option<u64>,
    /// Whether its jobs are ended.
    clear: bool,
}

/// Where a shutdown is.
#[derive(Clone, Copy, Debug)]
enum At {
    /// The phase begins.
    Before(Phase),
    /// The phase's entries in the first `left` places are still to stop. If
    /// `asked`, the last of those places is an entry that was asked, and
    /// stops next.
    Within {
        phase: Phase,
        left: usize,
        asked: bool,
        until: u64,
    },
    /// The entries with secrets in the first `left` places are still to be
    /// ended.
    Clearing { left: usize },
    /// The end.
    Power,
}

/// A shutdown's order (module docs).
#[derive(Clone, Debug)]
pub struct Order {
    rows: PerEntry<Option<Row>>,
    times: Times,
    scale: u64,
    /// When phases 1 to 6 must be over.
    limit: u64,
    longest: u64,
    /// The latest time heard of: time never goes back here.
    now: u64,
    at: At,
    /// The entry whose answer is still to come.
    open: Option<usize>,
    answers: Answers,
}

impl Order {
    /// The order of a shutdown that begins at `now`, of the node that `m`
    /// describes, which must have passed [`crate::check::check`].
    /// `within_ms` is the request's, and `scale` the deadline scale, from
    /// 1.
    pub fn new(m: &Manifest<'_>, within_ms: Option<u32>, scale: u32, now: u64) -> Order {
        let scale = u64::from(scale.max(1));
        let scaled = |ms: u64| ms.saturating_mul(scale);
        let times = times(m);
        let all = times.iter().copied().map(u64::from).sum::<u64>();
        // Asking for more time than the phases have gives them no more.
        let whole = within_ms
            .map_or(all, |w| all.min(w.into()))
            .max(floor(&times));
        let mut rows = PerEntry([None; ENTRIES]);
        for (e, row) in m.entries.iter().zip(rows.0.iter_mut()) {
            let phase = Phase::of(e.stops);
            let asks = e.lifecycle && phase.is_some_and(Phase::asks);
            *row = Some(Row {
                phase,
                ask_ms: asks.then(|| scaled(e.stop_within_ms.into())),
                clear: e.never_debug,
            });
        }
        Order {
            rows,
            times,
            scale,
            limit: now.saturating_add(scaled(whole.saturating_sub(floor(&times)))),
            longest: scaled(whole.saturating_add(WORK_MS)),
            now,
            at: At::Before(Phase::Announce),
            open: None,
            answers: Answers::default(),
        }
    }

    /// The order of a shutdown before there is a manifest. No entry has run
    /// then, so all there is to do is [`Step::Power`].
    pub fn without_manifest(scale: u32, now: u64) -> Order {
        Order {
            rows: PerEntry([None; ENTRIES]),
            times: [0; PHASES as usize],
            scale: scale.max(1).into(),
            limit: now,
            longest: WORK_MS.saturating_mul(scale.max(1).into()),
            now,
            at: At::Power,
            open: None,
            answers: Answers::default(),
        }
    }

    /// The most time that the shutdown may take from its beginning to
    /// [`Step::Power`], in milliseconds: the phases', cut by the request,
    /// and [`WORK_MS`]. The watchdog must wait longer than this (C73).
    pub fn longest_ms(&self) -> u64 {
        self.longest
    }

    /// How the questions went so far.
    pub fn answers(&self) -> Answers {
        self.answers
    }

    /// Says how the question to `entry` went. Whatever it says, the entry
    /// is stopped next. An answer to no open question, such as one that
    /// comes too late, changes nothing.
    pub fn answered(&mut self, entry: usize, how: How) {
        if self.open == Some(entry) {
            self.open = None;
            self.answers.count(how);
        }
    }

    /// What to do next, at `now`. It gives each step once, so a step that
    /// failed isn't given again. A question that nobody has said the end of
    /// counts as unanswered.
    pub fn next(&mut self, now: u64) -> Step {
        self.now = self.now.max(now);
        if self.open.take().is_some() {
            self.answers.count(How::NoAnswer);
        }
        match self.at {
            At::Before(phase) => self.begin(phase),
            At::Within {
                phase,
                left,
                asked,
                until,
            } => match self.last(left, |r| r.phase == Some(phase)) {
                Some((entry, row)) => self.stop(entry, row, phase, asked, until),
                None => match phase.next() {
                    Some(next) => self.begin(next),
                    None => self.clear(ENTRIES),
                },
            },
            At::Clearing { left } => self.clear(left),
            At::Power => Step::Power,
        }
    }

    /// The last entry before the place `left` that `is` holds for.
    fn last(&self, left: usize, is: impl Fn(&Row) -> bool) -> Option<(usize, Row)> {
        let rows = self.rows.0.iter().enumerate().take(left).rev();
        rows.filter_map(|(i, r)| Some((i, (*r)?)))
            .find(|(_, r)| is(r))
    }

    fn begin(&mut self, phase: Phase) -> Step {
        let ms = phase.ms(&self.times).saturating_mul(self.scale);
        let own = self.now.saturating_add(ms);
        let until = if phase.keeps_its_time() {
            own
        } else {
            own.min(self.limit)
        };
        self.at = At::Within {
            phase,
            left: ENTRIES,
            asked: false,
            until,
        };
        Step::Phase { phase, until }
    }

    /// Asks the entry, or stops it if it was asked, isn't to be, or has no
    /// time left.
    fn stop(&mut self, entry: usize, row: Row, phase: Phase, asked: bool, until: u64) -> Step {
        // Phases 7 and 8 hold all of their entries' times, by the checks.
        // Only what the steps took beside the questions could cut into
        // them, and it doesn't: see `WORK_MS`.
        let by = row.ask_ms.filter(|_| !asked).map(|ms| {
            let own = self.now.saturating_add(ms);
            if phase.keeps_its_time() {
                own
            } else {
                own.min(until)
            }
        });
        let ask = by.filter(|&by| by > self.now);
        self.at = At::Within {
            phase,
            // After its stop the entry's own place is done with too.
            left: if ask.is_some() { entry + 1 } else { entry },
            asked: ask.is_some(),
            until,
        };
        match ask {
            Some(until) => {
                self.open = Some(entry);
                Step::Ask { entry, until }
            }
            None => Step::Stop { entry },
        }
    }

    fn clear(&mut self, left: usize) -> Step {
        match self.last(left, |r| r.clear) {
            Some((entry, _)) => {
                self.at = At::Clearing { left: entry };
                Step::Clear { entry }
            }
            None => {
                self.at = At::Power;
                Step::Power
            }
        }
    }
}
