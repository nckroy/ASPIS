// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The order of an orderly shutdown (ADR 0081, rule 4; C72), and who may
//! begin one (rule 3).
//!
//! [`Order`] says what to do next, one [`Step`] at a time. It has no clock
//! and calls nobody: whoever runs the shutdown says what time it is, does
//! the step, and says how a question went. [`Stops`] is the manifest's part
//! of it, made before anybody asks. [`Requests`] says what a request, or a
//! press of the power key, comes to.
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
//! phases write nothing back that nobody committed. The project owner
//! decided that on 2026-12-22.
//!
//! All times are milliseconds, and all of the manifest's and the request's
//! are multiplied by the deadline scale
//! ([`crate::env::DEADLINE_SCALE`]).

use core::fmt;
use core::sync::atomic::{
    AtomicU32, AtomicU64, Ordering::AcqRel, Ordering::Acquire, Ordering::Relaxed,
    Ordering::Release, Ordering::SeqCst, fence,
};

pub use aspis_interfaces::aspis::root::v1::types::{Kind, Reason};

use crate::badge::Run;
use crate::manifest::consts::PHASES;
use crate::manifest::types::{Entry, Manifest, StopPhase};
use crate::{ENTRIES, PerEntry, programs};

/// The longest that a shutdown may take from its beginning to the power, before
/// the deadline scale: all phases and [`WORK_MS`]. No manifest passes that needs
/// more ([`crate::check`], rule 19). It is a limit and no aim: a table's phases
/// have what its servers need. The watchdog guards all of it, also on hardware
/// that can't count so far ([`crate::guard`]).
pub const LONGEST_MS: u64 = 240_000;

/// What the steps themselves may take beside the questions, before the
/// scale: a job's stop for each entry, the ends of the jobs with secrets,
/// and a log line for each step. Nearly all of it is the clearing of memory. In
/// QEMU on a busy laptop all of it took 3,712 to 6,067 ms on 4 cores, on a node
/// with every server so far, and the display server with each of its limits
/// reached (C45a, the boot test `full-screen`): 2,227 to 3,972 for that one's 82
/// MiB, up to 1,002 for the network server, 264 for the storage server and 247 for
/// the key service, and the rest for the drivers of the boot disk and of the
/// keys and the entropy service. Without the display server, all of it took up to
/// 2,881 on 8 cores. A machine for tests is 1.6 times slower, and this is over 2
/// times the longest there.
///
/// **The realm's provider takes more** (C38, the boot test's table `login`): with
/// it, and without the display server, all of it took 1,393 to 7,931 ms on 4 cores,
/// up to 5,971 of them for the provider's memory. That is up to 12.7 s on a machine
/// that is 1.6 times slower.
///
/// **Both in one image,** with every limit of the display server's reached at
/// 1024x768, took 5,616, 5,919 and 6,053 ms on 4 cores of a laptop with little other
/// work: 2,338 to 2,899 for the display server's memory and 2,135 to 2,460 for the
/// provider's. That was an experiment. The longest of each on a busy laptop, on a
/// machine that is 1.6 times slower, would be 19.1 s together.
///
/// **Two test images have both:** the tables `login-window` and `login-hostile`. The
/// display server may have 138 MiB there, for a screen of up to 1920x1200, and all
/// servers' limits together are 315. Their shutdowns, with a few windows, took up to
/// 7.0 s, and up to 9.9 on a busy laptop, which is 15.8 on the slower machine (ADR
/// 0081, Consequences). **No shutdown with all of their limits reached was
/// measured.** By the numbers above 138 MiB take up to 6.7 s, so with the provider's
/// 6.0 and some 2 for the others it would be 14.7 on a busy laptop, and 23 to 24 on
/// the slower machine: more than this.
///
/// **So a production image with both needs more than 40 s here,** for twice the
/// longest again. [`LONGEST_MS`] has room for that: a test of `tools/boot-manifest`
/// has the sums for 40. Whoever adds the second of the two to production's table
/// measures again and changes this.
pub const WORK_MS: u64 = 20_000;

/// How long the end of an entry's jobs may take, in milliseconds, before a line
/// says that the clear was slow: half a second, and 1 ms for each page that
/// its service job may hold for its run, its cache and its programs. The
/// storage server's 2,048 pages took 120 to 516 ms in QEMU on a laptop that did
/// other work beside it, and a machine may be 4 times slower.
pub fn slow_clear_ms(entry: &Entry<'_>) -> u64 {
    let jobs = &entry.jobs;
    500 + u64::from(jobs.limit_pages) + u64::from(jobs.cache_limit_pages) + programs::most(entry)
}

/// The last line of the log before a node with the page for the disk's key
/// starts again: the boot stub then waits for somebody, so whoever started
/// the shutdown from afar has to know.
pub const PASSPHRASE_NEXT: &str = "This node starts again only when somebody types its passphrase";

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

/// What a shutdown needs of the manifest: which entry stops when, and the
/// phases' times.
#[derive(Clone, Copy, Debug)]
pub struct Stops {
    rows: PerEntry<Option<Row>>,
    times: Times,
    scale: u64,
}

impl Stops {
    /// Those of the node that `m` describes, which must have passed
    /// [`crate::check::check`]. `scale` is the deadline scale, from 1.
    pub fn of(m: &Manifest<'_>, scale: u32) -> Stops {
        let scale = u64::from(scale.max(1));
        let mut rows = PerEntry([None; ENTRIES]);
        for (e, row) in m.entries.iter().zip(rows.0.iter_mut()) {
            let phase = Phase::of(e.stops);
            let asks = e.lifecycle && phase.is_some_and(Phase::asks);
            *row = Some(Row {
                phase,
                ask_ms: asks.then(|| u64::from(e.stop_within_ms).saturating_mul(scale)),
                clear: e.never_debug,
            });
        }
        Stops {
            rows,
            times: times(m),
            scale,
        }
    }

    /// The order of a shutdown that begins at `now`. `within_ms` is the
    /// request's.
    pub fn begin(&self, within_ms: Option<u32>, now: u64) -> Order {
        let scaled = |ms: u64| ms.saturating_mul(self.scale);
        let all = self.times.iter().copied().map(u64::from).sum::<u64>();
        let floor = floor(&self.times);
        // Asking for more time than the phases have gives them no more.
        let whole = within_ms.map_or(all, |w| all.min(w.into())).max(floor);
        Order {
            stops: *self,
            limit: now.saturating_add(scaled(whole.saturating_sub(floor))),
            longest: scaled(whole.saturating_add(WORK_MS)),
            now,
            at: At::Before(Phase::Announce),
            open: None,
            answers: Answers::default(),
        }
    }
}

/// A shutdown's order (module docs).
#[derive(Clone, Debug)]
pub struct Order {
    stops: Stops,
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
    /// The order of a shutdown before there is a manifest. No entry has run
    /// then, so all there is to do is [`Step::Power`].
    pub fn without_manifest(scale: u32, now: u64) -> Order {
        Order {
            stops: Stops {
                rows: PerEntry([None; ENTRIES]),
                times: [0; PHASES as usize],
                scale: scale.max(1).into(),
            },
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
    /// and [`WORK_MS`]. That is [`LONGEST_MS`] at the most, times the scale. The
    /// watchdog waits longer than this ([`crate::guard`]).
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
        let rows = self.stops.rows.0.iter().enumerate().take(left).rev();
        rows.filter_map(|(i, r)| Some((i, (*r)?)))
            .find(|(_, r)| is(r))
    }

    fn begin(&mut self, phase: Phase) -> Step {
        let ms = phase.ms(&self.stops.times).saturating_mul(self.stops.scale);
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

/// Two presses of the power key within this time, by the presses' own
/// times, are one: it bounced, or was reported twice. The deadline scale
/// doesn't change it, since it is a person's time and not a machine's.
pub const PRESS_MS: u64 = 1_000;

/// What a shutdown is to do, and who asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub kind: Kind,
    pub reason: Reason,
    /// The most time it may take, in milliseconds. None is the manifest's.
    pub within_ms: Option<u32>,
    /// The place of the entry that asked. None is the root server itself.
    pub by: Option<usize>,
}

/// What a press of the power key comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressed {
    /// It begins this shutdown.
    Begins(Request),
    /// It is the press that counted before.
    Same,
    /// A shutdown that something else began runs. It is the first press.
    Noted,
    /// It is the second one while a shutdown runs: the power goes now.
    Off,
}

/// Which request begins the shutdown: the first (ADR 0081, rule 3). It has
/// no clock and calls nobody.
#[derive(Clone, Debug)]
pub struct Requests {
    running: Option<Request>,
    /// When the press was that counted first, by the node's count. No later
    /// one moves it, so whoever keeps pressing gets through.
    first: Option<u64>,
    /// [`PRESS_MS`], as a count.
    apart: u64,
}

impl Requests {
    /// None yet. `hz` is the frequency of the node's count.
    pub fn new(hz: u64) -> Requests {
        Requests {
            running: None,
            first: None,
            apart: hz.saturating_mul(PRESS_MS).div_ceil(1_000),
        }
    }

    /// The shutdown that runs.
    pub fn running(&self) -> Option<Request> {
        self.running
    }

    /// Asks for a shutdown. `Ok` says that this one begins, and an error is
    /// the one that runs already.
    pub fn ask(&mut self, r: Request) -> Result<(), Request> {
        match self.running {
            Some(first) => Err(first),
            None => {
                self.running = Some(r);
                Ok(())
            }
        }
    }

    /// The entry `by` says at `now` that the power key was pressed at `at`,
    /// both by the node's count. A time that hasn't come is `now`.
    pub fn press(&mut self, at: u64, now: u64, by: Option<usize>) -> Pressed {
        let at = at.min(now);
        let begins = Request {
            kind: Kind::Off,
            reason: Reason::POWER_KEY,
            within_ms: None,
            by,
        };
        match (self.ask(begins), self.first) {
            (Ok(()), _) => {
                self.first = Some(at);
                Pressed::Begins(begins)
            }
            (Err(_), None) => {
                self.first = Some(at);
                Pressed::Noted
            }
            // A time before the first one's is that press too.
            (Err(_), Some(first)) if at.saturating_sub(first) < self.apart => Pressed::Same,
            (Err(_), Some(_)) => Pressed::Off,
        }
    }
}

/// A request of the root server's own, which any of its threads leaves for
/// the one that keeps [`Requests`]. The first one stays until it is taken.
#[derive(Debug, Default)]
pub struct Inside(AtomicU32);

/// The bit that says that there is one.
const THERE: u32 = 1 << 16;

impl Inside {
    pub const fn new() -> Inside {
        Inside(AtomicU32::new(0))
    }

    /// Asks. False if a request is there already, which then stands.
    pub fn ask(&self, kind: Kind, reason: Reason) -> bool {
        let word = THERE | u32::from(kind.value()) << 8 | u32::from(reason.0);
        self.0.compare_exchange(0, word, AcqRel, Acquire).is_ok()
    }

    /// Takes the request. It leaves room for another.
    pub fn take(&self) -> Option<Request> {
        let word = self.0.swap(0, AcqRel);
        let [_, _, kind, reason] = word.to_be_bytes();
        (word & THERE != 0).then_some(Request {
            kind: if kind == Kind::Reset.value() {
                Kind::Reset
            } else {
                Kind::Off
            },
            reason: Reason(reason),
            within_ms: None,
            by: None,
        })
    }
}

/// The run that is being asked to finish, for whoever learns that it has
/// ended: then nobody is left to answer, and the wait can end too.
///
/// One thread asks, one question at a time, and one other cuts:
///
/// | The asker | The other |
/// |---|---|
/// | [`Question::begin`] | writes down that the run has ended |
/// | looks whether the run has ended | [`Question::cut`], again and again until it is true |
/// | waits for the answer | |
/// | [`Question::end`], again and again until it is true | |
///
/// So whichever comes first, one of the two sees the other. And no cut meets
/// a wait of the asker's that isn't this question's.
#[derive(Debug, Default)]
pub struct Question(AtomicU64);

/// The bit that says that a run is being asked.
const ASKED: u64 = 1 << 62;
/// The bit that says that a cut is under way.
const CUTTING: u64 = 1 << 63;

impl Question {
    pub const fn new() -> Question {
        Question(AtomicU64::new(0))
    }

    fn word(run: Run) -> u64 {
        ASKED | (run.entry as u64 & 0xffff_ffff) << 16 | u64::from(run.run)
    }

    /// The asker: the question to `run` begins. It must look whether the run
    /// has ended after this, and before it waits.
    pub fn begin(&self, run: Run) {
        self.0.store(Question::word(run), Release);
        fence(SeqCst);
    }

    /// The asker: it waits for the answer no longer. False while a cut is
    /// under way, which takes a moment: then it has to try again.
    pub fn end(&self) -> bool {
        let word = self.0.load(Relaxed);
        word & CUTTING == 0 && self.0.compare_exchange(word, 0, AcqRel, Relaxed).is_ok()
    }

    /// The other: `run` has ended, which the asker can see by now. `cancel`
    /// ends the asker's wait, and says whether it waited. True once there is
    /// nothing more to do. False if the asker had begun and not come to its
    /// wait yet: then this has to try again.
    pub fn cut(&self, run: Run, cancel: impl FnOnce() -> bool) -> bool {
        fence(SeqCst);
        let word = Question::word(run);
        let begins = self
            .0
            .compare_exchange(word, word | CUTTING, AcqRel, Relaxed);
        if begins.is_err() {
            return true;
        }
        let cut = cancel();
        self.0.store(word, Release);
        cut
    }
}
