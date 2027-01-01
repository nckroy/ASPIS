// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's state machine (ADR 0073, rules 3 and 7; C19): which entry
//! starts when, what each start and each end is made of, and what the root
//! server logs of it.
//!
//! The root server's boot thread runs it. It calls nothing itself: it
//! learns from the cells ([`crate::cells`]) and the clock, and says what to
//! do next.
//!
//! ```text
//! loop {
//!     let count = read the thread's eventcount;
//!     plan.read(now, &table);
//!     match plan.next(now) {
//!         Action::Step(step) => plan.done(now, do it),
//!         Action::Log(line) => write line.text(&manifest),
//!         Action::Wait { until } => wait for the eventcount to pass count,
//!                                   or for the time `until`,
//!     }
//! }
//! ```
//!
//! Times are in milliseconds, on any clock that doesn't go back.
//!
//! # Starting
//!
//! An entry's **turn** comes in the manifest's order. The turn passes to
//! the next in-order entry once this one was started or given up on, so
//! what holds an entry back is its waits. An entry that starts on request
//! has no turn: it waits from when it is asked for.
//!
//! - **What an entry waits for** is its manifest's waits, and for the
//!   manager of each of its grants and offered sessions to be ready.
//! - **An entry is ready** once its run says so. It hands over its grant
//!   minter and its offers first ([`Expected`]).
//! - **A condition holds** from the report that meets it to the end of the
//!   run that made it.
//!
//! One start runs at a time, and a start is done when the process runs.
//! Its readiness is watched beside the starts of others.
//!
//! # When a wait has no good end
//!
//! | Waited for | What happens |
//! |---|---|
//! | A process that isn't ready in time | It is **late**: with `hold`, nothing more gets its turn until it is ready, and a line says so every [`REPEAT_MS`]. With `go_on`, a wait for it is over |
//! | An entry that has no process in time, such as one that nobody asked for | The same, by the waiter's own clock, with the reason |
//! | An entry that ended, or wasn't started, and stays so | A wait for it is over: the policy let the boot go on |
//! | A condition whose maker ended, or wasn't started, and stays so | Nothing can meet it any more, so **the waiter isn't started**, whatever `on_late` says |
//! | A condition that isn't met in time | With `hold`, the waiter goes on waiting, with a line. With `go_on`, **the waiter isn't started**: no entry starts before a condition it waits for |
//! | A manager that a grant or an offered session needs | As for an entry, but where the wait is over without it, the client isn't started. A client that starts on request holds nobody up, so while its manager runs, however late, or is to start, it goes on waiting, with a line |
//!
//! `on_late` is the late entry's, or that of the entry that makes the
//! condition. A request from outside ([`Want`]) isn't held up by a late
//! entry, since it may be what the boot waits for.
//!
//! # Ending
//!
//! A process that ends, a start that fails, a manager that doesn't answer
//! and a [`Want::Stop`] all go one way: whatever was made is undone, in
//! one order, each part once. Then the [`Policy`] says what the end means.
//! An end goes before every start, one that is under way included.
//!
//! **A manager that doesn't answer `mint`, `allow` or `session_dup` in
//! time has failed.** The call may have run, and none of them can be asked
//! again. So the manager is ended, and its next instance has an empty
//! table. **The time is for all of these calls that one client's start
//! needs of the manager**, or that a running client needs again: a manager
//! that answers each just in time would hold every start for minutes.
//!
//! `end_sessions` and `session_close` can be asked again. One that isn't
//! answered is **owed**, and is tried again every [`OWED_RETRY_MS`] until it
//! is answered or the manager ends. A session may hold more than a row of a
//! table: a realm's root key is open for as long as its client has one (ADR
//! 0086, rule 11), and the key service may be busy for longer than such a
//! call may take. **The client's next run is the last chance:** what is owed is
//! tried once before it, and then let go, since a later call would end the new
//! run's sessions too. That run's own end asks again for the same grant.
//!
//! After a [`Verdict::Reboot`] nothing starts, and a start that is under way
//! is undone. [`Line::Halted`] says so. The root server then has the node
//! reset, unless the boot is one that may not do that ([`crate::reboots`]).
//! What runs goes on.
//!
//! **A node that stays as it is waits for a person, who may press the power
//! key.** So two entries may still start there, once each ([`Plan::stays`]):
//! the device manager, which is the entry with a route `device_authority`, and
//! the power key's driver, the one with a route `power_key`. The device manager
//! asks for the driver, as ever. Neither waits for another entry, since what
//! it waits for may be what failed. One that runs when the node stops has its
//! start left for when that run ends. After it, one that ends stays stopped.
//! The one that made the node stop gets no other start.
//!
//! # What the plan ends and starts by itself
//!
//! Before it asks the policy what an end means, the plan brings some ends
//! about, and some starts:
//!
//! - **More ways to end.** A run ends when it reports `failed`
//!   ([`How::Failed`]), and when the memory server cut its job off
//!   ([`How::CutOff`]). A run of class restart or reboot that isn't ready at
//!   [`GIVE_UP_TIMES`] times its `ready_within_ms` ends as
//!   [`How::Unanswering`]. The time doesn't run while its last report is
//!   `waiting`, and begins anew after that.
//! - **A client that can't outlive its manager's run** has a grant with
//!   `restart_with`. When the manager isn't up any more on the run that the
//!   client was started with, the client's run ends, and it starts again. Its
//!   end doesn't count, whatever it ended of ([`End::with_manager`]).
//!   **The same goes for a client that has an offered session of a server, and
//!   no grant of it:** the next run answers `session_ended`, and nothing lets
//!   the client bind again. Only an entry of class restart ends for it, since
//!   no other would be started again. One that has a grant of the server
//!   without `restart_with` binds again on that.
//! - **A grant with `start_without` holds up nobody.** The client's start
//!   doesn't look whether that manager is up. The root server makes the
//!   capability itself, from the manager's endpoint ([`Step::MintOwn`]), before
//!   the manager's first start if need be. Once the manager is up on a run, it
//!   is asked for the grant as for any running client's. If it refuses or
//!   doesn't answer, neither a start of the client nor its run ends for that.
//! - **An entry that wasn't started for want of something waits for it.** The
//!   boot goes on without it, as for any that is stopped. Once what it lacked
//!   is there, it gets its turn again.
//!
//! | Its start ended with | It gets its turn again when |
//! |---|---|
//! | [`Why::Manager`] | The manager is up |
//! | [`Why::Condition`] | The condition holds |
//! | [`Why::NoAnswer`] of a manager, or an error of one that isn't up any more | The manager is up on another run |
//!
//! It can't loop by itself: each new try needs its manager to come up again,
//! and the policy counts the starts that a manager left unanswered.
//!
//! **A manager that never gives a running client its grants again isn't ended
//! for ever.** The client runs on, and each new run of the manager is asked,
//! and ended if it doesn't answer. The policy counts these runs for each
//! client ([`Policy::on_grants`]), and past its bound the client ends
//! ([`How::Ungranted`]). A row of them is over when a run has answered every
//! running client.
//!
//! **A server that has `liveness_ms` is asked whether it still answers**
//! ([`Step::Alive`]; ADR 0082, rule 7), once it is up: every quarter of that
//! time, and again as soon as an ask went unanswered. The run ends as
//! [`How::Unanswering`] when the first of a row of unanswered asks was given
//! `liveness_ms` ago and [`ASKS`] of them failed, or when the asks without an
//! answer in between, of however many rows, come to [`SILENT_TIMES`] times
//! `liveness_ms`.
//!
//! - **A boot thread that was itself held up blames nobody.** A server that
//!   takes turns of a second leaves some asks unanswered, and answers one
//!   that comes as the last one ends. So the next ask of a row goes before
//!   any other server's, and when more than [`HELD_MS`] pass before it, the
//!   row begins anew.
//! - **A server that hangs is ended all the same,** however often the thread
//!   is held up. Each hold has a bound, but they can come without end: a
//!   server that crashes now and then, or one that leaves the root server's own
//!   calls unanswered. So the asks of all rows are counted until an answer
//!   comes. The end comes once the thread has asked for [`SILENT_TIMES`] times
//!   `liveness_ms` in all, and what held it up comes on top.
//! - A server that works would have to end each of its turns in one of the
//!   holds, all that time. With turns under half of `liveness_ms`, those are
//!   more than twice [`SILENT_TIMES`] turns in a row.
//! - Of several servers that hang, one is asked until it is ended, and then
//!   the next.
//! - A server that hangs in each run is past its bound after some runs, however
//!   far their ends lie apart ([`crate::supervise`]).
//! - An ask comes after everything else that can be done now. An entry that
//!   only waits is nothing that can be done, so a held boot asks too.
//! - After a [`Verdict::Reboot`] the asks go on, so that the log says who
//!   hangs. An end then starts nothing.
//! - An ask that fails at once, as on a closed session, is one that went
//!   unanswered. The next one comes no sooner than after [`ASK_MS`].
//!
//! **The watchdog is petted before every other step** ([`Step::Pet`];
//! [`crate::watchdog`]), if the manifest names its driver and the boot may
//! restart the node ([`Plan::may_arm`]). It isn't petted any more once a
//! reboot was decided, or while a critical entry is stuck ([`Plan::stuck`]):
//! then the hardware does what the root server can't.
//!
//! **A boot that may not restart the node doesn't need the watchdog's driver**
//! for more than to have the watchdog off. So the driver isn't critical there:
//! past its bound it stays stopped, and the boot goes on. If none of its runs
//! said that the watchdog is off, [`Line::MayReset`] says so.
//!
//! **A run that said that it failed has failed.** If it then exits with status
//! 0, its end is [`How::Failed`] all the same, whichever of the two the boot
//! thread sees first.
//!
//! **A boot without the page with the disk's key**
//! ([`Plan::without_disk_key`]) is one of a machine on whose disks the boot
//! stub found nothing for the store, or none that it could open. The entry
//! that has the page's route isn't needed there if there is nothing for it to
//! do, and the boot goes on without it, critical or not:
//!
//! - Its wait for an entry that nobody asked for is over in that one's time,
//!   as with `go_on`. Nobody asks for the driver of a disk that isn't there.
//!   So it isn't started for want of its manager, and starts if that comes up
//!   after all.
//! - A run of it that ends with [`NOTHING_TO_DO`](crate::check::NOTHING_TO_DO)
//!   before it was ready is no failure, and the entry stays stopped
//!   ([`crate::supervise`]).
//!
//! Any other end of it is what it always is. So is every end if there is a
//! page: the stub has seen a store then, or a place for one.
//!
//! The key service isn't named here. It has a grant on that entry (the
//! manifest's check 40), so without a store it isn't started for want of its
//! manager, as with every entry, and that is no failure.
//!
//! **An entry that needs more cores than there are online**
//! ([`Plan::on_cores`]) isn't started, and stays so: its turn ends as it
//! comes, with a line, and so does each start that somebody asks for. The
//! boot goes on without it, as without one that lacks its manager. **That goes
//! for a critical entry too, which is critical where it starts:** no restart
//! and no reboot brings a core. The manifest's check leaves its shares out
//! there (rule 39 of [`crate::check`]).
//!
//! **A [`Want::Fault`] makes a running process fault** ([`Step::Fault`]),
//! for the test build's monitor. Nothing else follows from it here: the
//! kernel reports the fault as any other, and the run ends by it.

use core::fmt;
use core::num::{NonZeroU8, NonZeroU64};

use aspis_object_id::well_known;

use crate::badge::{Run, Writer, grant_number};
use crate::cells::{ASKERS, Expected, Fault, Latched, Table, Want};
use crate::env::MAX_RUN;
use crate::manifest::consts::{MAX_CONDITIONS, MAX_GRANTS, MAX_ROUTES, MAX_WAITS};
use crate::manifest::types::{Class, Manifest, OnLate, Resource, Start, Wait};
use crate::prefixes::Gate;
use crate::silence::{Call, Unanswered};
use crate::supervise::Supervisor;
use crate::watchdog::{News, Next, SILENT_MS, Watch};
use crate::{ENTRIES, PerEntry};
use aspis_interfaces::aspis::manager::v1::types::Status;

/// How often a line says that the boot is still waiting.
pub const REPEAT_MS: u64 = 30_000;
/// How long `end_sessions` and `session_close` may take, before the
/// deadline scale.
pub const END_CALL_MS: u64 = 1_000;
/// How long after a client's end, and then after each try, an `end_sessions`
/// or `session_close` that wasn't answered is tried again, if the client
/// doesn't start before.
pub const OWED_RETRY_MS: u64 = 10_000;
/// How long the boot thread waits for the root server's own threads before
/// it logs a line, and again after each. It never gives up on them: a
/// child can slow them down, so their slowness is no proof of a bug.
pub const SLOW_ANSWER_MS: u64 = 5_000;
/// A run that isn't ready at this many times its `ready_within_ms` ends. A
/// slow machine gets four times what a start should need, and an entry that
/// hangs in its start doesn't stay so for good.
pub const GIVE_UP_TIMES: u64 = 4;

/// How long an ask whether a server still answers may take, before the
/// deadline scale. The boot thread does nothing else meanwhile.
pub const ASK_MS: u64 = 1_000;
/// How long after an unanswered ask the next one may come and still belong to
/// the same row, before the deadline scale.
pub const HELD_MS: u64 = ASK_MS / 4;
/// How many asks in a row must fail, at the least, before a run ends for it.
pub const ASKS: u32 = 3;
/// A run that leaves every ask unanswered ends when the asks come to this many
/// times its `liveness_ms`, however often the boot thread was held up between
/// them.
pub const SILENT_TIMES: u64 = 4;

/// How long the end of a critical entry's run may take, before the deadline
/// scale. After that the entry is stuck ([`Plan::stuck`]).
pub const STUCK_END_MS: u64 = 60_000;
/// How long the ask of a critical entry may be due without being given, before
/// the deadline scale, if [`SILENT_TIMES`] times its `liveness_ms` isn't more.
/// A slow boot that is well keeps the boot thread busy for some minutes.
pub const STUCK_ASK_MS: u64 = 5 * 60_000;
/// How long after the boot is complete a watchdog's driver that nobody has
/// asked for is one that never comes: the machine has no watchdog.
pub const NO_WATCHDOG_MS: u64 = 10_000;

const WAITS: usize = MAX_WAITS as usize;
const GRANTS: usize = MAX_GRANTS as usize;
const ROUTES: usize = MAX_ROUTES as usize;
const CONDITIONS: usize = MAX_CONDITIONS as usize;

/// One thing for the boot thread to do. It says how it went with
/// [`Plan::done`]. **A step that fails has undone its own part.** An
/// entry, a grant, a route and an allowed interface are each named by
/// their place in the manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    // A start, in this order.
    /// Check the executable's digest, and count the pages its spawn
    /// writes. Once for each entry.
    Check {
        entry: usize,
    },
    /// Make the instance job. The first time, make what lasts too: the
    /// served endpoints and the keep objects.
    MakeJob {
        run: Run,
        first: bool,
    },
    /// Have K adopt the job ([`crate::cells::Work::Adopt`]).
    Adopt(Run),
    /// Lend the job what its spawn is short of.
    Lend(Run),
    /// Have S make the manager session ([`crate::cells::Work::Issue`]).
    Issue(Run),
    /// Make the capability of a grant with `start_without`, once, from the
    /// manager's own endpoint. `first`: the manager had no start yet, so make
    /// what lasts of it, as the first [`Step::MakeJob`] does otherwise.
    MintOwn {
        client: usize,
        grant: usize,
        manager: usize,
        first: bool,
    },
    /// `mint` the grant ([`grant_number`]), and keep the capability. One
    /// that an earlier run of the manager gave goes: it is the same.
    ///
    /// **`at` is the priority to call at,** here and in the two steps like
    /// it: that of the endpoint that the grant names. No client may call
    /// there at more, and callers of one priority take turns. So whatever
    /// the manager's clients do, B waits for the ones before it alone. At
    /// its own priority a client with a few threads could keep it waiting
    /// until the deadline, and the manager would be ended for that.
    Mint {
        client: usize,
        grant: usize,
        manager: usize,
        at: u8,
        within_ms: u64,
    },
    /// `allow` one interface of the grant. "Already allowed" is success.
    Allow {
        client: usize,
        grant: usize,
        allow: usize,
        manager: usize,
        at: u8,
        within_ms: u64,
    },
    /// Ask the session's server for a duplicate (`session_dup`). The slot
    /// for it may still hold a dead one, of an ended run of the server.
    Duplicate {
        client: usize,
        route: usize,
        by: usize,
        within_ms: u64,
    },
    /// Spawn the process, with its copies of what the manifest gives it.
    /// `spawn` counts every process of this boot.
    Spawn {
        run: Run,
        spawn: u64,
    },
    /// Delete the root server's own copy of what it gave for good.
    DropGiven {
        entry: usize,
    },

    // An end, in this order.
    /// Stop the job. K has done it if it saw the end.
    StopJob(Run),
    /// Have K drop the job ([`crate::cells::Work::Drop`]).
    Release(Run),
    /// Suspend the main thread, and read its exit status
    /// ([`Outcome::Exit`]).
    ReadExit(Run),
    /// Have S end the run's sessions ([`crate::cells::Work::End`]).
    EndSessions(Run),
    /// `session_close` on the duplicate.
    CloseSession {
        client: usize,
        route: usize,
        by: usize,
        within_ms: u64,
    },
    /// `end_sessions` of the grant.
    EndSessionsAt {
        client: usize,
        grant: usize,
        manager: usize,
        at: u8,
        within_ms: u64,
    },
    /// The spawn engine's teardown. It comes before the job's end, since
    /// the engine has windows onto the process's memory.
    Teardown(Run),
    EndJob(Run),

    // Neither: of a process that runs.
    /// Ask it whether it still takes calls (`alive` of `aspis.lifecycle`).
    Alive {
        run: Run,
        within_ms: u64,
    },
    /// Make its main thread fault ([`Want::Fault`]).
    Fault(Run),

    // Of the watchdog's driver, once the root server's own threads have all
    // answered.
    /// Arm the watchdog, or arm it anew.
    Arm {
        run: Run,
        timeout_ms: u32,
        within_ms: u32,
    },
    /// Say that the node is well.
    Pet {
        run: Run,
        within_ms: u64,
    },
    /// Stop it, in a boot that may not restart the node.
    Disarm {
        run: Run,
        within_ms: u64,
    },
}

/// How a step went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Of [`Step::ReadExit`]: the status, if the main thread exited.
    Exit(Option<u64>),
    /// Another server didn't answer in time.
    NoAnswer,
    /// It was refused, or failed, with this error's number.
    Failed(u32),
    /// Of the watchdog's steps: its driver answered, with this error of its
    /// own.
    Refused(u32),
}

/// What to do next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Do this, then call [`Plan::done`].
    Step(Step),
    /// Log this.
    Log(Line),
    /// There is nothing to do before there is news, or it is this time.
    Wait { until: Option<u64> },
}

/// How an entry's run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// The process exited, with this status.
    Exit(u64),
    Fault(Fault),
    /// It was asked for ([`Want`]).
    Stopped,
    /// The entry is a manager, and didn't answer in time. Or it went on for
    /// its `liveness_ms` without an answer to [`Step::Alive`]. Or it wasn't
    /// ready at [`GIVE_UP_TIMES`] times its deadline.
    Unanswering,
    /// It reported that it failed, with this detail.
    Failed(u32),
    /// The memory server cut its job off.
    CutOff,
    /// This manager of its never answered when it was to give its grants
    /// again ([`Policy::on_grants`]).
    Ungranted(usize),
    /// Its process never ran.
    NotStarted(Why),
}

impl How {
    /// Whether a run ended so, and it isn't only that none was begun.
    fn is_a_runs(self) -> bool {
        match self {
            How::NotStarted(why) => matches!(why, Why::Step(..) | Why::NoAnswer(_)),
            _ => true,
        }
    }
}

/// Why an entry wasn't started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A manager it needs isn't up.
    Manager(usize),
    /// A condition it waits for wasn't met in time, or stopped holding.
    Condition(usize),
    /// It needs so many cores online, and there are fewer.
    TooFewCores(u8),
    /// A step failed, with this error's number.
    Step(Step, u32),
    /// A step's call wasn't answered.
    NoAnswer(Step),
    /// It has had [`MAX_RUN`] runs.
    RunsUsedUp,
    /// Nothing starts any more.
    NoMoreStarts,
}

/// An end, for the [`Policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// The entry, and the number of its last run: 0 before the first.
    pub run: Run,
    pub class: Class,
    pub critical: bool,
    pub how: How,
    /// Whether the run was up.
    pub was_up: bool,
    /// How long after it was up it last answered one of the root server's
    /// regular questions, 0 if it never did. None if nobody asks it any: it has
    /// no `liveness_ms`, and isn't the watchdog's driver.
    pub worked_ms: Option<u64>,
    /// Whether somebody asked for this end. An end that came before the wish
    /// wasn't asked for.
    pub asked: AskedFor,
    /// Whether it starts again with its manager: a grant of it has
    /// `restart_with`, and the manager isn't up on the run that this run was
    /// started with.
    pub with_manager: bool,
    /// Whether it wasn't started because a manager didn't answer, or ended
    /// before it could.
    pub unanswered: bool,
    /// Whether this boot goes on without the entry if there is nothing for it
    /// to do ([`Plan::without_disk_key`]).
    pub spared: bool,
    /// Whether the machine was restored between the spawn of the run and the
    /// reading of its exit, by the root server's own count
    /// ([`Plan::restored`]).
    pub restored: bool,
}

/// What somebody asked for, that an end came of ([`Want`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskedFor {
    Nothing,
    Stop,
    Restart,
}

/// How an entry is past the bound of its restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Past {
    /// It ended so many times within so many milliseconds.
    Ended { times: u32, within_ms: u64 },
    /// So many of its starts failed in a row.
    NotStarted { times: u32 },
    /// So many runs of its managers in a row left it without its grants.
    NotGranted { times: u32 },
    /// So many of its runs in a row were up, and then stopped answering.
    NotAnswering { times: u32 },
}

impl End {
    /// Whether it ran to its end as it should: a clean exit of a `once`
    /// entry.
    pub fn is_success(&self) -> bool {
        self.class == Class::Once && self.how == How::Exit(0)
    }
}

/// What an end means for the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The entry stays stopped, and the boot goes on. One that wasn't started
    /// for want of something gets its turn again once that is there, unless it
    /// is past its bound ([`Policy::past`]).
    GoOn,
    /// The entry starts again after this long.
    Restart { after_ms: u64 },
    /// The node is to reboot. Nothing starts any more, and what runs goes on
    /// until then.
    Reboot,
}

/// Why the plan wants a reboot ([`Plan::cause`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The entry is past the bound of its restarts.
    Past(Past),
    /// This run of the entry ended so, and it isn't one that starts again.
    Ended(u16, How),
}

/// How a critical entry is stuck ([`Plan::stuck`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stuck {
    /// Its run was to end, and is still there.
    Ending,
    /// The boot thread never came to ask it whether it still answers.
    Unasked,
}

/// What an entry's end means. [`crate::supervise::Supervisor`] is the root
/// server's.
pub trait Policy {
    /// Called once for each end, when all of the run is undone. Not called
    /// for a start that a [`Verdict::Reboot`] undid.
    fn on_end(&mut self, now: u64, end: &End) -> Verdict;

    /// A manager has a new run, and was asked to give the running client at
    /// `client` its grants again. `answered` is false if it left a call
    /// unanswered, and is ended for that. It is true once every running client
    /// has its answers. Returns whether the client is to end, as
    /// [`How::Ungranted`].
    fn on_grants(&mut self, client: usize, answered: bool) -> bool {
        let _ = (client, answered);
        false
    }

    /// How the entry of the last [`Policy::on_end`] is past its bound, if
    /// the verdict was for that.
    fn past(&self) -> Option<Past> {
        None
    }
}

/// What an entry waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum On {
    /// The entry at this place, to be ready.
    Ready(usize),
    /// The condition at this place.
    Condition(usize),
}

/// Why a wait is overdue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overdue {
    /// The entry starts on request, and nobody asked.
    NeverRequested,
    /// The entry has no process: its start still waits, or it is ending.
    NotRunning,
    /// The entry is late, and its waiter may wait longer than others.
    NotReady,
    /// The condition wasn't met.
    NotMet,
}

/// Why what was asked for isn't done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The entry starts in its turn, not on request.
    NotOnRequest,
    /// Its turn hasn't come, so there is nothing to stop or restart.
    NotYet,
    /// It has no process that could fault.
    NotRunning,
    /// Nothing starts any more.
    NoMoreStarts,
}

/// A line for the log. [`Line::text`] is its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    /// The process runs. This ties the names to the badge of the log
    /// records it writes itself.
    Started { run: Run, spawn: u64 },
    /// It is ready.
    Ready { run: Run },
    /// It isn't ready in time.
    Late { run: Run, hold: bool },
    /// The boot still waits for it, after this long.
    Holding { run: Run, for_ms: u64 },
    /// The entry still waits, after this long.
    Waiting {
        entry: usize,
        on: On,
        why: Overdue,
        for_ms: u64,
    },
    /// The entry starts though a wait for another ended without it.
    Without { entry: usize, needs: usize },
    /// The run is over, and all of it is undone.
    Ended { run: Run, how: How },
    /// The server didn't answer in time, and is ended.
    Unanswering { run: Run },
    /// It said that it still takes calls, so long after it was first asked.
    /// No answer of this run took longer before. `slow` if that was more than
    /// half of what it has.
    Answered { run: Run, after_ms: u64, slow: bool },
    /// It isn't ready after this long, [`GIVE_UP_TIMES`] times its
    /// deadline, and is ended.
    NeverReady { run: Run, for_ms: u64 },
    /// It wasn't started for want of this, and starts once it is there.
    Lacks { entry: usize, on: On },
    /// It is past its bound, and stays stopped, or is critical.
    GivenUp {
        entry: usize,
        past: Past,
        critical: bool,
    },
    /// A step that nothing depends on didn't go well.
    Trouble { step: Step, error: Option<u32> },
    /// This entry is why the node is to reboot. Nothing starts any more.
    Halted { entry: usize },
    /// This critical entry is stuck, so the watchdog gets no more pets.
    Stuck { entry: usize, how: Stuck },
    /// The watchdog is armed for this long, by this run of its driver.
    Armed { run: Run, timeout_ms: u64 },
    /// This run of its driver has disarmed the watchdog.
    Disarmed { run: Run },
    /// The watchdog's driver refused to arm it, with this error of its own.
    CantArm {
        run: Run,
        timeout_ms: u64,
        error: u32,
    },
    /// The watchdog wasn't armed when it was petted.
    WasOff { run: Run },
    /// Nobody asked for the watchdog's driver.
    NoWatchdog,
    /// The watchdog's driver, this entry, stays stopped, and none of its runs
    /// said that the watchdog is off.
    MayReset { entry: usize },
    /// What was asked for isn't done.
    Refused {
        entry: usize,
        want: Want,
        why: Refused,
    },
    /// Every in-order entry had its turn. This many are ready, or ran to
    /// their end.
    Complete { entries: usize },
    /// This many lines had no room.
    Lost { lines: usize },
}

impl Line {
    /// How much it matters.
    pub fn level(&self) -> Level {
        match *self {
            Line::Halted { .. }
            | Line::GivenUp { .. }
            | Line::Stuck { .. }
            | Line::MayReset { .. } => Level::Error,
            Line::Late { .. }
            | Line::CantArm { .. }
            | Line::WasOff { .. }
            | Line::Holding { .. }
            | Line::Waiting { .. }
            | Line::Without { .. }
            | Line::Unanswering { .. }
            | Line::NeverReady { .. }
            | Line::Lacks { .. }
            | Line::Trouble { .. }
            | Line::Refused { .. }
            | Line::Answered { slow: true, .. }
            | Line::Lost { .. } => Level::Warning,
            Line::Ended { how, .. } if !matches!(how, How::Exit(0) | How::Stopped) => {
                Level::Warning
            }
            Line::Started { .. }
            | Line::Ready { .. }
            | Line::Answered { .. }
            | Line::Ended { .. }
            | Line::Armed { .. }
            | Line::Disarmed { .. }
            | Line::NoWatchdog
            | Line::Complete { .. } => Level::Info,
        }
    }

    /// Its text, with the names that `m` gives.
    pub fn text<'m>(self, m: &'m Manifest<'m>) -> Text<'m> {
        Text { line: self, m }
    }
}

/// The text of a [`Cause`].
#[derive(Clone, Copy, Debug)]
pub struct Reason<'m> {
    text: Text<'m>,
    entry: usize,
    cause: Cause,
}

impl fmt::Display for Reason<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cause {
            Cause::Past(past) => self.text.past(f, self.entry, past),
            Cause::Ended(run, how) => {
                let entry = self.entry;
                self.text.ended(f, Run { entry, run }, how)
            }
        }
    }
}

/// The text of a [`Line`]: one line, with no line ending.
#[derive(Clone, Copy, Debug)]
pub struct Text<'m> {
    line: Line,
    m: &'m Manifest<'m>,
}

/// The name of an entry, a condition or a capability, or its place when
/// the manifest has none there.
struct Name<'m>(Option<crate::manifest::types::Name<'m>>, usize);

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(name) => f.write_str(name),
            None => write!(f, "#{}", self.1),
        }
    }
}

impl<'m> Text<'m> {
    fn entry(&self, i: usize) -> Name<'m> {
        Name(self.m.entries.iter().nth(i).map(|e| e.name), i)
    }

    fn condition(&self, c: usize) -> Name<'m> {
        Name(self.m.conditions.iter().nth(c).map(|c| c.name), c)
    }

    fn grant(&self, client: usize, g: usize) -> Name<'m> {
        let client = self.m.entries.iter().nth(client);
        Name(client.and_then(|e| Some(e.grants.iter().nth(g)?.name)), g)
    }

    fn route(&self, client: usize, r: usize) -> Name<'m> {
        let client = self.m.entries.iter().nth(client);
        Name(client.and_then(|e| Some(e.routes.iter().nth(r)?.name)), r)
    }

    /// What a step does, after its entry's name and a colon.
    fn step(&self, f: &mut fmt::Formatter<'_>, step: Step) -> fmt::Result {
        f.write_str(match step {
            Step::Check { .. } => "checking its executable",
            Step::MakeJob { .. } => "making its job",
            Step::Adopt(_) => "adopting its job",
            Step::Lend(_) => "lending pages to its job",
            Step::Issue(_) => "making its manager session",
            Step::Spawn { .. } => "spawning it",
            Step::DropGiven { .. } => "dropping what it was given",
            Step::StopJob(_) => "stopping its job",
            Step::Release(_) => "releasing its job",
            Step::ReadExit(_) => "reading its exit status",
            Step::EndSessions(_) => "ending its sessions",
            Step::Teardown(_) => "taking its process down",
            Step::EndJob(_) => "ending its job",
            Step::Fault(_) => "making it fault",
            Step::Alive { .. } => "asking whether it still answers",
            Step::Arm { .. } => "arming the watchdog",
            Step::Pet { .. } => "petting the watchdog",
            Step::Disarm { .. } => "disarming the watchdog",
            Step::MintOwn {
                client,
                grant,
                manager,
                ..
            } => {
                let (g, m) = (self.grant(client, grant), self.entry(manager));
                return write!(f, "making its grant {g} before {m} is asked");
            }
            Step::Mint {
                client,
                grant,
                manager,
                ..
            } => {
                let (g, m) = (self.grant(client, grant), self.entry(manager));
                return write!(f, "minting its grant {g} at {m}");
            }
            Step::Allow {
                client,
                grant,
                allow,
                manager,
                ..
            } => {
                let (g, m) = (self.grant(client, grant), self.entry(manager));
                return write!(f, "allowing interface {allow} of its grant {g} at {m}");
            }
            Step::Duplicate {
                client, route, by, ..
            } => {
                let (r, m) = (self.route(client, route), self.entry(by));
                return write!(f, "duplicating its session {r} at {m}");
            }
            Step::CloseSession {
                client, route, by, ..
            } => {
                let (r, m) = (self.route(client, route), self.entry(by));
                return write!(f, "closing its session {r} at {m}");
            }
            Step::EndSessionsAt {
                client,
                grant,
                manager,
                ..
            } => {
                let (g, m) = (self.grant(client, grant), self.entry(manager));
                return write!(f, "ending the sessions of its grant {g} at {m}");
            }
        })
    }

    fn why(&self, f: &mut fmt::Formatter<'_>, why: Why) -> fmt::Result {
        match why {
            Why::Manager(m) => write!(f, "it needs {}, which isn't ready", self.entry(m)),
            Why::Condition(c) => {
                write!(f, "the condition {} doesn't hold", self.condition(c))
            }
            Why::TooFewCores(needs) => {
                write!(f, "it needs {needs} cores, and this node has fewer")
            }
            Why::Step(step, error) => {
                self.step(f, step)?;
                write!(f, " failed with error {error}")
            }
            Why::NoAnswer(step) => {
                self.step(f, step)?;
                f.write_str(" wasn't answered in time")
            }
            Why::RunsUsedUp => write!(f, "it has had {MAX_RUN} runs"),
            Why::NoMoreStarts => f.write_str("nothing starts any more"),
        }
    }

    /// How a run ended.
    fn ended(&self, f: &mut fmt::Formatter<'_>, run: Run, how: How) -> fmt::Result {
        let name = self.entry(run.entry);
        if let How::NotStarted(why) = how {
            write!(f, "not started {name}: ")?;
            return self.why(f, why);
        }
        write!(f, "ended {name} run {}: ", run.run)?;
        match how {
            How::Exit(status) => write!(f, "exit status {status}"),
            How::Fault(Fault { kind, pc, esr }) => {
                write!(f, "fault {kind} at {pc:#x}, syndrome {esr:#x}")
            }
            How::Unanswering => f.write_str("it didn't answer in time"),
            How::Failed(detail) => {
                write!(f, "it reported that it failed, detail {detail}")
            }
            How::CutOff => f.write_str("the memory server cut it off"),
            How::Ungranted(m) => {
                write!(f, "{} never gave it its grants again", self.entry(m))
            }
            How::Stopped | How::NotStarted(_) => f.write_str("stopped"),
        }
    }

    /// How the entry `i` is past its bound.
    fn past(&self, f: &mut fmt::Formatter<'_>, i: usize, past: Past) -> fmt::Result {
        let name = self.entry(i);
        match past {
            Past::NotStarted { times } => {
                write!(f, "{name} failed to start {times} times in a row")
            }
            Past::NotGranted { times } => write!(
                f,
                "{name} was left without its grants {times} times in a row"
            ),
            Past::NotAnswering { times } => {
                write!(f, "{name} stopped answering {times} times in a row")
            }
            Past::Ended { times, within_ms } if within_ms % 1_000 == 0 => {
                write!(f, "{name} ended {times} times in {} s", within_ms / 1_000)
            }
            Past::Ended { times, within_ms } => {
                write!(f, "{name} ended {times} times in {within_ms} ms")
            }
        }
    }
}

impl Step {
    /// The entry that it is about.
    pub fn entry(&self) -> usize {
        match *self {
            Step::Check { entry } | Step::DropGiven { entry } => entry,
            Step::MakeJob { run, .. }
            | Step::Spawn { run, .. }
            | Step::Alive { run, .. }
            | Step::Arm { run, .. }
            | Step::Pet { run, .. }
            | Step::Disarm { run, .. }
            | Step::Adopt(run)
            | Step::Lend(run)
            | Step::Issue(run)
            | Step::StopJob(run)
            | Step::Release(run)
            | Step::ReadExit(run)
            | Step::EndSessions(run)
            | Step::Teardown(run)
            | Step::EndJob(run)
            | Step::Fault(run) => run.entry,
            Step::MintOwn { client, .. }
            | Step::Mint { client, .. }
            | Step::Allow { client, .. }
            | Step::Duplicate { client, .. }
            | Step::CloseSession { client, .. }
            | Step::EndSessionsAt { client, .. } => client,
        }
    }

    /// The number that the manager knows the grant by, for the calls about
    /// one.
    pub fn grant_number(&self) -> Option<u32> {
        match *self {
            Step::MintOwn { client, grant, .. }
            | Step::Mint { client, grant, .. }
            | Step::Allow { client, grant, .. }
            | Step::EndSessionsAt { client, grant, .. } => grant_number(client, grant),
            _ => None,
        }
    }
}

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Line::Started { run, spawn } => {
                let name = self.entry(run.entry);
                write!(f, "started {name} run {} spawn {spawn}", run.run)?;
                match Writer::Entry(run).badge() {
                    Some(badge) => write!(f, ", which logs as user:{badge:x}"),
                    None => Ok(()),
                }
            }
            Line::Ready { run } => write!(f, "ready {} run {}", self.entry(run.entry), run.run),
            Line::Late { run, hold } => {
                let name = self.entry(run.entry);
                let then = if hold { "holding the boot" } else { "going on" };
                write!(f, "late {name} run {}: not ready in time, {then}", run.run)
            }
            Line::Holding { run, for_ms } => {
                let name = self.entry(run.entry);
                let secs = for_ms / 1_000;
                write!(
                    f,
                    "holding for {name} run {}: not ready after {secs} s",
                    run.run
                )
            }
            Line::Waiting {
                entry,
                on,
                why,
                for_ms,
            } => {
                write!(f, "waiting to start {} for ", self.entry(entry))?;
                match on {
                    On::Ready(e) => write!(f, "{}", self.entry(e))?,
                    On::Condition(c) => write!(f, "the condition {}", self.condition(c))?,
                }
                let why = match why {
                    Overdue::NeverRequested => "never requested",
                    Overdue::NotRunning => "not running",
                    Overdue::NotReady => "not ready",
                    Overdue::NotMet => "not met",
                };
                write!(f, ": {why} after {} s", for_ms / 1_000)
            }
            Line::Without { entry, needs } => {
                let (name, needs) = (self.entry(entry), self.entry(needs));
                write!(f, "starting {name} without {needs}, which isn't ready")
            }
            Line::Ended { run, how } => self.ended(f, run, how),
            Line::Unanswering { run } => {
                let name = self.entry(run.entry);
                write!(
                    f,
                    "no answer from {name} run {} in time, ending it",
                    run.run
                )
            }
            Line::Answered {
                run,
                after_ms,
                slow,
            } => {
                let name = self.entry(run.entry);
                write!(f, "{name} run {} answered after {after_ms} ms", run.run)?;
                f.write_str(if slow {
                    ", more than half of what it has"
                } else {
                    ", its longest yet"
                })
            }
            Line::NeverReady { run, for_ms } => {
                let name = self.entry(run.entry);
                let secs = for_ms / 1_000;
                write!(
                    f,
                    "given up {name} run {}: not ready after {secs} s, ending it",
                    run.run
                )
            }
            Line::Lacks { entry, on } => {
                write!(f, "{} starts once ", self.entry(entry))?;
                match on {
                    On::Ready(m) => write!(f, "{} is ready", self.entry(m)),
                    On::Condition(c) => {
                        write!(f, "the condition {} holds", self.condition(c))
                    }
                }
            }
            Line::GivenUp {
                entry,
                past,
                critical,
            } => {
                self.past(f, entry, past)?;
                f.write_str(if critical {
                    ", and is critical"
                } else {
                    ", and stays stopped"
                })
            }
            Line::Trouble { step, error } => {
                write!(f, "{}: ", self.entry(step.entry()))?;
                self.step(f, step)?;
                match error {
                    Some(error) => write!(f, " failed with error {error}"),
                    None => f.write_str(" wasn't answered in time"),
                }
            }
            Line::Halted { entry } => {
                let name = self.entry(entry);
                write!(
                    f,
                    "boot stopped: {name} is critical, and nothing more starts"
                )
            }
            Line::Stuck { entry, how } => {
                let name = self.entry(entry);
                f.write_str(match how {
                    Stuck::Ending => "the end of ",
                    Stuck::Unasked => "the question whether ",
                })?;
                write!(f, "{name}")?;
                f.write_str(match how {
                    Stuck::Ending => " takes too long",
                    Stuck::Unasked => " still answers waits too long",
                })?;
                f.write_str(", so the watchdog gets no more pets")
            }
            Line::Armed { run, timeout_ms } => {
                let name = self.entry(run.entry);
                write!(
                    f,
                    "the watchdog is armed for {timeout_ms} ms, by {name} run {}",
                    run.run
                )
            }
            Line::Disarmed { run } => {
                let name = self.entry(run.entry);
                write!(f, "the watchdog is off, by {name} run {}", run.run)
            }
            Line::CantArm {
                run,
                timeout_ms,
                error,
            } => {
                let name = self.entry(run.entry);
                write!(
                    f,
                    "the watchdog can't be armed: {name} run {} refuses {timeout_ms} ms \
                     with error {error}, so the node goes on without it",
                    run.run
                )
            }
            Line::WasOff { run } => {
                let name = self.entry(run.entry);
                write!(
                    f,
                    "the watchdog wasn't armed any more, says {name} run {}: arming it again",
                    run.run
                )
            }
            Line::NoWatchdog => f.write_str(
                "this machine has no watchdog that its driver knows, so nothing resets it \
                 when it hangs",
            ),
            Line::MayReset { entry } => write!(
                f,
                "no run of {} said that the watchdog is off, so it may still reset this node",
                self.entry(entry)
            ),
            Line::Refused { entry, want, why } => {
                let want = match want {
                    Want::Start => "start",
                    Want::Stop => "stop",
                    Want::Restart => "restart",
                    Want::Fault => "fault",
                };
                let why = match why {
                    Refused::NotOnRequest => "it starts in its turn",
                    Refused::NotYet => "it hasn't been started",
                    Refused::NotRunning => "it has no process that runs",
                    Refused::NoMoreStarts => "nothing starts any more",
                };
                write!(f, "can't {want} {}: {why}", self.entry(entry))
            }
            Line::Complete { entries } => write!(f, "boot complete: {entries} entries"),
            Line::Lost { lines } => write!(f, "{lines} lines about the boot were lost"),
        }
    }
}

/// How much a line matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// The state of an entry, for the monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Its turn hasn't come, or nobody asked for it.
    Idle,
    /// It waits to start.
    Waiting,
    Starting,
    /// Its process runs.
    Running,
    Ending,
    /// It ended, or wasn't started.
    Stopped(How),
}

/// What there is to show of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    pub state: State,
    /// The number of its last run, or 0.
    pub run: u16,
    /// Whether it is running and ready.
    pub up: bool,
    /// Whether its run wasn't ready in time.
    pub late: bool,
    /// Whether it starts on request alone.
    pub on_request: bool,
    /// The first thing that its start waits for, if it waits: an entry to
    /// be ready, a condition, or the late entry that holds the boot.
    pub waits_on: Option<On>,
    /// The run that ended last, and how, if the plan still has it: not while
    /// the next one starts or ends, nor once the entry wasn't started at all. A
    /// start that failed counts.
    pub last_end: Option<(u16, How)>,
}

/// What the plan keeps of an entry of the manifest.
#[derive(Clone, Copy, Debug)]
struct Fixed {
    in_order: bool,
    fewest_cores: u8,
    class: Class,
    critical: bool,
    go_on: bool,
    /// Scaled.
    ready_within: u64,
    /// The longest that it may go without an answer, scaled, if it is asked.
    liveness: Option<NonZeroU64>,
    expected: Expected,
    waits: [Option<On>; WAITS],
    grants: [Option<Grant>; GRANTS],
    /// The grants whose managers it starts again with, as a set.
    restart_with: u16,
    /// Those whose managers its start doesn't wait for.
    start_without: u16,
    /// Who offers each offered route's session.
    offers: [Option<u8>; ROUTES],
    /// The offered sessions that its runs don't outlive, as a set of routes.
    tied: u16,
    /// Whether it gets something for good: the seed or the pool.
    given: bool,
    /// Whether the power key needs it, in a node that waits for a person
    /// ([`Plan::stays`]).
    for_key: bool,
}

/// A grant of the manifest's.
#[derive(Clone, Copy, Debug)]
struct Grant {
    manager: u8,
    /// The `serves_at` of the endpoint that it names, which is
    /// [`BOOT_PRIORITY`](crate::check::BOOT_PRIORITY) at least.
    at: NonZeroU8,
    /// How many interfaces it allows.
    allows: u8,
}

/// Which parts of a run there are.
#[derive(Clone, Copy, Debug, Default)]
struct Made {
    job: bool,
    adopted: bool,
    lent: bool,
    issued: bool,
    spawned: bool,
    /// The root server's own copy of what it gave for good is gone, or
    /// there is none.
    dropped_given: bool,
    /// The job was stopped by B.
    stopped: bool,
    /// The exit status was read.
    read: bool,
}

/// What the manager of a grant knows of it.
#[derive(Clone, Copy, Debug, Default)]
struct Granted {
    /// The manager's run that minted it, or 0.
    run: u16,
    /// How many of its interfaces that run allowed.
    allowed: u8,
    /// The manager's run that refused to mint it again, or 0. It isn't
    /// asked again until the client's next start.
    refused: u16,
    /// The root server made its capability itself, which lasts.
    own: bool,
}

/// What asks a running entry to end. The first that did says how it ends,
/// but for a wish, which goes before [`Stop::WithManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Wanted,
    Unanswering,
    /// It can't outlive its manager's run, which isn't up any more.
    WithManager,
    Failed(u32),
    CutOff,
    /// It is past its bound of new grants that this manager didn't give.
    Ungranted(usize),
}

/// What an entry that wasn't started waits for, to get its turn again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lack {
    /// The entry to be up.
    Up(usize),
    /// The entry to be up on another run than this.
    Another(usize, u16),
    Condition(usize),
}

/// What the plan knows of an entry as it goes.
#[derive(Clone, Copy, Debug)]
struct Live {
    state: State,
    run: u16,
    latched: Latched,
    /// The run's first fault, once B has read it.
    ended: Option<Fault>,
    stop: Option<Stop>,
    /// It is to fault.
    fault: bool,
    /// It is to start again when it has ended, whatever the policy says of
    /// a non-critical end.
    again: bool,
    /// Somebody asked for it to stop, and for nothing since.
    stay: bool,
    /// It has one more start, though nothing else starts any more
    /// ([`Plan::stays`]). One that runs has it for when its run ends.
    last_start: bool,
    /// Somebody asked for a start of it when nothing started any more, and for
    /// nothing since.
    asked_late: bool,
    /// When the policy starts it again.
    restart_at: Option<u64>,
    /// What it lacked when it wasn't started, if it waits for that.
    lacks: Option<Lack>,
    /// The run's first report that it failed, by its detail.
    failed: Option<u32>,
    /// The memory server cut the run's job off.
    cut_off: bool,
    /// The run's last report says that it waits for something.
    waiting: bool,
    /// How the run that is ending ended.
    how: How,
    /// Whether somebody asked for that.
    asked: bool,
    /// Whether it was up.
    was_up: bool,
    /// When its wait, or its process, began.
    since: u64,
    /// When the time began that it has until it is given up: with its
    /// process, or when it last said that it waits.
    trying_since: u64,
    /// When the next line about its wait is due.
    line_at: u64,
    /// The process wasn't ready in time, and still isn't.
    late: bool,
    /// Its being ready was logged.
    said_ready: bool,
    /// When it is next asked whether it still answers, once it is ready.
    ask_at: u64,
    /// The asks that it left unanswered, if it did the last one.
    unanswered: Option<Unanswered>,
    /// The longest that the run took to answer.
    longest: u32,
    /// How long after it was up the run last answered a regular question.
    worked: u32,
    /// When it was up.
    up_at: u64,
    /// Since when B knows that its run is to end, or has ended.
    to_end_since: Option<NonZeroU64>,
    checked: bool,
    /// Its lasting objects are made.
    lasting: bool,
    made: Made,
    /// The count of restores when its run was to be spawned.
    restores: u64,
    /// Whether it was another when the run's exit was read.
    restored: bool,
    grants: [Granted; GRANTS],
    /// The run of the server that gave each duplicate, or 0 before the first.
    duplicates: [u16; ROUTES],
    /// The duplicates that are closed, or gone with their server, as a set.
    closed: u16,
    /// The grants whose sessions are to be ended, as a set.
    to_end: u16,
    /// The grants and the duplicates whose end is owed, as sets.
    owed_grants: u16,
    owed_duplicates: u16,
    /// Those of them that were tried again without an answer. They are owed
    /// once the others were tried too, so that none keeps another waiting.
    again_grants: u16,
    again_duplicates: u16,
    /// When what is owed is tried again.
    owed_at: u64,
    /// Of a manager: how long the calls of `asked_for`'s start took, in all.
    asked_ms: u64,
    asked_for: usize,
    /// The spawn number of its process, or 0.
    spawn: u64,
    /// How often each asker had asked when B last looked.
    seen: [u32; ASKERS.len()],
}

impl Live {
    const NEW: Live = Live {
        state: State::Idle,
        run: 0,
        latched: Latched::open(0),
        ended: None,
        stop: None,
        fault: false,
        again: false,
        stay: false,
        last_start: false,
        asked_late: false,
        restart_at: None,
        lacks: None,
        failed: None,
        cut_off: false,
        waiting: false,
        how: How::Stopped,
        asked: false,
        was_up: false,
        since: 0,
        trying_since: 0,
        line_at: 0,
        late: false,
        said_ready: false,
        ask_at: 0,
        unanswered: None,
        longest: 0,
        worked: 0,
        up_at: 0,
        to_end_since: None,
        checked: false,
        lasting: false,
        made: Made {
            job: false,
            adopted: false,
            lent: false,
            issued: false,
            spawned: false,
            dropped_given: false,
            stopped: false,
            read: false,
        },
        restores: 0,
        restored: false,
        grants: [Granted {
            run: 0,
            allowed: 0,
            refused: 0,
            own: false,
        }; GRANTS],
        duplicates: [0; ROUTES],
        closed: 0,
        to_end: 0,
        owed_grants: 0,
        owed_duplicates: 0,
        again_grants: 0,
        again_duplicates: 0,
        owed_at: 0,
        asked_ms: 0,
        asked_for: 0,
        spawn: 0,
        seen: [0; ASKERS.len()],
    };

    /// Whether the process runs, and nothing has asked it to end.
    fn is_running(&self) -> bool {
        self.state == State::Running && self.ended.is_none() && self.stop.is_none()
    }

    /// The run that ended last ([`View::last_end`]). `how` is its until the
    /// next one ends.
    fn last_end(&self) -> Option<(u16, How)> {
        let run = match self.state {
            State::Idle | State::Waiting | State::Stopped(_) => self.run,
            State::Running => self.run.saturating_sub(1),
            State::Starting | State::Ending => 0,
        };
        (run != 0 && self.how.is_a_runs()).then_some((run, self.how))
    }

    /// The run of the server that gave the duplicate for this route, if there
    /// is one that isn't closed.
    fn duplicate(&self, route: usize) -> Option<u16> {
        let run = self.duplicates.get(route).copied()?;
        (run != 0 && !has(self.closed, route)).then_some(run)
    }

    /// The run answered a regular question.
    fn worked(&mut self, now: u64) {
        let ms = now.saturating_sub(self.up_at);
        self.worked = u32::try_from(ms).unwrap_or(u32::MAX);
    }

    /// Whether a call at its last end is still to be made again.
    fn owes(&self) -> bool {
        self.owed_grants | self.owed_duplicates | self.again_grants | self.again_duplicates != 0
    }
}

/// Where a wait stands.
enum Standing {
    Holds,
    /// It is over, without what it was for.
    Over,
    /// Until this time, or until something else says so in the log.
    Until(Option<u64>),
    Overdue(Overdue),
}

/// Whether an entry can start.
enum Ready {
    Go,
    Never(Why),
    /// Not yet. What is overdue, and when to look again, if nothing
    /// happens before.
    NotYet {
        overdue: Option<(On, Overdue)>,
        until: Option<u64>,
    },
}

/// The lines that wait to be logged.
#[derive(Clone, Debug)]
struct Lines {
    ring: [Option<Line>; Lines::ROOM],
    first: usize,
    len: usize,
    lost: usize,
}

impl Lines {
    /// Enough for a line about each entry, and as many answers to askers.
    const ROOM: usize = 2 * ENTRIES;

    fn push(&mut self, line: Line) {
        let at = (self.first + self.len) % Lines::ROOM;
        match self.ring.get_mut(at) {
            Some(place) if self.len < Lines::ROOM => {
                *place = Some(line);
                self.len += 1;
            }
            _ => self.lost += 1,
        }
    }

    fn pop(&mut self) -> Option<Line> {
        if self.len == 0 {
            let lines = core::mem::take(&mut self.lost);
            return (lines > 0).then_some(Line::Lost { lines });
        }
        let line = self.ring.get_mut(self.first)?.take();
        self.first = (self.first + 1) % Lines::ROOM;
        self.len -= 1;
        line
    }

    fn is_empty(&self) -> bool {
        self.len == 0 && self.lost == 0
    }
}

/// The boot's state machine (module docs). It takes some 26 KiB, and 3 KiB
/// more with [`crate::supervise::Supervisor`], so it belongs in a static or on
/// a large stack.
#[derive(Clone, Debug)]
pub struct Plan<P = Supervisor> {
    policy: P,
    fixed: PerEntry<Option<Fixed>>,
    live: PerEntry<Live>,
    /// Each condition's entry, and how long a wait for it may take.
    conditions: [Option<(usize, u64)>; CONDITIONS],
    /// The condition of the entropy service, which says that its gate is
    /// open.
    gate: Option<usize>,
    count: usize,
    /// The deadline of a call that can be asked again.
    end_call: u64,
    /// The deadline of an ask whether a server still answers.
    ask: u64,
    /// The deadline scale.
    scale: u64,
    /// The entry that gets the page with the disk's key, and whether this boot
    /// goes on without it if there is nothing for it to do.
    keyed: Option<usize>,
    spares_keyed: bool,
    /// The cores online, if somebody said how many.
    cores: Option<usize>,
    /// The watchdog, if the manifest names its driver.
    watchdog: Option<Watch>,
    /// The critical entry that is stuck, once a line has said so.
    stuck: Option<usize>,
    /// The entry that is why the node is to reboot, and how.
    cause: Option<(usize, Cause)>,
    /// When the boot was complete, until it is known whether the machine has
    /// a watchdog.
    watch_from: Option<u64>,
    /// The entry whose turn it is, or an earlier one.
    turn: usize,
    starting: Option<usize>,
    ending: Option<usize>,
    /// The step that has no outcome yet.
    doing: Option<Step>,
    /// When it was given.
    given_at: u64,
    lines: Lines,
    /// The number of the last spawn.
    spawns: u64,
    /// How often the machine was restored, as the root server last said.
    restores: u64,
    no_more: bool,
    complete: bool,
}

impl<P: Policy> Plan<P> {
    /// The plan of `m`, whose deadlines are multiplied by `scale`
    /// (`root.deadline-scale`, from 1). `m` must have passed
    /// [`crate::check::check`]: None if a name in it is no entry's or
    /// condition's.
    ///
    /// A plan is large, and this makes it in a frame of its own. Inlined, its
    /// copies would lie under every step that the boot thread then takes.
    #[inline(never)]
    pub fn new(m: &Manifest<'_>, scale: u32, policy: P) -> Option<Plan<P>> {
        let scaled = |ms: u32| u64::from(ms) * u64::from(scale.max(1));
        let times = u64::from(scale.max(1));
        let entry = |name: &str| m.entries.iter().position(|e| *e.name == *name);
        let small = |name: &str| u8::try_from(entry(name)?).ok();
        let mut plan = Plan {
            policy,
            fixed: PerEntry([None; ENTRIES]),
            live: PerEntry([Live::NEW; ENTRIES]),
            conditions: [None; CONDITIONS],
            gate: None,
            count: m.entries.len(),
            end_call: END_CALL_MS * times,
            ask: ASK_MS * times,
            scale: times,
            keyed: None,
            spares_keyed: false,
            cores: None,
            watchdog: None,
            stuck: None,
            cause: None,
            watch_from: None,
            turn: 0,
            starting: None,
            ending: None,
            doing: None,
            given_at: 0,
            lines: Lines {
                ring: [None; Lines::ROOM],
                first: 0,
                len: 0,
                lost: 0,
            },
            spawns: 0,
            restores: 0,
            no_more: false,
            complete: false,
        };
        if plan.count > ENTRIES || m.conditions.len() > CONDITIONS {
            return None;
        }
        for (c, place) in m.conditions.iter().zip(&mut plan.conditions) {
            *place = Some((entry(&c.entry)?, scaled(c.within_ms)));
        }
        let service = Some(well_known::ENTROPY_SERVICE);
        let service = m.entries.iter().find(|e| e.role == service);
        plan.gate = service.and_then(|e| m.conditions.iter().position(|c| c.entry == e.name));
        for (i, e) in m.entries.iter().enumerate() {
            let mut fixed = Fixed {
                in_order: e.start == Start::InOrder,
                fewest_cores: e.fewest_cores,
                class: e.class,
                critical: e.critical,
                go_on: e.on_late == OnLate::GoOn,
                ready_within: scaled(e.ready_within_ms),
                liveness: e.liveness_ms.and_then(|ms| NonZeroU64::new(scaled(ms))),
                expected: Expected::of(m, &e.name),
                waits: [None; WAITS],
                grants: [None; GRANTS],
                restart_with: 0,
                start_without: 0,
                offers: [None; ROUTES],
                tied: 0,
                given: false,
                for_key: false,
            };
            for (w, place) in e.waits.iter().zip(&mut fixed.waits) {
                *place = Some(match w {
                    Wait::Ready(name) => On::Ready(entry(&name)?),
                    Wait::Condition(name) => {
                        On::Condition(m.conditions.iter().position(|c| c.name == name)?)
                    }
                });
            }
            for ((n, g), place) in e.grants.iter().enumerate().zip(&mut fixed.grants) {
                set(&mut fixed.restart_with, n, g.restart_with);
                set(&mut fixed.start_without, n, g.start_without);
                let manager = m.entries.iter().find(|e| e.name == g.manager)?;
                let endpoint = manager.serves.iter().find(|s| s.name == g.endpoint)?;
                *place = Some(Grant {
                    manager: small(&g.manager)?,
                    at: NonZeroU8::new(endpoint.serves_at)?,
                    allows: u8::try_from(g.allows.len()).ok()?,
                });
            }
            for (n, (r, place)) in e.routes.iter().zip(&mut fixed.offers).enumerate() {
                // What the root server gives away for good. The pages with the
                // disk's key and the slot's aren't: each run of their entries
                // gets its page, and the root server clears them in a
                // shutdown, so it keeps its own.
                fixed.given |= matches!(r.resource, Resource::Seed | Resource::Pool);
                fixed.for_key |=
                    matches!(r.resource, Resource::DeviceAuthority | Resource::PowerKey);
                if r.resource == Resource::DiskKey {
                    plan.keyed = Some(i);
                }
                if let Some(o) = r.offer {
                    *place = Some(small(&o.by)?);
                    let binds_again = e.grants.iter().any(|g| g.manager == o.by);
                    let tied = e.class == Class::Restart && !binds_again;
                    set(&mut fixed.tied, n, tied);
                }
            }
            plan.fixed[i] = Some(fixed);
        }
        if let Some(w) = &m.watchdog {
            let silent = SILENT_MS * times;
            plan.watchdog = Some(Watch::new(
                entry(&w.by)?,
                scaled(w.timeout_ms),
                plan.ask,
                silent,
            ));
        }
        Some(plan)
    }

    /// Takes the news from the cells. Call it before [`Plan::next`], after
    /// reading the eventcount and before waiting for it.
    ///
    /// **An entry's wishes are read before its end.** An asker that saw the
    /// run end and asks for the next one writes its wish after K wrote the
    /// end. So whoever reads the wish finds the end too. Read the other way
    /// round, the wish could seem to be for the run that goes on, and be
    /// dropped as granted already.
    pub fn read(&mut self, now: u64, table: &Table) {
        for i in 0..self.count {
            let Some(row) = table.row(i) else { return };
            let live = &mut self.live[i];
            let mut wants = [None; ASKERS.len()];
            for ((want, asker), seen) in wants.iter_mut().zip(ASKERS).zip(&mut live.seen) {
                *want = row.wanted(asker, seen);
            }
            // The cells of a run that has no job yet are the last run's,
            // and this names the run.
            if live.made.job {
                if let Some(l) = row.latched(live.run) {
                    live.latched = l;
                }
                if live.ended.is_none() && live.state != State::Ending {
                    live.ended = row.ended(live.run);
                }
                live.failed = row.failed(live.run);
                live.cut_off = row.is_cut_off(live.run);
                let last = row.last(live.run);
                let waiting = last.is_some_and(|r| r.status == Status::WAITING);
                if core::mem::replace(&mut live.waiting, waiting) || waiting {
                    live.trying_since = now;
                }
            }
            for want in wants.into_iter().flatten() {
                self.want(now, i, want);
            }
            let live = &mut self.live[i];
            let ends = live.stop.is_some() || live.ended.is_some() || live.state == State::Ending;
            let since = live.to_end_since.or(NonZeroU64::new(now.max(1)));
            live.to_end_since = since.filter(|_| live.made.job && ends);
        }
    }

    /// How often the machine was restored so far, by the root server's own
    /// count. **Call it between [`Plan::read`] and [`Plan::next`]:** a run is
    /// compared with what this said last before its spawn, and a restore that
    /// it ended of is in the count by the time that its end is news.
    ///
    /// Whoever never calls it has no restores, and every end counts.
    pub fn restored(&mut self, restores: u64) {
        self.restores = restores;
    }

    /// Why the node is to reboot, once [`Line::Halted`] says that it is, in
    /// words that go after "rebooting: ".
    pub fn cause<'m>(&self, m: &'m Manifest<'m>) -> Option<Reason<'m>> {
        let (entry, cause) = self.cause?;
        let line = Line::Halted { entry };
        Some(Reason {
            text: line.text(m),
            entry,
            cause,
        })
    }

    /// Says that the boot stub handed over no page with the disk's key (module
    /// docs). Call it before the first [`Plan::next`].
    pub fn without_disk_key(&mut self) {
        self.spares_keyed = true;
    }

    /// Says how many cores are online, so that no entry starts that needs
    /// more (module docs). Call it before the first [`Plan::next`].
    pub fn on_cores(&mut self, cores: usize) {
        self.cores = Some(cores);
    }

    /// Says `now` whether this boot may restart the node by itself
    /// ([`crate::reboots`]). It may not before this says so. While it may not,
    /// each run of the watchdog's driver disarms the watchdog.
    pub fn may_arm(&mut self, may: bool, now: u64) {
        if let Some(w) = &mut self.watchdog {
            w.may_arm(may, now);
        }
    }

    /// The critical entry that nothing gets out of its trouble any more, if
    /// there is one, `now`:
    ///
    /// - Its run was to end, for whatever reason, and is still there
    ///   [`STUCK_END_MS`] later.
    /// - It is due to be asked whether it still answers, for [`STUCK_ASK_MS`]
    ///   and [`SILENT_TIMES`] times its `liveness_ms`, and the boot thread,
    ///   which asks when there is nothing else to do, never came to it.
    ///
    /// **A server that hangs isn't stuck while it is only asked.** Its
    /// unanswered asks end it.
    pub fn stuck(&self, now: u64) -> Option<(usize, Stuck)> {
        let of = |i: usize| {
            let fixed = self.fixed(i).filter(|_| self.is_critical(i))?;
            let for_ms = |since: u64| now.saturating_sub(since);
            let ends = self.live[i].to_end_since.map(|at| for_ms(at.get()));
            if ends.is_some_and(|ms| ms >= STUCK_END_MS * self.scale) {
                return Some((i, Stuck::Ending));
            }
            let waits = self.next_ask(i).map(for_ms)?;
            let asked = fixed.liveness?.get().saturating_mul(SILENT_TIMES);
            (waits > asked.max(STUCK_ASK_MS * self.scale)).then_some((i, Stuck::Unasked))
        };
        (0..self.count).find_map(of)
    }

    /// What to do next. Until a step has its outcome ([`Plan::done`]), it
    /// is that step.
    pub fn next(&mut self, now: u64) -> Action {
        loop {
            if let Some(step) = self.doing {
                return Action::Step(step);
            }
            if let Some(line) = self.lines.pop() {
                return Action::Log(line);
            }
            self.doing = self.act(now);
            self.given_at = now;
            if self.doing.is_none() && self.lines.is_empty() {
                return Action::Wait {
                    until: self.wake(now),
                };
            }
        }
    }

    /// Nothing starts from here on, as after a [`Verdict::Reboot`]. A start
    /// that is under way is undone. An orderly shutdown (ADR 0081, rule 4)
    /// doesn't call it: it suspends the thread that runs this plan.
    pub fn no_more_starts(&mut self) {
        self.no_more = true;
        for i in 0..self.count {
            let live = &mut self.live[i];
            live.last_start = false;
            live.restart_at = None;
            live.lacks = None;
            live.again = false;
            if live.state == State::Waiting {
                live.state = State::Stopped(How::NotStarted(Why::NoMoreStarts));
            }
        }
    }

    /// The node stays as it is after [`Line::Halted`], from `now` on, and waits
    /// for a person. What the power key needs may still start, once, but for the
    /// entry that is why nothing starts. One that runs does so when its run
    /// ends. One that starts on request and was never asked for waits for that.
    /// A request that came since [`Line::Halted`] was refused, but counts: the
    /// device manager asks only once.
    pub fn stays(&mut self, now: u64) {
        let cause = self.cause.map(|(entry, _)| entry);
        for i in (0..self.count).filter(|&i| cause != Some(i)) {
            let Some(fixed) = self.fixed[i].filter(|f| f.for_key) else {
                continue;
            };
            let live = &mut self.live[i];
            live.last_start = true;
            // The request goes before a stop that somebody asked for earlier.
            live.stay &= !live.asked_late;
            let waits = match live.state {
                State::Idle => fixed.in_order || live.asked_late,
                State::Stopped(_) => true,
                // Its start goes on, or it has one left.
                State::Waiting | State::Starting | State::Running | State::Ending => false,
            };
            if waits {
                live.wait(now);
            }
        }
    }

    /// The entries that have a process, in the order they started. An
    /// orderly shutdown doesn't go by it, since a restart changes it: it
    /// stops entries in the reverse of the manifest's order
    /// ([`crate::shutdown::Order`]).
    pub fn started(&self) -> impl Iterator<Item = usize> + '_ {
        let mut last = 0;
        core::iter::from_fn(move || {
            let next = (0..self.count)
                .filter(|&i| self.live[i].spawn > last)
                .min_by_key(|&i| self.live[i].spawn)?;
            last = self.live[next].spawn;
            Some(next)
        })
    }

    /// What there is to show of the entry at `entry`.
    pub fn view(&self, entry: usize) -> Option<View> {
        if entry >= self.count {
            return None;
        }
        let live = &self.live[entry];
        Some(View {
            state: live.state,
            run: live.run,
            up: self.is_up(entry),
            late: live.late,
            on_request: self.fixed(entry).is_some_and(|f| !f.in_order),
            waits_on: self.waits_on(entry),
            last_end: live.last_end(),
        })
    }

    /// The first thing that the entry's start waits for.
    fn waits_on(&self, i: usize) -> Option<On> {
        let fixed = self.fixed(i)?;
        let held = || (0..self.count).find(|&l| self.holds(l)).map(On::Ready);
        let its_turn = i == self.turn && fixed.in_order;
        match self.live[i].state {
            // Its turn, which a late entry holds back.
            State::Idle if its_turn => return held(),
            State::Waiting => {}
            _ => return None,
        }
        let managers = fixed.managers().map(On::Ready);
        let mut all = fixed.waits.iter().flatten().copied().chain(managers);
        let first = all.find(|on| match *on {
            On::Ready(e) => !self.is_up(e),
            On::Condition(c) => !self.is_met(c),
        });
        first.or_else(|| held().filter(|_| its_turn))
    }

    /// How a step went ([`Action::Step`]).
    pub fn done(&mut self, now: u64, outcome: Outcome) {
        let Some(step) = self.doing.take() else {
            return;
        };
        if let Step::Mint {
            client, manager, ..
        }
        | Step::Allow {
            client, manager, ..
        }
        | Step::Duplicate {
            client,
            by: manager,
            ..
        } = step
        {
            let took = now.saturating_sub(self.given_at);
            self.live[manager].asked(client, took);
        }
        match step {
            Step::Mint {
                client,
                grant,
                manager,
                ..
            }
            | Step::Allow {
                client,
                grant,
                manager,
                ..
            } => self.granted(step, client, grant, manager, outcome),
            Step::CloseSession { client, .. } | Step::EndSessionsAt { client, .. } => {
                self.closed(step, client, outcome);
            }
            Step::Check { entry: i }
            | Step::DropGiven { entry: i }
            | Step::MintOwn { client: i, .. }
            | Step::Duplicate { client: i, .. }
            | Step::MakeJob {
                run: Run { entry: i, .. },
                ..
            }
            | Step::Spawn {
                run: Run { entry: i, .. },
                ..
            }
            | Step::Adopt(Run { entry: i, .. })
            | Step::Lend(Run { entry: i, .. })
            | Step::Issue(Run { entry: i, .. }) => self.started_part(now, step, i, outcome),
            Step::StopJob(run)
            | Step::Release(run)
            | Step::ReadExit(run)
            | Step::EndSessions(run)
            | Step::Teardown(run)
            | Step::EndJob(run) => self.undone(step, run.entry, outcome),
            // The end that comes of it is news of K's.
            Step::Fault(_) if outcome == Outcome::Done => {}
            Step::Fault(_) => self.trouble(step, outcome),
            Step::Alive { run, .. } => self.was_asked(now, run.entry, outcome),
            Step::Arm { run, .. } | Step::Pet { run, .. } | Step::Disarm { run, .. } => {
                self.watchdog_said(now, run, outcome);
            }
        }
    }

    // The outcomes.

    /// A step of a start, other than a grant's.
    fn started_part(&mut self, now: u64, step: Step, i: usize, outcome: Outcome) {
        if outcome != Outcome::Done {
            if let Step::DropGiven { .. } = step {
                // The process runs, and the copy is the root server's own.
                self.live[i].made.dropped_given = true;
                self.starting = None;
                return self.trouble(step, outcome);
            }
            if let (Step::Duplicate { by, .. }, Outcome::NoAnswer) = (step, outcome) {
                self.unanswering(by);
            }
            return self.fail_start(i, why(step, outcome));
        }
        let by_run = match step {
            Step::Duplicate { by, .. } => self.live[by].run,
            _ => 0,
        };
        let given = self.fixed(i).is_some_and(|f| f.given);
        let live = &mut self.live[i];
        match step {
            Step::Check { .. } => live.checked = true,
            Step::MakeJob { .. } => {
                live.made.job = true;
                live.lasting = true;
            }
            Step::MintOwn { grant, manager, .. } => {
                if let Some(g) = live.grants.get_mut(grant) {
                    g.own = true;
                }
                self.live[manager].lasting = true;
            }
            Step::Adopt(_) => live.made.adopted = true,
            Step::Lend(_) => live.made.lent = true,
            Step::Issue(_) => live.made.issued = true,
            Step::Duplicate { route, .. } => {
                set(&mut live.closed, route, false);
                if let Some(d) = live.duplicates.get_mut(route) {
                    *d = by_run;
                }
            }
            Step::Spawn { run, spawn } => {
                live.last_start = false;
                live.made.spawned = true;
                live.spawn = spawn;
                live.state = State::Running;
                live.since = now;
                live.trying_since = now;
                live.made.dropped_given = !given;
                if !given {
                    self.starting = None;
                }
                self.lines.push(Line::Started { run, spawn });
            }
            Step::DropGiven { .. } => {
                live.made.dropped_given = true;
                self.starting = None;
            }
            _ => {}
        }
    }

    /// `mint` or `allow`, for a client that starts, or for one that runs
    /// while its manager has a new instance.
    fn granted(&mut self, step: Step, i: usize, grant: usize, manager: usize, outcome: Outcome) {
        let manager_run = self.live[manager].run;
        let starts = self.starting == Some(i);
        if let Some(g) = self.live[i].grants.get_mut(grant) {
            match (step, outcome) {
                (Step::Mint { .. }, Outcome::Done) => {
                    *g = Granted {
                        run: manager_run,
                        allowed: 0,
                        refused: 0,
                        own: g.own,
                    };
                }
                (_, Outcome::Done) => g.allowed = g.allowed.saturating_add(1),
                _ => g.refused = manager_run,
            }
        }
        if outcome == Outcome::Done {
            return;
        }
        if outcome == Outcome::NoAnswer {
            self.unanswering(manager);
        }
        let is_needed = self.fixed(i).is_none_or(|f| f.needs(grant));
        if starts && is_needed {
            self.fail_start(i, why(step, outcome));
            return;
        }
        self.trouble(step, outcome);
        // Nothing would replace the manager, or the client, once nothing
        // starts any more.
        if outcome == Outcome::NoAnswer
            && is_needed
            && !self.no_more
            && self.policy.on_grants(i, false)
            && self.live[i].is_running()
        {
            self.live[i].stop = Some(Stop::Ungranted(manager));
        }
    }

    /// Whether the entry still answers. The ask was given at
    /// [`Plan::given_at`].
    fn was_asked(&mut self, now: u64, i: usize, outcome: Outcome) {
        let Some(liveness) = self.fixed(i).and_then(|f| f.liveness) else {
            return;
        };
        let liveness = liveness.get();
        let (asked_at, ask) = (self.given_at, self.ask);
        let run = self.run(i);
        let live = &mut self.live[i];
        // The next ask of a row is due as soon as the last one is over.
        let call = Call {
            at: asked_at,
            held: asked_at.saturating_sub(live.ask_at),
            within: ask,
        };
        let before = live.unanswered;
        let for_ms = now.saturating_sub(Unanswered::since(before, call));
        if outcome == Outcome::Done {
            live.worked(now);
            live.unanswered = None;
            live.ask_at = asked_at.saturating_add(liveness / 4);
            // A part of a millisecond is one, so the first answer is always
            // the longest yet.
            let for_ms = for_ms.max(1);
            if for_ms > live.longest.into() {
                live.longest = u32::try_from(for_ms).unwrap_or(u32::MAX);
                self.lines.push(Line::Answered {
                    run,
                    after_ms: for_ms,
                    slow: for_ms > liveness / 2,
                });
            }
            return;
        }
        let silence = Unanswered::and(before, call);
        live.unanswered = Some(silence);
        // At once, unless it failed at once.
        live.ask_at = asked_at.saturating_add(ask);
        if silence.has_failed(now, liveness, ask) {
            self.unanswering(i);
        }
    }

    /// What the watchdog's driver answered. The call was given at
    /// [`Plan::given_at`].
    fn watchdog_said(&mut self, now: u64, run: Run, outcome: Outcome) {
        let given = self.given_at;
        let Some(watch) = &mut self.watchdog else {
            return;
        };
        let timeout_ms = watch.timeout;
        if matches!(outcome, Outcome::Done | Outcome::Refused(_)) {
            self.live[run.entry].worked(now);
        }
        let Some(news) = watch.went(now, given, outcome) else {
            return;
        };
        self.lines.push(match news {
            News::Armed => Line::Armed { run, timeout_ms },
            News::Disarmed => Line::Disarmed { run },
            News::WasOff => Line::WasOff { run },
            News::Refused(error) => Line::CantArm {
                run,
                timeout_ms,
                error,
            },
            News::Unanswering => return self.unanswering(run.entry),
        });
    }

    /// `session_close` or `end_sessions`, at an end, or owed from the last.
    fn closed(&mut self, step: Step, i: usize, outcome: Outcome) {
        // At a start it is let go.
        let failed = outcome != Outcome::Done;
        let owe = failed && self.live[i].state == State::Ending;
        let again = failed && !owe && self.starting != Some(i);
        let live = &mut self.live[i];
        match step {
            Step::CloseSession { route, .. } => {
                set(&mut live.owed_duplicates, route, owe);
                set(&mut live.again_duplicates, route, again);
                set(&mut live.closed, route, !owe && !again);
            }
            Step::EndSessionsAt { grant, .. } => {
                set(&mut live.owed_grants, grant, owe);
                set(&mut live.again_grants, grant, again);
                set(&mut live.to_end, grant, false);
            }
            _ => {}
        }
        if failed {
            self.trouble(step, outcome);
        }
    }

    /// A step of an end that stays in the root server. One that fails is
    /// logged, and the end goes on: there is no better way to go.
    fn undone(&mut self, step: Step, i: usize, outcome: Outcome) {
        let live = &mut self.live[i];
        match step {
            Step::StopJob(_) => live.made.stopped = true,
            Step::Release(_) => live.made.adopted = false,
            Step::ReadExit(_) => {
                live.made.read = true;
                live.restored = self.restores != live.restores;
                if let (How::Fault(_), Outcome::Exit(Some(status))) = (live.how, outcome) {
                    live.how = match live.failed {
                        // It said so itself, before it exited.
                        Some(detail) if status == 0 => How::Failed(detail),
                        _ => How::Exit(status),
                    };
                }
            }
            Step::EndSessions(_) => live.made.issued = false,
            Step::Teardown(_) => {
                live.made.spawned = false;
                live.spawn = 0;
            }
            Step::EndJob(_) => live.made.job = false,
            _ => {}
        }
        if !matches!(outcome, Outcome::Done | Outcome::Exit(_)) {
            self.trouble(step, outcome);
        }
    }

    fn trouble(&mut self, step: Step, outcome: Outcome) {
        let error = match outcome {
            Outcome::Failed(e) => Some(e),
            _ => None,
        };
        self.lines.push(Line::Trouble { step, error });
    }

    /// The server at `m` didn't answer in time, so it is to end.
    fn unanswering(&mut self, m: usize) {
        if self.live[m].is_running() {
            self.live[m].stop = Some(Stop::Unanswering);
            let run = self.run(m);
            self.lines.push(Line::Unanswering { run });
        }
    }

    /// The start under way fails, and is undone.
    fn fail_start(&mut self, i: usize, why: Why) {
        self.starting = None;
        self.end(i, How::NotStarted(why));
    }

    /// Begins to undo what there is of the entry's run.
    fn end(&mut self, i: usize, how: How) {
        self.ending = Some(i);
        let expected = self.fixed(i).map(|f| f.expected).unwrap_or_default();
        let live = &mut self.live[i];
        // A start that came to nothing was its last. The end of a run leaves
        // it the one that it has.
        live.last_start &= live.made.spawned;
        live.state = State::Ending;
        live.how = how;
        live.asked = how == How::Stopped && live.stop == Some(Stop::Wanted);
        live.fault = false;
        live.was_up = live.made.spawned && live.latched.is_up(expected);
        live.late = false;
        // A client that never ran has no sessions at its managers.
        live.to_end = 0;
        if live.made.spawned {
            for (n, g) in live.grants.iter().enumerate() {
                set(&mut live.to_end, n, g.run != 0);
            }
        }
    }

    /// Something is asked of B from outside ([`crate::cells::Row::ask`]).
    fn want(&mut self, now: u64, i: usize, want: Want) {
        let in_order = self.fixed(i).is_some_and(|f| f.in_order);
        let live = &mut self.live[i];
        let no_more = self.no_more && !live.last_start;
        let refused = match want {
            Want::Start if in_order => Some(Refused::NotOnRequest),
            Want::Start | Want::Restart if no_more => Some(Refused::NoMoreStarts),
            Want::Stop | Want::Restart if in_order && live.state == State::Idle => {
                Some(Refused::NotYet)
            }
            Want::Stop if live.state == State::Idle => Some(Refused::NotYet),
            Want::Fault if !live.is_running() => Some(Refused::NotRunning),
            _ => None,
        };
        live.asked_late = refused == Some(Refused::NoMoreStarts);
        if let Some(why) = refused {
            let entry = i;
            return self.lines.push(Line::Refused { entry, want, why });
        }
        match want {
            Want::Start | Want::Restart => live.stay = false,
            Want::Stop => live.stay = true,
            Want::Fault => {}
        }
        let wanted = |stop: Option<Stop>| match stop {
            None | Some(Stop::WithManager) => Some(Stop::Wanted),
            other => other,
        };
        match (want, live.state) {
            (Want::Start | Want::Restart, State::Idle | State::Stopped(_)) => live.wait(now),
            // It starts already.
            (Want::Start | Want::Restart, State::Waiting) => {}
            (Want::Restart, State::Running) => {
                live.stop = wanted(live.stop);
                live.again = true;
            }
            (Want::Start | Want::Restart, State::Ending) => live.again = true,
            // One that has just ended, or is asked to, starts again.
            (Want::Start | Want::Restart, State::Running | State::Starting) => {
                live.again = live.ended.is_some() || live.stop.is_some();
            }
            (Want::Stop, State::Waiting | State::Starting | State::Running) => {
                live.stop = wanted(live.stop);
                live.again = false;
            }
            (Want::Stop, State::Ending | State::Stopped(_)) => {
                live.again = false;
                live.restart_at = None;
                live.lacks = None;
            }
            (Want::Stop, State::Idle) => {}
            (Want::Fault, _) => live.fault = true,
        }
    }

    // What to do.

    /// The next step, if there is one. Without one, there may be lines:
    /// they are logged before anything else is decided, so that none is
    /// old by the time it is.
    fn act(&mut self, now: u64) -> Option<Step> {
        while self.lines.is_empty() {
            if self.knows_watchdog(now) {
                continue;
            }
            if let Some(step) = self.watchdog_step(now) {
                return Some(step);
            }
            if !self.lines.is_empty() {
                break;
            }
            // A process that runs has its start finished first.
            if let Some(i) = self.starting
                && self.live[i].made.spawned
            {
                return Some(Step::DropGiven { entry: i });
            }
            self.end_what_cant_go_on();
            if self.ending.is_none() {
                self.pick_end();
            }
            if let Some(i) = self.ending {
                let step = self.end_step(i);
                if step.is_none() {
                    self.finish_end(now, i);
                }
                return step;
            }
            if let Some(i) = (0..self.count).find(|&i| self.live[i].fault) {
                self.live[i].fault = false;
                return Some(Step::Fault(self.run(i)));
            }
            if let Some(i) = self.starting {
                if self.no_more && !self.live[i].last_start {
                    self.fail_start(i, Why::NoMoreStarts);
                } else if self.live[i].stop.is_some() {
                    self.starting = None;
                    self.end(i, How::Stopped);
                } else {
                    match self.start_step(i) {
                        Ok(step) => return Some(step),
                        Err(why) => self.fail_start(i, why),
                    }
                }
                continue;
            }
            self.watch(now);
            if !self.lines.is_empty() {
                break;
            }
            if let Some(step) = self.grant_again() {
                return Some(step);
            }
            self.all_granted();
            self.pass_turn(now);
            if self.pick_start(now) {
                continue;
            }
            self.finish_boot(now);
            if self.lines.is_empty()
                && let Some(step) = self.owed_again(now)
            {
                return Some(step);
            }
            if self.lines.is_empty() {
                return self.alive_step(now);
            }
            break;
        }
        None
    }

    /// A new run of the watchdog's driver is up: from here on the watchdog's
    /// steps go to it. False if there is none.
    fn knows_watchdog(&mut self, now: u64) -> bool {
        let Some((i, run)) = self.watchdog_run() else {
            return false;
        };
        if !self.watchdog.as_ref().is_some_and(|w| w.is_new(run)) {
            return false;
        }
        // It says first that the run is ready.
        self.watch(now);
        self.watch_from = None;
        if let Some(w) = &mut self.watchdog {
            w.begins(self.live[i].run, now);
        }
        true
    }

    /// The watchdog's driver, and its run, if that is up.
    fn watchdog_run(&self) -> Option<(usize, u16)> {
        let i = self.watchdog.as_ref()?.entry;
        self.is_up(i).then(|| (i, self.live[i].run))
    }

    /// When the watchdog's next step is due. None if there is none: also in a
    /// node that is to reboot, or that is stuck, which nobody says is well.
    fn watchdog_due(&self, now: u64) -> Option<(Next, u64)> {
        let (_, run) = self.watchdog_run()?;
        let watch = self.watchdog.as_ref().filter(|w| !w.is_new(run))?;
        let (next, at) = watch.next()?;
        let well = || !self.no_more && self.stuck(now).is_none();
        (next == Next::Disarm || well()).then_some((next, at))
    }

    /// The watchdog's step that is due. Says once that a stuck entry keeps it
    /// from being petted.
    fn watchdog_step(&mut self, now: u64) -> Option<Step> {
        let watch = self.watchdog.as_ref()?;
        let (timeout_ms, within_ms) = (watch.timeout, self.ask);
        let Some((next, at)) = self.watchdog_due(now) else {
            let armed = watch.next().is_some_and(|(next, _)| next == Next::Pet);
            let stuck = self.stuck(now).filter(|_| armed && !self.no_more);
            if let Some((entry, how)) = stuck
                && self.stuck != Some(entry)
            {
                self.lines.push(Line::Stuck { entry, how });
            }
            self.stuck = stuck.map(|(entry, _)| entry);
            return None;
        };
        self.stuck = None;
        if now < at {
            return None;
        }
        let run = self.run(watch.entry);
        Some(match next {
            Next::Arm => {
                // No larger a step than the others: a plan keeps many.
                let ms = |n| u32::try_from(n).unwrap_or(u32::MAX);
                Step::Arm {
                    run,
                    timeout_ms: ms(timeout_ms),
                    within_ms: ms(within_ms),
                }
            }
            Next::Pet => Step::Pet { run, within_ms },
            Next::Disarm => Step::Disarm { run, within_ms },
            Next::Nothing => return None,
        })
    }

    /// The next ask that is due, whether a server still answers: that of a
    /// server that left the last one unanswered, and else the one that is due
    /// the longest.
    fn alive_step(&self, now: u64) -> Option<Step> {
        let next = |i| Some((self.live[i].unanswered.is_none(), self.next_ask(i)?, i));
        let due = (0..self.count)
            .filter_map(next)
            .filter(|&(_, at, _)| now >= at);
        let (_, _, i) = due.min()?;
        Some(Step::Alive {
            run: self.run(i),
            within_ms: self.ask,
        })
    }

    /// When the entry is next asked whether it still answers. None if it has
    /// no `liveness_ms`, or isn't up.
    fn next_ask(&self, i: usize) -> Option<u64> {
        self.fixed(i)?.liveness?;
        let live = &self.live[i];
        (self.is_up(i) && live.said_ready).then_some(live.ask_at)
    }

    fn fixed(&self, i: usize) -> Option<&Fixed> {
        self.fixed[i].as_ref()
    }

    /// Whether the node can't go on without the entry. A boot that may not
    /// restart the node wants no more of the watchdog's driver than to have the
    /// watchdog off, so it goes on without it ([`crate::watchdog`]).
    fn is_critical(&self, i: usize) -> bool {
        let spared = |w: &Watch| w.entry == i && !w.is_wanted();
        let spared = self.watchdog.as_ref().is_some_and(spared);
        !spared && self.fixed(i).is_some_and(|f| f.critical)
    }

    /// Whether this boot goes on without the entry if there is nothing for it
    /// to do ([`Plan::without_disk_key`]).
    fn is_spared(&self, i: usize) -> bool {
        self.spares_keyed && self.keyed == Some(i)
    }

    /// Whether the root server asks its runs something again and again: whether
    /// they still answer, or the watchdog's pets.
    fn is_asked(&self, i: usize) -> bool {
        self.fixed(i).is_some_and(|f| f.liveness.is_some())
            || self.watchdog.as_ref().is_some_and(|w| w.entry == i)
    }

    fn run(&self, i: usize) -> Run {
        Run {
            entry: i,
            run: self.live[i].run,
        }
    }

    /// Whether the entry's process runs, and is ready.
    fn is_up(&self, i: usize) -> bool {
        let expected = self.fixed(i).map(|f| f.expected).unwrap_or_default();
        self.live[i].is_running() && self.live[i].latched.is_up(expected)
    }

    /// Whether the run `run` of the entry can still be called.
    fn answers(&self, i: usize, run: u16) -> bool {
        self.live[i].is_running() && self.live[i].run == run
    }

    /// When a critical entry last began to try to be ready, or is to begin, if
    /// one may still fail at it: its run isn't up, and is given up in time, or
    /// it starts again. One that says that it waits doesn't try. One that is up
    /// tries from then on, if it is asked whether it still answers: it may be
    /// one of a row that hang. [`crate::settled`] asks.
    pub fn tries_since(&self) -> Option<u64> {
        let since = |i: usize| {
            let fixed = self.fixed(i).filter(|_| self.is_critical(i))?;
            let live = &self.live[i];
            if self.is_up(i) {
                (live.said_ready && self.is_asked(i)).then_some(live.up_at)
            } else if live.is_running() {
                fixed.gives_up_at(live).map(|_| live.trying_since)
            } else {
                live.restart_at
            }
        };
        (0..self.count).filter_map(since).max()
    }

    /// Whether the entropy service's gate is open: the condition that the
    /// entry with its role makes holds, as long as its run lasts. Of several,
    /// the first is the gate.
    pub fn gate(&self) -> Gate {
        match self.gate {
            None => Gate::None,
            Some(c) if self.is_met(c) => Gate::Open,
            Some(_) => Gate::Closed,
        }
    }

    /// Whether the condition holds.
    fn is_met(&self, condition: usize) -> bool {
        let made_by = self.conditions.get(condition).copied().flatten();
        made_by.is_some_and(|(entry, _)| {
            self.live[entry].is_running() && self.live[entry].latched.met(condition)
        })
    }

    /// Whether the entry's run can't go on because a manager isn't up any
    /// more on the run that this one was started with. The client's grant
    /// names that run: one with `restart_with` isn't minted again while the
    /// client runs. So does its duplicate of an offered session, also once it
    /// is closed.
    fn outlived(&self, i: usize) -> bool {
        let Some(fixed) = self.fixed(i) else {
            return false;
        };
        let live = &self.live[i];
        let grants = fixed.grants.iter().zip(&live.grants).enumerate();
        let grants = grants
            .filter(|&(n, _)| has(fixed.restart_with, n))
            .filter_map(|(_, (g, had))| Some(((*g)?.manager, had.run)));
        let offers = fixed.offers.iter().zip(&live.duplicates).enumerate();
        let offers = offers
            .filter(|(route, _)| has(fixed.tied, *route))
            .filter_map(|(_, (by, run))| Some(((*by)?, *run)));
        grants.chain(offers).any(|(m, run)| {
            let m = usize::from(m);
            !self.is_up(m) || self.live[m].run != run
        })
    }

    /// Has the runs end that say they can't work, that the memory server cut
    /// off, or whose manager is gone.
    fn end_what_cant_go_on(&mut self) {
        // One that this ends takes others with it. The plan looks again
        // before each step, and finds those that are left.
        for i in 0..self.count {
            let live = &self.live[i];
            if !live.is_running() {
                continue;
            }
            let stop = match live.failed {
                // Else nothing would start it again.
                Some(detail) if !self.no_more || live.last_start => Stop::Failed(detail),
                _ if live.cut_off => Stop::CutOff,
                _ if self.outlived(i) => Stop::WithManager,
                _ => continue,
            };
            self.live[i].stop = Some(stop);
        }
    }

    /// Begins the end of a running entry that is to end.
    fn pick_end(&mut self) {
        for i in 0..self.count {
            let live = &self.live[i];
            let how = match (live.state, live.ended, live.stop) {
                // A fault that K saw is how it ended, whatever was asked.
                (State::Running, Some(fault), _) => How::Fault(fault),
                (State::Running, None, Some(Stop::Unanswering)) => How::Unanswering,
                (State::Running, None, Some(Stop::Failed(detail))) => How::Failed(detail),
                (State::Running, None, Some(Stop::CutOff)) => How::CutOff,
                (State::Running, None, Some(Stop::Ungranted(m))) => How::Ungranted(m),
                (State::Running | State::Waiting, None, Some(_)) => How::Stopped,
                _ => continue,
            };
            return self.end(i, how);
        }
    }

    /// What is next to undo of the entry's run. Each part goes once: its
    /// outcome takes it out of what there is.
    fn end_step(&mut self, i: usize) -> Option<Step> {
        let run = self.run(i);
        let Made {
            job,
            adopted,
            issued,
            spawned,
            stopped,
            read,
            ..
        } = self.live[i].made;
        if job && !stopped && self.live[i].ended.is_none() {
            return Some(Step::StopJob(run));
        }
        if adopted {
            return Some(Step::Release(run));
        }
        if spawned && !read {
            return Some(Step::ReadExit(run));
        }
        if issued {
            return Some(Step::EndSessions(run));
        }
        let owed = self.live[i].owed_duplicates;
        if let Some(step) = self.close_step(i, !owed) {
            return Some(step);
        }
        let to_end = self.live[i].to_end;
        if let Some(step) = self.end_sessions_step(i, to_end) {
            return Some(step);
        }
        self.live[i].to_end = 0;
        if spawned {
            return Some(Step::Teardown(run));
        }
        job.then_some(Step::EndJob(run))
    }

    /// The next duplicate of `which` to close. One whose server has ended
    /// is gone already.
    fn close_step(&mut self, client: usize, which: u16) -> Option<Step> {
        for route in 0..ROUTES {
            let by = self.fixed(client)?.offers.get(route).copied().flatten();
            let by = by.map(usize::from);
            let run = self.live[client].duplicate(route);
            let (Some(by), Some(run), true) = (by, run, has(which, route)) else {
                continue;
            };
            if self.answers(by, run) {
                return Some(Step::CloseSession {
                    client,
                    route,
                    by,
                    within_ms: self.end_call,
                });
            }
            set(&mut self.live[client].closed, route, true);
        }
        None
    }

    /// The next grant of `which` whose sessions are to be ended. A manager
    /// that has ended has none.
    fn end_sessions_step(&self, client: usize, which: u16) -> Option<Step> {
        let grants = self
            .fixed(client)?
            .grants
            .iter()
            .zip(&self.live[client].grants);
        grants.enumerate().find_map(|(grant, (g, granted))| {
            let Grant { manager, at, .. } = (*g)?;
            let manager = usize::from(manager);
            let ask = has(which, grant) && self.answers(manager, granted.run);
            ask.then_some(Step::EndSessionsAt {
                client,
                grant,
                manager,
                at: at.get(),
                within_ms: self.end_call,
            })
        })
    }

    /// All of the run is undone: what now?
    fn finish_end(&mut self, now: u64, i: usize) {
        self.ending = None;
        self.live[i].owed_at = now.saturating_add(OWED_RETRY_MS);
        let run = self.run(i);
        let fixed = self.fixed(i).copied();
        // Asked now: the news of a manager's end may be later than that of
        // the end that came of it.
        // One that never ran, whose exit there was none to read, didn't end
        // of that.
        let with_manager = self.live[i].made.read && self.outlived(i);
        let lack = self.lack(i);
        let (critical, is_asked) = (self.is_critical(i), self.is_asked(i));
        let live = &mut self.live[i];
        let (how, was_up, stay) = (live.how, live.was_up, live.stay);
        let worked_ms = is_asked.then_some(live.worked.into());
        let again = core::mem::take(&mut live.again);
        let asked = match live.asked {
            false => AskedFor::Nothing,
            true if again => AskedFor::Restart,
            true => AskedFor::Stop,
        };
        let restored = core::mem::take(&mut live.restored);
        live.made = Made::default();
        live.stop = None;
        live.ended = None;
        live.state = State::Stopped(how);
        self.lines.push(Line::Ended { run, how });
        let Some(fixed) = fixed else { return };

        let end = End {
            run,
            class: fixed.class,
            critical,
            how,
            was_up,
            worked_ms,
            asked,
            with_manager,
            unanswered: matches!(lack, Some(Lack::Another(..))),
            spared: self.is_spared(i),
            restored,
        };
        let verdict = match how {
            How::NotStarted(Why::NoMoreStarts) => return,
            _ => self.policy.on_end(now, &end),
        };
        if self.no_more {
            // In a node that stays, what the power key needs has one left.
            if self.live[i].last_start && !stay {
                self.live[i].wait(now);
            }
            return;
        }
        let past = self.policy.past();
        let cause = past.map_or(Cause::Ended(run.run, how), Cause::Past);
        if let Some(past) = past.filter(|_| !again || verdict == Verdict::Reboot) {
            self.lines.push(Line::GivenUp {
                entry: i,
                past,
                critical: verdict == Verdict::Reboot,
            });
        }
        match verdict {
            Verdict::Reboot => {
                self.cause = Some((i, cause));
                self.lines.push(Line::Halted { entry: i });
                self.no_more_starts();
            }
            _ if again => self.live[i].wait(now),
            // Somebody asked for it to stop, after it began to end.
            _ if stay => {}
            Verdict::GoOn
                if lack.is_none() && self.watchdog.as_ref().is_some_and(|w| w.may_reset(i)) =>
            {
                self.lines.push(Line::MayReset { entry: i });
            }
            Verdict::Restart { .. } if how == How::NotStarted(Why::RunsUsedUp) => {}
            Verdict::Restart { after_ms } => {
                self.live[i].restart_at = Some(now.saturating_add(after_ms));
            }
            Verdict::GoOn if past.is_none() => {
                self.live[i].lacks = lack;
                let on = match lack {
                    None => return,
                    Some(Lack::Up(m) | Lack::Another(m, _)) => On::Ready(m),
                    Some(Lack::Condition(c)) => On::Condition(c),
                };
                self.lines.push(Line::Lacks { entry: i, on });
            }
            Verdict::GoOn => {}
        }
    }

    /// What the entry's start ended for want of, if it was that.
    fn lack(&self, i: usize) -> Option<Lack> {
        let How::NotStarted(why) = self.live[i].how else {
            return None;
        };
        let step = match why {
            Why::Manager(m) => return Some(Lack::Up(m)),
            Why::Condition(c) => return Some(Lack::Condition(c)),
            Why::NoAnswer(step) | Why::Step(step, _) => step,
            Why::TooFewCores(_) | Why::RunsUsedUp | Why::NoMoreStarts => return None,
        };
        let (Step::Mint { manager: m, .. }
        | Step::Allow { manager: m, .. }
        | Step::Duplicate { by: m, .. }) = step
        else {
            return None;
        };
        // A manager that is up and refuses is another matter.
        let gone = matches!(why, Why::NoAnswer(_)) || !self.is_up(m);
        gone.then(|| Lack::Another(m, self.live[m].run))
    }

    /// Whether what an entry lacked is there.
    fn is_there(&self, lack: Lack) -> bool {
        match lack {
            Lack::Up(m) => self.is_up(m),
            Lack::Another(m, run) => self.is_up(m) && self.live[m].run != run,
            Lack::Condition(c) => self.is_met(c),
        }
    }

    /// The next step of the start under way.
    fn start_step(&mut self, i: usize) -> Result<Step, Why> {
        // What it waited for may have ended since.
        if let Some(why) = self.lost_need(i) {
            return Err(why);
        }
        if let Some(step) = self.owed_step(i) {
            return Ok(step);
        }
        if !self.live[i].checked {
            return Ok(Step::Check { entry: i });
        }
        let live = &mut self.live[i];
        if !live.made.job {
            if live.run >= MAX_RUN {
                return Err(Why::RunsUsedUp);
            }
            live.run += 1;
            live.latched = Latched::open(live.run);
            let first = !live.lasting;
            return Ok(Step::MakeJob {
                run: self.run(i),
                first,
            });
        }
        let made = live.made;
        let run = self.run(i);
        if !made.adopted {
            return Ok(Step::Adopt(run));
        }
        if !made.lent {
            return Ok(Step::Lend(run));
        }
        if !made.issued {
            return Ok(Step::Issue(run));
        }
        if let Some(step) = self.own_step(i) {
            return Ok(step);
        }
        if let Some(step) = self.grant_step(i) {
            return Ok(step);
        }
        if let Some(step) = self.duplicate_step(i) {
            return Ok(step);
        }
        self.live[i].restores = self.restores;
        self.spawns += 1;
        Ok(Step::Spawn {
            run,
            spawn: self.spawns,
        })
    }

    /// The next call that the client's last end still owes. Without one, all
    /// of it was tried: what had no answer is owed once more. At a start it was
    /// the last time, and nothing is owed.
    fn owed_step(&mut self, client: usize) -> Option<Step> {
        let starts = self.starting == Some(client);
        let live = &mut self.live[client];
        if starts {
            live.owed_duplicates |= core::mem::take(&mut live.again_duplicates);
            live.owed_grants |= core::mem::take(&mut live.again_grants);
        }
        let (duplicates, grants) = (live.owed_duplicates, live.owed_grants);
        let step = self
            .close_step(client, duplicates)
            .or_else(|| self.end_sessions_step(client, grants));
        if step.is_none() {
            let live = &mut self.live[client];
            live.owed_duplicates = core::mem::take(&mut live.again_duplicates);
            live.owed_grants = core::mem::take(&mut live.again_grants);
        }
        step
    }

    /// The same, of the clients that haven't started again by the time that
    /// it is due. They may never.
    fn owed_again(&mut self, now: u64) -> Option<Step> {
        for i in 0..self.count {
            let live = &self.live[i];
            if !live.owes() || live.made.job || now < live.owed_at {
                continue;
            }
            let step = self.owed_step(i);
            if step.is_some() {
                return step;
            }
            self.live[i].owed_at = now.saturating_add(OWED_RETRY_MS);
        }
        None
    }

    /// How long a call to `manager` for `client` may take: what the client's
    /// calls before it left of the manager's time. A manager that has used
    /// it all has the least there is, and has most likely failed.
    fn within(&self, client: usize, manager: usize) -> Option<u64> {
        let live = &self.live[manager];
        let took = if live.asked_for == client {
            live.asked_ms
        } else {
            0
        };
        let all = self.fixed(manager)?.ready_within;
        Some(all.saturating_sub(took).max(1))
    }

    /// The first need of a start that no longer holds. A plain wait for an
    /// entry to be ready did hold, and that is enough.
    fn lost_need(&self, i: usize) -> Option<Why> {
        let fixed = self.fixed(i)?;
        if let Some(m) = fixed.managers().find(|&m| !self.is_up(m)) {
            return Some(Why::Manager(m));
        }
        self.waits(fixed).find_map(|w| match w {
            On::Condition(c) if !self.is_met(c) => Some(Why::Condition(c)),
            _ => None,
        })
    }

    /// The next capability that the root server makes itself for a client.
    fn own_step(&self, client: usize) -> Option<Step> {
        let fixed = self.fixed(client)?;
        let grants = fixed.grants.iter().zip(&self.live[client].grants);
        let grant = grants
            .enumerate()
            .position(|(n, (_, granted))| !fixed.needs(n) && !granted.own)?;
        let manager = fixed.grants.get(grant).copied().flatten()?.manager.into();
        Some(Step::MintOwn {
            client,
            grant,
            manager,
            first: !self.live[manager].lasting,
        })
    }

    /// The next `mint` or `allow` that a client needs of the managers that
    /// are up.
    fn grant_step(&self, client: usize) -> Option<Step> {
        let fixed = self.fixed(client)?;
        let grants = fixed.grants.iter().zip(&self.live[client].grants);
        grants.enumerate().find_map(|(grant, (g, granted))| {
            let Grant {
                manager,
                at,
                allows,
                ..
            } = (*g)?;
            let manager = usize::from(manager);
            let run = self.live[manager].run;
            if !self.is_up(manager) || granted.refused == run {
                return None;
            }
            let within_ms = self.within(client, manager)?;
            if granted.run != run {
                Some(Step::Mint {
                    client,
                    grant,
                    manager,
                    at: at.get(),
                    within_ms,
                })
            } else if granted.allowed < allows {
                Some(Step::Allow {
                    client,
                    grant,
                    allow: granted.allowed.into(),
                    manager,
                    at: at.get(),
                    within_ms,
                })
            } else {
                None
            }
        })
    }

    /// A manager that started again has an empty table. So what its
    /// clients that run had of it is minted again, and the capabilities
    /// they hold work again.
    fn grant_again(&self) -> Option<Step> {
        (0..self.count)
            .filter(|&i| self.live[i].is_running())
            .find_map(|i| self.grant_step(i))
    }

    /// No manager that is up has a grant to give again. So the running clients
    /// whose managers are all up have what they had. Those of a manager that
    /// answered one client, and then not another, don't: it is down.
    fn all_granted(&mut self) {
        for i in 0..self.count {
            let Some(fixed) = self.fixed(i).filter(|_| self.live[i].is_running()) else {
                continue;
            };
            let have_all = fixed.granting().all(|m| self.is_up(m));
            if have_all {
                self.policy.on_grants(i, true);
            }
        }
    }

    /// The next session to have duplicated for the client's run.
    fn duplicate_step(&self, client: usize) -> Option<Step> {
        let mut offers = self.fixed(client)?.offers.iter().enumerate();
        offers.find_map(|(route, by)| {
            let had = self.live[client].duplicate(route);
            let by = usize::from(by.filter(|_| had.is_none())?);
            Some(Step::Duplicate {
                client,
                route,
                by,
                within_ms: self.within(client, by)?,
            })
        })
    }

    /// Watches the running entries that aren't ready.
    fn watch(&mut self, now: u64) {
        for i in 0..self.count {
            let up = self.is_up(i);
            let run = self.run(i);
            let Some(fixed) = self.fixed[i] else { continue };
            let live = &mut self.live[i];
            if !live.is_running() {
                continue;
            }
            if up {
                if !live.said_ready {
                    live.said_ready = true;
                    live.late = false;
                    live.up_at = now;
                    live.ask_at = now.saturating_add(fixed.liveness.map_or(0, NonZeroU64::get) / 4);
                    self.lines.push(Line::Ready { run });
                }
                continue;
            }
            let for_ms = now.saturating_sub(live.since);
            let ends = !self.no_more || live.last_start;
            let given_up = ends && fixed.gives_up_at(live).is_some_and(|at| now >= at);
            if given_up {
                live.stop = Some(Stop::Unanswering);
                self.lines.push(Line::NeverReady { run, for_ms });
            } else if !live.late && for_ms >= fixed.ready_within {
                live.late = true;
                live.line_at = now.saturating_add(REPEAT_MS);
                let hold = !fixed.go_on;
                self.lines.push(Line::Late { run, hold });
            } else if live.late && !fixed.go_on && now >= live.line_at {
                live.line_at = now.saturating_add(REPEAT_MS);
                self.lines.push(Line::Holding { run, for_ms });
            }
        }
    }

    /// Whether a late entry holds the boot.
    fn is_held(&self) -> bool {
        (0..self.count).any(|i| self.holds(i))
    }

    fn holds(&self, i: usize) -> bool {
        self.live[i].is_running() && self.live[i].late && self.fixed(i).is_some_and(|f| !f.go_on)
    }

    /// Gives the next in-order entry its turn, once the one before was
    /// started or given up on. Entries that the policy starts again wait
    /// from their time on, and those that weren't started from when what they
    /// lacked is there.
    fn pass_turn(&mut self, now: u64) {
        if self.no_more {
            return;
        }
        for i in 0..self.count {
            let live = &self.live[i];
            if live.restart_at.is_some_and(|at| now >= at)
                || live.lacks.is_some_and(|lack| self.is_there(lack))
            {
                self.live[i].wait(now);
            }
        }
        while self.turn < self.count {
            let in_order = self.fixed(self.turn).is_some_and(|f| f.in_order);
            match self.live[self.turn].state {
                State::Idle if in_order => {
                    if !self.is_held() {
                        self.live[self.turn].wait(now);
                    }
                    return;
                }
                State::Waiting | State::Starting if in_order => return,
                _ => self.turn += 1,
            }
        }
    }

    /// What the entry waits for. In a node that stays as it is, nothing: what
    /// it waits for may never come.
    fn waits(&self, fixed: &Fixed) -> impl Iterator<Item = On> {
        let waits = (!self.no_more).then_some(fixed.waits);
        waits.into_iter().flatten().flatten()
    }

    /// Whether the entry can start now.
    fn can_start(&self, now: u64, i: usize) -> Ready {
        let Some(fixed) = self.fixed(i) else {
            return Ready::Never(Why::NoMoreStarts);
        };
        let needs = fixed.fewest_cores;
        if self.cores.is_some_and(|online| online < needs.into()) {
            return Ready::Never(Why::TooFewCores(needs));
        }
        let since = self.live[i].since;
        let mut go = true;
        let mut late = None;
        let mut until: Option<u64> = None;
        let managers = fixed.managers().map(|m| (On::Ready(m), true));
        let waits = self.waits(fixed).map(|w| (w, false));
        for (on, needed) in waits.chain(managers) {
            let standing = match on {
                On::Ready(e) => self.ready_standing(now, i, e),
                On::Condition(c) => self.condition_standing(now, since, c),
            };
            match (standing, on) {
                // It holds nobody up, so it may wait for as long as its
                // manager has a run, or gets one.
                (Standing::Over, On::Ready(m)) if needed && !fixed.in_order && self.comes(m) => {
                    let why = match self.live[m].is_running() {
                        true => Overdue::NotReady,
                        false => Overdue::NotRunning,
                    };
                    go = false;
                    late = late.or(Some((on, why)));
                }
                (Standing::Holds | Standing::Over, On::Ready(m)) if needed && !self.is_up(m) => {
                    return Ready::Never(Why::Manager(m));
                }
                (Standing::Over, On::Condition(c)) => return Ready::Never(Why::Condition(c)),
                (Standing::Holds | Standing::Over, _) => {}
                (Standing::Until(at), _) => {
                    go = false;
                    until = earliest(until, at);
                }
                (Standing::Overdue(why), _) => {
                    go = false;
                    late = late.or(Some((on, why)));
                }
            }
        }
        if go {
            Ready::Go
        } else {
            Ready::NotYet {
                overdue: late,
                until,
            }
        }
    }

    /// Whether the entry has a run that may still get ready, or is to get one.
    /// One whose turn is still to come gets one then, however slow the boot is.
    fn comes(&self, i: usize) -> bool {
        let live = &self.live[i];
        match live.state {
            State::Idle => !self.no_more && self.fixed(i).is_some_and(|f| f.in_order),
            State::Stopped(_) => live.restart_at.is_some(),
            State::Waiting | State::Starting | State::Running | State::Ending => true,
        }
    }

    /// Where the wait of the entry `i` for the entry `e` to be ready stands.
    fn ready_standing(&self, now: u64, i: usize, e: usize) -> Standing {
        if self.is_up(e) {
            return Standing::Holds;
        }
        let Some(fixed) = self.fixed(e) else {
            return Standing::Over;
        };
        let live = &self.live[e];
        match live.state {
            State::Stopped(how) if live.restart_at.is_none() => {
                if fixed.class == Class::Once && how == How::Exit(0) {
                    Standing::Holds
                } else {
                    Standing::Over
                }
            }
            // `watch` has its deadline, and its lines.
            _ if live.is_running() => {
                if live.late && fixed.go_on {
                    Standing::Over
                } else {
                    Standing::Until(None)
                }
            }
            _ => {
                let deadline = self.live[i].since.saturating_add(fixed.ready_within);
                let requested = live.state != State::Idle || fixed.in_order;
                if now < deadline {
                    Standing::Until(Some(deadline))
                } else if fixed.go_on || !requested && self.is_spared(i) {
                    Standing::Over
                } else if !requested {
                    Standing::Overdue(Overdue::NeverRequested)
                } else {
                    Standing::Overdue(Overdue::NotRunning)
                }
            }
        }
    }

    /// Where a wait since `since` for the condition `c` stands.
    fn condition_standing(&self, now: u64, since: u64, c: usize) -> Standing {
        if self.is_met(c) {
            return Standing::Holds;
        }
        let Some((entry, within)) = self.conditions.get(c).copied().flatten() else {
            return Standing::Over;
        };
        let maker = &self.live[entry];
        if matches!(maker.state, State::Stopped(_)) && maker.restart_at.is_none() {
            // Only a new run could meet it, and none is to come.
            return Standing::Over;
        }
        let deadline = since.saturating_add(within);
        if now < deadline {
            Standing::Until(Some(deadline))
        } else if self.fixed(entry).is_some_and(|f| f.go_on) {
            Standing::Over
        } else {
            Standing::Overdue(Overdue::NotMet)
        }
    }

    /// Whether the entry waits, and isn't held. No late entry holds up one that
    /// may start when nothing else does.
    fn may_start(&self, i: usize) -> bool {
        let is_held = i == self.turn && !self.no_more && self.is_held();
        self.live[i].state == State::Waiting && !is_held
    }

    /// Begins the first start that can begin, or gives up on one that
    /// can't. Otherwise logs the waits that are overdue, and returns false.
    fn pick_start(&mut self, now: u64) -> bool {
        for i in 0..self.count {
            if !self.may_start(i) {
                continue;
            }
            match self.can_start(now, i) {
                Ready::Go => {
                    for on in self.fixed(i).map(|f| f.waits).iter().flatten().flatten() {
                        if let On::Ready(needs) = *on
                            && let Standing::Over = self.ready_standing(now, i, needs)
                        {
                            self.lines.push(Line::Without { entry: i, needs });
                        }
                    }
                    self.live[i].begin();
                    for manager in &mut self.live.0 {
                        manager.forget(i);
                    }
                    self.starting = Some(i);
                    return true;
                }
                Ready::Never(why) => {
                    self.end(i, How::NotStarted(why));
                    return true;
                }
                Ready::NotYet {
                    overdue: Some((on, why)),
                    ..
                } if now >= self.live[i].line_at => {
                    self.live[i].line_at = now.saturating_add(REPEAT_MS);
                    let for_ms = now.saturating_sub(self.live[i].since);
                    self.lines.push(Line::Waiting {
                        entry: i,
                        on,
                        why,
                        for_ms,
                    });
                }
                Ready::NotYet { .. } => {}
            }
        }
        false
    }

    /// Says that the boot is complete, once.
    fn finish_boot(&mut self, now: u64) {
        self.miss_watchdog(now);
        if self.complete || self.no_more || self.turn < self.count {
            return;
        }
        let mut entries = 0;
        for i in 0..self.count {
            let Some(fixed) = self.fixed(i).filter(|f| f.in_order) else {
                continue;
            };
            let live = &self.live[i];
            match live.state {
                State::Stopped(how) if live.restart_at.is_none() => {
                    entries += usize::from(fixed.class == Class::Once && how == How::Exit(0));
                }
                _ if self.is_up(i) => entries += 1,
                _ if live.is_running() && live.late && fixed.go_on => {}
                _ => return,
            }
        }
        self.complete = true;
        self.watch_from = self.watchdog.is_some().then_some(now);
        self.lines.push(Line::Complete { entries });
    }

    /// When it is clear that the machine has no watchdog, unless somebody asks
    /// for its driver before.
    fn no_watchdog_at(&self) -> Option<u64> {
        let after = NO_WATCHDOG_MS.saturating_mul(self.scale);
        Some(self.watch_from?.saturating_add(after))
    }

    /// Says once that the machine has no watchdog.
    fn miss_watchdog(&mut self, now: u64) {
        if self.no_watchdog_at().is_none_or(|at| now < at) {
            return;
        }
        self.watch_from = None;
        let entry = self.watchdog.as_ref().map(|w| w.entry);
        if entry.is_some_and(|i| self.live[i].state == State::Idle) {
            self.lines.push(Line::NoWatchdog);
        }
    }

    /// When there is something to do without news.
    fn wake(&self, now: u64) -> Option<u64> {
        let pet = self.watchdog_due(now).map(|(_, at)| at);
        let mut at = earliest(self.no_watchdog_at(), pet);
        for i in 0..self.count {
            let Some(fixed) = self.fixed(i) else { continue };
            let live = &self.live[i];
            at = earliest(at, live.restart_at);
            at = earliest(at, self.next_ask(i));
            if live.owes() && !live.made.job {
                at = earliest(at, Some(live.owed_at));
            }
            if live.is_running() && !self.is_up(i) {
                if !live.late {
                    at = earliest(at, Some(live.since.saturating_add(fixed.ready_within)));
                } else if !fixed.go_on {
                    at = earliest(at, Some(live.line_at));
                }
                if !self.no_more || live.last_start {
                    at = earliest(at, fixed.gives_up_at(live));
                }
            }
            if self.may_start(i)
                && let Ready::NotYet { overdue, until } = self.can_start(now, i)
            {
                at = earliest(at, until);
                at = earliest(at, overdue.map(|_| live.line_at));
            }
        }
        at
    }
}

impl Fixed {
    /// The entries that it can't start without: the managers of its grants,
    /// and those that offer it sessions.
    fn managers(&self) -> impl Iterator<Item = usize> + '_ {
        let offers = self.offers.iter().flatten().copied();
        self.granting().chain(offers.map(usize::from))
    }

    /// The managers of the grants that it can't start without.
    fn granting(&self) -> impl Iterator<Item = usize> + '_ {
        let needed = self.grants.iter().enumerate();
        let needed = needed.filter(|&(n, _)| self.needs(n));
        needed.filter_map(|(_, g)| Some((*g)?.manager.into()))
    }

    /// Whether its start needs the manager of this grant.
    fn needs(&self, grant: usize) -> bool {
        !has(self.start_without, grant)
    }

    /// When a run of the entry that isn't ready is given up. None if it
    /// isn't: a task takes the time that it takes, and one that waits says
    /// what it waits for.
    fn gives_up_at(&self, live: &Live) -> Option<u64> {
        let gives_up = self.class != Class::Once && !live.waiting;
        let within = self.ready_within.saturating_mul(GIVE_UP_TIMES);
        gives_up.then(|| live.trying_since.saturating_add(within))
    }
}

impl Live {
    /// It waits to start, from now.
    fn wait(&mut self, now: u64) {
        self.state = State::Waiting;
        self.since = now;
        self.line_at = 0;
        self.stop = None;
        self.again = false;
        self.stay = false;
        self.restart_at = None;
        self.lacks = None;
    }

    /// A call to it for `client` took this long.
    fn asked(&mut self, client: usize, took: u64) {
        if self.asked_for != client {
            (self.asked_for, self.asked_ms) = (client, 0);
        }
        self.asked_ms = self.asked_ms.saturating_add(took);
    }

    /// The calls to it for `client` count from none again.
    fn forget(&mut self, client: usize) {
        if self.asked_for == client {
            self.asked_ms = 0;
        }
    }

    /// Its start begins.
    fn begin(&mut self) {
        self.state = State::Starting;
        self.asked_ms = 0;
        self.made = Made::default();
        self.ended = None;
        self.failed = None;
        self.cut_off = false;
        self.waiting = false;
        self.late = false;
        self.said_ready = false;
        self.unanswered = None;
        self.longest = 0;
        self.worked = 0;
        for g in &mut self.grants {
            g.refused = 0;
        }
    }
}

/// The reason a start has for a step that didn't go well.
fn why(step: Step, outcome: Outcome) -> Why {
    match outcome {
        Outcome::Failed(error) => Why::Step(step, error),
        _ => Why::NoAnswer(step),
    }
}

/// Whether `n` is in a set.
fn has(set: u16, n: usize) -> bool {
    n < 16 && set >> n & 1 != 0
}

/// Puts `n` in a set, or takes it out.
fn set(set: &mut u16, n: usize, there: bool) {
    if n < 16 {
        *set = *set & !(1 << n) | u16::from(there) << n;
    }
}

// Every grant and every route has a bit in a set.
const _: () = assert!(GRANTS <= 16 && ROUTES <= 16);

fn earliest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
