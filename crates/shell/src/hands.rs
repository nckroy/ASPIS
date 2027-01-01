// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The second thread's side of the world: how a command gets its sessions, shows
//! its lines, asks a person and tells dm of a change.
//!
//! **The shell has no session of its own but dm's.** Each that a command gets is
//! one that dm gave for this question, with the rights of the person who is
//! logged in, whatever was typed. None is kept past the line.
//!
//! **What waits, and what ends it:**
//!
//! | Waits for | Ended by |
//! |---|---|
//! | a manager's answer to dm (`later`) | the answer, the command's time, a stop |
//! | a person's answer | a line, a stop. A pad that closes ends the process |
//! | the next round of `-r` | its time, a stop |
//! | dm | 2 s. No stop ends it, since how a line ended would be lost |
//! | room in the pad (`held_back`) | its time, a quarter of a second at most |

use alloc::vec::Vec;

use aspis_commands::world::{Ask, Gone, World};
use aspis_interfaces::aspis::{
    node::v1::{self as node, types::State},
    pad::v1::consts::MAX_ENTRIES,
};
use aspis_names::resolve::Variables;
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session, Shelf, Until};
use aspis_words::{ending::Failure, screen::Line, when::Moment};
use idl_rt::{
    channel::CallOptions,
    error::{Outcome, RpcError},
    rpc::v1::errors::detail,
    view::Unknown,
};

use aspis_commands::limits::DEADLINE;

use crate::{
    between::{Bells, Between, Receives, Said, Sends, Work},
    limits::{CANCEL_EVERY, HELD_BACK, TEXT},
    pad::{Flat, NotOut, Pad, Trouble},
};

/// What the second thread is made of.
pub struct Parts<'a, K: Kernel + 'a> {
    pub caller: Caller<'a, K>,
    /// A copy of the shell's session with dm.
    pub pad: Pad<'a, K>,
    pub between: &'static Between,
    pub said: Sends<Said>,
    pub work: Receives<Work>,
    pub bells: Bells,
    /// dm's eventcount.
    pub points: CSlot,
    /// Room for the long answers of the servers that a command asks.
    pub shelf: &'a Shelf<'a, K>,
    /// The values of the variables in links.
    pub variables: Variables<'a>,
}

/// See the [module](self).
pub struct Hands<'a, K: Kernel + 'a> {
    parts: Parts<'a, K>,
    /// The job that runs, or 0.
    job: u64,
    /// A completion's time, which is over at this count. A line has none here.
    limit: Option<u64>,
    /// Nobody has a pad for this shell any more.
    gone: bool,
    /// A change whose end dm hasn't heard of, since a call failed.
    owed: Option<u64>,
    questions: u64,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The error of something that a stop kept from being sent.
fn canceled() -> Failure {
    Failure {
        outcome: Outcome::Refused,
        key: RpcError::Canceled(detail::Canceled { unknown_: u() }).key(),
    }
}

fn no_answer() -> Failure {
    Failure {
        outcome: Outcome::Unreachable,
        key: RpcError::DeadlinePassed(detail::DeadlinePassed { unknown_: u() }).key(),
    }
}

impl<'a, K: Kernel + 'a> Hands<'a, K> {
    pub fn new(parts: Parts<'a, K>) -> Self {
        Hands {
            parts,
            job: 0,
            limit: None,
            gone: false,
            owed: None,
            questions: 0,
        }
    }

    pub fn kernel(&self) -> &K {
        &self.parts.caller.kernel
    }

    /// The next thing to do. It waits until there is one, or something ended the
    /// wait.
    pub fn next_work(&mut self) -> Option<Work> {
        let bell = self.parts.bells.second;
        let count = self.kernel().count(bell).unwrap_or(0);
        if let Some(work) = self.parts.work.receive() {
            return Some(work);
        }
        let _ = self
            .kernel()
            .wait_count(bell, count.saturating_add(1), None);
        self.parts.work.receive()
    }

    /// A job begins. From now on it may be canceled.
    pub fn begin(&mut self, job: u64, limit: Option<u64>) {
        self.job = job;
        self.limit = limit;
        self.parts.between.open();
    }

    /// The job has ended. What it had is gone before the first thread hears of
    /// it: each session that didn't close in time too.
    pub fn end(&mut self) {
        self.shut();
        let Parts { caller, shelf, .. } = &self.parts;
        caller.space.forget_unclosed(&caller.kernel);
        shelf.clear();
        self.parts.pad.wipe();
        let ended = Said::Ended {
            job: core::mem::take(&mut self.job),
            gone: self.gone,
        };
        self.limit = None;
        self.says(ended);
    }

    fn says(&mut self, said: Said) {
        // There is always room (`between`).
        let _ = self.parts.said.send(said);
        self.kernel().advance(self.parts.bells.first);
    }

    /// Whether somebody stopped the job, and not its time.
    pub fn is_stopped_by_person(&self) -> bool {
        let is_over = self.limit.is_some_and(|limit| self.kernel().now() >= limit);
        self.gone || !is_over && self.parts.between.is_stopped(self.job)
    }

    /// There was no memory to say what is wrong.
    pub fn has_no_memory(&mut self) {
        let _ = self.write_flat(&[Flat::plain(NO_MEMORY)]);
    }

    fn shut(&self) {
        let tick = self.counts(CANCEL_EVERY).div_ceil(5);
        self.parts.between.shut(self.kernel(), tick);
    }

    fn counts(&self, ms: u64) -> u64 {
        let ns = ms.saturating_mul(1_000_000);
        self.parts.caller.timing.counts(ns).max(1)
    }

    /// Something with dm, which no stop ends.
    fn with_dm<T>(
        &mut self,
        call: impl FnOnce(&mut Pad<'a, K>) -> Result<T, Trouble>,
    ) -> Result<T, Trouble> {
        self.shut();
        let answer = call(&mut self.parts.pad);
        if self.job != 0 {
            self.parts.between.open();
        }
        if matches!(answer, Err(Trouble::Over | Trouble::NoPad)) {
            self.gone = true;
        }
        answer
    }

    /// The line's time is over then, and that of what comes after.
    fn time_until(&self, count: u64) {
        self.parts.between.set_until(count);
    }

    /// A command's time begins now, as `aspis-commands` has it.
    pub fn time_begins(&self) {
        let long = DEADLINE.saturating_mul(self.parts.caller.timing.hz);
        self.time_until(self.kernel().now().saturating_add(long));
    }

    /// Writes lines below all others, as many as a call takes at a time: with a
    /// call for each, dm may draw the pad between any two.
    pub fn write(&mut self, lines: &[Line]) -> Result<(), Gone> {
        let mut flat: Vec<Flat> = Vec::new();
        for line in lines {
            match Flat::of(line) {
                Ok(mut parts) if flat.try_reserve(parts.len()).is_ok() => flat.append(&mut parts),
                // Without memory for it a line is missing, and this says so.
                _ => {
                    self.write_flat(&flat)?;
                    flat.clear();
                    self.write_flat(&[Flat::plain(NO_MEMORY)])?;
                }
            }
            if flat.len() >= MAX_ENTRIES as usize {
                self.write_flat(&flat)?;
                flat.clear();
            }
        }
        self.write_flat(&flat)
    }

    fn write_flat(&mut self, mut lines: &[Flat]) -> Result<(), Gone> {
        let mut held = 0;
        while !lines.is_empty() && !self.gone {
            match self.with_dm(|pad| pad.write(lines)) {
                Ok(count) => lines = lines.get(count..).unwrap_or(&[]),
                Err(Trouble::Wait(after)) if held < HELD_BACK => {
                    held += 1;
                    self.shut();
                    let kernel = self.kernel();
                    let after = self.parts.caller.timing.counts(after).max(1);
                    kernel.sleep_until(kernel.now().saturating_add(after));
                    if self.job != 0 {
                        self.parts.between.open();
                    }
                }
                // Lines that nobody has can't be left out without a word, and
                // there is nobody to say it to. dm says that the shell ended.
                Err(_) => self.gone = true,
            }
        }
        if self.gone { Err(Gone) } else { Ok(()) }
    }

    /// Sets what stands before the input line.
    pub fn prompt(&mut self, text: &str) {
        let _ = self.with_dm(|pad| pad.prompt(text));
    }

    /// Puts a completion into the input line. If the line is another one by now,
    /// nothing happens.
    pub fn complete(&mut self, input: u64, change: &aspis_words::complete::Change) {
        let _ =
            self.with_dm(|pad| pad.complete(input, change.at.clone(), &change.text, change.cursor));
    }

    /// Ends the login. If dm's answer is lost it asks once more, since `closed`
    /// then says that it happened.
    pub fn log_out(&mut self, opts: &CallOptions) -> Result<(), Failure> {
        let mut again = false;
        loop {
            self.shut();
            let answer = self.parts.pad.log_out(opts);
            if self.job != 0 {
                self.parts.between.open();
            }
            let NotOut { failure, is_closed } = match answer {
                Ok(()) => break,
                Err(why) => why,
            };
            if again && is_closed {
                break;
            }
            if again || failure.outcome != Outcome::Indeterminate {
                return Err(failure);
            }
            again = true;
        }
        self.gone = true;
        Ok(())
    }

    /// Tells dm of a change that it still takes for open.
    fn pay(&mut self) {
        if let Some(number) = self.owed
            && self.with_dm(|pad| pad.changed(number)).is_ok()
        {
            self.owed = None;
        }
    }
}

/// How often dm is called for the news of one change: once, or if the answer is
/// lost, for the number of what it has open, and again. One more may be lost.
const NEWS: usize = 4;

const NO_MEMORY: &str = "? (shell) - There is no memory for a line that belongs here.";

/// As much of a text as dm takes for a change.
fn cut(text: &str) -> &str {
    text.get(..text.floor_char_boundary(TEXT)).unwrap_or("")
}

impl<'a, K: Kernel + 'a> World<'a, K> for Hands<'a, K> {
    fn caller(&self) -> Caller<'a, K> {
        self.parts.caller.clone()
    }

    fn variables(&self) -> Variables<'a> {
        self.parts.variables
    }

    fn session(&mut self, ask: &Ask<'_>, until: Until) -> Result<Session<'a, K>, Failure> {
        let own = match until {
            Until::At(count) => count,
            Until::Never => u64::MAX,
        };
        let until = own.min(self.limit.unwrap_or(u64::MAX));
        self.time_until(until);
        // dm's eventcount says when the answer is there. The time ends it.
        loop {
            if self.stopped() {
                return Err(canceled());
            }
            let count = self.kernel().count(self.parts.points).unwrap_or(0);
            match self.with_dm(|pad| pad.session(ask)) {
                Ok((cap, minor)) => {
                    let mut session = Session::new(&self.parts.caller, cap, minor);
                    session.borrow_long(self.parts.shelf);
                    return Ok(session);
                }
                Err(Trouble::Wait(after)) => {
                    let kernel = self.kernel();
                    let now = kernel.now();
                    if now >= until {
                        return Err(no_answer());
                    }
                    let after = self.parts.caller.timing.counts(after).max(1);
                    let next = count.saturating_add(1);
                    let by = until.min(now.saturating_add(after));
                    let _ = kernel.wait_count(self.parts.points, next, Some(by));
                }
                Err(Trouble::Refused(failure)) => return Err(failure),
                Err(Trouble::Over | Trouble::NoPad | Trouble::Open(_)) => return Err(canceled()),
            }
        }
    }

    fn date(&mut self, until: Until) -> Option<Moment> {
        let ask = Ask {
            object: None,
            interface: &node::META,
            minimum_minor: 0,
            groups: &["time"],
        };
        let mut channel = self.session(&ask, until).ok()?;
        channel.set_auto_retries(0);
        let mut client = node::Client { channel };
        let req = node::methods::time::Request { unknown_: u() };
        let clock = client.time(&CallOptions::new(until.deadline()), req).ok()?;
        let is_sure = matches!(clock.state, State::SYNCHRONIZED | State::HOLDOVER);
        let time = clock.time.filter(|_| is_sure)?;
        Moment::from_seconds(time.seconds)
    }

    /// A completion's end is the same as a stop: it shows what it has.
    fn stopped(&self) -> bool {
        self.gone
            || self.parts.between.is_stopped(self.job)
            || self.limit.is_some_and(|limit| self.kernel().now() >= limit)
    }

    /// The first thread reads the answer, and knows which lines were entered
    /// before the question stood in the pad.
    fn ask(&mut self, question: Vec<Line>) -> bool {
        self.time_until(u64::MAX);
        let shown = self.write(&question).is_ok();
        self.questions += 1;
        let number = self.questions;
        // What was entered up to here isn't an answer. The person may just have
        // been quick, and then types it again: that is the safer mistake.
        let before = if shown {
            self.with_dm(Pad::state).ok()
        } else {
            None
        };
        let before = before.flatten().map(|pad| pad.waiting);
        if let Some(before) = before {
            self.says(Said::Asks {
                question: number,
                before,
            });
        }
        let asked = before.is_some();
        let mut yes = false;
        // Until there is an answer, or a stop: the first thread rings then too.
        while asked && !self.stopped() {
            match self.next_work() {
                Some(Work::Answer {
                    question,
                    yes: said,
                }) if question == number => {
                    yes = said;
                    break;
                }
                _ => {}
            }
        }
        self.time_begins();
        yes && !self.stopped()
    }

    fn changing(&mut self, text: &str) -> Option<u64> {
        self.pay();
        if self.owed.is_some() {
            return None;
        }
        // The answer may be lost though dm has the change open now. Nobody has
        // sent it, so it is closed, and announced anew. Otherwise dm would refuse
        // every later one.
        let mut may_be_open = false;
        for _ in 0..NEWS {
            match self.with_dm(|pad| pad.changing(cut(text))) {
                Ok(number) => return Some(number),
                // There is one change at a time, and the last is closed.
                Err(Trouble::Open(number)) => {
                    self.changed(number);
                    if self.owed.is_some() {
                        return None;
                    }
                    may_be_open = false;
                }
                Err(Trouble::Refused(failure))
                    if may_be_open || failure.outcome == Outcome::Indeterminate =>
                {
                    may_be_open = true;
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn changed(&mut self, number: u64) {
        self.owed = Some(number);
        self.pay();
        if self.owed.is_some() && !self.gone {
            self.pay();
        }
    }

    fn show(&mut self, lines: Vec<Line>) -> Result<(), Gone> {
        self.write(&lines)
    }

    fn tell(&mut self, text: &'static str) {
        let _ = self.write_flat(&[Flat::plain(text)]);
    }

    fn pause(&mut self, until: u64) {
        let long = DEADLINE.saturating_mul(self.parts.caller.timing.hz);
        self.time_until(until.saturating_add(long));
        while !self.stopped() && self.kernel().now() < until {
            self.kernel().sleep_until(until);
        }
        self.time_begins();
    }
}
