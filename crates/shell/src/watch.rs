// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the first thread decides. It waits and never works: it takes lines and
//! Tabs, hands each to the second thread, sees a STOP, and ends a line that
//! doesn't end by itself. It calls dm alone.
//!
//! A turn asks dm how things are and does what follows ([`Watch::turn`]). The
//! program makes one whenever its eventcount advances, whenever who started
//! the shell has asked something, and when the time comes that the last turn named.
//!
//! - **One job at a time.** Lines that were typed ahead wait in dm, in their
//!   order.
//! - **When a line was entered** is when a turn first sees it wait. dm rings for
//!   each, also while another runs, and `read` doesn't say it. Of a line that
//!   may have waited unseen, nobody knows it: after a call to dm that failed,
//!   and when a new run of the shell gets a pad that has lines already.
//! - **A STOP ends what runs when it is seen.** With nothing running it does
//!   nothing, and no later line is stopped by it. Lines that wait stay.
//! - **A job that doesn't end** within [`GRACE`] of a STOP, or of its own time,
//!   ends the process. dm then writes `??` if a change was open, and the next
//!   run of the shell takes the same pad.
//! - **A question** is answered by the first line that was entered after it stood
//!   in the pad. Those before it are taken from dm and run later, as the lines
//!   that they are.

use alloc::{collections::VecDeque, string::String};

use aspis_commands::limits::DEADLINE;
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel};

use crate::{
    between::{Bells, Between, Receives, Said, Sends, Work},
    limits::{AGAIN, CANCEL_EVERY, GRACE, HELD, SHORT, TAB},
    pad::{Now, Pad, Trouble},
};

/// What the first thread is made of.
pub struct Parts<'a, K: Kernel + 'a> {
    pub caller: Caller<'a, K>,
    /// The shell's session with dm, which is its current one.
    pub pad: Pad<'a, K>,
    pub between: &'static Between,
    pub work: Sends<Work>,
    pub said: Receives<Said>,
    pub bells: Bells,
    /// The second thread's session with dm.
    pub another: CSlot,
}

/// Why the process ends. The process manager starts another shell if a pad wants
/// one. Where the shell is an entry of the boot manifest, the root server does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The pad is closed, another run of the shell has it, or dm is gone.
    Closed,
    /// A line that was stopped didn't end.
    Stopped,
    /// A line's time was over, and it didn't end.
    Late,
}

/// What comes after a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The next turn is due at this count at the latest.
    Wait(Option<u64>),
    End(End),
}

/// What the second thread is at.
struct Job {
    number: u64,
    /// At this count somebody, or the end of a completion's time, stopped it.
    stopped: Option<u64>,
    is_tab: bool,
    question: Option<Question>,
}

struct Question {
    number: u64,
    /// Lines that still come before its answer.
    before: u32,
}

/// A line, and the count at which it was entered, if somebody saw that.
type Typed = (String, Option<u64>);

/// See the [module](self).
pub struct Watch<'a, K: Kernel + 'a> {
    parts: Parts<'a, K>,
    /// The second thread knows that there is a pad.
    begun: bool,
    /// dm's number of the last line that was taken.
    after: u64,
    /// The answer to the last `read` was lost, so dm may have given a line that
    /// nobody has.
    unread: bool,
    /// The last call of `state` had an answer, so whatever is new since came just
    /// now.
    looked: bool,
    /// When each line was entered that waits in dm, if that is known.
    came: VecDeque<Option<u64>>,
    /// Lines that were taken before their turn, with the same.
    held: VecDeque<Typed>,
    jobs: u64,
    job: Option<Job>,
    /// How many STOPs and Tabs were seen.
    stops: u64,
    tabs: u64,
    /// dm hasn't heard yet that the STOPs are dealt with.
    owes_stops: bool,
}

impl<'a, K: Kernel + 'a> Watch<'a, K> {
    pub fn new(parts: Parts<'a, K>) -> Self {
        Watch {
            parts,
            begun: false,
            after: 0,
            unread: false,
            looked: false,
            came: VecDeque::with_capacity(HELD),
            held: VecDeque::with_capacity(HELD),
            jobs: 0,
            job: None,
            stops: 0,
            tabs: 0,
            owes_stops: false,
        }
    }

    /// After [`End::Stopped`] and [`End::Late`], once the second thread is
    /// suspended for good: gives the pad back. Without this dm would know of the
    /// end only from who started the shell, when all of the process is torn down.
    pub fn leave(&mut self) {
        // If dm doesn't answer, it hears of it in that way.
        let _ = self.parts.pad.leave(self.parts.another);
    }

    /// Whether the second thread is at something.
    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    /// Whether a line waits for a person's answer.
    pub fn is_asked(&self) -> bool {
        let question = self.job.as_ref().and_then(|job| job.question.as_ref());
        question.is_some_and(|question| question.before == 0)
    }

    fn now(&self) -> u64 {
        self.parts.caller.kernel.now()
    }

    fn counts(&self, ms: u64) -> u64 {
        let ns = ms.saturating_mul(1_000_000);
        self.parts.caller.timing.counts(ns).max(1)
    }

    /// The count in so many milliseconds.
    fn after_ms(&self, ms: u64) -> u64 {
        self.now().saturating_add(self.counts(ms))
    }

    /// Does all that there is to do now. `cancel` ends whatever wait the second
    /// thread is in at this moment.
    pub fn turn(&mut self, cancel: impl FnOnce()) -> Next {
        let again = match self.look() {
            Ok(again) => again,
            Err(end) => return Next::End(end),
        };
        let watched = match self.watch(cancel) {
            Ok(due) => due,
            Err(end) => return Next::End(end),
        };
        Next::Wait([again, watched].into_iter().flatten().min())
    }

    /// Hears what the second thread and dm have to say. If dm gave no answer, it
    /// says when to ask again.
    fn look(&mut self) -> Result<Option<u64>, End> {
        while let Some(said) = self.parts.said.receive() {
            self.hears(said)?;
        }
        match self.asks_dm() {
            Ok(()) => Ok(None),
            Err(Trouble::Over) => Err(End::Closed),
            // Its eventcount says when there is one.
            Err(Trouble::NoPad) => Ok(None),
            Err(_) => Ok(Some(self.after_ms(AGAIN))),
        }
    }

    fn hears(&mut self, said: Said) -> Result<(), End> {
        match said {
            Said::Ended { gone: true, .. } => return Err(End::Closed),
            Said::Ended { job, .. } => {
                self.job.take_if(|running| running.number == job);
            }
            Said::Asks { question, before } => {
                if let Some(job) = &mut self.job {
                    job.question = Some(Question {
                        number: question,
                        before,
                    });
                }
            }
        }
        Ok(())
    }

    fn asks_dm(&mut self) -> Result<(), Trouble> {
        let state = self.parts.pad.state();
        let looked = core::mem::replace(&mut self.looked, state.is_ok());
        let Some(pad) = state? else {
            return Ok(());
        };
        if pad.closed {
            return Err(Trouble::Over);
        }
        let came = looked.then(|| self.now());
        let waiting = (pad.waiting as usize).min(HELD);
        self.came.resize(waiting, came);
        if !core::mem::replace(&mut self.begun, true) {
            self.hands_over(Work::Begin);
        }
        self.sees_stops(&pad)?;
        self.answers(&pad)?;
        let tabs = core::mem::replace(&mut self.tabs, pad.tabs);
        if self.job.is_some() {
            return Ok(());
        }
        let waits = !self.held.is_empty() || pad.waiting > 0 || self.unread;
        if waits {
            return self.takes_a_line();
        }
        // A Tab while a line ran is over with it.
        if pad.tabs > tabs {
            return self.completes(&pad);
        }
        Ok(())
    }

    fn sees_stops(&mut self, pad: &Now) -> Result<(), Trouble> {
        if pad.stops > self.stops {
            self.stops = pad.stops;
            self.owes_stops = true;
            self.stop();
        }
        // The pad says that it stopped once it has.
        if self.owes_stops && self.job.is_none() {
            self.parts.pad.stopped(self.stops)?;
            self.owes_stops = false;
        }
        Ok(())
    }

    /// Stops what runs, if something does.
    fn stop(&mut self) {
        let now = self.now();
        if let Some(job) = &mut self.job
            && job.stopped.is_none()
        {
            job.stopped = Some(now);
            job.question = None;
            self.parts.between.stop(job.number);
            // In case it waits for this and not in a call.
            self.parts.caller.kernel.advance(self.parts.bells.second);
        }
    }

    /// Looks for the answer to a question among the lines that wait.
    fn answers(&mut self, pad: &Now) -> Result<(), Trouble> {
        for _ in 0..pad.waiting.saturating_add(self.unread.into()) {
            let Some(question) = self.question() else {
                return Ok(());
            };
            let (number, is_early) = (question.number, question.before > 0);
            if is_early && self.held.len() >= HELD {
                // Nobody gets to the answer, so it is no.
                self.answer(number, false);
                return Ok(());
            }
            let Some((line, came)) = self.read()? else {
                return Ok(());
            };
            if is_early {
                self.held.push_back((line, came));
                if let Some(question) = self.question() {
                    question.before -= 1;
                }
            } else {
                self.answer(number, is_yes(&line));
            }
        }
        Ok(())
    }

    fn question(&mut self) -> Option<&mut Question> {
        self.job.as_mut()?.question.as_mut()
    }

    fn answer(&mut self, question: u64, yes: bool) {
        if let Some(job) = &mut self.job {
            job.question = None;
        }
        self.hands_over(Work::Answer { question, yes });
    }

    /// The next line, if one waits in dm, and when it was entered.
    fn read(&mut self) -> Result<Option<Typed>, Trouble> {
        let read = self.parts.pad.read(self.after);
        // Until the next long answer it would lie where this one came.
        if !matches!(&read, Ok(line) if line.as_ref().is_none_or(|(_, line)| line.len() <= SHORT)) {
            self.parts.pad.wipe();
        }
        let was_lost = core::mem::replace(&mut self.unread, read.is_err());
        if was_lost || self.unread {
            // Nobody can say any more which of them it is that dm counts.
            self.came.clear();
            self.looked = false;
        }
        let Some((number, line)) = read? else {
            return Ok(None);
        };
        self.after = number;
        Ok(Some((line, self.came.pop_front().flatten())))
    }

    /// Hands over the next line, of those that were typed first.
    fn takes_a_line(&mut self) -> Result<(), Trouble> {
        let (text, entered) = match self.held.pop_front() {
            Some(held) => held,
            None => match self.read()? {
                Some(read) => read,
                None => return Ok(()),
            },
        };
        let job = self.begins(false, DEADLINE.saturating_mul(1_000));
        self.hands_over(Work::Line { job, text, entered });
        Ok(())
    }

    fn completes(&mut self, pad: &Now) -> Result<(), Trouble> {
        let input = self.parts.pad.input();
        if !matches!(&input, Ok(input) if input.text.len() <= SHORT) {
            self.parts.pad.wipe();
        }
        let input = input?;
        let job = self.begins(true, TAB);
        self.hands_over(Work::Tab {
            job,
            input: input.number,
            text: input.text,
            cursor: input.cursor,
            columns: pad.columns as usize,
            until: self.parts.between.until(),
        });
        Ok(())
    }

    /// A new job, whose time is over in so many milliseconds. The second thread
    /// gives a line's more as it goes on.
    fn begins(&mut self, is_tab: bool, ms: u64) -> u64 {
        self.jobs += 1;
        self.parts.between.set_until(self.after_ms(ms));
        self.job = Some(Job {
            number: self.jobs,
            stopped: None,
            is_tab,
            question: None,
        });
        self.jobs
    }

    fn hands_over(&mut self, work: Work) {
        // There is always room (`between`).
        let _ = self.parts.work.send(work);
        self.parts.caller.kernel.advance(self.parts.bells.second);
    }

    /// Looks after what runs, and says when to look again.
    fn watch(&mut self, cancel: impl FnOnce()) -> Result<Option<u64>, End> {
        let (now, until) = (self.now(), self.parts.between.until());
        let grace = self.counts(GRACE);
        if self.job.as_ref().is_some_and(|job| job.is_tab) && now >= until {
            self.stop();
        }
        let Some(job) = &self.job else {
            return Ok(None);
        };
        if let Some(since) = job.stopped {
            if now >= since.saturating_add(grace) {
                return Err(if job.is_tab { End::Late } else { End::Stopped });
            }
            self.parts.between.cancel(cancel);
            return Ok(Some(self.after_ms(CANCEL_EVERY)));
        }
        if job.question.is_some() {
            return Ok(None);
        }
        let over = until.saturating_add(grace);
        if now >= over {
            return Err(End::Late);
        }
        // Its time can change meanwhile, and nobody says so.
        let look = now.saturating_add(grace);
        Ok(Some(if job.is_tab { until } else { over.min(look) }))
    }
}

/// Everything else is no.
fn is_yes(line: &str) -> bool {
    matches!(line.trim(), "y" | "yes")
}
