// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm asks of others for the person who is logged in: sessions with the
//! managers of objects, which shells ask for, and dm's own questions.
//!
//! A manager can take seconds, or never answer. So a second thread asks, and
//! this is what the two threads agree on. **The first never waits:** it puts a
//! question here, looks later whether there is an answer, and hands out one
//! [`Job`] at a time. The second does that job with its deadline, and gives back
//! an [`Outcome`].
//!
//! - **One question for each program,** and [`QUESTIONS`] that wait. One more is
//!   refused at once.
//! - **Sessions are kept** until the login ends, so the next command that needs
//!   the same one gets a copy without a new decision. When a right is taken
//!   away, the manager ends its session, and with it all copies. Then the next
//!   question binds anew, and hears the refusal.
//! - **What every shell asks for is bound ahead** ([`Errands::expect`]), while no
//!   program waits. Nearly all of a bind is a signature, which takes long.
//! - **A late answer** gives nobody anything. If the login is still the same,
//!   its session is kept for the next question. Else it is closed.
//! - **At logout** all questions of programs go, and all sessions are closed. dm's
//!   own questions stay: they are of no login, and whoever put one waits for its
//!   answer.
//!
//! **A copy that a program has** is the program's to close, and dm keeps a second
//! capability of it ([`Errands::lend`]). A program that crashes closes nothing, and
//! its manager would never hear of it: eight such copies, and it had no more places
//! for dm. So dm closes them once more when the program has ended, when its pad was
//! closed, since one that hangs would act on without a window, and at logout. A
//! manager that has closed one already says so, and that is all.
//!
//! - **A program may have [`LENT`] at once.** dm isn't told when it closes one. So
//!   once there have been as many, dm asks the managers which are over
//!   ([`What::Look`]), and closes the oldest of those that are too many.

use alloc::{collections::VecDeque, vec::Vec};
use core::fmt;

use aspis_pad::NoMemory;

use crate::{
    limits::{
        AHEAD, ANSWER_KEPT, ASK, ASK_AGAIN, GROUP_NAME, GROUPS, LENT, OWN_QUESTIONS, PROGRAMS,
        QUESTIONS, QUEUE_WAIT, SESSIONS, SHORT,
    },
    pads::Program,
};

/// The action groups that a session is to have, each once and in order.
#[derive(Clone, PartialEq, Eq)]
pub struct Groups {
    names: [[u8; GROUP_NAME]; GROUPS],
    count: usize,
}

impl Groups {
    /// None if there are more than [`GROUPS`], or a name is longer than
    /// [`GROUP_NAME`].
    pub fn new<'a>(all: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut groups = Groups {
            names: [[0; GROUP_NAME]; GROUPS],
            count: 0,
        };
        for name in all {
            let mut row = [0; GROUP_NAME];
            row.get_mut(..name.len())?.copy_from_slice(name.as_bytes());
            let there = groups.names.get(..groups.count)?;
            if there.contains(&row) {
                continue;
            }
            *groups.names.get_mut(groups.count)? = row;
            groups.count += 1;
        }
        groups.names.get_mut(..groups.count)?.sort_unstable();
        Some(groups)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &str> {
        self.names.iter().take(self.count).map(|name| {
            let long = name.iter().position(|o| *o == 0).unwrap_or(name.len());
            let name = name.get(..long).unwrap_or(&[]);
            core::str::from_utf8(name).unwrap_or("")
        })
    }
}

impl fmt::Debug for Groups {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// A session that a program asks for, as `aspis.bind/1` has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub object: Option<[u8; 32]>,
    pub interface: [u8; 32],
    pub major: u16,
    pub minimum_minor: u16,
    /// None is all that the person may have.
    pub groups: Option<Groups>,
}

impl Wanted {
    /// Whether a session that was made for `other` is one for this too, if its
    /// minor is new enough.
    fn is_like(&self, other: &Wanted) -> bool {
        (self.object, self.interface, self.major, &self.groups)
            == (other.object, other.interface, other.major, &other.groups)
    }
}

/// Why there is no session. Nothing was changed anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Denied,
    NoSuchObject,
    NotServed,
    NoAnswer,
    /// The manager had no room, or failed, or the copy did.
    Failed,
}

/// What a program is told instead of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotYet {
    /// It is being asked. The time is a guess.
    Later {
        after: u64,
    },
    NobodyIsLoggedIn,
    TooManyWait,
    Refused(Cause),
}

/// Something for the second thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job<C, Q> {
    /// Its outcome is given with this.
    pub number: u64,
    /// When it has to be over. The calls that it takes get this deadline.
    pub deadline: u64,
    pub what: What<C, Q>,
}

/// `C` names a session in dm's own table: a copy of the name is no copy of the
/// session.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(clippy::large_enum_variant, reason = "there is one job at a time")]
pub enum What<C, Q> {
    /// Bind it with what proves who the person is, and make a copy.
    Bind(Wanted),
    /// Make a copy of this session.
    Copy(C),
    /// Close this session, or this copy. It is gone afterwards, whatever the
    /// manager says.
    Close(C),
    /// Ask whether this copy is over. [`Outcome::Ended`] says that it is.
    Look(C),
    /// What dm itself asks.
    Own(Q),
}

/// What came of a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<C> {
    Bound {
        session: C,
        minor: u16,
        copy: Result<C, Cause>,
    },
    Copied(C),
    /// The session that was to be copied or looked at has ended.
    Ended,
    Refused(Cause),
    /// A session was closed, or a question of dm's was answered to dm.
    Done,
}

/// Where a question is.
#[derive(Debug)]
enum Now<C> {
    Waits,
    /// The job of this number is for it.
    Runs(u64),
    Answered {
        answer: Result<(C, u16), Cause>,
        at: u64,
    },
}

#[derive(Debug)]
struct Question<C> {
    program: Program,
    wanted: Wanted,
    since: u64,
    now: Now<C>,
    /// The program is to be woken.
    tell: bool,
}

#[derive(Debug)]
struct Kept<C> {
    wanted: Wanted,
    session: C,
    minor: u16,
    used: u64,
}

#[derive(Debug)]
struct Lent<C> {
    program: Program,
    copy: C,
    /// It isn't known whether the program has it still.
    look: bool,
}

#[derive(Debug)]
struct Running<C> {
    number: u64,
    deadline: u64,
    /// The login that it is for.
    login: u64,
    /// What a bind is for.
    wanted: Option<Wanted>,
    /// The copy that is looked at.
    looks: Option<C>,
    /// What is told to whoever asked if nothing comes was told.
    given_up: bool,
}

/// See the [module](self).
#[derive(Debug)]
pub struct Errands<C, Q> {
    logged_in: bool,
    /// Which login it is.
    login: u64,
    /// In the order in which they came.
    questions: Vec<Question<C>>,
    own: VecDeque<Q>,
    /// What programs will want soon.
    ahead: VecDeque<Wanted>,
    kept: Vec<Kept<C>>,
    /// The copies that programs have, the oldest first.
    lent: Vec<Lent<C>>,
    /// Sessions and copies to close.
    closing: Vec<C>,
    running: Option<Running<C>>,
    jobs: u64,
    uses: u64,
}

/// Most sessions that can wait to be closed: all that are kept, a copy for each
/// program and those that it has, and what the job under way brings.
const CLOSING: usize = SESSIONS + PROGRAMS * (1 + 2 * LENT) + 2;

impl<C: Clone + PartialEq, Q> Errands<C, Q> {
    /// All the memory that it ever takes, but for what is in a `Q`.
    pub fn new() -> Result<Self, NoMemory> {
        let mut errands = Errands {
            logged_in: false,
            login: 0,
            questions: Vec::new(),
            own: VecDeque::new(),
            ahead: VecDeque::new(),
            kept: Vec::new(),
            lent: Vec::new(),
            closing: Vec::new(),
            running: None,
            jobs: 0,
            uses: 0,
        };
        errands.questions.try_reserve_exact(PROGRAMS)?;
        errands.own.try_reserve_exact(OWN_QUESTIONS)?;
        errands.ahead.try_reserve_exact(AHEAD)?;
        errands.kept.try_reserve_exact(SESSIONS)?;
        errands.lent.try_reserve_exact(PROGRAMS * 2 * LENT)?;
        errands.closing.try_reserve_exact(CLOSING)?;
        Ok(errands)
    }

    // The login.

    pub fn is_logged_in(&self) -> bool {
        self.logged_in
    }

    /// The number of the login that there is, or of the next one. Each logout
    /// makes a new one.
    pub fn login(&self) -> u64 {
        self.login
    }

    pub fn log_in(&mut self) {
        self.logged_in = true;
    }

    /// Drops every question of a program's, and closes every session. What a job
    /// under way brings is closed when it comes.
    pub fn log_out(&mut self) {
        self.logged_in = false;
        self.login += 1;
        self.ahead.clear();
        while let Some(question) = self.questions.pop() {
            self.drop_answer(question.now);
        }
        while let Some(kept) = self.kept.pop() {
            self.closing.push(kept.session);
        }
        self.closing.extend(self.lent.drain(..).map(|l| l.copy));
    }

    // What the first thread asks.

    /// Asks for a session, or looks whether it is there.
    ///
    /// The same question again gets the answer, once. Another one takes the
    /// place of the one before.
    pub fn ask(&mut self, now: u64, program: Program, wanted: &Wanted) -> Result<(C, u16), NotYet> {
        if !self.logged_in {
            return Err(NotYet::NobodyIsLoggedIn);
        }
        self.time(now);
        let later = NotYet::Later { after: ASK_AGAIN };
        if let Some(nth) = self.questions.iter().position(|q| q.program == program) {
            let question = self.questions.get(nth);
            if question.is_some_and(|q| q.wanted == *wanted) {
                if question.is_some_and(|q| !matches!(q.now, Now::Answered { .. })) {
                    return Err(later);
                }
                if let Now::Answered { answer, .. } = self.questions.remove(nth).now {
                    return answer.map_err(NotYet::Refused);
                }
            } else {
                let before = self.questions.remove(nth);
                self.drop_answer(before.now);
            }
        }
        let waits = |q: &&Question<C>| matches!(q.now, Now::Waits);
        if self.questions.iter().filter(waits).count() >= QUESTIONS
            || self.questions.len() >= PROGRAMS
        {
            return Err(NotYet::TooManyWait);
        }
        self.questions.push(Question {
            program,
            wanted: wanted.clone(),
            since: now,
            now: Now::Waits,
            tell: false,
        });
        Err(later)
    }

    /// A question of dm's own. It is given back if there are too many.
    pub fn ask_own(&mut self, question: Q) -> Result<(), Q> {
        if self.own.len() >= OWN_QUESTIONS {
            return Err(question);
        }
        self.own.push_back(question);
        Ok(())
    }

    /// Binds this once nobody waits for anything, so that the session is there when
    /// a program asks. False if nobody is logged in, or there is no room.
    pub fn expect(&mut self, wanted: Wanted) -> bool {
        let fits = self.logged_in && self.ahead.len() < AHEAD;
        if fits {
            self.ahead.push_back(wanted);
        }
        fits
    }

    /// Whether a session like this is there. It says that whoever is logged in was
    /// allowed to have it.
    pub fn has(&self, wanted: &Wanted) -> bool {
        self.kept.iter().any(|k| k.wanted.is_like(wanted))
    }

    /// The next one of those that isn't there yet.
    fn next_ahead(&mut self) -> Option<Wanted> {
        while let Some(wanted) = self.ahead.pop_front() {
            if !self.has(&wanted) {
                return Some(wanted);
            }
        }
        None
    }

    /// The program gets this copy, of which `copy` is dm's own capability.
    pub fn lend(&mut self, program: Program, copy: C) {
        // Nobody had time to look for long, or the manager doesn't answer.
        while self.lent_to(program) >= 2 * LENT {
            self.take_oldest(program);
        }
        if self.lent_to(program) >= LENT {
            let its = self.lent.iter_mut().filter(|l| l.program == program);
            its.for_each(|l| l.look = true);
        }
        self.lent.push(Lent {
            program,
            copy,
            look: false,
        });
    }

    fn lent_to(&self, program: Program) -> usize {
        self.lent.iter().filter(|l| l.program == program).count()
    }

    fn take_oldest(&mut self, program: Program) -> bool {
        let oldest = self.lent.iter().position(|l| l.program == program);
        let taken = oldest.map(|nth| self.lent.remove(nth).copy);
        let is_one = taken.is_some();
        self.closing.extend(taken);
        is_one
    }

    /// What came of looking at a copy: it is over, or it may still be used. If all
    /// of the program's were looked at and there are too many, the oldest goes.
    fn looked(&mut self, copy: &C, over: bool) {
        let Some(nth) = self.lent.iter().position(|l| l.copy == *copy) else {
            // The program has ended meanwhile.
            return;
        };
        let program = match self.lent.get_mut(nth) {
            Some(lent) => {
                lent.look = false;
                lent.program
            }
            None => return,
        };
        if over {
            // One more close takes dm's own capability away.
            self.closing.push(self.lent.remove(nth).copy);
        }
        let more = |l: &Lent<C>| l.program == program && l.look;
        while !self.lent.iter().any(more) && self.lent_to(program) > LENT {
            self.take_oldest(program);
        }
    }

    /// The program doesn't get this copy after all.
    pub fn give_back(&mut self, copy: C) {
        self.closing.push(copy);
    }

    /// The program has ended or lost its pad, and gets nothing any more. What it had
    /// is closed.
    pub fn forget(&mut self, program: Program) {
        while self.take_oldest(program) {}
        if let Some(nth) = self.questions.iter().position(|q| q.program == program) {
            let question = self.questions.remove(nth);
            self.drop_answer(question.now);
        }
    }

    fn drop_answer(&mut self, now: Now<C>) {
        if let Now::Answered {
            answer: Ok((copy, _)),
            ..
        } = now
        {
            self.closing.push(copy);
        }
    }

    /// A program whose question has an answer now, each once.
    pub fn next_answered(&mut self) -> Option<Program> {
        let question = self.questions.iter_mut().find(|q| q.tell)?;
        question.tell = false;
        Some(question.program)
    }

    /// What time does: whoever waited too long is told, and an answer that
    /// nobody comes for goes.
    pub fn time(&mut self, now: u64) {
        let mut over = None;
        if let Some(running) = &mut self.running
            && running.deadline <= now
        {
            running.given_up = true;
            over = Some(running.number);
        }
        let mut nth = 0;
        while let Some(question) = self.questions.get_mut(nth) {
            let too_long = match question.now {
                Now::Waits => question.since.saturating_add(QUEUE_WAIT) <= now,
                Now::Runs(number) => over == Some(number),
                Now::Answered { at, .. } => {
                    if at.saturating_add(ANSWER_KEPT) <= now {
                        let question = self.questions.remove(nth);
                        self.drop_answer(question.now);
                        continue;
                    }
                    false
                }
            };
            if too_long {
                question.answer(now, Err(Cause::NoAnswer));
            }
            nth += 1;
        }
    }

    /// When [`time`](Self::time) has something to do next.
    pub fn next_time(&self) -> Option<u64> {
        let running = self.running.as_ref().filter(|r| !r.given_up);
        let questions = self.questions.iter().filter_map(|q| match q.now {
            Now::Waits => Some(q.since.saturating_add(QUEUE_WAIT)),
            Now::Runs(_) => None,
            Now::Answered { at, .. } => Some(at.saturating_add(ANSWER_KEPT)),
        });
        questions.chain(running.map(|r| r.deadline)).min()
    }

    // The second thread's part.

    /// The next thing to do, if nothing is under way. Sessions to close come
    /// first, so that they are never many, then dm's own questions.
    pub fn next_job(&mut self, now: u64) -> Option<Job<C, Q>> {
        self.time(now);
        if self.running.is_some() {
            return None;
        }
        let number = self.jobs + 1;
        let mut binds = None;
        let (long, what) = if let Some(session) = self.closing.pop() {
            (SHORT, What::Close(session))
        } else if let Some(question) = self.own.pop_front() {
            (ASK, What::Own(question))
        } else {
            let waits = |q: &&mut Question<C>| matches!(q.now, Now::Waits);
            let Some(question) = self.questions.iter_mut().find(waits) else {
                if let Some(lent) = self.lent.iter().find(|l| l.look) {
                    let copy = lent.copy.clone();
                    let job = self.runs(now, SHORT, None, What::Look(copy.clone()));
                    if let Some(running) = &mut self.running {
                        running.looks = Some(copy);
                    }
                    return Some(job);
                }
                // The copy that comes with it is nobody's, and is closed.
                let wanted = self.next_ahead()?;
                return Some(self.runs(now, ASK, Some(wanted.clone()), What::Bind(wanted)));
            };
            question.now = Now::Runs(number);
            let kept = self.kept.iter_mut().find(|k| {
                k.wanted.is_like(&question.wanted) && k.minor >= question.wanted.minimum_minor
            });
            binds = Some(question.wanted.clone());
            match kept {
                Some(kept) => {
                    self.uses += 1;
                    kept.used = self.uses;
                    (SHORT, What::Copy(kept.session.clone()))
                }
                None => (ASK, What::Bind(question.wanted.clone())),
            }
        };
        Some(self.runs(now, long, binds, what))
    }

    /// Begins the next job.
    fn runs(&mut self, now: u64, long: u64, wanted: Option<Wanted>, what: What<C, Q>) -> Job<C, Q> {
        let deadline = now.saturating_add(long);
        self.jobs += 1;
        let number = self.jobs;
        self.running = Some(Running {
            number,
            deadline,
            login: self.login,
            wanted,
            looks: None,
            given_up: false,
        });
        Job {
            number,
            deadline,
            what,
        }
    }

    /// What came of the job of this number. False if nobody wants to know any
    /// more. Whatever it brought is closed then, or kept for the next question.
    pub fn done(&mut self, now: u64, number: u64, outcome: Outcome<C>) -> bool {
        let Some(running) = self.running.take_if(|r| r.number == number) else {
            self.throw(outcome);
            return false;
        };
        if running.login != self.login {
            self.throw(outcome);
            return false;
        }
        if let Some(copy) = running.looks {
            self.looked(&copy, matches!(outcome, Outcome::Ended));
            return !running.given_up;
        }
        let asks = |q: &&mut Question<C>| matches!(q.now, Now::Runs(n) if n == number);
        let answer = match (outcome, running.wanted) {
            (
                Outcome::Bound {
                    session,
                    minor,
                    copy,
                },
                Some(wanted),
            ) => {
                self.keep(wanted, session, minor);
                copy.map(|copy| (copy, minor))
            }
            (Outcome::Copied(copy), Some(wanted)) => {
                let kept = self.kept.iter().find(|k| k.wanted.is_like(&wanted));
                Ok((copy, kept.map_or(wanted.minimum_minor, |k| k.minor)))
            }
            (Outcome::Ended, Some(wanted)) => {
                if let Some(nth) = self.kept.iter().position(|k| k.wanted.is_like(&wanted)) {
                    let kept = self.kept.remove(nth);
                    self.closing.push(kept.session);
                }
                // It keeps its turn, and binds anew.
                let question = self.questions.iter_mut().find(asks);
                return question.map(|q| q.now = Now::Waits).is_some();
            }
            (Outcome::Refused(cause), Some(_)) => Err(cause),
            (Outcome::Done, Some(_)) => Err(Cause::Failed),
            (outcome, None) => {
                self.throw(outcome);
                return !running.given_up;
            }
        };
        match self.questions.iter_mut().find(asks) {
            Some(question) => {
                question.answer(now, answer);
                true
            }
            None => {
                self.closing.extend(answer.ok().map(|(copy, _)| copy));
                false
            }
        }
    }

    /// Keeps a session for the next question, in the place of one like it, or of
    /// the one that wasn't used for longest.
    fn keep(&mut self, wanted: Wanted, session: C, minor: u16) {
        let like = self.kept.iter().position(|k| k.wanted.is_like(&wanted));
        let oldest = || {
            let all = self.kept.iter().enumerate();
            all.min_by_key(|(_, k)| k.used).map(|(nth, _)| nth)
        };
        let goes = like.or_else(|| oldest().filter(|_| self.kept.len() >= SESSIONS));
        if let Some(nth) = goes {
            let kept = self.kept.remove(nth);
            self.closing.push(kept.session);
        }
        self.uses += 1;
        self.kept.push(Kept {
            wanted,
            session,
            minor,
            used: self.uses,
        });
    }

    /// Closes whatever came.
    fn throw(&mut self, outcome: Outcome<C>) {
        match outcome {
            Outcome::Bound { session, copy, .. } => {
                self.closing.push(session);
                self.closing.extend(copy.ok());
            }
            Outcome::Copied(copy) => self.closing.push(copy),
            Outcome::Ended | Outcome::Refused(_) | Outcome::Done => {}
        }
    }

    // For whoever wants to know how much there is.

    /// Sessions that are kept.
    pub fn sessions(&self) -> usize {
        self.kept.len()
    }

    /// Sessions and copies that are to be closed.
    pub fn to_close(&self) -> usize {
        self.closing.len()
    }

    /// Copies that programs have, as far as dm knows.
    pub fn lent(&self) -> usize {
        self.lent.len()
    }

    /// Questions that wait for their turn, for a manager, or for their program.
    pub fn questions(&self) -> usize {
        self.questions.len()
    }

    /// Whether nothing has room for more than [`new`](Self::new) took.
    pub fn is_bounded(&self) -> bool {
        self.questions.len() <= PROGRAMS
            && self.own.len() <= OWN_QUESTIONS
            && self.kept.len() <= SESSIONS
            && self.lent.len() <= PROGRAMS * 2 * LENT
            && self.closing.len() <= CLOSING
    }
}

impl<C> Question<C> {
    fn answer(&mut self, now: u64, answer: Result<(C, u16), Cause>) {
        self.now = Now::Answered { answer, at: now };
        self.tell = true;
    }
}
