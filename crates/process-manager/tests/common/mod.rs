// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A simple model of all that is outside of the process manager: dm with its pads,
//! the kernel's jobs, and programs that do whatever a test has them do. It checks
//! what must always hold at every call.
#![allow(dead_code)]

use aspis_process_manager::{
    ender::{Ender, Ends, Step, Tried, Work},
    limits::{LOGINS, PROGRAMS, QUESTION, RETRY, ROOMS},
    machine::Machine,
    outside::{How, Line, NoDm, NoPlace, NoRoom, NotStarted, Outside, Said, Wishes},
};

/// SplitMix64: the same seed is the same run on every machine.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// True once in `n` times, and never for 0.
    pub fn one_in(&mut self, n: u64) -> bool {
        n != 0 && self.below(n) == 0
    }
}

/// What a program does. Times are counted from its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Does {
    pub ready: Option<u64>,
    /// From then on it answers nothing, and ends only when it is ended.
    pub hangs: Option<u64>,
    /// It ends by itself, with this status or by a fault.
    pub ends: Option<(u64, Option<i64>)>,
    /// It goes on after its pad was closed, until it is asked to stop.
    pub stays: bool,
    /// And then too.
    pub is_deaf: bool,
}

pub const GOOD: Does = Does {
    ready: Some(50),
    hangs: None,
    ends: None,
    stays: false,
    is_deaf: false,
};

#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub login: usize,
    /// dm's number of the login that it was started for.
    pub number: u64,
    pub place: usize,
    pub run: u64,
    pub began: u64,
    pub does: Does,
    pub is_stopped: bool,
    pub is_ready: bool,
    pub asked_to_stop: bool,
    /// How much of its memory is still to be cleared.
    pub left: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct LoginJob {
    pub is_stopped: bool,
    pub rooms: [bool; ROOMS],
    pub left: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Given {
    Free,
    To(u64),
    /// To a program of an older login.
    Left(u64),
}

/// dm, as little of it as the process manager sees.
#[derive(Debug)]
pub struct Dm {
    /// Which session is the current one. 0 is none.
    pub session: u64,
    pub number: u64,
    pub is_in: bool,
    /// The run that each pad has.
    pub pads: Vec<Option<u64>>,
    pub places: [(Given, bool); PROGRAMS],
    pub has_news: bool,
}

pub struct World {
    pub rng: Rng,
    pub now: u64,
    pub dm: Dm,
    /// This process manager's session with dm.
    pub session: u64,
    sessions: u64,
    pub logins: [Option<LoginJob>; LOGINS],
    pub jobs: [Option<Job>; ROOMS],
    pub works: Vec<Work>,
    pub lines: Vec<Line>,
    pub ends: Vec<(u64, How, Option<u64>)>,
    /// What the next programs do. The last goes on.
    pub next: Vec<Does>,
    pub chance: bool,
    /// Something goes wrong once in so many calls, or never.
    pub trouble: u64,
    /// The kernel has neither memory nor shares.
    pub is_full: bool,
    pub is_damaged: bool,
    pub dm_is_silent: bool,
    /// Until then the process manager doesn't ask dm again.
    silent_until: u64,
    /// The second thread does nothing.
    pub ender_hangs: bool,
    /// How many rooms worth of memory a job takes to clear.
    pub clears_in: u32,
    /// The login that dm named last to this process manager.
    pub heard: Option<u64>,
    pub questions: u32,
    pub starts: u32,
    pub started: u32,
}

impl World {
    pub fn new(seed: u64) -> World {
        World {
            rng: Rng(seed),
            now: 1_000,
            dm: Dm {
                session: 0,
                number: 1,
                is_in: false,
                pads: Vec::new(),
                places: [(Given::Free, false); PROGRAMS],
                has_news: false,
            },
            session: 1,
            sessions: 1,
            logins: [None; LOGINS],
            jobs: [None; ROOMS],
            works: Vec::new(),
            lines: Vec::new(),
            ends: Vec::new(),
            next: vec![GOOD],
            chance: false,
            trouble: 0,
            is_full: false,
            is_damaged: false,
            dm_is_silent: false,
            silent_until: 0,
            ender_hangs: false,
            clears_in: 3,
            heard: None,
            questions: 0,
            starts: 0,
            started: 0,
        }
    }

    fn goes_wrong(&mut self) -> bool {
        self.rng.one_in(self.trouble)
    }

    /// Whether dm hears this process manager.
    fn dm(&mut self) -> Result<(), NoDm> {
        if self.session == 0 || self.dm.session != self.session {
            return Err(NoDm::Gone);
        }
        if self.dm_is_silent || self.goes_wrong() {
            self.now += 30;
            self.silent_until = self.now + RETRY;
            return Err(NoDm::Later);
        }
        Ok(())
    }

    fn lost_answer(&mut self) -> Result<(), NoDm> {
        if self.goes_wrong() {
            self.silent_until = self.now + RETRY;
            return Err(NoDm::Later);
        }
        Ok(())
    }

    pub fn log_in(&mut self, pads: usize) {
        assert!(!self.dm.is_in);
        self.dm.is_in = true;
        self.dm.pads = vec![None; pads];
        self.dm.has_news = true;
    }

    pub fn log_out(&mut self) {
        self.dm.is_in = false;
        self.dm.number += 1;
        self.dm.pads.clear();
        for (given, closed) in &mut self.dm.places {
            *closed = false;
            if let Given::To(run) = *given {
                *given = Given::Left(run);
            }
        }
        self.dm.has_news = true;
    }

    pub fn open_pad(&mut self) {
        assert!(self.dm.is_in);
        self.dm.pads.push(None);
        self.pairs();
        self.dm.has_news = true;
    }

    /// A free pad gets a program that waits for one.
    fn pairs(&mut self) {
        let dm = &mut self.dm;
        for job in self.jobs.iter().flatten() {
            let has = dm.pads.contains(&Some(job.run));
            let may = job.is_ready && dm.places[job.place] == (Given::To(job.run), false);
            if may
                && !has
                && let Some(pad) = dm.pads.iter_mut().find(|p| p.is_none())
            {
                *pad = Some(job.run);
            }
        }
    }

    pub fn close_pad(&mut self, nth: usize) {
        if let Some(run) = self.dm.pads.remove(nth) {
            for (given, closed) in &mut self.dm.places {
                *closed |= *given == Given::To(run);
            }
        }
        self.dm.has_news = true;
    }

    /// Of this login, and may run.
    pub fn running(&self) -> impl Iterator<Item = &Job> {
        self.jobs.iter().flatten().filter(|j| !j.is_stopped)
    }

    pub fn with_pads(&self) -> usize {
        self.dm.pads.iter().flatten().count()
    }

    /// What must hold at any time.
    pub fn check(&self) {
        assert!(self.running().count() <= PROGRAMS);
        for room in 0..ROOMS {
            let has = self.logins.iter().flatten().filter(|l| l.rooms[room]);
            assert!(has.count() <= 1, "a room is in two jobs");
        }
        for job in self.jobs.iter().flatten() {
            assert!(
                self.logins[job.login].is_some(),
                "a program without a login"
            );
        }
    }

    pub fn is_clear(&self) -> bool {
        self.logins.iter().all(Option::is_none) && self.jobs.iter().all(Option::is_none)
    }

    fn job(&mut self, room: usize) -> Option<&mut Job> {
        self.jobs[room].as_mut().filter(|j| !j.is_stopped)
    }
}

impl Outside for World {
    /// The login's number, the place and the run.
    type Pad = (u64, usize, u64);

    fn now(&self) -> u64 {
        self.now
    }

    fn begin(&mut self) -> Result<(), NoDm> {
        if self.session == 0 {
            return Err(NoDm::Gone);
        }
        if self.dm_is_silent || self.goes_wrong() {
            self.silent_until = self.now + RETRY;
            return Err(NoDm::Later);
        }
        if self.dm.session != self.session {
            self.dm.session = self.session;
            self.dm.places = [(Given::Free, false); PROGRAMS];
            self.dm.pads.fill(None);
            self.dm.has_news = true;
        }
        self.lost_answer()
    }

    fn wishes(&mut self) -> Result<Wishes, NoDm> {
        self.dm()?;
        self.heard = self.dm.is_in.then_some(self.dm.number);
        Ok(Wishes {
            login: self.heard,
            wanted: self.dm.pads.len().min(PROGRAMS),
            closed: self.dm.places.map(|(_, closed)| closed),
        })
    }

    fn place(&mut self, login: u64, place: usize, run: u64) -> Result<Self::Pad, NoPlace> {
        self.dm().map_err(NoPlace::Dm)?;
        if !self.dm.is_in || self.dm.number != login {
            return Err(NoPlace::OtherLogin);
        }
        match self.dm.places[place].0 {
            Given::Free => self.dm.places[place] = (Given::To(run), false),
            Given::To(its) if its == run => {}
            _ => return Err(NoPlace::Occupied),
        }
        self.lost_answer().map_err(NoPlace::Dm)?;
        Ok((login, place, run))
    }

    fn ended(&mut self, place: usize, run: u64, how: How, next: Option<u64>) -> Result<(), NoDm> {
        self.dm()?;
        let runs = self.running().any(|j| j.run == run);
        assert!(!runs, "one that still runs has ended");
        let its = &mut self.dm.places[place];
        if matches!(its.0, Given::To(r) | Given::Left(r) if r == run) {
            *its = (Given::Free, false);
            for pad in &mut self.dm.pads {
                pad.take_if(|r| *r == run);
            }
            self.pairs();
            self.ends.push((run, how, next));
            self.dm.has_news = true;
        }
        self.lost_answer()
    }

    fn make_login(&mut self, login: usize) -> Result<(), NoRoom> {
        if self.is_full || self.goes_wrong() {
            return Err(NoRoom);
        }
        assert!(self.logins[login].is_none());
        let others = self.logins.iter().flatten();
        assert!(others.clone().all(|l| l.is_stopped), "two logins live");
        self.logins[login] = Some(LoginJob {
            is_stopped: false,
            rooms: [false; ROOMS],
            left: self.clears_in,
        });
        Ok(())
    }

    fn add_room(&mut self, login: usize, room: usize) -> Result<(), NoRoom> {
        if self.is_full || self.goes_wrong() {
            return Err(NoRoom);
        }
        assert!(self.logins.iter().flatten().all(|l| !l.rooms[room]));
        let job = self.logins[login].as_mut().unwrap();
        assert!(!job.is_stopped);
        job.rooms[room] = true;
        Ok(())
    }

    fn start(
        &mut self,
        login: usize,
        room: usize,
        run: u64,
        (number, place, its): Self::Pad,
    ) -> Result<(), NotStarted> {
        self.starts += 1;
        self.now += 10;
        assert_eq!(run, its);
        assert!(self.jobs[room].is_none(), "the room isn't clear");
        let job = self.logins[login].as_ref().unwrap();
        assert!(job.rooms[room] && !job.is_stopped);
        if self.is_damaged {
            return Err(NotStarted::Damaged);
        }
        let fails = self.goes_wrong();
        if fails && self.rng.one_in(2) {
            return Err(NotStarted::Refused);
        }
        let does = match self.chance {
            true => self.by_chance(),
            false if self.next.len() > 1 => self.next.remove(0),
            false => self.next[0],
        };
        self.jobs[room] = Some(Job {
            login,
            number,
            place,
            run,
            began: self.now,
            does,
            is_stopped: false,
            is_ready: false,
            asked_to_stop: false,
            left: self.clears_in,
        });
        if fails {
            // It got half way.
            self.jobs[room].as_mut().unwrap().is_stopped = true;
            return Err(NotStarted::Refused);
        }
        self.started += 1;
        Ok(())
    }

    fn stop_program(&mut self, room: usize) {
        let job = self.jobs[room].as_mut().unwrap();
        job.is_stopped = true;
    }

    fn stop_login(&mut self, login: usize) {
        self.logins[login].as_mut().unwrap().is_stopped = true;
        let its = self.jobs.iter_mut().flatten();
        its.filter(|j| j.login == login)
            .for_each(|j| j.is_stopped = true);
    }

    fn hand_over(&mut self, work: Work) {
        self.works.push(work);
    }

    fn alive(&mut self, room: usize) -> Said {
        self.questions += 1;
        let wrong = self.goes_wrong();
        let now = self.now;
        let job = self.job(room).expect("asks one that is over");
        assert!(job.is_ready, "asks one that isn't ready");
        let silent = job.does.hangs.is_some_and(|at| job.began + at <= now);
        match silent || wrong {
            true => {
                self.now += QUESTION;
                Said::Nothing
            }
            false => Said::Yes,
        }
    }

    fn ask_stop(&mut self, room: usize) -> Said {
        let said = self.alive(room);
        if said == Said::Yes {
            self.job(room).unwrap().asked_to_stop = true;
        }
        said
    }

    fn line(&mut self, line: Line, _: u64) {
        self.lines.push(line);
    }
}

impl World {
    fn by_chance(&mut self) -> Does {
        let rng = &mut self.rng;
        let mut does = GOOD;
        does.ready = Some(rng.below(3_000));
        match rng.below(10) {
            0 => does.ready = None,
            1 => does.hangs = Some(rng.below(40_000)),
            2 => does.ends = Some((rng.below(5_000), None)),
            3 => does.ends = Some((rng.below(5_000), Some(1))),
            4 => does.ends = Some((rng.below(5_000), Some(0))),
            5 => does.stays = true,
            6 => (does.stays, does.is_deaf) = (true, true),
            _ => {}
        }
        does
    }

    /// When the next program does something by itself.
    pub fn next_event(&self) -> Option<u64> {
        let all = self.running().filter_map(|j| {
            let ready = j.does.ready.filter(|_| !j.is_ready);
            let ends = j.does.ends.map(|(at, _)| at);
            let hangs = j.does.hangs.is_some_and(|at| j.began + at <= self.now);
            let closed = self.dm.places[j.place] == (Given::To(j.run), true);
            let goes = (j.asked_to_stop && !j.does.is_deaf) || (closed && !j.does.stays);
            let goes = (goes && !hangs).then_some(0);
            let ready = ready.filter(|_| !hangs);
            let all = [ready, ends, goes].into_iter().flatten().min();
            all.map(|at| j.began + at)
        });
        all.min()
    }
}

impl Ends for World {
    fn end(&mut self, work: Work) -> Tried {
        if self.goes_wrong() {
            return Tried::Refused;
        }
        match work {
            Work::Program { room, login } => {
                if let Some(job) = &mut self.jobs[room] {
                    assert_eq!(job.login, login);
                    assert!(job.is_stopped);
                    if job.left > 0 {
                        job.left -= 1;
                        return Tried::Further;
                    }
                }
                self.jobs[room] = None;
            }
            Work::Login(login) => {
                let its = self.jobs.iter().flatten();
                assert_eq!(its.filter(|j| j.login == login).count(), 0);
                let job = self.logins[login].as_mut().unwrap();
                assert!(job.is_stopped);
                if job.left > 0 {
                    job.left -= 1;
                    return Tried::Further;
                }
                self.logins[login] = None;
            }
        }
        Tried::Gone
    }
}

/// The process manager with its two threads, in this world.
pub struct Node {
    pub w: World,
    pub m: Machine,
    pub ender: Ender,
    /// When the first thread wakes, if nothing comes.
    pub at: Option<u64>,
}

impl Node {
    pub fn new(seed: u64) -> Node {
        Node {
            w: World::new(seed),
            m: Machine::new(),
            ender: Ender::new(),
            at: Some(0),
        }
    }

    /// The programs do what they do by now.
    fn hears(&mut self) {
        let now = self.w.now;
        for room in 0..ROOMS {
            let Some(job) = self.w.job(room) else {
                continue;
            };
            let age = now - job.began;
            let (run, place, does) = (job.run, job.place, job.does);
            let hangs = does.hangs.is_some_and(|at| at <= age);
            if !job.is_ready && !hangs && does.ready.is_some_and(|at| at <= age) {
                job.is_ready = true;
                assert!(self.m.is_ready(&mut self.w, room, run));
                assert!(!self.m.is_ready(&mut self.w, room, run));
                self.w.pairs();
            }
            let asked = self.w.jobs[room].is_some_and(|j| j.asked_to_stop);
            let closed = self.w.dm.places[place] == (Given::To(run), true);
            let ends = match does.ends {
                Some((at, status)) if at <= age => Some(status),
                _ if hangs => None,
                _ if asked && !does.is_deaf => Some(Some(0)),
                _ if closed && !does.stays => Some(Some(0)),
                _ => None,
            };
            if let Some(status) = ends {
                // It runs no more, and its memory is still there.
                self.m.has_ended(&mut self.w, room, run, status);
                // Of that run nothing counts any more.
                let before = (self.w.works.len(), self.w.lines.len());
                self.m.has_ended(&mut self.w, room, run, None);
                assert!(!self.m.is_ready(&mut self.w, room, run));
                assert_eq!((self.w.works.len(), self.w.lines.len()), before);
            }
        }
    }

    /// One pass of the first thread.
    pub fn first(&mut self) {
        self.hears();
        let had_news = std::mem::take(&mut self.w.dm.has_news);
        if had_news {
            self.m.is_told();
        }
        let was_silent = self.w.dm_is_silent || self.w.now < self.w.silent_until;
        (self.w.questions, self.w.starts) = (0, 0);
        self.at = self.m.turn(&mut self.w);
        assert!(self.w.questions <= 1, "one question in a turn");
        assert!(self.w.starts <= 1, "one start in a turn");
        for work in self.w.works.drain(..) {
            assert!(self.ender.take(work), "there is always room");
        }
        self.w.check();
        // No program runs that isn't of the login that dm named last.
        let heard = self.w.heard;
        assert!(self.w.running().all(|j| Some(j.number) == heard));
        // It hears of a logout in the turn after it, if dm answers.
        if had_news && !was_silent && self.w.trouble == 0 {
            let dm = &self.w.dm;
            let now = dm.is_in.then_some(dm.number);
            assert!(heard == now || self.m.is_over());
        }
    }

    /// One pass of the second. False if there was nothing to do.
    pub fn second(&mut self) -> bool {
        if self.w.ender_hangs {
            return false;
        }
        match self.ender.step(&mut self.w) {
            Step::Idle => false,
            Step::Back(work) => {
                self.m.is_back(&mut self.w, work);
                self.at = Some(self.w.now);
                true
            }
            Step::More | Step::Wait => true,
        }
    }

    /// Both threads, for so many milliseconds. It is bounded: no pass is without
    /// an end, and the time goes on.
    pub fn run(&mut self, ms: u64) {
        let until = self.w.now + ms;
        for _ in 0..200_000 {
            self.first();
            while self.second() {}
            let next = [self.at, self.w.next_event()].into_iter().flatten().min();
            let now = self.w.now;
            match next {
                _ if self.w.dm.has_news => {}
                Some(at) if at <= until => self.w.now = now.max(at),
                _ => {
                    self.w.now = now.max(until);
                    return;
                }
            }
            if self.w.now > until {
                return;
            }
        }
        panic!("it never rests");
    }

    /// The process manager ends, with its job and so with all that is in it, and
    /// starts again. With dm, if that one went.
    pub fn starts_again(&mut self, with_dm: bool) {
        self.w.jobs = [None; ROOMS];
        self.w.logins = [None; LOGINS];
        self.w.works.clear();
        if with_dm {
            self.w.dm.is_in = false;
            self.w.dm.session = 0;
            self.w.dm.pads.clear();
            self.w.dm.places = [(Given::Free, false); PROGRAMS];
            self.w.dm.number = 1;
        }
        self.w.sessions += 1;
        self.w.session = self.w.sessions;
        (self.w.heard, self.w.silent_until) = (None, 0);
        (self.m, self.ender, self.at) = (Machine::new(), Ender::new(), Some(0));
    }
}
