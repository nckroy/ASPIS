// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first thread's state: which programs run, in which rooms, and what comes
//! next.
//!
//! The program hands on all that it heard ([`is_told`](Machine::is_told),
//! [`is_ready`](Machine::is_ready), [`has_ended`](Machine::has_ended),
//! [`is_back`](Machine::is_back)), and then calls [`turn`](Machine::turn). A turn
//! asks dm what it has to, ends what has to end, asks one program a question, and
//! starts one program. So it takes as long as a start and one
//! [`QUESTION`](crate::limits::QUESTION), whatever the programs do.
//!
//! # Rooms
//!
//! A room is memory and a share of a core for one program. It goes into a login's
//! job when a program is to start in it, and stays there until that job ends. A
//! login has at most [`PROGRAMS`], so **the next login always finds a free one,**
//! unless two logouts follow each other faster than the programs can be cleared. A
//! start that finds no room is no failure: nobody waits longer for it than until
//! one is back.
//!
//! # After the end of a program
//!
//! Its place waits as the root server lets a shell wait
//! ([`aspis_boot::again`]), from 0.1 s to a minute, **and no program is ever given
//! up.** Each place counts for itself. While one waits, it is the one that fills
//! the pad: no other place starts a program for the same pad sooner. A program that
//! was stopped with its login counts in no wait, and a new login begins without
//! any.
//!
//! # A logout
//!
//! The login's job is stopped in the turn that hears of it, with all that is in it.
//! From then on no program of it runs. dm is told, and the second thread gets the
//! jobs to end. Nothing here waits for that.

use aspis_boot::again::Again;

use crate::{
    ender::Work,
    limits::{ASK_EVERY, GRACE, LOGINS, MISSES, PROGRAMS, READY, RETRY, ROOMS, SILENT},
    outside::{How, Line, NoDm, NoPlace, NoRoom, NotStarted, Outside, Said, Wishes},
};

/// A program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    login: usize,
    place: usize,
    run: u64,
    began: u64,
    /// When it said that it was ready.
    ready: Option<u64>,
    /// When it answered last.
    answered: u64,
    /// How many questions went without an answer since then.
    misses: u32,
    /// When it is asked next.
    ask_at: u64,
    /// When this process manager heard that its pad is closed.
    closed: Option<u64>,
    /// It was asked to end.
    asked_to_stop: bool,
}

impl Running {
    /// When it has to end, and why, if nothing changes.
    fn ends_at(&self) -> Option<(u64, How, Line)> {
        let never_ready =
            self.ready
                .is_none()
                .then_some((self.began + READY, How::Hung, Line::NeverReady));
        let silent =
            (self.misses >= MISSES).then_some((self.answered + SILENT, How::Hung, Line::Hung));
        // A person closed the pad, so it isn't counted as a failure.
        let closed = self
            .closed
            .map(|at| (at + 2 * GRACE, How::Done, Line::TookTooLong));
        let all = [never_ready, silent, closed];
        all.into_iter().flatten().min_by_key(|(at, ..)| *at)
    }

    /// When it is asked something, and whether it is to end.
    fn asked_at(&self) -> Option<(u64, bool)> {
        self.ready?;
        let stop = self.closed.filter(|_| !self.asked_to_stop);
        let stop = stop.map(|at| (at + GRACE, true));
        let all = [Some((self.ask_at, false)), stop];
        all.into_iter().flatten().min()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Room {
    #[default]
    Free,
    /// It is in this login's job, and no program is in it.
    Idle(usize),
    Runs(Running),
    /// The second thread ends the job in it.
    Clears(usize),
}

impl Room {
    fn login(&self) -> Option<usize> {
        match self {
            Room::Free => None,
            Room::Idle(login) | Room::Clears(login) => Some(*login),
            Room::Runs(r) => Some(r.login),
        }
    }
}

/// A job for the programs of a login.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Login {
    #[default]
    Free,
    /// Of whoever is logged in. There is one at most.
    Lives,
    /// It is stopped, and the second thread ends it. Its number, for the log.
    Ends(u64),
}

#[derive(Clone, Copy, Debug, Default)]
struct Place {
    again: Again,
    /// The next program doesn't start before this time.
    waits: Option<u64>,
    /// dm has to hear of this end. Until then it gives nobody the place.
    tells: Option<(u64, How)>,
    room: Option<usize>,
    /// dm may have given the place to this run, and its answer didn't come. The
    /// same run asks again.
    given: Option<u64>,
}

/// How a program is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// It hasn't said yet that it is ready.
    Starts,
    Runs,
    /// The last questions went without an answer.
    Silent,
}

/// A program, for a list of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub place: usize,
    pub run: u64,
    pub room: usize,
    /// When it was started, or was ready.
    pub since: u64,
    pub state: State,
}

/// See the [module](self).
#[derive(Debug, Default)]
pub struct Machine {
    has_begun: bool,
    /// dm is gone, or it was told to end. Nothing starts any more.
    is_over: bool,
    /// dm has something new to say.
    asks: bool,
    wishes: Wishes,
    logins: [Login; LOGINS],
    rooms: [Room; ROOMS],
    places: [Place; PROGRAMS],
    /// The last run's number.
    runs: u64,
    /// dm isn't asked before this time, since it gave no answer.
    dm_at: Option<u64>,
    /// Nothing is started before this time, since something was refused.
    start_at: Option<u64>,
    /// The log has the line that there is no room.
    said_no_room: bool,
}

impl Machine {
    pub fn new() -> Self {
        Self::default()
    }

    // What the program heard.

    /// dm's eventcount has advanced.
    pub fn is_told(&mut self) {
        self.asks = true;
    }

    fn running(&mut self, room: usize, run: u64) -> Option<&mut Running> {
        match self.rooms.get_mut(room)? {
            Room::Runs(r) if r.run == run => Some(r),
            _ => None,
        }
    }

    /// A program says that it is ready. Of an older run nothing counts any more, here
    /// and below. False if it can't say so now.
    pub fn is_ready(&mut self, out: &mut impl Outside, room: usize, run: u64) -> bool {
        let now = out.now();
        let Some(r) = self.running(room, run).filter(|r| r.ready.is_none()) else {
            return false;
        };
        r.ready = Some(now);
        r.answered = now;
        r.ask_at = now + ASK_EVERY;
        out.line(Line::Ready, run);
        true
    }

    /// A program ended by itself, with this status, or None if it crashed.
    pub fn has_ended(
        &mut self,
        out: &mut impl Outside,
        room: usize,
        run: u64,
        status: Option<i64>,
    ) {
        if self.running(room, run).is_none() {
            return;
        }
        let (how, line) = match status {
            Some(0) => (How::Done, Line::Done),
            _ => (How::Failed, Line::Crashed),
        };
        self.end(out, room, how, line);
    }

    /// The second thread has done this.
    pub fn is_back(&mut self, out: &mut impl Outside, work: Work) {
        match work {
            Work::Program { room, login } => {
                if let Some(room) = self.rooms.get_mut(room)
                    && *room == Room::Clears(login)
                {
                    *room = Room::Idle(login);
                }
            }
            Work::Login(login) => {
                for room in &mut self.rooms {
                    if room.login() == Some(login) {
                        *room = Room::Free;
                    }
                }
                if let Some(login) = self.logins.get_mut(login) {
                    if let Login::Ends(number) = *login {
                        out.line(Line::LoginCleared, number);
                    }
                    *login = Login::Free;
                }
            }
        }
    }

    /// The process manager has to end: all programs stop now. Once
    /// [`is_cleared`](Self::is_cleared), nothing of them is left.
    pub fn stop(&mut self, out: &mut impl Outside) {
        self.end_login(out, Line::LoginOver);
        self.is_over = true;
    }

    // What it says of itself.

    /// dm is gone, or [`stop`](Self::stop) was called. This machine starts nothing any
    /// more: with dm's next run comes a next run of the process manager's.
    pub fn is_over(&self) -> bool {
        self.is_over
    }

    /// No program is there, and no job of a login.
    pub fn is_cleared(&self) -> bool {
        self.rooms.iter().all(|r| *r == Room::Free) && self.logins.iter().all(|l| *l == Login::Free)
    }

    /// The programs that run, by room.
    pub fn programs(&self) -> impl Iterator<Item = Row> {
        self.rooms.iter().enumerate().filter_map(|(room, is)| {
            let Room::Runs(r) = is else { return None };
            Some(Row {
                place: r.place,
                run: r.run,
                room,
                since: r.ready.unwrap_or(r.began),
                state: match r.ready {
                    None => State::Starts,
                    Some(_) if r.misses > 1 => State::Silent,
                    Some(_) => State::Runs,
                },
            })
        })
    }

    // A turn.

    /// Does what there is to do. Returns when it has to be called again at the
    /// latest, or None if only something that it hears can change anything.
    pub fn turn(&mut self, out: &mut impl Outside) -> Option<u64> {
        let now = out.now();
        for at in [&mut self.dm_at, &mut self.start_at] {
            at.take_if(|at| *at <= now);
        }
        if !self.is_over {
            self.talks(out);
        }
        self.watches(out);
        let more = self.starts(out);
        let owes = self.asks || self.places.iter().any(|p| p.tells.is_some());
        let now = out.now();
        if more || (owes && self.dm_at.is_none() && !self.is_over) {
            return Some(now);
        }
        self.next(now)
    }

    /// When something is due next.
    fn next(&self, now: u64) -> Option<u64> {
        let rooms = self.rooms.iter().filter_map(|room| match room {
            Room::Runs(r) => {
                let asked = r.asked_at().map(|(at, _)| at);
                let ends = r.ends_at().map(|(at, ..)| at);
                [asked, ends].into_iter().flatten().min()
            }
            _ => None,
        });
        let places = self.places.iter().filter_map(|p| p.waits);
        let places = places.filter(|at| *at > now && !self.is_over);
        let all = rooms.chain(places).chain(self.dm_at).chain(self.start_at);
        all.min().map(|at| at.max(now))
    }

    /// dm gave no answer.
    fn no_dm(&mut self, out: &mut impl Outside, why: NoDm) {
        match why {
            NoDm::Later => self.dm_at = Some(out.now() + RETRY),
            NoDm::Gone => {
                self.end_login(out, Line::DmGone);
                self.places = Default::default();
                self.is_over = true;
            }
        }
    }

    /// Hears what dm wants, and tells it what has ended.
    fn talks(&mut self, out: &mut impl Outside) {
        if self.dm_at.is_some() {
            return;
        }
        if !self.has_begun {
            if let Err(why) = out.begin() {
                return self.no_dm(out, why);
            }
            self.has_begun = true;
            self.asks = true;
        }
        if self.asks {
            match out.wishes() {
                Ok(wishes) => self.wants(out, wishes),
                Err(why) => return self.no_dm(out, why),
            }
            self.asks = false;
        }
        for nth in 0..PROGRAMS {
            let Some(place) = self.places.get_mut(nth) else {
                continue;
            };
            if let Some((run, how)) = place.tells {
                let next = place.waits.map(|at| at.saturating_sub(out.now()));
                match out.ended(nth, run, how, next) {
                    Ok(()) => place.tells = None,
                    Err(why) => return self.no_dm(out, why),
                }
            }
        }
    }

    fn wants(&mut self, out: &mut impl Outside, wishes: Wishes) {
        if wishes.login != self.wishes.login {
            self.end_login(out, Line::LoginOver);
        }
        self.wishes = wishes;
        let now = out.now();
        for room in &mut self.rooms {
            if let Room::Runs(r) = room
                && wishes.closed.get(r.place) == Some(&true)
            {
                r.closed = r.closed.or(Some(now));
            }
        }
    }

    /// The job of the login that there was is stopped, with all programs in it. The
    /// next one begins without any wait.
    fn end_login(&mut self, out: &mut impl Outside, line: Line) {
        for place in &mut self.places {
            place.again = Again::new();
            place.waits = None;
            if let Some(run) = place.given.take() {
                place.tells = Some((run, How::Stopped));
            }
        }
        self.start_at = None;
        self.said_no_room = false;
        let Some(login) = self.lives() else { return };
        // The wishes are still the old ones here.
        let number = self.wishes.login.unwrap_or(0);
        out.stop_login(login);
        out.line(line, number);
        for (nth, room) in self.rooms.iter_mut().enumerate() {
            if let Room::Runs(r) = *room
                && r.login == login
            {
                *room = Room::Clears(login);
                out.hand_over(Work::Program { room: nth, login });
                if let Some(place) = self.places.get_mut(r.place) {
                    place.room = None;
                    place.tells = Some((r.run, How::Stopped));
                }
            }
        }
        if let Some(l) = self.logins.get_mut(login) {
            *l = Login::Ends(number);
        }
        out.hand_over(Work::Login(login));
    }

    fn lives(&self) -> Option<usize> {
        self.logins.iter().position(|l| *l == Login::Lives)
    }

    /// A program is over. Its room is cleared, and its place waits.
    fn end(&mut self, out: &mut impl Outside, nth: usize, how: How, line: Line) {
        let Some(room) = self.rooms.get_mut(nth) else {
            return;
        };
        let Room::Runs(r) = *room else { return };
        out.stop_program(nth);
        out.line(line, r.run);
        *room = Room::Clears(r.login);
        out.hand_over(Work::Program {
            room: nth,
            login: r.login,
        });
        let now = out.now();
        let until = if how == How::Hung { r.answered } else { now };
        let worked = r.ready.map_or(0, |at| until.saturating_sub(at));
        self.leaves(r.place, r.run, how, (now, worked));
    }

    /// A place has no program any more.
    fn leaves(&mut self, place: usize, run: u64, how: How, (now, worked): (u64, u64)) {
        if let Some(place) = self.places.get_mut(place) {
            let wait = match how {
                How::Done => place.again.done(now, worked),
                _ => place.again.failed(worked),
            };
            place.waits = Some(now + wait);
            place.tells = Some((run, how));
            place.room = None;
        }
    }

    /// Ends the programs whose time is over, and asks one of the others.
    fn watches(&mut self, out: &mut impl Outside) {
        let now = out.now();
        for nth in 0..ROOMS {
            if let Some(Room::Runs(r)) = self.rooms.get(nth)
                && let Some((at, how, line)) = r.ends_at()
                && at <= now
            {
                self.end(out, nth, how, line);
            }
        }
        let asked = self.rooms.iter().enumerate().filter_map(|(nth, room)| {
            let Room::Runs(r) = room else { return None };
            let (at, stop) = r.asked_at()?;
            (at <= now).then_some((at, nth, stop))
        });
        let Some((_, nth, stop)) = asked.min() else {
            return;
        };
        let said = match stop {
            true => out.ask_stop(nth),
            false => out.alive(nth),
        };
        let now = out.now();
        if let Some(Room::Runs(r)) = self.rooms.get_mut(nth) {
            r.asked_to_stop |= stop;
            match said {
                Said::Yes => (r.answered, r.misses) = (now, 0),
                Said::Nothing => r.misses = r.misses.saturating_add(1),
            }
            r.ask_at = now + ASK_EVERY;
        }
    }

    // A start.

    /// The place for the next program, if dm wants one more than there are and than
    /// will be by themselves.
    fn next_place(&self, now: u64) -> Option<usize> {
        let fills = |place: &Place| match place.room {
            // One whose pad was closed has none to fill.
            Some(room) => {
                matches!(self.rooms.get(room), Some(Room::Runs(r)) if r.closed.is_none())
            }
            None => place.waits.is_some_and(|at| at > now),
        };
        let filled = self.places.iter().filter(|p| fills(p)).count();
        if self.wishes.login.is_none() || filled >= self.wishes.wanted {
            return None;
        }
        let free = self.places.iter().enumerate();
        let free = free.filter(|(_, p)| p.room.is_none() && p.tells.is_none() && !fills(p));
        // One whose wait is over comes before one that had no program yet.
        free.min_by_key(|(_, p)| p.waits.unwrap_or(u64::MAX))
            .map(|(nth, _)| nth)
    }

    /// A room of the login's job, which is made if it has to be.
    fn room(&mut self, out: &mut impl Outside) -> Result<Option<(usize, usize)>, NoRoom> {
        let login = match self.lives() {
            Some(login) => login,
            None => {
                if !self.rooms.contains(&Room::Free) {
                    return Ok(None);
                }
                let free = self.logins.iter().position(|l| *l == Login::Free);
                let Some(login) = free else { return Ok(None) };
                out.make_login(login)?;
                if let Some(l) = self.logins.get_mut(login) {
                    *l = Login::Lives;
                }
                login
            }
        };
        if let Some(room) = self.rooms.iter().position(|r| *r == Room::Idle(login)) {
            return Ok(Some((login, room)));
        }
        let its = self.rooms.iter().filter(|r| r.login() == Some(login));
        if its.count() >= PROGRAMS {
            return Ok(None);
        }
        let Some(room) = self.rooms.iter().position(|r| *r == Room::Free) else {
            return Ok(None);
        };
        out.add_room(login, room)?;
        if let Some(r) = self.rooms.get_mut(room) {
            *r = Room::Idle(login);
        }
        Ok(Some((login, room)))
    }

    /// Starts one program, if one is wanted and can be. True if it is worth another
    /// turn at once.
    fn starts(&mut self, out: &mut impl Outside) -> bool {
        if self.is_over || self.dm_at.is_some() || self.start_at.is_some() {
            return false;
        }
        let Some(number) = self.wishes.login else {
            return false;
        };
        let Some(place) = self.next_place(out.now()) else {
            return false;
        };
        let (login, room) = match self.room(out) {
            Ok(Some(there)) => there,
            // It starts when one is back.
            Ok(None) => return false,
            Err(NoRoom) => {
                if !self.said_no_room {
                    self.said_no_room = true;
                    out.line(Line::NoRoom, number);
                }
                self.start_at = Some(out.now() + RETRY);
                return false;
            }
        };
        self.said_no_room = false;
        let run = self.places.get(place).and_then(|p| p.given);
        let run = run.unwrap_or(self.runs + 1);
        self.runs = self.runs.max(run);
        let pad = match out.place(number, place, run) {
            Ok(pad) => pad,
            Err(NoPlace::OtherLogin) => {
                // The next turn hears of the logout.
                self.asks = true;
                return true;
            }
            Err(NoPlace::Occupied) => {
                self.start_at = Some(out.now() + RETRY);
                return false;
            }
            Err(NoPlace::Dm(why)) => {
                if let Some(place) = self.places.get_mut(place) {
                    place.given = Some(run);
                }
                self.no_dm(out, why);
                return false;
            }
        };
        if let Some(place) = self.places.get_mut(place) {
            place.given = None;
        }
        let started = out.start(login, room, run, pad);
        let now = out.now();
        let Some(r) = self.rooms.get_mut(room) else {
            return false;
        };
        match started {
            Ok(()) => {
                *r = Room::Runs(Running {
                    login,
                    place,
                    run,
                    began: now,
                    ready: None,
                    answered: now,
                    misses: 0,
                    ask_at: now,
                    closed: None,
                    asked_to_stop: false,
                });
                if let Some(place) = self.places.get_mut(place) {
                    place.room = Some(room);
                    place.waits = None;
                }
                out.line(Line::Started, run);
            }
            Err(why) => {
                // Something of it may be there.
                *r = Room::Clears(login);
                out.hand_over(Work::Program { room, login });
                let line = match why {
                    NotStarted::Damaged => Line::Damaged,
                    NotStarted::Refused => Line::NotStarted,
                };
                out.line(line, run);
                self.leaves(place, run, How::NotStarted, (now, 0));
            }
        }
        true
    }
}
