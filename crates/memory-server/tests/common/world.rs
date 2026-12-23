// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory server's surroundings: the kernel's accounts, as
//! `crates/kjob/src/accounts.rs` keeps them, jobs that take and give memory,
//! their pagers, and W. S's rounds run against it with a simulated clock.
//! After each one it checks what must always hold.

// Each test uses a part of it.
#![allow(dead_code)]

use crate::common::Rng;
use crate::untyped::{Cap, Kernel, Lent};
use aspis_memory::lending::INLINE_RECORDS;
use aspis_memory::pieces::{self, Ended, JobsCopy, PIECES_OF_JOB, Task};
use aspis_memory::reclaim::{Ms, Phase};
use aspis_memory::rows::{Number, Part, Words};
use aspis_memory::server::*;
use aspis_memory::settings::*;

/// A server that does more than this in one turn never ends.
const OPERATIONS: usize = 10_000;

/// How a pager behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pager {
    /// Evicts what it is asked for, if there is that much, and says so after
    /// this long.
    Honest(Ms),
    /// As above, but its job faults in as many pages at once.
    Busy(Ms),
    /// Receives, and never does or says anything.
    Silent,
    /// Never receives.
    Deaf,
    /// Says at once that it is done, and evicts nothing.
    Liar,
}

/// A request that a pager received.
#[derive(Clone, Copy, Debug)]
pub struct Asked {
    pub evict: Evict,
    sent: Ms,
    /// When it does what it does.
    at: Ms,
    /// It has answered, or won't.
    pub over: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct PagerAt {
    pub kind: Pager,
    pub place: usize,
    pub number: u32,
    pub asked: Option<Asked>,
    /// When it registered, and when it received the last request.
    pub since: Ms,
    pub last: Ms,
    /// How many requests it received.
    pub count: u64,
}

/// The kernel's request for a job.
#[derive(Clone, Copy, Debug)]
pub struct Wait {
    pub seq: u32,
    pub pages: u32,
    pub since: Ms,
    pub received: Option<Ms>,
    /// The kernel said that a limit binds of a job that isn't registered.
    hidden: bool,
}

/// A job, with its accounts in pages.
#[derive(Clone, Debug, Default)]
pub struct Job {
    /// The job that it is inside. None for the root job.
    pub parent: Option<usize>,
    pub number: Option<Number>,
    pub free: u64,
    /// Pages in use: those that nothing can evict, and those of its pagers,
    /// clean and dirty.
    pub anonymous: u64,
    pub clean: u64,
    pub dirty: u64,
    pub reserved: u64,
    /// What it must always have of that.
    pub promised: u64,
    pub borrowed: u64,
    pub piece_borrowed: u64,
    /// The pages of the pieces that its manager gave it, and their count.
    pub piece_reserved: u64,
    pub theirs: usize,
    pub limit: u64,
    pub subtree: u64,
    /// Its end has begun, and is over at this time.
    pub dying: Option<Ms>,
    pub ended: bool,
    began: Ms,
    /// Since when it has clean pages above its floor. None if it has none.
    ripe: Option<Ms>,
    /// Its manager revoked its capability, and S's with it.
    pub revoked: bool,
    pub wait: Option<Wait>,
    seq: u32,
    pub pagers: Vec<PagerAt>,
    /// The last answer to a request of its.
    pub answered: Option<(Answer, Ms)>,
}

impl Job {
    fn holding(&self) -> u64 {
        let pieces = self.piece_reserved + self.piece_borrowed;
        self.free + self.anonymous + self.clean + self.dirty + pieces
    }

    /// The clean pages that others may have.
    fn ripe_pages(&self) -> u64 {
        self.clean.min(self.as_pages().saturating_sub(FLOOR_PAGES))
    }

    /// The kernel lends it nothing and takes nothing back, and none of its
    /// threads runs.
    pub fn gone(&self) -> bool {
        self.ended || self.dying.is_some()
    }

    pub fn as_pages(&self) -> u64 {
        self.borrowed - self.piece_borrowed
    }
}

/// What happened, so that a test can say that it tested something.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seen {
    pub rounds: u64,
    pub lent: u64,
    pub freed: u64,
    pub refused: u64,
    pub evicts: u64,
    pub unheard: u64,
    pub signals: u64,
    pub gives: u64,
    pub taken: u64,
    pub pieces: u64,
    pub filled: u64,
    /// Pieces that couldn't be taken back since their job was dying.
    pub dying: u64,
    /// Refusals that were held to ADR 0058, rule 7.
    pub judged: u64,
    pub most_actions: usize,
    pub longest_wait: Ms,
}

impl Seen {
    pub fn add(&mut self, o: &Seen) {
        self.rounds += o.rounds;
        self.lent += o.lent;
        self.freed += o.freed;
        self.refused += o.refused;
        self.evicts += o.evicts;
        self.unheard += o.unheard;
        self.signals += o.signals;
        self.gives += o.gives;
        self.taken += o.taken;
        self.pieces += o.pieces;
        self.filled += o.filled;
        self.dying += o.dying;
        self.judged += o.judged;
        self.most_actions = self.most_actions.max(o.most_actions);
        self.longest_wait = self.longest_wait.max(o.longest_wait);
    }
}

struct Work {
    task: Task,
    at: Ms,
}

pub struct World<'w> {
    pub now: Ms,
    pub words: &'w Words,
    pub server: Server<'w>,
    pub settings: Wanted,
    pub free: u64,
    /// All the pages there were at the start, and those given since.
    pages: u64,
    pub jobs: Vec<Job>,
    /// The job of each row, once it is registered.
    pub rows: [Option<usize>; ROWS],
    pub untyped: Kernel,
    work: Option<Work>,
    /// How long W's next tasks take, at least and at most.
    pub work_ms: (Ms, Ms),
    pub rng: Rng,
    /// In how many of 100 times something happens between two of S's calls.
    pub races: u64,
    raced: bool,
    /// S has a new pager's place, and its endpoint isn't there yet.
    adding: bool,
    /// The kernel refuses to lend, for a reason that S can't see.
    pub fail_lends: bool,
    /// How many of 100 records of a job's later pieces take a page.
    pub records: u64,
    /// The longest that a request may wait.
    pub bound: Ms,
    pub next_round: Option<Ms>,
    pub seen: Seen,
    /// The number of the piece that is asked for now.
    piece_number: u32,
    /// What S asked its pagers, for tests of quotas.
    pub evicts: Vec<Evict>,
}

impl<'w> World<'w> {
    pub fn new(settings: Wanted, words: &'w Words, free: u64, seed: u64) -> World<'w> {
        let checked = Settings::new(settings).expect("good settings");
        let pagers = settings.reclaim_within_ms + settings.pager_within_ms;
        let mut w = World {
            now: 1,
            words,
            server: Server::new(checked, words),
            settings,
            free,
            pages: free,
            jobs: Vec::new(),
            rows: [None; ROWS],
            untyped: Kernel::default(),
            work: None,
            work_ms: (0, 5),
            rng: Rng::new(seed),
            races: 0,
            raced: false,
            adding: false,
            fail_lends: false,
            records: 20,
            bound: Ms::from(pagers) + 1_000 + Ms::from(GIVE_WITHIN_MS),
            next_round: None,
            seen: Seen::default(),
            piece_number: 0,
            evicts: Vec::new(),
        };
        w.issue_sessions(100);
        w
    }

    /// An original for the memory server.
    pub fn add_original(&mut self, place: usize, bits: u8, used: bool) {
        let base = (place as u64 + 16) << 26;
        assert!(self.server.add_original(place, base, bits, used));
        self.untyped.ids += 1;
        let cap = Cap {
            id: self.untyped.ids,
            from: None,
            base,
            bits,
            mark: if used { 1 << bits } else { 0 },
            lent: None,
        };
        self.untyped.keep.insert(place, cap);
    }

    /// C issues the sessions of rows that wait for them.
    pub fn issue_sessions(&mut self, percent: u64) {
        for row in 0..ROWS {
            let word = self.words.get(row).unwrap();
            if word.waits_for(Part::Sessions) && self.rng.percent(percent) {
                word.finish(Part::Sessions);
                // C wakes S, whose W may go on now.
                self.next_round.get_or_insert(self.now);
            }
        }
    }

    // The kernel's accounts.

    fn chain(&self, job: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(job), |&j| self.jobs[j].parent)
    }

    /// The nearest job whose limit doesn't allow it, and how far up it is.
    pub fn limit(&self, job: usize, pages: u64) -> Option<(usize, u8)> {
        let over = |&(_, j): &(usize, usize)| self.jobs[j].subtree + pages > self.jobs[j].limit;
        let at = self.chain(job).enumerate().find(over);
        at.map(|(up, j)| (j, up as u8))
    }

    /// A job made from this many pages of its parent's reservation, or the
    /// pool.
    pub fn make(&mut self, parent: Option<usize>, reserved: u64, limit: u64) -> usize {
        match parent {
            None => {
                assert!(self.free >= reserved);
                self.free -= reserved;
            }
            Some(p) => {
                let p = &mut self.jobs[p];
                assert!(p.free >= reserved && p.reserved >= reserved && p.limit >= limit);
                p.free -= reserved;
                p.reserved -= reserved;
                p.promised -= reserved;
            }
        }
        self.jobs.push(Job {
            parent,
            free: reserved,
            reserved,
            promised: reserved,
            limit,
            subtree: reserved,
            ..Job::default()
        });
        self.jobs.len() - 1
    }

    /// The job's manager gives it a piece of its own. Only for a job of the
    /// root's, whose untyped memory isn't in these accounts.
    pub fn give_piece(&mut self, job: usize, pages: u64) -> bool {
        let j = &mut self.jobs[job];
        assert_eq!(j.parent, None);
        if j.gone() || j.subtree + pages > j.limit {
            return false;
        }
        j.reserved += pages;
        j.promised += pages;
        j.piece_reserved += pages;
        j.subtree += pages;
        j.theirs += 1;
        true
    }

    /// And has it back.
    pub fn piece_given_back(&mut self, job: usize, pages: u64) {
        let j = &mut self.jobs[job];
        j.reserved -= pages;
        j.promised -= pages;
        j.piece_reserved -= pages;
        j.subtree -= pages;
        j.theirs -= 1;
    }

    fn subtree(&mut self, job: usize, pages: u64, up: bool) {
        let chain: Vec<usize> = self.chain(job).collect();
        for j in chain {
            let n = &mut self.jobs[j].subtree;
            *n = if up { *n + pages } else { *n - pages };
        }
    }

    pub fn lend(&mut self, job: usize, pages: u64) -> Outcome<'static> {
        if self.jobs[job].gone() || self.jobs[job].revoked || pages > self.free {
            return Outcome::Failed;
        }
        if self.limit(job, pages).is_some() {
            return Outcome::AtLimit;
        }
        self.free -= pages;
        self.jobs[job].borrowed += pages;
        self.jobs[job].free += pages;
        self.subtree(job, pages, true);
        Outcome::Done
    }

    fn take_back(&mut self, job: usize, pages: u64) -> Outcome<'static> {
        let j = &mut self.jobs[job];
        if j.gone() || j.revoked {
            assert!(self.raced || self.stale(job), "S knows that it is dying");
            return Outcome::Failed;
        }
        let n = pages.min(j.free).min(j.as_pages());
        j.free -= n;
        j.borrowed -= n;
        self.free += n;
        self.subtree(job, n, false);
        self.seen.taken += n;
        Outcome::Taken(n)
    }

    /// Whether the job's end began in the last of S's ticks, so that S may
    /// not have seen it.
    fn stale(&self, job: usize) -> bool {
        self.jobs[job].began + Ms::from(TICK_MS) >= self.now
    }

    /// The job's end begins, and takes this long.
    pub fn begin_end(&mut self, job: usize, ms: Ms) {
        assert!(!self.jobs.iter().any(|j| j.parent == Some(job) && !j.ended));
        let j = &mut self.jobs[job];
        assert!(!j.gone());
        (j.dying, j.began) = (Some(self.now + ms), self.now);
        // The kernel ends its requests with its threads.
        j.wait = None;
    }

    /// Ends that are over by now.
    fn ends(&mut self) {
        for job in 0..self.jobs.len() {
            let j = &self.jobs[job];
            if !j.ended && j.dying.is_some_and(|at| at <= self.now) {
                self.end(job);
            }
        }
    }

    fn piece_back(&mut self, job: usize, pages: u64) {
        self.jobs[job].borrowed -= pages;
        self.jobs[job].piece_borrowed -= pages;
        self.subtree(job, pages, false);
    }

    fn row(&self, job: usize) -> Option<usize> {
        self.rows.iter().position(|&j| j == Some(job))
    }

    /// The kernel ends a job, with all that it has.
    pub fn end(&mut self, job: usize) {
        assert!(!self.jobs.iter().any(|j| j.parent == Some(job) && !j.ended));
        if let Some(row) = self.row(job) {
            let lent = self.untyped.slots.values_mut();
            for c in lent.filter(|c| c.lent.is_some_and(|l| l.row == row)) {
                c.lent = None;
            }
        }
        let (borrowed, pieces, subtree) = {
            let j = &self.jobs[job];
            (j.as_pages(), j.piece_borrowed, j.subtree)
        };
        self.subtree(job, borrowed + pieces, false);
        self.free += borrowed;
        let reserved = self.jobs[job].reserved;
        assert_eq!(subtree, reserved + borrowed + pieces);
        // The pieces that its manager gave it are no pages of the pool's.
        let reserved = reserved - self.jobs[job].piece_reserved;
        match self.jobs[job].parent {
            None => self.free += reserved,
            Some(p) => {
                let p = &mut self.jobs[p];
                p.free += reserved;
                p.reserved += reserved;
                p.promised += reserved;
            }
        }
        self.jobs[job] = Job {
            parent: self.jobs[job].parent,
            number: self.jobs[job].number,
            ended: true,
            ..Job::default()
        };
    }

    // What a job does.

    /// Threads of the job need this many pages at once, 1 to 3. They take
    /// free ones, or the kernel asks for more.
    pub fn touch(&mut self, job: usize, pages: u32, kind: impl Fn(&mut Job) -> &mut u64) {
        let now = self.now;
        let j = &mut self.jobs[job];
        if j.gone() || j.number.is_none() {
            return;
        }
        if j.free >= pages.into() {
            j.free -= u64::from(pages);
            *kind(j) += u64::from(pages);
        } else if j.wait.is_none() {
            j.seq += 1;
            j.wait = Some(Wait {
                seq: j.seq,
                pages,
                since: now,
                received: None,
                hidden: false,
            });
        }
    }

    /// The job registers, inside the job of this number.
    pub fn register(&mut self, job: usize, within: u32) -> Option<Number> {
        let n = self.server.register(within).ok()?;
        self.jobs[job].number = Some(n);
        self.rows[n.0 as usize & 0xff] = Some(job);
        Some(n)
    }

    /// A call of the job's, at once and past C's accounts.
    pub fn call(&mut self, job: usize, what: Call) -> Reply {
        let n = self.jobs[job].number.expect("registered");
        if let Call::Piece { number, .. } = what {
            self.piece_number = number;
        }
        self.server.call(n, what);
        self.round().expect("an answer")
    }

    pub fn add_pager(&mut self, job: usize, kind: Pager) -> Option<u32> {
        self.adding = true;
        let reply = self.call(job, Call::AddPager);
        self.adding = false;
        let Reply::Pager { place, number } = reply else {
            return None;
        };
        self.jobs[job].pagers.push(PagerAt {
            kind,
            place,
            number,
            asked: None,
            since: self.now,
            last: 0,
            count: 0,
        });
        Some(number)
    }

    /// Whether the job had a pager of this number.
    pub fn remove_pager(&mut self, job: usize, number: u32) -> bool {
        self.jobs[job].pagers.retain(|p| p.number != number);
        self.call(job, Call::RemovePager { pager: number }) == Reply::Removed
    }

    /// The job's piece of this number, and whether it is to be empty.
    pub fn fill(&mut self, job: usize, number: u32, empty: bool) {
        let row = self.row(job);
        for c in self.untyped.slots.values_mut() {
            if let Some(l) = c.lent.as_mut()
                && Some(l.row) == row
                && l.number == number
            {
                l.empty = empty;
            }
        }
    }

    /// Pagers do what they were asked, once it is time.
    fn pagers(&mut self) -> Vec<(usize, u64)> {
        let mut done = Vec::new();
        for (at, job) in self.jobs.iter_mut().enumerate() {
            for p in 0..job.pagers.len() {
                let pager = job.pagers[p];
                let Some(asked) = pager.asked.filter(|a| !a.over && a.at <= self.now) else {
                    continue;
                };
                job.pagers[p].asked.as_mut().unwrap().over = true;
                if let Pager::Honest(_) | Pager::Busy(_) = pager.kind {
                    let mut left = u64::from(asked.evict.pages);
                    let n = left.min(job.clean);
                    job.clean -= n;
                    job.free += n;
                    left -= n;
                    if asked.evict.phase == Phase::Dirty {
                        let n = left.min(job.dirty);
                        job.dirty -= n;
                        job.free += n;
                    }
                }
                if let Pager::Busy(_) = pager.kind {
                    job.clean += job.free;
                    job.free = 0;
                }
                if pager.kind != Pager::Silent {
                    done.push((at, asked.evict.ask));
                }
            }
        }
        done
    }

    // S, W and the clock.

    /// Runs until this time: S's rounds as they are due, its pagers and W.
    pub fn run_until(&mut self, until: Ms) {
        for _ in 0..OPERATIONS {
            self.ends();
            for (job, ask) in self.pagers() {
                if self.jobs[job].ended {
                    continue;
                }
                // It says so through C, like any other call.
                self.server
                    .call(self.jobs[job].number.unwrap(), Call::Done { ask });
                self.round();
            }
            let done = self.work.as_ref().is_some_and(|w| w.at <= self.now);
            let sent = self.unheard();
            if done || sent || self.next_round.is_some_and(|at| at <= self.now) {
                self.round();
                continue;
            }
            let asked = self.jobs.iter().flat_map(|j| &j.pagers);
            let answers = asked.filter_map(|p| p.asked.filter(|a| !a.over).map(|a| a.at));
            let times = answers
                .chain(self.work.as_ref().map(|w| w.at))
                .chain(
                    self.jobs
                        .iter()
                        .filter(|j| !j.ended)
                        .filter_map(|j| j.dying),
                )
                .chain(self.next_round);
            let next = times.min().unwrap_or(until).max(self.now);
            if next > until || self.now == until {
                self.now = until;
                return;
            }
            self.now = next;
        }
        panic!("S has no rest");
    }

    pub fn run(&mut self, ms: Ms) {
        self.run_until(self.now + ms);
    }

    /// Runs until the job's request is answered, for at most this long.
    pub fn wait(&mut self, job: usize, ms: Ms) -> Option<Answer> {
        let until = self.now + ms;
        while self.now < until && self.jobs[job].wait.is_some() {
            self.run(1);
        }
        if self.jobs[job].wait.is_some() {
            return None;
        }
        self.jobs[job].answered.map(|(a, _)| a)
    }

    fn unheard(&self) -> bool {
        let all = self.jobs.iter().filter_map(|j| j.wait);
        all.into_iter().any(|w| w.received.is_none())
    }

    /// One round of S, with all that waits for it.
    pub fn round(&mut self) -> Option<Reply> {
        self.raced = false;
        for j in &mut self.jobs {
            j.ripe = (j.ripe_pages() > 0).then(|| j.ripe.unwrap_or(self.now));
        }
        if self.work.as_ref().is_some_and(|w| w.at <= self.now) {
            let task = self.work.take().unwrap().task;
            let how = self.do_work(task);
            self.server.worked(how);
        }
        for job in 0..self.jobs.len() {
            let Some(wait) = self.jobs[job].wait.filter(|w| w.received.is_none()) else {
                continue;
            };
            let limit = self.limit(job, wait.pages.into());
            let limit_job = limit.and_then(|(j, _)| self.jobs[j].number);
            let w = self.jobs[job].wait.as_mut().unwrap();
            w.received = Some(self.now);
            w.hidden = limit.is_some_and(|(_, up)| up > 0) && limit_job.is_none();
            let request = Request {
                job: self.jobs[job].number.unwrap(),
                seq: wait.seq,
                pages: wait.pages,
                limit_up: limit.map(|(_, up)| up),
                limit_job,
            };
            assert!(self.server.request(request, self.now));
        }
        self.server.begin(self.now);
        let (mut reply, mut actions) = (None, 0);
        while let Some(action) = self.server.next_action() {
            actions += 1;
            assert!(actions <= ACTIONS_IN_ROUND, "a round of over {actions}");
            if self.races > 0 && self.rng.percent(self.races) {
                self.race();
            }
            self.act(action, &mut reply);
        }
        self.seen.rounds += 1;
        self.seen.most_actions = self.seen.most_actions.max(actions);
        self.next_round = self.server.due().map(|d| self.now + d);
        if let Some(Reply::Piece(JobsCopy)) = reply {
            let (_, row, _) = self.untyped.copy.expect("the job's copy");
            self.untyped.send_copy(row, self.piece_number);
        }
        assert_eq!(self.untyped.copy, None, "a copy that nobody sends");
        self.check();
        reply
    }

    /// Something that a job does at just this moment.
    fn race(&mut self) {
        self.raced = true;
        if self.jobs.is_empty() {
            return;
        }
        let at = self.rng.below(self.jobs.len() as u64) as usize;
        let inside = self.jobs.iter().any(|j| j.parent == Some(at) && !j.ended);
        let n = self.rng.below(4) + 1;
        match self.rng.below(10) {
            0 if !inside && self.jobs[at].number.is_some() && !self.jobs[at].gone() => {
                match self.rng.below(2) {
                    0 => self.end(at),
                    _ => self.begin_end(at, 200),
                }
            }
            1..=4 => {
                let j = &mut self.jobs[at];
                let n = n.min(j.free);
                j.free -= n;
                j.clean += n;
            }
            5..=7 => {
                let j = &mut self.jobs[at];
                let n = n.min(j.anonymous);
                j.anonymous -= n;
                j.free += n;
            }
            _ => {
                let number = self.rng.below(40) as u32;
                let empty = self.rng.percent(50);
                self.fill(at, number, empty);
            }
        }
    }

    fn act(&mut self, action: Action, reply: &mut Option<Reply>) {
        let mut pieces = [Listed {
            base: 0,
            is_borrowed: true,
            is_empty: false,
        }; 16];
        let at = |row: usize| self.rows[row].expect("a job in the row");
        let how = match action {
            Action::ReadPool => Outcome::Pool(self.free),
            Action::ReadJob { row } if self.jobs[at(row)].revoked => Outcome::Failed,
            Action::ReadJob { row } => Outcome::Job(self.snapshot(at(row))),
            Action::ListPieces { row, from } => {
                let mut all: Vec<_> = self
                    .untyped
                    .lent()
                    .filter(|(c, l)| l.row == row && c.base >= from)
                    .map(|(c, l)| (c.base, l.empty))
                    .collect();
                all.sort();
                let next = all.get(pieces.len()).map_or(0, |p| p.0);
                all.truncate(pieces.len());
                for (p, (base, is_empty)) in pieces.iter_mut().zip(&all) {
                    (p.base, p.is_empty) = (*base, *is_empty);
                }
                Outcome::Pieces(&pieces[..all.len()], next)
            }
            Action::Lend { row, pages } => {
                let job = at(row);
                let how = if self.fail_lends {
                    Outcome::Failed
                } else {
                    self.lend(job, pages)
                };
                if how == Outcome::Done {
                    let kept = self.kept(job);
                    assert!(self.free >= kept, "it lent another job's floor");
                }
                how
            }
            Action::TakeBack { row, pages } => {
                let job = at(row);
                self.take_back(job, pages)
            }
            Action::Piece { row, step } => self.piece(at(row), row, step),
            Action::Give(original) => {
                let cap = self.untyped.keep.remove(&original.index()).expect("kept");
                assert!(cap.mark <= 4096, "S clears an original");
                self.give(cap);
                Outcome::Done
            }
            Action::Answer { row, seq, answer } => {
                self.answer(at(row), seq, answer);
                Outcome::Done
            }
            Action::Evict(evict) => self.evict(at(evict.row), evict),
            Action::Pressure => {
                self.seen.signals += 1;
                Outcome::Done
            }
            Action::Work(task) => {
                assert!(self.work.is_none(), "W has a task");
                let (low, high) = self.work_ms;
                let takes = low + self.rng.below(high - low + 1);
                self.work = Some(Work {
                    task,
                    at: self.now + takes,
                });
                Outcome::Done
            }
            Action::Reply(r) => {
                assert!(reply.replace(r).is_none(), "two answers to C");
                Outcome::Done
            }
        };
        self.server.did(how);
    }

    fn snapshot(&self, job: usize) -> Snapshot {
        let j = &self.jobs[job];
        Snapshot {
            free: j.free,
            reserved: j.reserved,
            borrowed: j.borrowed,
            piece_reserved: j.piece_reserved,
            piece_borrowed: j.piece_borrowed,
            limit: j.limit,
            subtree: j.subtree,
            dying: j.gone(),
            ended: j.ended,
        }
    }

    fn piece(&mut self, job: usize, row: usize, step: pieces::Step) -> Outcome<'static> {
        if !matches!(step, pieces::Step::Lend { .. }) {
            self.untyped.step(step, row, 0);
            return Outcome::Done;
        }
        let pieces::Step::Lend { piece } = step else {
            unreachable!()
        };
        let bits = self.untyped.slots[&piece.index()].bits;
        let pages = pieces::pages(bits);
        let held = self.untyped.lent().filter(|(_, l)| l.row == row).count();
        // Its record may take a page of the store.
        let inline = held + self.jobs[job].theirs < INLINE_RECORDS;
        let record = u64::from(!inline && self.rng.percent(self.records));
        if self.jobs[job].gone() || record > self.free {
            return Outcome::Failed;
        }
        if self.limit(job, pages + record).is_some() {
            return Outcome::AtLimit;
        }
        assert!(held < PIECES_OF_JOB);
        self.untyped.step(step, row, self.piece_number);
        let j = &mut self.jobs[job];
        j.borrowed += pages + record;
        j.piece_borrowed += pages;
        j.anonymous += record;
        self.free -= record;
        self.subtree(job, pages + record, true);
        self.seen.pieces += 1;
        Outcome::Done
    }

    fn give(&mut self, cap: Cap) {
        self.free += pieces::pages(cap.bits);
        self.pages += pieces::pages(cap.bits);
        self.seen.gives += 1;
        self.untyped.give(cap);
    }

    fn do_work(&mut self, task: Task) -> Ended {
        let given = self.untyped.given.len();
        let lent = match task {
            Task::TakeBack { piece, .. } => self.untyped.slots[&piece.index()].lent,
            _ => None,
        };
        if let Some(job) = lent.and_then(|l| self.rows[l.row])
            && self.jobs[job].gone()
        {
            self.seen.dying += 1;
            return Ended::Dying;
        }
        let how = self.untyped.work(task);
        for &(_, bits) in &self.untyped.given[given..] {
            self.free += pieces::pages(bits);
            self.pages += pieces::pages(bits);
            self.seen.gives += 1;
        }
        match (task, how, lent) {
            (Task::TakeBack { piece, .. }, Ended::Done, Some(l)) => {
                let bits = self.untyped.slots[&piece.index()].bits;
                self.piece_back(self.rows[l.row].unwrap(), pieces::pages(bits));
            }
            (_, Ended::InUse, _) => self.seen.filled += 1,
            _ => {}
        }
        how
    }

    fn evict(&mut self, job: usize, evict: Evict) -> Outcome<'static> {
        assert_eq!(self.jobs[job].number, Some(evict.job));
        assert!((1..=MAX_BATCH_PAGES).contains(&evict.pages));
        assert!(evict.within_ms >= TICK_MS);
        assert!(evict.within_ms <= self.settings.pager_within_ms);
        let (now, waits) = (self.now, self.jobs[job].wait.is_some());
        let above = self.jobs[job].as_pages() > 0;
        assert!(waits || above || self.raced, "it has no excess");
        let mut pagers = self.jobs[job].pagers.iter_mut();
        let Some(p) = pagers.find(|p| p.place == evict.place) else {
            // C may not have moved a new one's endpoint in yet.
            let unknown = self.raced || self.adding || self.jobs[job].gone();
            assert!(unknown, "no such pager");
            return Outcome::Failed;
        };
        if let Some(a) = p.asked {
            let until = a.sent + Ms::from(a.evict.within_ms);
            assert!(
                a.over && p.kind != Pager::Silent || until <= now,
                "two at once"
            );
        }
        let at = match p.kind {
            Pager::Deaf => {
                self.seen.unheard += 1;
                return Outcome::Failed;
            }
            Pager::Honest(ms) | Pager::Busy(ms) => now + ms,
            Pager::Silent | Pager::Liar => now,
        };
        p.count += 1;
        p.last = now;
        p.asked = Some(Asked {
            evict,
            at,
            sent: now,
            over: false,
        });
        self.evicts.push(evict);
        self.seen.evicts += 1;
        Outcome::Done
    }

    fn answer(&mut self, job: usize, seq: u32, answer: Answer) {
        let Some(wait) = self.jobs[job].wait else {
            assert!(self.jobs[job].gone(), "an answer to nothing");
            return;
        };
        assert_eq!(wait.seq, seq, "another request's number");
        let pages = u64::from(wait.pages);
        let took = self.now - wait.since;
        self.seen.longest_wait = self.seen.longest_wait.max(took);
        match answer {
            Answer::Lent | Answer::Freed => {
                let enough = self.jobs[job].free >= pages;
                assert!(enough || self.raced, "{answer:?}, but it has none");
                if answer == Answer::Lent {
                    self.seen.lent += 1;
                } else {
                    self.seen.freed += 1;
                }
            }
            Answer::Refused => {
                self.seen.refused += 1;
                let sure = !self.raced && !wait.hidden && !self.fail_lends;
                if sure && self.limit(job, pages).is_none() {
                    let kept = self.kept(job);
                    assert!(self.free < pages + kept, "refused, but there is enough");
                    let gives = !self.untyped.whole().is_empty();
                    assert!(!gives || took >= 5_000, "refused with a whole original");
                    self.judge(job, pages + kept - self.free, wait.since);
                }
            }
        }
        self.jobs[job].wait = None;
        self.jobs[job].answered = Some((answer, self.now));
    }

    /// A refusal for want of `short` pages. ADR 0058, rule 7 has the server
    /// reclaim before it refuses: so honest pagers were asked, unless that
    /// failed a moment before the job asked.
    fn judge(&mut self, job: usize, short: u64, since: Ms) {
        self.seen.judged += 1;
        let pass = Ms::from(PASS_REST_MS + self.settings.reclaim_within_ms);
        let recent = since.saturating_sub(pass);
        let mut unasked = 0;
        for (at, j) in self.jobs.iter().enumerate() {
            let honest = |p: &PagerAt| matches!(p.kind, Pager::Honest(_)) && p.since < recent;
            let ripe = j.ripe.is_some_and(|since| since < recent);
            let there = at != job && !j.gone() && !j.revoked;
            let known = there && ripe && j.pagers.iter().any(honest);
            if known && j.pagers.iter().all(|p| p.last < recent) {
                unasked += j.ripe_pages();
            }
        }
        assert!(
            unasked < short,
            "refused {short} pages since {since}, at {}: nobody asked for {unasked} clean ones",
            self.now
        );
    }

    /// The root server takes pages, or gives some back.
    pub fn set_free(&mut self, free: u64) {
        self.pages = self.pages + free - self.free;
        self.free = free;
    }

    // What must hold.

    /// What must stay free when this job is lent something.
    pub fn kept(&self, job: usize) -> u64 {
        KEPT_PAGES + self.floors(self.row(job))
    }

    fn floors(&self, but: Option<usize>) -> u64 {
        let borrowed = |j: &Option<usize>| j.map_or(0, |j| self.jobs[j].as_pages());
        let rows = self
            .rows
            .iter()
            .enumerate()
            .filter(|&(r, _)| Some(r) != but);
        rows.map(|(_, j)| FLOOR_PAGES.saturating_sub(borrowed(j)))
            .sum()
    }

    pub fn check(&self) {
        // Every job can have its floor, and so can one that comes later.
        let floors = KEPT_PAGES + self.floors(None);
        assert!(self.free >= floors, "{} free of {floors}", self.free);
        // None is lost, or made from nothing: only an original adds any.
        let theirs = self.jobs.iter();
        let theirs = theirs.map(|j| j.reserved - j.piece_reserved + j.as_pages());
        assert_eq!(self.free + theirs.sum::<u64>(), self.pages);
        for (at, j) in self.jobs.iter().enumerate().filter(|(_, j)| !j.ended) {
            assert_eq!(j.reserved, j.promised, "job {at}'s reservation");
            assert_eq!(j.holding(), j.reserved + j.borrowed, "job {at}");
            assert!(j.subtree <= j.limit, "job {at}'s limit");
            if let Some(w) = j.wait {
                let waited = self.now - w.since;
                assert!(waited <= self.bound, "job {at} waits for {waited} ms");
            }
        }
    }

    /// Every job, and one that registers only now, can borrow its floor.
    /// Nothing else happens meanwhile: a call that raced with something may
    /// say to ask again.
    pub fn check_floors(&mut self) {
        let races = std::mem::take(&mut self.races);
        self.look_at_floors();
        self.races = races;
    }

    fn look_at_floors(&mut self) {
        for job in 0..self.jobs.len() {
            let j = &self.jobs[job];
            let n = FLOOR_PAGES.saturating_sub(j.as_pages());
            if j.gone() || j.number.is_none() || n == 0 || self.limit(job, n).is_some() {
                continue;
            }
            match self.call(job, Call::Pages { count: n as u32 }) {
                Reply::Lent(got) => assert!(got >= n),
                // It ended just now.
                other => assert!(self.jobs[job].gone(), "job {job}: {other:?}"),
            }
        }
        let new = self.make(None, 0, 1 << 30);
        if self.register(new, 0).is_none() {
            self.end(new);
            return;
        }
        let got = self.call(new, Call::Pages { count: 64 });
        let ok = matches!(got, Reply::Lent(n) if n >= 64);
        assert!(ok || self.jobs[new].gone(), "a new job: {got:?}");
        if !self.jobs[new].ended {
            self.end(new);
        }
    }

    pub fn lent_pieces(&self, job: usize) -> Vec<Lent> {
        let row = self.row(job);
        let all = self.untyped.lent().map(|(_, l)| l);
        all.filter(|l| Some(l.row) == row).collect()
    }
}
