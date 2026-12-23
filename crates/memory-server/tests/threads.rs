// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! S, C, W and E over two jobs of one row, in every order of their steps.
//!
//! The rows, the mailboxes and the ring are the real ones, on a kernel for
//! host tests. Each thread is a list of steps, and each step does one thing
//! that another thread could see: a word, a mailbox, or a kernel call. The
//! steps are those of `programs/memory-server/src/`, in the same order. What
//! happens between two steps of a thread is every possible run of the others.
//! Two steps are one, or come at once, only where no other thread can tell
//! ([`World::is_private`]).
//!
//! The root server's thread B registers a job, ends it, and does both again.
//! A process of each job registers a pager at any time after its job's
//! registration, even once the job has ended: the first job's in one test, and
//! the second's in another. The ring has two places more
//! than the row has badges, so C can't always renew a row at once.
//!
//! **States are visited once.** A state is known by all that its future
//! depends on: where each thread is, what the kernel's objects hold, and what
//! the shared types hold. It is reached again by the steps that led to it.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

use aspis_call::accounts::Payer;
use aspis_memory::pieces::{Ended, Task};
use aspis_memory::rows::{Fixed, NotRegistered, Number, PAGERS, Part, Rows, State, Words};
use aspis_memory::server::{Call, Reply};
use aspis_memory::settings::{HANGS_MS, LIVENESS_MS};
use aspis_memory::shared::{Answered, CutOffs, News, Pulse, Shared, Watch};
use aspis_rt::slots::CSlot;
use aspis_session::release::{Given, Releaser, Releases, Ring};
use aspis_session::testing::{Node, Thread};
use aspis_session::{Kernel, Space};
use idl_rt::cap::Rights;

const ALL_RIGHTS: Rights = Rights::READ
    .union(Rights::WRITE)
    .union(Rights::GRANT)
    .union(Rights::GRANT_REPLY);

/// How many jobs the row has, one after the other.
const JOBS: usize = 2;
/// The row's sessions, and the badges that may wait for E before C makes no
/// new one.
const SESSIONS: usize = 2;
const WAIT: u64 = 2;
const PLACES: usize = SESSIONS + WAIT as usize;

/// The most states. A test that finds more has no end.
const MOST: usize = 3_000_000;

const ENDPOINT: u64 = 1;
const TO_S: u64 = 2;
const TO_C: u64 = 3;
const ANSWERED: u64 = 4;
const TO_W: u64 = 5;
const TO_E: u64 = 6;
/// The row's fixed slots.
const JOB: u64 = 10;
const PAGER: u64 = 11;
const SESSION: u64 = 13;
/// What S received: each job's capability.
const ARRIVED: u64 = 20;
/// What C received: each pager's endpoint.
const PAGERS_OWN: u64 = 30;
/// What `register` gave: two sessions for each job.
const GAVE: u64 = 40;

/// What a mutation of the threads does wrong, to show that the test sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrong {
    Nothing,
    /// W is given the row though C isn't done with it.
    DeletesEarly,
    /// C doesn't tell S that a row is renewed.
    NoNewsForS,
    /// S doesn't tell C of a row's end.
    NoNewsForC,
    /// C renews a row and leaves the old sessions in their slots.
    KeepsOld,
    /// S reads its count after it has looked.
    ReadsLate,
}

/// The threads, in the order that their steps are tried.
const S: usize = 0;
const C: usize = 1;
const W: usize = 2;
const E: usize = 3;
const B: usize = 4;
/// The process of each job.
const P: usize = 5;
const THREADS: usize = P + JOBS;
/// Where C keeps the second count that it reads: of S's answers.
const ANSWER: usize = THREADS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FromB {
    Register(usize),
    Unregister(u32),
}

struct World<'w> {
    wrong: Wrong,
    /// Which job's process calls.
    calls: [bool; JOBS],
    k: Thread,
    space: Space,
    shared: &'w Shared,
    rows: Rows<'w>,
    news: News,
    releases: Releases<'w>,
    releaser: Releaser<'w>,
    /// Where each thread is, and the count that it read last.
    at: [u8; THREADS],
    seen: [u64; THREADS + 1],
    // S.
    message: Option<FromB>,
    question: Option<(Number, Call)>,
    working: bool,
    /// The number of the job that S registers.
    registering: Option<(usize, Number)>,
    // B.
    reply: Option<Option<u32>>,
    refused: bool,
    numbers: [u32; JOBS],
    // C.
    queue: Vec<(u64, usize)>,
    serving: usize,
    asked: Option<Number>,
    /// The server's copies of the row's badges.
    kept: Vec<(CSlot, u64)>,
    badges: u64,
    retry: bool,
    // W.
    task: Option<Task>,
    // What came of it.
    pagers: [Option<bool>; JOBS],
}

/// Takes the row that the test is about to its start, and wears the others
/// out.
fn shared() -> Shared {
    let shared = Shared {
        words: Words::at_generations(|row| if row == 0 { 0 } else { u32::MAX }),
        ..Shared::new()
    };
    for row in 1..32 {
        let word = shared.words.get(row).unwrap();
        word.finish(Part::Sessions);
        assert_eq!(word.read().0, State::Worn);
    }
    shared
}

impl<'w> World<'w> {
    fn new(shared: &'w Shared, ring: &'w Ring<PLACES>, (wrong, calls): Case) -> World<'w> {
        let k = Node::new().process();
        k.endpoint(k.slot(ENDPOINT));
        for n in [TO_S, TO_C, ANSWERED, TO_W, TO_E] {
            k.eventcount(k.slot(n));
        }
        let (releases, releaser) = ring.split(k.slot(TO_E)).unwrap();
        let mut w = World {
            wrong,
            calls,
            space: Space::new(&mut k.slots()),
            shared,
            rows: Rows::new(&shared.words),
            news: News::default(),
            releases,
            releaser,
            at: [0; THREADS],
            seen: [0; THREADS + 1],
            message: None,
            question: None,
            working: false,
            registering: None,
            reply: None,
            refused: false,
            numbers: [0; JOBS],
            queue: Vec::new(),
            serving: 0,
            asked: None,
            kept: Vec::new(),
            badges: 0,
            retry: false,
            task: None,
            pagers: [None; JOBS],
            k,
        };
        // C renews every row before it receives anything.
        w.at[C] = 1;
        w
    }

    fn count(&self, eventcount: u64) -> u64 {
        self.k.count(self.k.slot(eventcount)).unwrap()
    }

    fn advance(&self, eventcount: u64) {
        assert!(self.k.advance(self.k.slot(eventcount)));
    }

    fn is_empty(&self, slot: u64) -> bool {
        self.k.holds(self.k.slot(slot)).is_none()
    }

    fn state(&self) -> State {
        self.shared.words.get(0).unwrap().read().0
    }

    /// Whether a thread has a step to do now.
    fn can(&self, t: usize) -> bool {
        let at = self.at[t];
        match t {
            S => at != 0 || self.count(TO_S) > self.seen[S] || self.message.is_some(),
            C if at == 0 => {
                let retry = self.retry && self.releases.waiting() < WAIT;
                self.count(TO_C) > self.seen[C] || !self.queue.is_empty() || retry
            }
            // The one wait of a thread for another's answer.
            C if at == 15 => self.count(ANSWERED) > self.seen[ANSWER],
            C => true,
            W => at != 0 || self.count(TO_W) > self.seen[W],
            E => at != 0 || self.count(TO_E) > self.seen[E],
            B => match at as usize {
                // It asks again after a refusal, and here only when that can
                // help.
                n if n >= 4 * JOBS => false,
                n if n.is_multiple_of(2) => {
                    !self.refused || !n.is_multiple_of(4) || self.state() == State::Stocked
                }
                _ => self.reply.is_some(),
            },
            p => at == 0 && self.numbers[p - P] != 0 && self.calls[p - P],
        }
    }

    /// Whether the thread's next step is nobody else's business: it touches
    /// only what is the thread's own at that point. Such a step comes first,
    /// alone, since its place among the others' steps changes nothing.
    fn is_private(&self, t: usize) -> bool {
        let at = self.at[t];
        match t {
            // It copies the sessions of a row that it has just taken.
            S => matches!(at, 4 | 5),
            // It empties the slots of sessions that are over, and that of an
            // endpoint that S had no place for.
            C => matches!(at, 3 | 4 | 16),
            // It empties the slots of a row that is ending.
            W => matches!(at, 2..=4),
            // It reads that its job is unregistered.
            B => at % 4 == 3,
            _ => false,
        }
    }

    fn step(&mut self, t: usize) {
        match t {
            S => self.s(),
            C => self.c(),
            W => self.w(),
            E => self.e(),
            B => self.b(),
            p => self.p(p - P),
        }
        self.check();
    }

    /// What holds after every step.
    fn check(&self) {
        if self.state() == State::Stocked {
            // Nothing of the last job is left for the next.
            for slot in [JOB, PAGER, PAGER + 1] {
                assert!(self.is_empty(slot), "{slot} of a stocked row");
            }
            self.sessions_are_new();
        }
    }

    fn sessions_are_new(&self) {
        assert_eq!(self.kept.len(), SESSIONS);
        for (n, (_, badge)) in self.kept.iter().enumerate() {
            let there = self.k.holds(self.k.slot(SESSION + n as u64));
            assert_eq!(there.map(|h| h.badge), Some(*badge), "the session {n}");
        }
    }

    fn s(&mut self) {
        let k = &self.k;
        self.at[S] = match self.at[S] {
            // Woken.
            0 => {
                if self.wrong != Wrong::ReadsLate {
                    self.seen[S] = self.count(TO_S);
                }
                1
            }
            // It looks at everything that it is told of. Those who tell it
            // don't wait for each other, so what comes in between could as
            // well have come after.
            1 => {
                self.question = self.shared.calls.asked();
                if let Some(how) = self.shared.work.answered() {
                    assert_eq!(how, Ended::Done);
                    self.rows.deleted(Fixed::Row(0), true);
                    self.working = false;
                }
                self.s_receives()
            }
            // The two copies, and the job's capability to its place.
            at @ (4 | 5) => {
                let (n, _) = self.registering.unwrap();
                let session = u64::from(at - 4);
                let to = k.slot(GAVE + 2 * n as u64 + session);
                self.sessions_are_new();
                let from = k.slot(SESSION + session);
                k.copy(from, to, ALL_RIGHTS).unwrap();
                at + 1
            }
            6 => {
                let (n, number) = self.registering.take().unwrap();
                let from = k.slot(ARRIVED + n as u64);
                k.move_to(from, k.slot(JOB)).unwrap();
                assert!(!self.numbers.contains(&number.0));
                self.reply = Some(Some(number.0));
                7
            }
            7 => match self.question.take() {
                Some((number, call)) => {
                    assert_eq!(call, Call::AddPager);
                    let pager = self.rows.find(number);
                    let pager = pager.map(|row| self.rows.add_pager(row).unwrap());
                    let reply = pager.map_or(Reply::NotRegistered, |(place, number)| {
                        Reply::Pager { place, number }
                    });
                    self.shared
                        .calls
                        .answer(Answered { reply, took: 1 })
                        .unwrap();
                    8
                }
                None => 9,
            },
            8 => {
                self.advance(ANSWERED);
                9
            }
            9 => {
                let early = self.wrong == Wrong::DeletesEarly && self.state() == State::Ending;
                let what = self.rows.next_delete();
                let what = what.or(early.then_some(Fixed::Row(0)));
                match what.filter(|_| !self.working) {
                    Some(what) => {
                        self.working = true;
                        self.shared.work.ask(Task::Delete(what)).unwrap();
                        10
                    }
                    None => 11,
                }
            }
            10 => {
                self.advance(TO_W);
                11
            }
            11 if self.news.is_there(&self.shared.words) => 12,
            11 => self.s_sleeps(),
            _ => {
                if self.wrong != Wrong::NoNewsForC {
                    self.advance(TO_C);
                }
                self.s_sleeps()
            }
        };
    }

    fn s_receives(&mut self) -> u8 {
        match self.message.take() {
            Some(FromB::Register(n)) => match self.rows.register(0) {
                Ok(number) => {
                    assert_eq!(number.row(), 0);
                    self.registering = Some((n, number));
                    4
                }
                Err(NotRegistered::Full) => {
                    self.reply = Some(None);
                    7
                }
                Err(e) => panic!("{e:?}"),
            },
            Some(FromB::Unregister(number)) => {
                assert_eq!(self.rows.unregister(number, true), Ok(0));
                self.reply = Some(Some(0));
                7
            }
            None => 7,
        }
    }

    fn s_sleeps(&mut self) -> u8 {
        if self.wrong == Wrong::ReadsLate {
            self.seen[S] = self.count(TO_S);
        }
        0
    }

    fn c(&mut self) {
        let k = self.k.clone();
        self.at[C] = match self.at[C] {
            0 if self.count(TO_C) > self.seen[C] => {
                self.seen[C] = self.count(TO_C);
                1
            }
            0 if !self.queue.is_empty() => 11,
            // Its timer.
            0 => 1,
            1 => {
                self.retry = false;
                if self.shared.words.to_renew().next().is_some() {
                    2
                } else {
                    0
                }
            }
            // The old sessions end: their badges go to E, and what the row's
            // slots hold is deleted.
            2 => match self.kept.pop() {
                Some((kept, _)) => {
                    assert_eq!(self.releases.give(&k, kept, Payer::SERVER), Given::Given);
                    2
                }
                None => 3,
            },
            at @ (3 | 4) => {
                if self.wrong != Wrong::KeepsOld {
                    assert!(k.delete(k.slot(SESSION + u64::from(at - 3))));
                }
                at + 1
            }
            // The new ones.
            5 | 6 if self.kept.len() == SESSIONS => 8,
            5 | 6 => {
                self.releases.take_back(&self.space);
                if self.releases.waiting() >= WAIT {
                    // Too many wait. It tries again.
                    self.retry = true;
                    self.at[C] = 0;
                    return;
                }
                self.badges += 1;
                let kept = self.space.alloc().expect("a slot for each badge");
                k.mint(k.slot(ENDPOINT), kept, self.badges).unwrap();
                let to = k.slot(SESSION + self.kept.len() as u64);
                if self.wrong != Wrong::KeepsOld || k.holds(to).is_none() {
                    k.copy(kept, to, ALL_RIGHTS).unwrap();
                }
                self.kept.push((kept, self.badges));
                6
            }
            8 => {
                self.shared.words.get(0).unwrap().finish(Part::Sessions);
                9
            }
            9 => {
                if self.wrong != Wrong::NoNewsForS {
                    self.advance(TO_S);
                }
                0
            }
            // A process's call.
            11 => {
                let (badge, n) = self.queue.remove(0);
                self.serving = n;
                let live = self.kept.iter().any(|(_, b)| *b == badge);
                self.asked = self.shared.words.number(0).filter(|_| live);
                match self.asked {
                    Some(number) => {
                        self.shared.calls.ask((number, Call::AddPager)).unwrap();
                        12
                    }
                    None => 16,
                }
            }
            12 => {
                self.advance(TO_S);
                13
            }
            13 => {
                self.seen[ANSWER] = self.count(ANSWERED);
                14
            }
            14 => match self.shared.calls.answered() {
                Some(Answered {
                    reply: Reply::Pager { place, .. },
                    took: 1,
                }) => {
                    let from = k.slot(PAGERS_OWN + self.serving as u64);
                    // A full place refuses it.
                    k.move_to(from, k.slot(PAGER + place as u64)).unwrap();
                    self.pagers[self.serving] = Some(true);
                    self.asked = None;
                    0
                }
                Some(a) => {
                    assert_eq!(a.reply, Reply::NotRegistered);
                    self.asked = None;
                    16
                }
                None => 15,
            },
            15 => 13,
            _ => {
                assert!(k.delete(k.slot(PAGERS_OWN + self.serving as u64)));
                self.pagers[self.serving] = Some(false);
                0
            }
        };
    }

    fn w(&mut self) {
        let k = &self.k;
        self.at[W] = match self.at[W] {
            0 => {
                self.seen[W] = self.count(TO_W);
                1
            }
            1 => {
                self.task = self.shared.work.asked();
                if self.task.is_some() { 2 } else { 0 }
            }
            2 => {
                assert_eq!(self.task.take(), Some(Task::Delete(Fixed::Row(0))));
                assert!(k.delete(k.slot(JOB)));
                3
            }
            at @ (3 | 4) => {
                assert!(k.delete(k.slot(PAGER + u64::from(at - 3))));
                at + 1
            }
            5 => {
                self.shared.work.answer(Ended::Done).unwrap();
                6
            }
            _ => {
                self.advance(TO_S);
                0
            }
        };
    }

    fn e(&mut self) {
        self.at[E] = match self.at[E] {
            0 => {
                self.seen[E] = self.count(TO_E);
                u8::from(self.releaser.step(&self.k))
            }
            _ => u8::from(self.releaser.step(&self.k)),
        };
    }

    /// Of each job: registers it, has its number, ends it, and is told so.
    fn b(&mut self) {
        let n = usize::from(self.at[B]) / 4;
        let next = self.at[B] + 1;
        self.at[B] = match self.at[B] % 4 {
            0 => {
                let k = &self.k;
                let job = k.slot(ARRIVED + n as u64);
                if k.holds(job).is_none() {
                    k.object(job, "aspis.kernel.job_memory", Rights::NONE, false);
                }
                assert_eq!(self.message.replace(FromB::Register(n)), None);
                next
            }
            1 => match self.reply.take().unwrap() {
                Some(number) => {
                    self.numbers[n] = number;
                    self.refused = false;
                    next
                }
                None => {
                    self.refused = true;
                    next - 2
                }
            },
            2 => {
                let ends = FromB::Unregister(self.numbers[n]);
                assert_eq!(self.message.replace(ends), None);
                next
            }
            _ => {
                self.reply = None;
                next
            }
        };
    }

    fn p(&mut self, n: usize) {
        let k = &self.k;
        k.endpoint(k.slot(PAGERS_OWN + n as u64));
        // It calls on what `register` gave for its job. An empty slot is a
        // session that E has ended already.
        let session = k.holds(k.slot(GAVE + 2 * n as u64 + 1));
        self.queue.push((session.map_or(0, |h| h.badge), n));
        self.at[P + n] = 1;
    }

    /// Nobody has anything to do any more.
    fn end(&self) {
        assert_eq!(self.at[B] as usize, 4 * JOBS, "B still waits");
        assert_eq!(
            self.pagers.map(|p| p.is_some()),
            self.calls,
            "a call is lost"
        );
        assert_eq!(self.state(), State::Stocked, "the row isn't stocked");
        assert_eq!(self.releases.waiting(), 0);
        assert_eq!(self.kept.len(), SESSIONS);
        // The slots of the row and of the badges, and nothing of the jobs'.
        let fixed = [ENDPOINT, TO_S, TO_C, ANSWERED, TO_W, TO_E];
        let sessions = [SESSION, SESSION + 1];
        let kept = self.kept.iter().map(|(s, _)| s.address);
        let mut all: Vec<u64> = fixed.into_iter().chain(sessions).chain(kept).collect();
        all.sort_unstable();
        let mut full = self.k.full();
        full.sort_unstable();
        assert_eq!(full, all, "what is left");
    }

    /// What S alone knows of the row, and which end of it S has told C of.
    /// The other rows never change.
    fn rows_own(&self) -> impl std::fmt::Debug {
        let all = format!("{:?}", self.rows);
        let own = all.split("own: [").nth(1).unwrap();
        own.split("Own {").nth(1).unwrap().to_owned()
    }

    fn news_of_row(&self) -> impl std::fmt::Debug {
        let all = format!("{:?}", self.news);
        all.split(',').next().unwrap().to_owned()
    }

    /// All that the state's future depends on.
    fn print(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.at.hash(&mut h);
        // Of a count, only whether it has passed what its reader read.
        let read = [
            (TO_S, S),
            (TO_C, C),
            (ANSWERED, ANSWER),
            (TO_W, W),
            (TO_E, E),
        ];
        for (n, by) in read {
            (self.count(n) > self.seen[by]).hash(&mut h);
        }
        // Which of its slots the server keeps a badge in doesn't matter.
        let held = |address| {
            self.k.holds(CSlot {
                address,
                ..self.k.slot(1)
            })
        };
        let badge = |address| held(address).map(|h| h.badge);
        let (fixed, free): (Vec<u64>, Vec<u64>) = self.k.full().iter().partition(|&&s| s < 128);
        let mut kept: Vec<Option<u64>> = free.into_iter().map(badge).collect();
        kept.sort_unstable();
        kept.hash(&mut h);
        for slot in fixed {
            (slot, badge(slot)).hash(&mut h);
        }
        let kept: Vec<u64> = self.kept.iter().map(|(_, badge)| *badge).collect();
        let more = (
            (&self.message, &self.question, self.working),
            (&self.registering, &self.reply, self.refused, self.numbers),
            (&self.queue, self.serving, &self.asked, kept),
            (self.badges, self.retry, &self.task, &self.pagers),
            (&self.shared, self.news_of_row(), self.rows_own()),
            (self.releases.waiting(), self.space.available()),
        );
        format!("{more:?}").hash(&mut h);
        h.finish()
    }
}

/// What is wrong with the threads, and which jobs' processes call.
type Case = (Wrong, [bool; JOBS]);

/// Does these steps from the start, and gives what can come next and the
/// state's print.
fn run(steps: &[u8], case: Case) -> (Vec<u8>, u64) {
    let (shared, ring) = (shared(), Ring::<PLACES>::new());
    let mut w = World::new(&shared, &ring, case);
    for &t in steps {
        w.step(t.into());
    }
    let mut next: Vec<u8> = (0..THREADS)
        .filter(|&t| w.can(t))
        .map(|t| t as u8)
        .collect();
    if let Some(&t) = next.iter().find(|&&t| w.is_private(t.into())) {
        next = vec![t];
    }
    if next.is_empty() {
        w.end();
    }
    (next, w.print())
}

#[derive(Debug, Default)]
struct Seen {
    states: usize,
    ends: usize,
    longest: usize,
}

fn every_order(case: Case) -> Seen {
    let mut seen = Seen::default();
    let mut known = HashSet::new();
    let (first, print) = run(&[], case);
    known.insert(print);
    let mut open = vec![(Vec::new(), first)];
    while let Some((steps, next)) = open.pop() {
        seen.states += 1;
        seen.longest = seen.longest.max(steps.len());
        seen.ends += usize::from(next.is_empty());
        assert!(seen.states < MOST, "{seen:?}");
        for t in next {
            let mut steps = steps.clone();
            steps.push(t);
            let (next, print) = run(&steps, case);
            if known.insert(print) {
                open.push((steps, next));
            }
        }
    }
    seen
}

#[test]
fn a_call_of_the_first_job() {
    let seen = every_order((Wrong::Nothing, [true, false]));
    println!("{seen:?}");
    assert!(seen.states > 1_000 && seen.ends > 0, "{seen:?}");
}

#[test]
fn a_call_of_the_second_job() {
    let seen = every_order((Wrong::Nothing, [false, true]));
    println!("{seen:?}");
    assert!(seen.states > 1_000 && seen.ends > 0, "{seen:?}");
}

/// The test finds each of these in some order.
#[test]
fn what_is_wrong_is_found() {
    for wrong in [
        Wrong::DeletesEarly,
        Wrong::NoNewsForS,
        Wrong::NoNewsForC,
        Wrong::KeepsOld,
        Wrong::ReadsLate,
    ] {
        let found = std::panic::catch_unwind(|| every_order((wrong, [true, false])));
        let why = found.expect_err("nobody saw it");
        let why = why.downcast_ref::<String>().cloned();
        println!("{wrong:?}: {why:?}");
    }
}

/// Jobs that are cut off while W is busy are all reported, each once.
#[test]
fn every_job_that_is_cut_off_is_reported() {
    let c = CutOffs::new();
    assert_eq!(c.take(), None);
    // Row 0's first job has the number 0.
    let jobs = [0, 31, 5 | 7 << 8, 6 | 7 << 8].map(Number);
    jobs.iter().for_each(|&j| c.put(j));
    let mut seen: Vec<Number> = std::iter::from_fn(|| c.take()).collect();
    seen.sort_by_key(|j| j.0);
    let mut all = jobs;
    all.sort_by_key(|j| j.0);
    assert_eq!(seen, all);
    // Once a row's job has ended, its next one is the news.
    c.put(Number(5 | 8 << 8));
    c.put(Number(5 | 9 << 8));
    assert_eq!(c.take(), Some(Number(5 | 9 << 8)));
    assert_eq!(c.take(), None);
    // A row that there isn't.
    c.put(Number(u32::MAX));
    assert_eq!(c.take(), None);
}

const _: () = assert!(PAGERS == 2);

/// S tells the root server that C hangs once C has left a mark alone for half
/// of the server's time, and no sooner, however long C slept before.
#[test]
fn a_thread_that_hangs_is_told_of() {
    let (pulse, mut s) = (Pulse::new(), Watch::default());
    let half = u64::from(HANGS_MS);
    assert_eq!(2 * half, u64::from(LIVENESS_MS));
    // Nobody asked for a day, and C took no turn.
    let mut now = 86_400_000;
    assert!(s.goes_on(&pulse, now));
    // C is in a turn, and has left the mark alone so far.
    now += half - 1;
    assert!(s.goes_on(&pulse, now));
    assert!(!s.goes_on(&pulse, now + 1));
    // It stays so for as long as C hangs, and no longer.
    assert!(!s.goes_on(&pulse, now + 10 * half));
    pulse.take();
    now += 11 * half;
    assert!(s.goes_on(&pulse, now));
    // A turn that ends between two questions counts, whatever came before.
    for _ in 0..100 {
        pulse.take();
        now += half;
        assert!(s.goes_on(&pulse, now));
    }
    // Two turns of C's between two questions are as good as one.
    pulse.take();
    pulse.take();
    now += half;
    assert!(s.goes_on(&pulse, now));
    assert!(!s.goes_on(&pulse, now + half));
}
