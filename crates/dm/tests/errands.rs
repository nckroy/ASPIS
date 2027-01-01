// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm asks of managers, on a second thread: against a model of managers
//! that grant, refuse, don't answer, answer late, and end sessions, and of
//! programs that ask without end.
//!
//! Every session that a manager made is counted, whoever has it. So a run can
//! say at each step **who has which, that none is lost, and that none is left
//! after a logout.**

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_dm::{
    errands::{Cause, Errands, Groups, Job, NotYet, Outcome, Wanted, What},
    limits::{
        AHEAD, ANSWER_KEPT, ASK, GROUPS, LENT, OWN_QUESTIONS, PROGRAMS, QUESTIONS, QUEUE_WAIT,
        SESSIONS, SHORT,
    },
};
use common::{MILLISECOND, Reached, Rng, SECOND, runs};

type Mine = Errands<u32, u8>;
type Asked = Result<(u32, u16), NotYet>;

fn wanted(interface: u8) -> Wanted {
    Wanted {
        object: None,
        interface: [interface; 32],
        major: 1,
        minimum_minor: 0,
        groups: Groups::new(["read"]),
    }
}

fn logged_in() -> Mine {
    let mut errands = Mine::new().unwrap();
    errands.log_in();
    errands
}

fn is_later(asked: &Asked) -> bool {
    matches!(asked, Err(NotYet::Later { .. }))
}

fn refused(cause: Cause) -> Asked {
    Err(NotYet::Refused(cause))
}

/// The second thread grants what it is asked for: session 100, and copies.
fn grant(errands: &mut Mine, now: u64, copy: u32) {
    let job = errands.next_job(now).unwrap();
    let outcome = match job.what {
        What::Bind(_) => Outcome::Bound {
            session: 100,
            minor: 3,
            copy: Ok(copy),
        },
        What::Copy(100) => Outcome::Copied(copy),
        other => panic!("{other:?}"),
    };
    assert!(errands.done(now, job.number, outcome));
}

fn closes(errands: &mut Mine, now: u64) -> Vec<u32> {
    let mut all = vec![];
    while errands.to_close() > 0 {
        let job = errands.next_job(now).unwrap();
        assert_eq!(job.deadline, now + SHORT);
        let What::Close(session) = job.what else {
            panic!("{job:?}");
        };
        errands.done(now, job.number, Outcome::Done);
        all.push(session);
    }
    all.sort_unstable();
    all
}

#[test]
fn a_question_is_answered_once_and_the_session_is_kept() {
    let mut errands = logged_in();
    assert!(is_later(&errands.ask(0, 1, &wanted(1))));
    assert!(is_later(&errands.ask(0, 1, &wanted(1))));
    grant(&mut errands, 0, 1);
    assert_eq!(errands.next_answered(), Some(1));
    assert_eq!(errands.next_answered(), None);
    assert_eq!(errands.ask(1, 1, &wanted(1)), Ok((1, 3)));
    // Another program's needs no bind.
    assert!(is_later(&errands.ask(1, 2, &wanted(1))));
    let job = errands.next_job(1).unwrap();
    assert_eq!((job.deadline, &job.what), (1 + SHORT, &What::Copy(100)));
    errands.done(1, job.number, Outcome::Copied(2));
    assert_eq!(errands.ask(1, 2, &wanted(1)), Ok((2, 3)));
    // One with a newer minor does, or with other groups.
    let newer = Wanted {
        minimum_minor: 4,
        ..wanted(1)
    };
    let all = Wanted {
        groups: None,
        ..wanted(1)
    };
    for other in [newer, all] {
        assert!(is_later(&errands.ask(1, 2, &other)));
        let job = errands.next_job(1).unwrap();
        assert_eq!(job.what, What::Bind(other.clone()));
        assert!(errands.done(1, job.number, Outcome::Refused(Cause::NotServed)));
        assert_eq!(errands.ask(1, 2, &other), refused(Cause::NotServed));
    }
}

/// What programs will want is bound while nobody waits, and then nobody waits for
/// the bind.
#[test]
fn sessions_are_bound_ahead() {
    let mut errands = Mine::new().unwrap();
    assert!(!errands.expect(wanted(1)), "nobody is logged in");
    errands.log_in();
    assert!(errands.expect(wanted(1)));
    assert!(errands.expect(wanted(1)));
    assert!(errands.expect(wanted(2)));
    // Whoever waits comes first.
    assert!(is_later(&errands.ask(0, 1, &wanted(3))));
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Bind(wanted(3)));
    errands.done(0, job.number, Outcome::Refused(Cause::Denied));
    // Nobody has the copy that comes with it, so it is closed.
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Bind(wanted(1)));
    let bound = Outcome::Bound {
        session: 100,
        minor: 3,
        copy: Ok(7),
    };
    assert!(!errands.done(0, job.number, bound), "nobody asked for it");
    assert_eq!(errands.sessions(), 1);
    assert!(errands.has(&wanted(1)) && !errands.has(&wanted(2)));
    assert_eq!(closes(&mut errands, 0), [7]);
    // It is there, so it isn't bound again.
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Bind(wanted(2)));
    // One that is refused is told to nobody.
    errands.done(0, job.number, Outcome::Refused(Cause::Denied));
    assert_eq!(errands.next_answered(), Some(1));
    assert_eq!(errands.next_answered(), None);
    assert_eq!(errands.next_job(0), None);
    // The next question needs a copy alone.
    assert!(is_later(&errands.ask(1, 2, &wanted(1))));
    let job = errands.next_job(1).unwrap();
    assert_eq!(job.what, What::Copy(100));
    errands.done(1, job.number, Outcome::Copied(8));
    // There is a bound, and none of it is left after a logout.
    for n in 0..AHEAD as u8 {
        assert!(errands.expect(wanted(10 + n)));
    }
    assert!(!errands.expect(wanted(9)));
    errands.log_out();
    assert!(!errands.has(&wanted(1)));
    errands.log_in();
    closes(&mut errands, 1);
    assert_eq!(errands.next_job(1), None);
}

#[test]
fn groups_are_a_set() {
    let names = |all: &[&str]| Groups::new(all.iter().copied());
    assert_eq!(names(&["b", "a", "b"]), names(&["a", "b"]));
    assert_ne!(names(&["a"]), names(&["a", "b"]));
    let nine: Vec<_> = (0..=GROUPS).map(|n| n.to_string()).collect();
    assert_eq!(Groups::new(nine.iter().map(|n| &**n)), None);
    assert!(Groups::new(nine[1..].iter().map(|n| &**n)).is_some());
    assert_eq!(names(&[&"x".repeat(64)]), None);
    let long = "x".repeat(63);
    assert_eq!(names(&[&long]).unwrap().iter().next(), Some(&*long));
}

#[test]
fn nobody_is_logged_in() {
    let mut errands = Mine::new().unwrap();
    let nobody = Err(NotYet::NobodyIsLoggedIn);
    assert_eq!(errands.ask(0, 1, &wanted(1)), nobody);
    assert_eq!(errands.next_job(0), None);
}

/// A manager that hangs holds up the second thread and nobody else. Each that
/// asks is told in time.
#[test]
fn a_manager_that_never_answers() {
    let mut errands = logged_in();
    for program in 0..QUESTIONS as u16 + 1 {
        assert!(is_later(&errands.ask(0, program, &wanted(1))));
        if program == 0 {
            assert!(errands.next_job(0).is_some());
        }
    }
    let full = errands.ask(0, 99, &wanted(1));
    assert_eq!(full, Err(NotYet::TooManyWait));
    assert_eq!(errands.next_job(0), None, "one at a time");
    assert_eq!(errands.next_time(), Some(ASK));
    assert!(is_later(&errands.ask(ASK - 1, 0, &wanted(1))));
    assert_eq!(errands.ask(ASK, 0, &wanted(1)), refused(Cause::NoAnswer));
    // The second thread isn't back yet, so nothing else begins.
    assert_eq!(errands.next_job(ASK), None);
    assert_eq!(errands.next_time(), Some(QUEUE_WAIT));
    for program in 1..QUESTIONS as u16 + 1 {
        let none = errands.ask(QUEUE_WAIT, program, &wanted(1));
        assert_eq!(none, refused(Cause::NoAnswer));
    }
    // A very late answer is of use to the next that asks.
    let late = Outcome::Bound {
        session: 100,
        minor: 3,
        copy: Ok(1),
    };
    assert!(!errands.done(QUEUE_WAIT, 1, late));
    assert_eq!(closes(&mut errands, QUEUE_WAIT), [1]);
    assert!(is_later(&errands.ask(QUEUE_WAIT, 5, &wanted(1))));
    let job = errands.next_job(QUEUE_WAIT).unwrap();
    assert_eq!(job.what, What::Copy(100));
}

#[test]
fn another_question_takes_the_place_of_the_one_before() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    errands.ask(0, 1, &wanted(2)).unwrap_err();
    assert_eq!(errands.questions(), 1);
    grant(&mut errands, 0, 7);
    // Its answer is there, and it asks for something else.
    errands.ask(0, 1, &wanted(3)).unwrap_err();
    assert_eq!(closes(&mut errands, 0), [7]);
    // It ends while the question is asked.
    let job = errands.next_job(0).unwrap();
    errands.forget(1);
    let bound = Outcome::Bound {
        session: 200,
        minor: 0,
        copy: Ok(8),
    };
    assert!(!errands.done(0, job.number, bound));
    assert_eq!(closes(&mut errands, 0), [8]);
    assert_eq!(errands.sessions(), 2);
}

#[test]
fn an_answer_that_nobody_comes_for_goes() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    grant(&mut errands, 0, 7);
    assert_eq!(errands.next_time(), Some(ANSWER_KEPT));
    errands.time(ANSWER_KEPT);
    assert_eq!(errands.questions(), 0);
    assert_eq!(closes(&mut errands, ANSWER_KEPT), [7]);
}

/// The manager ended a session that dm keeps, since a right was taken away or
/// it began anew. The question keeps its turn, and binds anew.
#[test]
fn a_kept_session_that_ended() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    grant(&mut errands, 0, 1);
    errands.ask(0, 1, &wanted(1)).unwrap();
    errands.ask(0, 2, &wanted(1)).unwrap_err();
    errands.ask(0, 3, &wanted(9)).unwrap_err();
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Copy(100));
    assert!(errands.done(0, job.number, Outcome::Ended));
    assert_eq!(closes(&mut errands, 0), [100]);
    assert!(is_later(&errands.ask(0, 2, &wanted(1))));
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Bind(wanted(1)));
    errands.done(0, job.number, Outcome::Refused(Cause::Denied));
    let denied = errands.ask(0, 2, &wanted(1));
    assert_eq!(denied, refused(Cause::Denied));
}

/// dm asks for the date, and waits for that answer before it asks again. The
/// logout comes while a manager that hangs keeps the second thread busy. The
/// question is asked all the same, or the bar would have no date for good.
#[test]
fn a_logout_drops_no_question_of_dms_own() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    let hangs = errands.next_job(0).unwrap();
    errands.ask_own(7).unwrap();
    errands.log_out();
    assert_eq!(errands.next_job(ASK), None);
    errands.done(ASK, hangs.number, Outcome::Refused(Cause::NoAnswer));
    let job = errands.next_job(ASK).unwrap();
    assert_eq!(job.what, What::Own(7));
    assert!(errands.done(ASK, job.number, Outcome::Done));
    assert_eq!(errands.next_job(ASK), None);
}

#[test]
fn a_logout_ends_all_of_it() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    grant(&mut errands, 0, 1);
    errands.ask(0, 2, &wanted(2)).unwrap_err();
    errands.ask(0, 3, &wanted(3)).unwrap_err();
    for question in 0..OWN_QUESTIONS as u8 {
        errands.ask_own(question).unwrap();
    }
    assert_eq!(errands.ask_own(9), Err(9));
    let job = errands.next_job(0).unwrap();
    assert_eq!(job.what, What::Own(0));
    errands.done(0, job.number, Outcome::Done);
    while let Some(Job { number, what, .. }) = errands.next_job(0) {
        if matches!(what, What::Bind(_)) {
            // The logout comes while a manager is asked.
            errands.log_out();
            assert_eq!((errands.questions(), errands.sessions()), (0, 0));
            let nobody = Err(NotYet::NobodyIsLoggedIn);
            assert_eq!(errands.ask(0, 1, &wanted(1)), nobody);
            // The next person is there before the answer.
            errands.log_in();
            let bound = Outcome::Bound {
                session: 200,
                minor: 0,
                copy: Ok(8),
            };
            assert!(!errands.done(0, number, bound));
            break;
        }
        errands.done(0, number, Outcome::Done);
    }
    assert_eq!(closes(&mut errands, 0), [1, 8, 100, 200]);
    assert_eq!((errands.sessions(), errands.next_job(0)), (0, None));
}

/// A program that crashes closes nothing, so dm closes what it had, and the oldest
/// of a program that has too many.
#[test]
fn what_a_program_had_is_closed_when_it_has_ended() {
    let mut errands = logged_in();
    let look = |errands: &mut Mine, copy, outcome| {
        let job = errands.next_job(0).unwrap();
        assert_eq!(job.what, What::Look(copy));
        assert!(errands.done(0, job.number, outcome));
    };
    let most = LENT as u32;
    (1..=most).for_each(|copy| errands.lend(1, copy));
    errands.lend(2, 50);
    assert_eq!(errands.next_job(0), None);
    // One more, and dm looks which of those before are over.
    errands.lend(1, 9);
    look(&mut errands, 1, Outcome::Done);
    look(&mut errands, 2, Outcome::Ended);
    assert_eq!(closes(&mut errands, 0), [2]);
    (3..=most).for_each(|copy| look(&mut errands, copy, Outcome::Done));
    assert_eq!((errands.next_job(0), errands.lent()), (None, LENT + 1));
    // None of them is over now, so the oldest goes.
    errands.lend(1, 10);
    look(&mut errands, 1, Outcome::Done);
    (3..=most).for_each(|copy| look(&mut errands, copy, Outcome::Done));
    look(&mut errands, 9, Outcome::Done);
    assert_eq!(closes(&mut errands, 0), [1]);
    errands.forget(1);
    assert_eq!(closes(&mut errands, 0), [3, 4, 9, 10]);
    assert_eq!(errands.lent(), 1);
    // The logout is the end of them too.
    errands.log_out();
    assert_eq!((closes(&mut errands, 0), errands.lent()), (vec![50], 0));
}

/// So many sessions are kept. The one that wasn't used for longest goes.
#[test]
fn sessions_are_kept_within_a_bound() {
    let mut errands = logged_in();
    let mut ask = |interface: u8, session: u32| {
        errands.ask(0, 1, &wanted(interface)).unwrap_err();
        let job = errands.next_job(0).unwrap();
        let outcome = match job.what {
            What::Bind(_) => Outcome::Bound {
                session,
                minor: 0,
                copy: Ok(1_000 + session),
            },
            What::Copy(_) => Outcome::Copied(1_000 + session),
            other => panic!("{other:?}"),
        };
        errands.done(0, job.number, outcome);
        errands.ask(0, 1, &wanted(interface)).unwrap();
        (errands.sessions(), errands.to_close())
    };
    for n in 0..SESSIONS {
        assert_eq!(ask(n as u8, n as u32), (n + 1, 0));
    }
    assert_eq!(ask(0, 0), (SESSIONS, 0));
    assert_eq!(ask(200, 200), (SESSIONS, 1));
    assert_eq!(closes(&mut errands, 0), [1]);
}

/// The outcome of one job says nothing of the next.
#[test]
fn an_outcome_is_of_its_own_job() {
    let mut errands = logged_in();
    errands.ask(0, 1, &wanted(1)).unwrap_err();
    errands.ask(0, 2, &wanted(2)).unwrap_err();
    let first = errands.next_job(0).unwrap().number;
    assert!(errands.done(0, first, Outcome::Refused(Cause::Denied)));
    let second = errands.next_job(0).unwrap().number;
    assert!(!errands.done(0, first, Outcome::Refused(Cause::Denied)));
    assert!(is_later(&errands.ask(0, 2, &wanted(2))));
    assert!(errands.done(0, second, Outcome::Refused(Cause::Failed)));
    assert_eq!(errands.ask(0, 2, &wanted(2)), refused(Cause::Failed));
}

/// What a manager's session is worth now.
#[derive(Clone, Debug)]
struct Made {
    login: u32,
    wanted: Wanted,
    /// The manager has ended it, and with it each copy.
    ended: bool,
}

/// The managers, and all that they ever made that isn't closed.
struct Managers {
    next: u32,
    /// Sessions and copies by their names. A copy has the session it is of.
    live: BTreeMap<u32, (u32, Made)>,
    /// The copies that programs have closed, and dm will close once more.
    closed: BTreeSet<u32>,
}

impl Managers {
    fn make(&mut self, made: Made, of: Option<u32>) -> u32 {
        self.next += 1;
        self.live.insert(self.next, (of.unwrap_or(self.next), made));
        self.next
    }

    /// The outcome of a job, and which of its sessions exist from now on.
    fn answer(
        &mut self,
        what: &What<u32, u8>,
        login: u32,
        rng: &mut Rng,
        reached: &mut Reached,
    ) -> Outcome<u32> {
        match what {
            What::Bind(_) if rng.one_in(4) => {
                reached.add("refused");
                let causes = [
                    Cause::Denied,
                    Cause::NoSuchObject,
                    Cause::NotServed,
                    Cause::NoAnswer,
                    Cause::Failed,
                ];
                Outcome::Refused(*rng.pick(&causes))
            }
            What::Bind(wanted) => {
                let made = Made {
                    login,
                    wanted: wanted.clone(),
                    ended: false,
                };
                let session = self.make(made.clone(), None);
                let copy = if rng.one_in(9) {
                    Err(Cause::Failed)
                } else {
                    Ok(self.make(made, Some(session)))
                };
                reached.add("bound");
                Outcome::Bound {
                    session,
                    minor: wanted.minimum_minor + rng.below(3) as u16,
                    copy,
                }
            }
            What::Copy(session) => {
                let (_, made) = self.live[session].clone();
                if made.ended {
                    reached.add("a kept one ended");
                    return Outcome::Ended;
                }
                reached.add("copied");
                Outcome::Copied(self.make(made, Some(*session)))
            }
            What::Close(session) => {
                // dm closes each once, also one that its program has closed.
                let there = self.live.remove(session).is_some();
                assert!(there || self.closed.remove(session), "closed twice");
                Outcome::Done
            }
            What::Look(copy) => {
                let made = self.live.get(copy).map(|(_, made)| made);
                assert!(made.is_some() || self.closed.contains(copy));
                match made {
                    // It never answers.
                    Some(_) | None if rng.one_in(5) => Outcome::Done,
                    Some(made) if !made.ended => Outcome::Done,
                    _ => {
                        reached.add("one is over");
                        Outcome::Ended
                    }
                }
            }
            What::Own(_) => Outcome::Done,
        }
    }

    /// A manager ends a session: a right was taken away, or it began anew.
    fn end(&mut self, session: u32) {
        for (of, made) in self.live.values_mut() {
            made.ended |= *of == session;
        }
    }
}

/// The second thread, in the middle of a job.
struct Busy {
    job: Job<u32, u8>,
    login: u32,
    until: u64,
}

fn some_wanted(rng: &mut Rng) -> Wanted {
    Wanted {
        object: rng.one_in(3).then(|| [rng.below(3) as u8; 32]),
        interface: [rng.below(5) as u8; 32],
        major: 1 + rng.below(2) as u16,
        minimum_minor: rng.below(3) as u16,
        groups: (!rng.one_in(3)).then(|| {
            let all = ["read", "write", "control"];
            Groups::new(all[..rng.below(4)].iter().copied()).unwrap()
        }),
    }
}

fn run(seed: u64) -> Reached {
    let (rng, reached) = (&mut Rng(seed), &mut Reached::default());
    // A quarter of the runs is long, and calm: two programs, one login, and little
    // that goes wrong, so that a program gets many copies.
    let is_long = seed.is_multiple_of(4);
    let mut errands = logged_in();
    let mut managers = Managers {
        next: 0,
        live: BTreeMap::new(),
        closed: BTreeSet::new(),
    };
    let (mut now, mut login) = (0, 0);
    let mut busy: Option<Busy> = None;
    // Which program waits for what, since when, and when it asked last. And the
    // copies that shells hold.
    let mut asked: BTreeMap<u16, (Wanted, u64, u64)> = BTreeMap::new();
    let mut shells: BTreeMap<u32, u16> = BTreeMap::new();
    for _ in 0..if is_long { 2_400 } else { 600 } {
        now += match rng.below(12) {
            0 if rng.one_in(if is_long { 40 } else { 4 }) => rng.next() % (3 * SECOND),
            _ => rng.next() % (30 * MILLISECOND),
        };
        match rng.below(20) {
            0 if !is_long && rng.one_in(5) => {
                errands.log_out();
                assert_eq!((errands.questions(), errands.sessions()), (0, 0));
                assert_eq!(
                    errands.ask(now, 1, &wanted(1)),
                    Err(NotYet::NobodyIsLoggedIn)
                );
                login += 1;
                errands.log_in();
                asked.clear();
                // What the shells had is no longer theirs.
                shells.clear();
                reached.add("logged out");
            }
            0 if !is_long || rng.one_in(9) => {
                let program = rng.below(PROGRAMS) as u16;
                errands.forget(program);
                asked.remove(&program);
                // It crashed, and closed nothing.
                let had = shells.len();
                shells.retain(|_, of| *of != program);
                if shells.len() < had {
                    reached.add("a program ended with a copy");
                }
            }
            1 if !is_long || rng.one_in(9) => {
                let sessions: Vec<_> = managers.live.keys().copied().collect();
                if !sessions.is_empty() {
                    managers.end(*rng.pick(&sessions));
                }
            }
            2 => {
                let _ = errands.ask_own(rng.next() as u8);
                errands.expect(some_wanted(rng));
            }
            3..=11 => {
                let all = if is_long { 2 } else { PROGRAMS };
                let program = rng.below(all) as u16;
                // Mostly what it asked for before.
                let before = asked.get(&program).filter(|_| !rng.one_in(6)).cloned();
                let wanted = before
                    .as_ref()
                    .map_or_else(|| some_wanted(rng), |(w, ..)| w.clone());
                match errands.ask(now, program, &wanted) {
                    Ok((copy, minor)) => {
                        let (_, made) = &managers.live[&copy];
                        assert_eq!(made.login, login, "another person's session");
                        assert_eq!(
                            (made.wanted.interface, made.wanted.object),
                            (wanted.interface, wanted.object)
                        );
                        assert_eq!(made.wanted.groups, wanted.groups, "more than asked for");
                        assert_eq!(made.wanted.major, wanted.major);
                        assert!(minor >= wanted.minimum_minor);
                        errands.lend(program, copy);
                        assert!(shells.insert(copy, program).is_none(), "given twice");
                        asked.remove(&program);
                        reached.add("answered");
                    }
                    Err(NotYet::Later { .. }) => {
                        // An answer that it didn't come for is gone.
                        let before = before.filter(|(.., last)| now - last < ANSWER_KEPT);
                        let since = before.map_or(now, |(_, since, _)| since);
                        assert!(now - since < QUEUE_WAIT + ASK, "it waits for ever");
                        asked.insert(program, (wanted, since, now));
                    }
                    Err(NotYet::TooManyWait) => {
                        asked.remove(&program);
                        reached.add("too many wait");
                    }
                    Err(NotYet::Refused(cause)) => {
                        asked.remove(&program);
                        reached.add(format!("{cause:?}"));
                    }
                    Err(NotYet::NobodyIsLoggedIn) => panic!(),
                }
            }
            _ => match busy.take() {
                None => {
                    if let Some(job) = errands.next_job(now) {
                        let lasts = match rng.below(if is_long { 240 } else { 12 }) {
                            // It never answers, and the call's deadline ends it.
                            0 => job.deadline - now,
                            // Or its thread is late as well.
                            1 => job.deadline - now + rng.next() % (4 * SECOND),
                            _ => rng.next() % (20 * MILLISECOND),
                        };
                        assert_eq!(errands.next_job(now), None, "two at once");
                        busy = Some(Busy {
                            job,
                            login,
                            until: now + lasts,
                        });
                    }
                }
                Some(b) if b.until <= now => {
                    let what = &b.job.what;
                    let outcome = managers.answer(what, b.login, rng, reached);
                    if now >= b.job.deadline {
                        reached.add("late");
                    }
                    let logged_out = b.login != login;
                    let before = errands.to_close();
                    let is_open = matches!((what, &outcome), (What::Look(_), Outcome::Done));
                    let wanted = errands.done(now, b.job.number, outcome.clone());
                    if is_open && errands.to_close() > before {
                        reached.add("one copy too many");
                    }
                    if logged_out {
                        assert!(!wanted);
                        reached.add("late, after a logout");
                    }
                    // Anybody can say so once more, with nothing in it.
                    assert!(!errands.done(now, b.job.number, Outcome::Done));
                }
                other => busy = other,
            },
        }
        assert!(errands.is_bounded());
        assert!(errands.sessions() <= SESSIONS && errands.questions() <= PROGRAMS);
        // Each session is with a shell or here, and none is lost.
        let here = managers.live.len() - shells.len();
        let most = errands.sessions() + errands.to_close() + errands.questions() + 1;
        let most = most + errands.lent();
        assert!(here <= most, "{here} sessions, and {most} have a place");
        // Shells close theirs, whenever they like, if dm hasn't.
        shells.retain(|copy, _| managers.live.contains_key(copy));
        if rng.one_in(if is_long { 400 } else { 8 })
            && let Some((copy, _)) = shells.pop_first()
        {
            managers.live.remove(&copy).unwrap();
            managers.closed.insert(copy);
        }
    }
    // A logout, and all that is left is closed.
    if let Some(b) = busy {
        let outcome = managers.answer(&b.job.what, b.login, rng, reached);
        errands.log_out();
        assert!(!errands.done(now, b.job.number, outcome));
    }
    errands.log_out();
    while let Some(job) = errands.next_job(now) {
        assert!(matches!(job.what, What::Close(_) | What::Own(_)), "{job:?}");
        let outcome = managers.answer(&job.what, login, rng, reached);
        errands.done(now, job.number, outcome);
    }
    assert!(
        managers.live.is_empty(),
        "a session is left after the logout"
    );
    assert!(managers.closed.is_empty() && errands.lent() == 0);
    std::mem::take(reached)
}

#[test]
fn no_session_is_lost_or_given_to_somebody_else() {
    let mut reached = Reached::default();
    for seed in 0..runs(20_000) {
        match std::panic::catch_unwind(|| run(seed)) {
            Ok(all) => reached.join(all),
            Err(_) => panic!("seed {seed}"),
        }
    }
    reached.all(
        50,
        &[
            "Denied",
            "Failed",
            "NoAnswer",
            "NoSuchObject",
            "NotServed",
            "a kept one ended",
            "a program ended with a copy",
            "answered",
            "bound",
            "copied",
            "late",
            "late, after a logout",
            "logged out",
            "one copy too many",
            "one is over",
            "refused",
            "too many wait",
        ],
    );
}

/// Whoever asks late still sees that there was a logout.
#[test]
fn each_logout_makes_a_new_number() {
    let mut errands = Mine::new().unwrap();
    let first = errands.login();
    errands.log_in();
    assert_eq!(errands.login(), first);
    errands.log_out();
    errands.log_in();
    assert!(errands.is_logged_in());
    assert!(errands.login() > first);
    let second = errands.login();
    errands.log_out();
    errands.log_out();
    assert!(errands.login() > second);
}
