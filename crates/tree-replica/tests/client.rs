// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The source over a session of `aspis.tree/1`, against a real server on the
//! fake kernel whose answers are the model's. Time passes only when something
//! waits, so no test waits for real time.

mod common;
#[path = "common/site.rs"]
mod site;

use std::{cell::RefCell, rc::Rc};

use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    kernel::WaitError,
    testing::{Fault, Op, Thread},
};
use aspis_tree::Key;
use aspis_tree_replica::{
    Next, Pins, Problem, Replica, Roots, Seen,
    bell::{Bell, LOOK},
    client::{CALL, Client, Failure, ROOM, Trouble},
    source::{Both, Refused, Source},
    tree::Held,
};
use aspis_x509::EnterpriseNumber;
use common::{
    BOUNDS, MS,
    authz::{papers::*, records::*},
    model::*,
    papers::Papers,
};
use idl_rt::error::Outcome;
use site::*;

/// A call, in counts.
const COUNTS: u64 = CALL / MS;

/// The eventcounts that the client told of.
type Told = Rc<RefCell<Vec<CSlot>>>;

fn telling() -> (Told, impl FnMut(CSlot) + use<>) {
    let told = Told::default();
    let to = told.clone();
    (told, move |changed| to.borrow_mut().push(changed))
}

type World<F> = Both<Client<'static, Thread, F>, Model>;

/// A program that has a replica over the client, and waits as one does.
struct Program<F> {
    site: Site,
    told: Told,
    /// Of the same sessions. Only [`Program::looks`] uses it.
    bell: Rc<Bell<Thread>>,
    replica: Replica<World<F>>,
}

fn program(site: &Site) -> Program<impl FnMut(CSlot) + use<>> {
    let (told, mut tell) = telling();
    let bell = Rc::new(Bell::new(site.client.clone()));
    let too = bell.clone();
    let tell = move |changed| {
        tell(changed);
        too.tell(changed);
    };
    let world = Both {
        source: site.source(tell),
        clock: site.model.clone(),
    };
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let roots = Roots::new(world, number, &pins, 1).unwrap();
    Program {
        site: site.clone(),
        told,
        bell,
        replica: Replica::new(roots, BOUNDS, 1),
    }
}

impl<F: FnMut(CSlot)> Program<F> {
    /// Steps until nothing is due, each step at the time that it is then.
    /// Gives how long the longest of them took.
    fn settle(&mut self) -> u64 {
        let mut longest = 0;
        for _ in 0..5_000 {
            let now = self.site.now();
            if self.replica.next(now) > Next::At(now) {
                return longest;
            }
            self.replica.step(now);
            longest = longest.max(self.site.now().since(now) / MS);
        }
        panic!("it never comes to rest");
    }

    /// Goes on until it has this epoch, for so many seconds at most: it waits
    /// for the eventcount, and until the replica wants to try again.
    fn until(&mut self, epoch: u64, seconds: u64) {
        let end = self.site.node.now() + seconds * 1_000;
        let k = self.site.client.clone();
        loop {
            // The count first, then the question, then the wait.
            let seen = self.told.borrow().last().copied();
            let seen = seen.and_then(|ec| Some((ec, k.count(ec)?)));
            self.settle();
            if self.epoch() == Some(epoch) {
                return;
            }
            let now = self.site.node.now();
            assert!(now < end, "{:?}", self.replica.problem());
            let Next::At(next) = self.replica.next(self.site.now()) else {
                continue;
            };
            let next = (next.0 / MS + 1).min(end);
            let Some((ec, count)) = seen else {
                k.sleep_until(next);
                continue;
            };
            match k.wait_count(ec, count + 1, Some(next)) {
                Ok(_) => self.replica.changed(),
                Err(WaitError::TimedOut) => {}
                // The run that it was of is gone.
                Err(_) => {
                    k.sleep_until(next);
                }
            }
        }
    }

    /// Goes on as a program does that looks at the eventcount, until it has this
    /// epoch, for so many milliseconds at most.
    #[track_caller]
    fn looks(&mut self, epoch: u64, most: u64) {
        let began = self.site.node.now();
        for _ in 0..50_000 {
            let now = self.site.now();
            if let Next::At(at) = self.bell.next(self.replica.next(now), now)
                && at > now
            {
                if self.epoch() == Some(epoch) {
                    return;
                }
                let took = self.site.node.now() - began;
                assert!(took <= most, "{:?}", self.replica.problem());
                self.site.client.sleep_until(at.0.div_ceil(MS));
                continue;
            }
            self.bell.step(&mut self.replica, now);
        }
        panic!("it never comes to rest");
    }

    fn epoch(&self) -> Option<u64> {
        let tree = self.replica.decide_on(self.site.now());
        tree.ok().map(|tree| tree.epoch())
    }

    /// It has the model's newest tree.
    #[track_caller]
    fn is_whole(&self) {
        let tree = self.replica.decide_on(self.site.now()).unwrap();
        let model = self.site.model.at();
        assert_eq!(tree.epoch(), model.epoch());
        let (records, octets) = (&model.plain().records, tree.size().2);
        assert_eq!(tree.size().1, records.len());
        assert_eq!(octets, records.values().map(Vec::len).sum::<usize>());
        for (path, record) in records {
            assert_eq!(tree.get(path), Ok(Held::Record(record)));
        }
    }
}

fn person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

fn long(len: usize) -> Asks {
    let record = policy("long", len);
    Asks::new([Ask::put(policy_path("long"), record, None)])
}

fn site() -> Site {
    Site::new(&Model::new(Papers::first()))
}

fn failed(outcome: Outcome, error: &'static str) -> Failure {
    let error = Some(error);
    Failure { outcome, error }
}

/// The whole of a page of 8 KiB, records in the page and in parts, and then
/// changes, one of which takes several calls.
#[test]
fn a_replica_reads_the_tree_and_follows_it() {
    let site = site();
    for n in 1..60 {
        site.model.at().make(&person(n));
    }
    site.model.at().make(&long(30_000));
    let mut p = program(&site);
    p.settle();
    assert_eq!((p.epoch(), p.replica.problem()), (Some(61), None));
    p.is_whole();
    let called = site.called();
    // One session, and its eventcount before anything else.
    assert_eq!(called[..3], [BIND, POINTS, NEWEST]);
    assert!(!called[2..].contains(&BIND) && !called[2..].contains(&POINTS));
    assert!(called.iter().filter(|m| **m == LIST).count() >= 2);
    assert_eq!(p.told.borrow().len(), 1);

    for n in 60..70 {
        site.model.at().make(&person(n));
        site.advance();
        p.replica.changed();
        p.settle();
        assert_eq!(p.epoch(), Some(n + 2));
    }
    let set = Asks::new([Ask::put(
        policy_path("other"),
        policy("other", 32_000),
        None,
    )]);
    site.model.at().make(&set);
    p.replica.changed();
    p.settle();
    p.is_whole();
    let called = site.called();
    assert!(!called.contains(&LIST) && !called.contains(&BIND));
    drop(p);
    assert_eq!(site.called(), [CLOSE]);
    site.check();
}

/// Each method says what the model says, also where it refuses.
#[test]
fn every_answer_and_every_refusal_arrives() {
    let site = site();
    site.model.at().make(&person(1));
    site.model.at().make(&long(30_000));
    let mut client = site.source(|_| {});
    let mut model = site.model.clone();
    assert_eq!(client.newest(), model.newest());
    assert_eq!(client.trust(), model.trust());
    for which in [FileKind::ROOT_CERTIFICATE, FileKind::CRL] {
        for from in [0, 7, 100_000] {
            assert_eq!(client.file(which, from), model.file(which, from));
        }
    }
    for from in [0, 8_192, 29_000] {
        assert_eq!(client.changes(3, from), model.changes(3, from));
        let path = policy_path("long");
        assert_eq!(client.record(3, &path, from), model.record(3, &path, from));
    }
    let after = Some(Key::Realm.path().octets());
    assert_eq!(client.list(3, None), model.list(3, None));
    assert_eq!(client.list(3, after), model.list(3, after));
    for n in [1, 2] {
        let path = person_path(n);
        assert_eq!(client.prove(&path), model.prove(&path));
    }
    assert_eq!(client.trouble(), None);

    // What the replica has a use for.
    site.model.at().erased = 2;
    assert_eq!(client.changes(2, 0), Err(Refused::Gone));
    assert_eq!(client.changes(9, 0), Err(Refused::Moved(3)));
    assert_eq!(client.list(2, None), Err(Refused::Moved(3)));
    let absent = client.record(3, &person_path(2), 0);
    assert_eq!(absent, Err(Refused::Absent));
    let absent = client.file(FileKind::NODE_CERTIFICATE, 0);
    assert_eq!(absent, Err(Refused::Absent));
    assert_eq!(client.trouble(), None);
    // And what it only waits for.
    site.model.at().serves = false;
    assert_eq!(client.prove(&person_path(1)), Err(Refused::NotNow));
    assert_eq!(client.trouble(), Some(Trouble::NotNow));
    assert!(client.newest().unwrap().root.is_none());
    assert_eq!(client.trouble(), None, "it goes with the next answer");
    assert_eq!(client.prove(&person_path(1)), Err(Refused::NotNow));
    assert_eq!(client.list(2, None), Err(Refused::Moved(3)));
    assert_eq!(client.trouble(), None, "a refusal is an answer");
    let binds = site.called().iter().filter(|m| **m == BIND).count();
    assert_eq!(binds, 1);
    drop(client);
    site.check();
}

/// The longest answers that the interface has: a page, a part and a
/// certificate.
#[test]
fn an_answer_of_any_length_arrives() {
    let site = site();
    let mut client = site.source(|_| {});
    for len in [1, 800, 900, 1_000, 3_898, 4_096, 8_191, 10_240] {
        site.model.at().papers.tree = (0..len).map(|n| n as u8 | 1).collect();
        assert_eq!(client.trust(), site.model.clone().trust());
    }
    drop(client);
    site.check();
}

/// A grant that opens nothing: no loop, one call each time, and the reason.
#[test]
fn a_role_that_reads_nothing_is_told() {
    let site = site();
    site.script().not_yours = true;
    let mut p = program(&site);
    for _ in 0..20 {
        p.settle();
        let Next::At(next) = p.replica.next(site.now()) else {
            panic!("it doesn't wait");
        };
        site.client.sleep_until(next.0 / MS + 1);
    }
    assert_eq!(p.replica.problem(), Some(Problem::NoAnswer));
    assert!(p.told.borrow().is_empty());
    let called = site.called();
    assert_eq!(called[0], BIND);
    assert_eq!(called.len(), 21);
    assert!(called[1..].iter().all(|m| *m == POINTS));
    // The role changes, and nothing has to start again.
    site.script().not_yours = false;
    p.until(1, 60);

    let mut client = site.source(|_| {});
    site.script().not_yours = true;
    assert_eq!(client.newest(), Err(Refused::NotNow));
    assert_eq!(client.trouble(), Some(Trouble::NotYours));

    // A grant that isn't there at all.
    let (caller, room) = (site.caller(), Vec::leak(vec![0; ROOM]));
    let nothing = site.client.slot(GRANT + 1);
    let mut client = Client::new(&caller, nothing, site.copier(), room, |_| {});
    assert_eq!(client.newest(), Err(Refused::NotNow));
    assert!(matches!(client.trouble(), Some(Trouble::Bind(_))));
}

/// Nobody answers: each step ends within a second, and there are few.
#[test]
fn a_service_that_never_answers_holds_nothing_up() {
    let site = site();
    let mut p = program(&site);
    site.stop();
    let start = site.node.now();
    assert_eq!(p.settle(), COUNTS);
    while site.node.now() < start + 200_000 {
        let next = p.replica.next(site.now());
        let Next::At(next) = next else {
            panic!("it doesn't wait");
        };
        site.client.sleep_until(next.0 / MS + 1);
        assert!(p.settle() <= COUNTS);
    }
    assert_eq!(p.replica.problem(), Some(Problem::NoAnswer));
    let called = site.called();
    assert!((5..=12).contains(&called.len()), "{} calls", called.len());
    assert!(called.iter().all(|m| *m == BIND));
    // It comes, and all is well without anybody's doing.
    site.restart();
    p.until(1, 40);

    // It falls silent later. The tree stands until it is too old.
    p.is_whole();
    let read = site.node.now();
    site.stop();
    p.replica.changed();
    assert!(p.settle() <= COUNTS);
    assert_eq!(p.epoch(), Some(1));
    while p.epoch().is_some() {
        let Next::At(next) = p.replica.next(site.now()) else {
            panic!("it doesn't wait");
        };
        site.client.sleep_until(next.0 / MS + 1);
        assert!(p.settle() <= COUNTS);
    }
    let stood = site.node.now() - read;
    assert!((570_000..=632_000).contains(&stood), "{stood}");
    let stale = p.replica.decide_on(site.now()).err().unwrap();
    assert!((1_000..=30_000).contains(&stale.retry_after_ms));
}

/// The reason of each silence, and that a session outlives it.
#[test]
fn a_late_answer_is_no_answer() {
    let site = site();
    let mut client = site.source(|_| {});
    client.newest().unwrap();
    site.called();
    for (takes, comes) in [(0, true), (COUNTS - 1, true), (COUNTS + 1, false)] {
        site.script().takes = [takes].into();
        let before = site.node.now();
        let got = client.newest();
        assert_eq!(got.is_ok(), comes, "{takes}");
        assert_eq!(site.node.now() - before, takes);
        let late = failed(Outcome::Indeterminate, "deadline_passed");
        let trouble = (!comes).then_some(Trouble::Call(late));
        assert_eq!(client.trouble(), trouble);
    }
    // The answer that came too late is nobody's: the next call gets its own.
    site.model.at().make(&person(1));
    assert_eq!(client.newest(), site.model.clone().newest());
    assert!(!site.called().contains(&BIND));

    // The time is for all that a call needs. A bind takes none here.
    drop(client);
    let mut client = site.source(|_| {});
    site.script().takes = [600, 600].into();
    assert_eq!(client.newest(), Err(Refused::NotNow));
    // The session and its eventcount are there now.
    site.called();
    client.newest().unwrap();
    assert_eq!(site.called(), [NEWEST]);
    drop(client);
    site.check();
}

/// Has the service start again at these calls of the client's, counted from
/// the next one, and each of the calls go so.
fn restarts_at<const N: usize>(site: &Site, calls: [usize; N], fault: Option<Fault>) {
    fn next(site: Site, mut n: usize, calls: Vec<usize>, fault: Option<Fault>) {
        fn a_call(op: &Op) -> bool {
            matches!(op, Op::Call(_))
        }
        let client = site.client.clone();
        client.before(a_call, move || {
            let is_one = calls.contains(&n);
            if is_one {
                site.restart();
            }
            n += 1;
            if calls.iter().any(|call| *call >= n) {
                next(site, n, calls, fault);
            }
            fault.filter(|_| is_one)
        });
    }
    next(site.clone(), 0, calls.into(), fault);
}

/// **At each call of a whole read** the service starts again. Its sessions and
/// its eventcount are gone, and the read goes on.
#[test]
fn a_service_that_starts_again_costs_one_bind() {
    let calls = {
        let site = site_in_parts();
        let mut p = program(&site);
        p.settle();
        p.is_whole();
        site.called().len()
    };
    assert!(calls > 10);
    for n in 0..calls {
        let site = site_in_parts();
        let mut p = program(&site);
        restarts_at(&site, [n], None);
        assert!(p.settle() <= COUNTS);
        // If it was a new session that is gone, the next try is a second
        // later. In any other call the bind comes at once.
        assert_eq!(p.epoch().is_none(), n == 1 || n == 2, "at call {n}");
        p.until(12, 3);
        assert_eq!(p.replica.problem(), None);
        p.is_whole();
        // A grant is as good for the new run, and the first bind too.
        let sessions = if n == 0 { 1 } else { 2 };
        let called = site.called();
        let binds = called.iter().filter(|m| **m == BIND).count();
        assert_eq!(binds, sessions, "at call {n}: {called:?}");
        let told = p.told.borrow().clone();
        // At the second call it was gone before anybody heard of it.
        assert_eq!(told.len(), if n < 2 { 1 } else { 2 }, "at call {n}");
        // The one that was told last is the one that is there.
        let k = &site.client;
        assert_eq!(k.count(*told.last().unwrap()), Some(0));
        drop(p);
        site.check();
    }
}

fn site_in_parts() -> Site {
    let site = site();
    site.model.at().part = 700;
    for n in 1..12 {
        site.model.at().make(&person(n));
    }
    site
}

/// It ends with the call in its hands, again and again: one new bind in a
/// call, and no more.
#[test]
fn a_service_that_keeps_ending_gets_two_calls() {
    let site = site();
    let (told, tell) = telling();
    let mut client = site.source(tell);
    client.newest().unwrap();
    site.called();
    // Only the call that it had is lost. The session asks once more, and
    // hears that it is no session of the new run's.
    restarts_at(&site, [0], Some(Fault::Exit));
    client.newest().unwrap();
    let called = site.called();
    assert_eq!(called, [NEWEST, NEWEST, CLOSE, BIND, POINTS, NEWEST]);
    assert_eq!(told.borrow().len(), 2);

    // It ends in the second one too.
    restarts_at(&site, [0, 5], Some(Fault::Exit));
    assert_eq!(client.newest(), Err(Refused::NotNow));
    let called = site.called();
    let once = [NEWEST, NEWEST, CLOSE, BIND, POINTS];
    assert_eq!(called[..5], once);
    assert_eq!(called[5..], [NEWEST, NEWEST, CLOSE]);
    let ended = failed(Outcome::Indeterminate, "session_ended");
    assert_eq!(client.trouble(), Some(Trouble::Call(ended)));
    assert_eq!(client.changed(), None);
    client.newest().unwrap();
    assert_eq!(client.trouble(), None);
    assert_eq!(told.borrow().len(), 4);

    // The session's own tries end so too, and nobody says that it is over.
    site.called();
    site.client.fault([Fault::Exit; 4]);
    client.newest().unwrap();
    let called = site.called();
    assert_eq!(called[..4], [NEWEST; 4]);
    assert_eq!(called[4..], [CLOSE, BIND, POINTS, NEWEST]);
    drop(client);
    site.check();
}

/// **An epoch that comes between the count and the wait** ends the wait at
/// once, wherever it comes.
#[test]
fn no_change_is_missed() {
    let calls = {
        let site = site();
        let mut p = program(&site);
        p.settle();
        site.model.calls().len()
    };
    for n in 0..calls {
        let site = site();
        let mut p = program(&site);
        let of = site.clone();
        site.model.hook(move |model, number, _| {
            if number == n {
                model.make(&person(1));
                of.advance();
            }
            Fate::Well
        });
        // Without the eventcount it would ask again after 30 s.
        p.until(2, 5);
        p.is_whole();
    }
    // A new run, whose epoch came while nobody served, and whose eventcount
    // never moves: the bind asks for the newest root by itself.
    let site = site();
    let mut p = program(&site);
    p.until(1, 5);
    site.stop();
    site.model.at().make(&person(1));
    site.restart();
    p.until(2, 60);
    assert_eq!(p.told.borrow().len(), 2);
}

/// One look, in counts.
const A_LOOK: u64 = LOOK / MS;

/// **A program that looks at the eventcount** hears of a new epoch at its next
/// look, whatever it does when that comes.
#[test]
fn a_look_misses_no_change() {
    let calls = {
        let site = site();
        let mut p = program(&site);
        p.looks(1, 0);
        site.model.calls().len()
    };
    assert!(calls > 4);
    for n in 0..calls {
        let site = site();
        let mut p = program(&site);
        let of = site.clone();
        site.model.hook(move |model, number, _| {
            if number == n {
                model.make(&person(1));
                of.advance();
            }
            Fate::Well
        });
        p.looks(2, A_LOOK);
        p.is_whole();
        // And of one that comes while it rests.
        site.client.sleep_until(site.node.now() + 7);
        site.model.at().make(&person(2));
        site.advance();
        p.looks(3, A_LOOK);
        site.model.at().make(&person(3));
        site.advance();
        p.looks(4, A_LOOK);
    }
}

/// **A new run of the service, and then a change.** The first run's eventcount
/// never moved, or did, and the new one's stands at 0 as well.
#[test]
fn a_look_tells_a_dead_eventcount_from_one_at_nothing() {
    for moved in [false, true] {
        for rests in [0, 1, 3 * A_LOOK] {
            let site = site();
            let mut p = program(&site);
            p.looks(1, 0);
            let mut epoch = 1;
            if moved {
                site.model.at().make(&person(1));
                site.advance();
                p.looks(2, A_LOOK);
                epoch = 2;
            }
            site.restart();
            // It may have a session with the new run by the time of the change.
            if rests > 0 {
                p.looks(epoch, 0);
                site.client.sleep_until(site.node.now() + rests);
                p.looks(epoch, 0);
            }
            site.model.at().make(&person(9));
            site.advance();
            p.looks(epoch + 1, A_LOOK);
            p.is_whole();
            assert_eq!(p.told.borrow().len(), 2);
        }
    }
    // While nobody serves, it looks at nothing and waits as the replica says.
    let site = site();
    let mut p = program(&site);
    p.looks(1, 0);
    site.stop();
    site.model.at().make(&person(1));
    site.called();
    p.replica.changed();
    let end = site.node.now() + 20_000;
    while site.node.now() < end {
        let now = site.now();
        match p.bell.next(p.replica.next(now), now) {
            Next::At(at) if at > now => {
                site.client.sleep_until(at.0.div_ceil(MS));
            }
            _ => p.bell.step(&mut p.replica, now),
        }
    }
    let called = site.called().len();
    assert!((3..=10).contains(&called), "{called} calls");
}

/// **At each call of a change that is followed** the service starts again, and
/// the new run begins with one more epoch. Its eventcount never moves, and the
/// session may be made for any call.
#[test]
fn a_look_hears_of_what_a_new_run_begins_with() {
    // How many calls the change takes.
    let calls = {
        let site = site_in_parts();
        let mut p = program(&site);
        p.looks(12, 0);
        site.called();
        change_in_parts(&site);
        p.looks(13, A_LOOK);
        site.called()
    };
    assert_eq!(calls[0], NEWEST);
    assert!(calls.iter().any(|call| *call != NEWEST));
    for n in 0..calls.len() {
        let site = site_in_parts();
        let mut p = program(&site);
        p.looks(12, 0);
        change_in_parts(&site);
        fn at(site: Site, n: usize) {
            let client = site.client.clone();
            client.before(
                |op| matches!(op, Op::Call(_)),
                move || {
                    if n > 0 {
                        at(site, n - 1);
                    } else {
                        site.model.at().make(&person(20));
                        site.restart();
                    }
                    None
                },
            );
        }
        at(site.clone(), n);
        p.looks(14, A_LOOK);
        p.is_whole();
        assert_eq!(p.told.borrow().len(), 2, "at call {n}");
        // Then it is quiet again: a look costs no call.
        site.called();
        site.client.sleep_until(site.node.now() + 5 * A_LOOK);
        p.looks(14, 0);
        assert!(site.called().is_empty(), "at call {n}");
    }
}

/// An epoch whose changes come in several parts.
fn change_in_parts(site: &Site) {
    site.model.at().make(&long(3_000));
    site.advance();
}

/// A service that ends at each question for the newest root is asked at the
/// replica's pace, and not at once again and again.
#[test]
fn a_look_doesnt_hurry_after_a_service_that_keeps_ending() {
    fn always(site: Site) {
        let client = site.client.clone();
        assert_eq!(site.grant().address, GRANT);
        client.before(
            // A bind has the same number, on the grant.
            |op| matches!(op, Op::Call(sent) if sent.on != GRANT && sent.method() == NEWEST),
            move || {
                site.restart();
                always(site);
                Some(Fault::Exit)
            },
        );
    }
    let site = site();
    let mut p = program(&site);
    always(site.clone());
    let end = site.node.now() + 20_000;
    for _ in 0..1_000 {
        let now = site.now();
        if site.node.now() >= end {
            break;
        }
        match p.bell.next(p.replica.next(now), now) {
            Next::At(at) if at > now => {
                site.client.sleep_until(at.0.div_ceil(MS));
            }
            _ => p.bell.step(&mut p.replica, now),
        }
    }
    assert!(site.node.now() >= end, "it asks without a pause");
    let binds = site.called().iter().filter(|m| **m == BIND).count();
    assert!((3..=10).contains(&binds), "{binds} binds");
}

/// Whatever it lies in, no tree of its making is used, and the replica says
/// why.
#[test]
fn a_lying_answer_is_never_used() {
    type Lies = fn(Call) -> bool;
    let kinds: [(Lies, Problem); 5] = [
        (|c| c == Call::Newest, Problem::Root),
        (|c| c == Call::Trust, Problem::Certificate),
        (|c| c == Call::File(FileKind::CRL), Problem::Crl),
        (|c| c == Call::List, Problem::WrongTree),
        (
            |c| matches!(c, Call::List | Call::Changes(_)),
            Problem::WrongTree,
        ),
    ];
    for (n, (lies, problem)) in kinds.into_iter().enumerate() {
        let site = site();
        site.model.hook(
            move |_, _, call| {
                if lies(call) { Fate::Wrong } else { Fate::Well }
            },
        );
        let mut p = program(&site);
        for _ in 0..5 {
            p.settle();
            assert_eq!(p.epoch(), None, "{n}");
            assert_eq!(p.replica.problem(), Some(problem), "{n}");
            let Next::At(next) = p.replica.next(site.now()) else {
                panic!("it doesn't wait");
            };
            site.client.sleep_until(next.0 / MS + 1);
        }
        site.model.all_well();
        p.until(1, 60);
        p.is_whole();
    }
    // A capability that is no eventcount.
    let site = site();
    site.script().no_eventcount = true;
    let (told, tell) = telling();
    let mut client = site.source(tell);
    assert_eq!(client.newest(), Err(Refused::NotNow));
    assert!(matches!(client.trouble(), Some(Trouble::Call(_))));
    assert!(told.borrow().is_empty());
    site.script().no_eventcount = false;
    client.newest().unwrap();
    assert_eq!(told.borrow().len(), 1);
    drop(client);
    site.check();
}

/// Any failure of the kernel's, at any operation of a read: no tree but the
/// right one, and it gets there.
#[test]
fn any_single_failure_is_survived() {
    let operations = {
        let site = site();
        let mut p = program(&site);
        site.client.take_ops();
        p.settle();
        site.client.take_ops()
    };
    assert!(operations.len() > 20);
    for fault in Fault::ALL {
        for (n, operation) in operations.iter().enumerate() {
            // A delete that the kernel refuses is a mistake of the kernel's,
            // and ends the process.
            if matches!(operation, Op::Delete(_)) {
                continue;
            }
            let site = site();
            let mut p = program(&site);
            site.client.fault_at(n, fault);
            assert!(p.settle() <= 2 * COUNTS, "{fault:?} at {n}");
            site.client.no_faults();
            assert!(p.epoch().is_none_or(|epoch| epoch == 1));
            if *operation == Op::Unmap {
                // The copier can't be used any more, so no long answer
                // arrives. All that was asked for before may be enough.
                site.client.sleep_until(site.node.now() + 5_000);
                assert!(p.settle() <= COUNTS);
                assert!(p.epoch().is_none_or(|epoch| epoch == 1));
                continue;
            }
            p.until(1, 40);
            p.is_whole();
        }
    }
}
