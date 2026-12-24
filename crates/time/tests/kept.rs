// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service with its keeper, as they run in two threads: the service
//! behind its server, and the keeper with a session of a small storage
//! server, all on the fake kernel. A confirmed time is there in the next run,
//! nobody who asks for the date waits for the disk, and one session is kept.
//!
//! The fake kernel has one thread, so what is between the two is tried by two
//! real threads too, without a kernel.

#[path = "common/real.rs"]
#[allow(dead_code)] // It needs only a part of it.
mod real;
#[path = "common/store.rs"]
mod store;

use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::time::{
    control::v1::{
        Server as _, methods as m,
        types::{Problem, StoreState},
    },
    v1::types::State,
};
use aspis_object_id::Uuid;
use aspis_session::testing::{Node, Thread};
use aspis_time::{
    Date, SECOND,
    keeper::{CALL, FIRST_DELAY, Failure, Found, Identity, LAST_DELAY, Store, Wait},
    kept::{Keeping, Kept, LOOK, Places},
    record::{RECORD_MAX, Record},
    service::{Outside, TimeService},
    stored::Stored,
};
use idl_rt::{
    channel::{Ctx, SessionState},
    view::Unknown,
};
use real::{BEFORE_FLOOR, BUILD, CLOCK, Control, Read, World, after};
use store::{Asked, How, NODE, S, Storage, moment};

const ALL: &[&str] = &["source", "confirm", "network", "realm"];
const DAY: i64 = 86_400;

/// A node with an identity.
struct Itself;

impl Identity for Itself {
    fn changes(&mut self) -> u64 {
        0
    }

    fn node(&mut self, _: u64) -> Result<Option<Uuid>, Failure> {
        Ok(Some(NODE))
    }
}

fn places() -> &'static Places {
    Box::leak(Box::default())
}

/// One run of the time service, on a disk with this record.
struct Run {
    node: Node,
    w: World,
    storage: Storage,
    keeping: Keeping<'static>,
    stored: Stored<'static, Thread>,
    /// When the keeper wakes by itself, in counts, and the jobs that it was
    /// woken for.
    until: Option<u64>,
    woken: u32,
}

impl Run {
    fn new(has: Option<Vec<u8>>) -> Run {
        let node = Node::new();
        let places = places();
        let storage = Storage::new(&node, has);
        let mut r = Run {
            w: World::kept(node.clone(), places),
            keeping: Keeping::new(places),
            stored: Stored::new(&storage.caller(), storage.grant()),
            storage,
            node,
            until: None,
            woken: 0,
        };
        r.keep();
        r
    }

    /// The keeper's turns, until it waits.
    fn keep(&mut self) {
        for _ in 0..40 {
            self.woken = self.w.inside.borrow().woken();
            let now = moment(self.node.now());
            let wait = self.keeping.turn(now, &mut self.stored, &mut Itself);
            if let Wait::For { until, changes } = wait {
                assert_eq!(changes, None, "the node has its identity");
                self.until = until.map(|at| at.div_ceil(moment(1)));
                return;
            }
        }
        panic!("the keeper doesn't rest");
    }

    /// The service ends and starts again. The storage server goes on.
    fn again(&mut self) {
        let places = places();
        self.w = World::kept(self.node.clone(), places);
        self.keeping = Keeping::new(places);
        self.stored = Stored::new(&self.storage.caller(), self.storage.grant());
        self.keep();
    }

    /// Lets so many counts pass, with the turns of both.
    fn pass(&mut self, counts: u64) {
        let end = self.node.now() + counts;
        while self.node.now() < end {
            let next = self.until.unwrap_or(end).min(end).max(self.node.now());
            let step = (next - self.node.now()).min(S / 10);
            self.w.pass(moment(step));
            let woken = self.w.inside.borrow().woken() != self.woken;
            if woken || self.until.is_some_and(|at| at <= self.node.now()) {
                self.keep();
            }
        }
    }

    /// The root server's `stop`, with a call that ends after so many counts.
    /// The keeper has its turns, or hangs.
    fn stop(&mut self, within: Option<u64>, hangs: bool) -> Result<(), u32> {
        let Run {
            node,
            w,
            keeping,
            stored,
            ..
        } = self;
        let by = within.map(|n| node.now() + n);
        let mut wait = |until: u64| {
            for _ in 0..40 {
                let now = moment(node.now());
                if hangs || keeping.turn(now, stored, &mut Itself) != Wait::No {
                    break;
                }
            }
            node.pass(until.saturating_sub(node.now()));
        };
        w.inside.borrow_mut().stop(by, &mut wait)
    }

    fn client(&mut self) -> (Control, Read) {
        let c = self.w.client(CLOCK, &["read"], ALL);
        (Control::new(&c), Read::new(&c))
    }

    /// The hardware clock is read, and says this many seconds after the
    /// build.
    fn read(&self, c: &mut Control, seconds: i64) {
        let now = self.node.now();
        assert_eq!(c.submit(after(seconds), SECOND, now, now), Ok(()));
    }

    fn record(&self) -> Record {
        Record::decode(&self.storage.octets().expect("a record")).expect("a good one")
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.storage.stop(&self.node);
    }
}

/// Runs the first run up to a trusted clock on the disk.
fn confirmed() -> Vec<u8> {
    use Asked::*;
    let mut r = Run::new(None);
    let (mut control, mut reader) = r.client();
    // There is no object to commit, so none is read.
    assert_eq!(r.storage.asked(), [Bind, Commit]);
    r.pass(2 * S);
    let s = control.clock().unwrap();
    assert_eq!((s.store, s.trust_stored), (StoreState::READY, false));

    let days = 30 * DAY;
    r.read(&mut control, days);
    let at = r.node.now();
    assert_eq!(control.confirm(after(days), at, false), Ok(1));
    assert!(reader.now().is_ok(), "at once");
    assert_eq!(control.clock().unwrap().durable, 0, "not on the disk yet");
    r.pass(2 * S);
    // The object is made once, and isn't left open.
    assert_eq!(r.storage.asked(), [Write, Create, Close, Write, Commit]);
    assert!(!r.storage.volume().open);
    assert_eq!(
        r.storage.sessions(),
        1,
        "the one of the page errors is closed"
    );
    r.storage.check(1);
    let s = control.clock().unwrap();
    assert_eq!((s.durable, s.trust_stored), (1, false));

    // The next reading proves the clock's offset.
    r.read(&mut control, days + 2);
    r.pass(2 * S);
    assert_eq!(r.storage.asked(), [Write, Commit]);
    let s = control.clock().unwrap();
    assert_eq!((s.durable, s.trust_stored), (1, true));
    let record = r.record();
    assert!(record.trust.is_some());
    assert!((BUILD + days - 1..=BUILD + days).contains(&record.floor));
    r.storage.octets().unwrap()
}

/// What a person vouched for holds after a restart with nobody's help, and
/// only for a clock that wasn't set back meanwhile.
#[test]
fn a_confirmed_time_is_there_in_the_next_run() {
    let octets = confirmed();
    let floor = Record::decode(&octets).unwrap().floor;

    let mut r = Run::new(Some(octets.clone()));
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    let s = control.clock().unwrap();
    assert!(s.trusted && s.trust_stored);
    assert_eq!((s.confirmed, s.durable), (0, 0));
    assert_eq!(reader.now(), Err(State::UNSET), "no reading yet");
    r.read(&mut control, 31 * DAY);
    let (time, uncertainty) = reader.now().unwrap();
    let off = time - i128::from(31 * DAY) * i128::from(SECOND);
    assert!(off.unsigned_abs() <= uncertainty.into(), "{off}");
    assert!(uncertainty <= 3 * SECOND);
    let is = reader.status().2 / i128::from(SECOND) + i128::from(BUILD);
    assert!(is >= floor.into());
    // After an hour the floor is written, though nobody asks.
    for n in 1..=361 {
        r.pass(10 * S);
        r.read(&mut control, 31 * DAY + 10 * n);
    }
    r.pass(2 * S);
    let hour = r.record().floor - (BUILD + 31 * DAY);
    assert!((3_580..=3_610).contains(&hour), "{hour}");
    assert!(r.record().trust.is_some());

    let mut r = Run::new(Some(octets));
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    r.read(&mut control, 29 * DAY);
    assert_eq!(reader.now(), Err(State::UNSET));
    let s = control.clock().unwrap();
    assert_eq!(s.problem, Some(Problem::BEFORE_FLOOR));
    let at = r.node.now();
    let r = control.confirm(after(29 * DAY), at, false);
    assert_eq!(r, Err(BEFORE_FLOOR));
}

/// The realm's time is there in the next run, which knows whose it was, and
/// the floor waits for the realm's next answer.
#[test]
fn the_realm_s_time_is_there_in_the_next_run() {
    let mut r = Run::new(None);
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY);
    let ask = |r: &Run, control: &mut Control, seconds| {
        control.realm_says(after(seconds), 0, r.node.now())
    };
    assert_eq!(ask(&r, &mut control, 30 * DAY), Ok((1, None)));
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY + 2);
    r.pass(2 * S);
    let s = control.clock().unwrap();
    assert_eq!((s.durable, s.trust_stored, s.hops), (1, true, 1));
    assert_eq!((r.record().hops, reader.hops()), (1, Some(1)));
    let octets = r.storage.octets().unwrap();
    let floor = r.record().floor;

    let mut r = Run::new(Some(octets));
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    let mut start = 31 * DAY;
    r.read(&mut control, start);
    assert_eq!(reader.hops(), Some(1));
    let hour = |r: &mut Run, control: &mut Control, start: &mut i64| {
        for _ in 0..361 {
            r.pass(10 * S);
            *start += 10;
            r.read(control, *start);
        }
        r.pass(S);
        *start += 1;
    };
    hour(&mut r, &mut control, &mut start);
    assert_eq!(r.record().floor, floor);
    let within = ask(&r, &mut control, start);
    assert_eq!(within, Ok((0, None)), "it agrees");
    r.pass(2 * S);
    assert!(r.record().floor > BUILD + 31 * DAY);
}

/// A run of the service ends after it set the record and before it committed
/// it. The storage server goes on, and shows the next run what was set. That
/// run says that the disk has it, and so it has: also after a power cut.
#[test]
fn what_the_last_run_only_set_is_on_the_disk_before_it_counts() {
    let mut r = Run::new(None);
    let (mut control, _) = r.client();
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY);
    let at = r.node.now();
    assert_eq!(control.confirm(after(30 * DAY), at, false), Ok(1));
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY + 2);
    r.storage.asked();
    for _ in 0..10 {
        let now = moment(r.node.now());
        r.keeping.turn(now, &mut r.stored, &mut Itself);
        if r.storage.asked() == [Asked::Write] {
            break;
        }
    }
    let set = r.storage.volume().now.clone().flatten().unwrap();
    let trust = |octets: &[u8]| Record::decode(octets).unwrap().trust;
    assert!(trust(&set).is_some());
    assert_eq!(r.record().trust, None, "it was committed");

    r.again();
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    let s = control.clock().unwrap();
    assert!(s.trusted && s.trust_stored);
    assert_eq!(r.storage.octets(), Some(set.clone()));
    r.read(&mut control, 30 * DAY + 60);
    assert!(reader.now().is_ok());

    // The power is cut.
    let mut r = Run::new(r.storage.octets());
    let (mut control, mut reader) = r.client();
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY + 120);
    assert!(reader.now().is_ok(), "the date is lost");
}

/// Before the node goes down the record is written once more, so the next run
/// can't be told a date before that. It takes no longer than its call, and
/// what isn't on the disk is said.
#[test]
fn the_end_of_a_run_is_on_the_disk() {
    use Asked::*;
    // Nothing is known yet, and then there is no date.
    let mut r = Run::new(None);
    r.w.inside.borrow_mut().turn();
    assert_eq!(r.stop(Some(5 * S), false), Ok(()));
    r.pass(2 * S);
    r.storage.asked();
    assert_eq!(r.stop(Some(5 * S), false), Ok(()));
    assert_eq!(r.storage.asked(), []);

    // Ten minutes after the last write.
    let octets = confirmed();
    let mut r = Run::new(Some(octets));
    let (mut again, _) = r.client();
    r.pass(2 * S);
    r.read(&mut again, 31 * DAY);
    r.pass(600 * S);
    r.read(&mut again, 31 * DAY + 600);
    r.storage.asked();
    let start = r.node.now();
    assert_eq!(r.stop(Some(5 * S), false), Ok(()));
    assert!(r.node.now() - start <= S / 5, "it waits for nothing");
    assert_eq!(r.storage.asked(), [Write, Commit]);
    let floor = r.record().floor - (BUILD + 31 * DAY);
    assert!((598..=600).contains(&floor), "{floor}");
    assert!(r.record().trust.is_some());
    // It serves on, and may be asked again.
    assert!(again.clock().unwrap().trusted);
    assert_eq!(r.stop(None, false), Ok(()));

    // A person's answer that is still on its way.
    let mut r = Run::new(None);
    let (mut control, _) = r.client();
    r.pass(2 * S);
    r.read(&mut control, 30 * DAY);
    let confirm = |r: &mut Run, control: &mut Control, number| {
        let at = r.node.now();
        let confirmed = control.confirm(after(30 * DAY), at, false);
        assert_eq!(confirmed, Ok(number));
    };
    confirm(&mut r, &mut control, 1);
    assert_eq!(r.stop(Some(5 * S), false), Ok(()));
    assert_eq!(control.clock().unwrap().durable, 1);

    // The keeper hangs: 4 s, or until the call's end nears.
    for (within, takes) in [(None, 4 * S), (Some(5 * S), 4 * S), (Some(S), S * 3 / 4)] {
        let start = r.node.now();
        assert_eq!(r.stop(within, true), Err(2));
        assert_eq!(r.node.now() - start, takes, "{within:?}");
    }
    // The store fails: the next try is seconds away, so nobody waits.
    r.storage.volume().next = [Some(How::Restarted)].into();
    let start = r.node.now();
    assert_eq!(r.stop(Some(5 * S), false), Err(1));
    assert!(r.node.now() - start <= S, "it waited");
}

/// While a write takes 45 s, which is the storage server's longest turn, the
/// date is there at once, and a person is answered too.
#[test]
fn nobody_waits_for_the_disk() {
    let mut r = Run::new(None);
    let (mut control, reader) = r.client();
    r.pass(2 * S);
    r.storage.asked();
    r.read(&mut control, 30 * DAY);
    r.storage.volume().next = [Some(How::Slow(45 * S))].into();
    let start = r.node.now();
    let first = control.confirm(after(30 * DAY), start, false);
    assert_eq!(first, Ok(1));

    let answers = Rc::new(RefCell::new(Vec::new()));
    let clients = Rc::new(RefCell::new((control, reader)));
    for n in 1..=4u64 {
        let (node, answers, clients) = (r.node.clone(), answers.clone(), clients.clone());
        let at = start + n * 10 * S;
        r.node.at(at, move || {
            let (control, reader) = &mut *clients.borrow_mut();
            let asked = node.now();
            assert!(reader.now().is_ok());
            let time = 30 * DAY + 10 * n as i64;
            let number = control.confirm(after(time), asked, false);
            assert_eq!(number, Ok(1 + n));
            assert_eq!(control.clock().unwrap().durable, 0);
            answers.borrow_mut().push(node.now() - asked);
        });
    }
    r.keep();
    assert_eq!(*answers.borrow(), [0; 4], "somebody waited");
    assert_eq!(r.node.now() - start, 45 * S);
    // The first is written, and then the newest. The ones between them went
    // with it.
    r.pass(3 * S);
    assert_eq!(clients.borrow_mut().0.clock().unwrap().durable, 5);
    assert_eq!(r.record().floor, BUILD + 30 * DAY + 40 - 1);
    let commits = r
        .storage
        .asked()
        .iter()
        .filter(|a| **a == Asked::Commit)
        .count();
    assert!(commits <= 3, "{commits} commits for five answers");
}

/// The session outlives calls that are late. When it is gone, the next try
/// binds a new one, and not before the keeper's delay is over.
#[test]
fn a_new_session_comes_only_when_the_last_is_gone() {
    use Asked::*;
    let mut r = Run::new(Some(confirmed()));
    let (mut control, _) = r.client();
    r.pass(2 * S);
    assert_eq!(r.storage.asked(), [Bind, Commit, Read]);
    r.read(&mut control, 30 * DAY + 60);
    let confirm = |r: &mut Run, control: &mut Control| {
        let (at, last) = (r.node.now(), control.clock().unwrap().confirmed);
        assert_eq!(
            control.confirm(after(30 * DAY + 60), at, false),
            Ok(last + 1)
        );
    };

    // The server takes longer than a call may.
    let too_long = How::Slow(CALL / moment(1) + 30 * S);
    r.storage.volume().next = [Some(too_long)].into();
    confirm(&mut r, &mut control);
    r.pass(100 * S);
    assert_eq!(r.storage.asked(), [Write, Write, Commit]);
    assert_eq!(control.clock().unwrap().durable, 1);

    // It starts again.
    r.storage.volume().next = [Some(How::Restarted)].into();
    confirm(&mut r, &mut control);
    r.pass(S);
    assert_eq!(r.storage.asked(), [Write]);
    assert_eq!(control.clock().unwrap().store, StoreState::FAILING);
    r.pass(FIRST_DELAY / moment(1) + 2 * S);
    assert_eq!(r.storage.asked(), [Bind, Write, Commit]);
    assert_eq!(control.clock().unwrap().durable, 2);
    r.storage.check(1);

    // It never stops doing so.
    r.storage.volume().next = vec![Some(How::Restarted); 1_000].into();
    confirm(&mut r, &mut control);
    r.pass(3_000 * S);
    let asked = std::mem::take(&mut r.storage.volume().asked);
    // A try is one bind and one call at the most. 5, 10, 20, 40, 80 and 160 s
    // are between the first ones, and 300 s between the others.
    assert!((20..=34).contains(&asked.len()), "{}", asked.len());
    let tries: Vec<u64> = asked
        .iter()
        .filter(|(_, a)| *a != Bind)
        .map(|(at, _)| *at)
        .collect();
    let gaps = tries.windows(2).map(|t| t[1] - t[0]);
    assert!(gaps.clone().all(|g| g >= FIRST_DELAY / moment(1)));
    assert!(gaps.max().unwrap() <= LAST_DELAY / moment(1) + S);
}

/// "Nothing there" is no failure, and damage is told from everything else.
#[test]
fn what_the_store_says_is_told_apart() {
    let node = Node::new();
    let s = Storage::new(&node, None);
    let mut to = Stored::new(&s.caller(), s.grant());
    let until = moment(1_000 * S);
    let mut buf = [0; RECORD_MAX];
    assert_eq!(to.read(&NODE, &mut buf, until), Ok(Found::Nothing));
    assert_eq!(to.write(&NODE, b"1", until), Err(Failure::NoObject));
    assert_eq!(to.create(&NODE, until), Ok(()));
    assert_eq!(to.read(&NODE, &mut buf, until), Ok(Found::Nothing));
    // An earlier try left it open.
    s.volume().open = true;
    assert_eq!(to.create(&NODE, until), Ok(()));
    assert!(!s.volume().open);
    assert_eq!(to.write(&NODE, b"123", until), Ok(()));
    assert_eq!(s.octets(), None);
    assert_eq!(to.commit(&NODE, until), Ok(()));
    assert_eq!(s.octets().unwrap(), b"123");
    assert_eq!(to.read(&NODE, &mut buf, until), Ok(Found::Octets(3)));
    assert_eq!(buf[..4], *b"123\0");
    // More than a record: the first octets come, and the true length.
    let long = [7; 400];
    assert_eq!(to.write(&NODE, &long, until), Ok(()));
    assert_eq!(to.read(&NODE, &mut buf, until), Ok(Found::Octets(400)));
    assert_eq!(buf, [7; RECORD_MAX]);

    for (how, why) in [
        (How::Damaged, Failure::Damaged),
        (How::Offline, Failure::Unavailable),
        (How::Broken, Failure::Unavailable),
    ] {
        let next = || s.volume().next = [Some(how)].into();
        next();
        assert_eq!(to.read(&NODE, &mut buf, until), Err(why), "{how:?}");
        next();
        assert_eq!(to.write(&NODE, b"1", until), Err(why), "{how:?}");
        next();
        assert_eq!(to.create(&NODE, until), Err(why), "{how:?}");
        next();
        assert_eq!(to.commit(&NODE, until), Err(why), "{how:?}");
        // The session is as good as before.
        assert_eq!(s.sessions(), 1);
    }
    // Each call ends when it is to, and a bind does.
    let binds = |s: &Storage| s.asked().iter().filter(|a| **a == Asked::Bind).count();
    assert_eq!(binds(&s), 1);
    s.volume().next = [Some(How::Slow(9 * S))].into();
    let until = moment(node.now() + 5 * S);
    assert_eq!(to.commit(&NODE, until), Err(Failure::Unavailable));
    s.volume().next = [Some(How::Restarted), Some(How::Slow(9 * S))].into();
    let until = moment(node.now() + 5 * S);
    assert_eq!(to.commit(&NODE, until), Err(Failure::Unavailable));
    assert_eq!(to.commit(&NODE, until), Err(Failure::Unavailable));
    assert_eq!(binds(&s), 1);
    // A UUID that no node has.
    assert_eq!(to.commit(&Uuid::MAX, until), Err(Failure::Unavailable));
    s.stop(&node);
}

// ---- Two real threads ------------------------------------------------------

/// The time, which the main thread moves on, and the keeper's bell.
#[derive(Default)]
struct Shared {
    count: AtomicU64,
    bell: AtomicU64,
    over: AtomicBool,
    kept: Mutex<Option<Vec<u8>>>,
}

struct Main(Arc<Shared>);

impl Outside for Main {
    fn count(&self) -> u64 {
        self.0.count.load(Ordering::Relaxed)
    }

    fn changed(&mut self) {}
}

/// A disk that loses what isn't committed.
struct Memory(Arc<Shared>, Option<Vec<u8>>);

impl Store for Memory {
    fn read(&mut self, _: &Uuid, _: &mut [u8; RECORD_MAX], _: u64) -> Result<Found, Failure> {
        Ok(Found::Nothing)
    }

    fn create(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Ok(())
    }

    fn write(&mut self, _: &Uuid, octets: &[u8], _: u64) -> Result<(), Failure> {
        self.1 = Some(octets.to_vec());
        Ok(())
    }

    fn commit(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        *self.0.kept.lock().unwrap() = self.1.clone();
        Ok(())
    }
}

/// 20,000 answers, one after the other, while a keeper writes as fast as it
/// can. The last one is on the disk at the end, and the main thread hears of
/// it, wherever the two meet at a place.
#[test]
fn two_threads_lose_no_answer() {
    const ANSWERS: u64 = 20_000;
    let shared = Arc::new(Shared::default());
    let places = places();
    let keeper = shared.clone();
    let keeper = std::thread::spawn(move || {
        let mut disk = Memory(keeper.clone(), None);
        let mut keeping = Keeping::new(places);
        while !keeper.over.load(Ordering::Relaxed) {
            let seen = keeper.bell.load(Ordering::Acquire);
            let now = keeper.count.load(Ordering::Relaxed);
            let Wait::For { until, .. } = keeping.turn(now, &mut disk, &mut Itself) else {
                continue;
            };
            let waits = || {
                keeper.bell.load(Ordering::Acquire) == seen
                    && until.is_none_or(|at| at > keeper.count.load(Ordering::Relaxed))
                    && !keeper.over.load(Ordering::Relaxed)
            };
            while waits() {
                std::thread::yield_now();
            }
        }
    });

    // A count is a nanosecond, and a turn takes a millisecond of them.
    let timing = Timing::at(SECOND);
    let changed = Node::new().process().slot(1);
    let build = Date::new(BUILD, 0).unwrap();
    let mut service = TimeService::new(build, timing, changed, Main(shared.clone()));
    let mut kept = Kept::new(places);
    let mut turn = |service: &mut TimeService<Main>| {
        let turned = kept.turn(service);
        if turned.job {
            shared.bell.fetch_add(1, Ordering::Release);
        }
        let next = service.moment() + LOOK;
        assert!(!service.expects() || turned.due.is_some_and(|at| at <= next));
        shared.count.fetch_add(1_000_000, Ordering::Relaxed);
    };
    let stop = Instant::now() + Duration::from_secs(60);
    let go_on = || assert!(Instant::now() < stop, "it takes for ever");
    while service.shown().1.store != StoreState::READY {
        turn(&mut service);
        go_on();
    }
    let cx = Ctx {
        session: SessionState {
            minor: 0,
            remote: false,
        },
        caps: &[],
        badge: 1,
        request_id: [0; 16],
        deadline: None,
    };
    for n in 1..=ANSWERS {
        let request = m::confirm::Request {
            time: after(DAY + n as i64),
            at: service.out.count(),
            go_back: false,
            unknown_: Unknown::default(),
        };
        let number = service.confirm(&cx, request).map(|r| r.number);
        assert_eq!(number.ok(), Some(n));
        turn(&mut service);
    }
    while service.shown().1.durable != ANSWERS {
        turn(&mut service);
        go_on();
    }
    while service.expects() {
        turn(&mut service);
        go_on();
    }
    shared.over.store(true, Ordering::Relaxed);
    keeper.join().unwrap();
    let octets = shared.kept.lock().unwrap().clone().expect("a record");
    let floor = Record::decode(&octets).unwrap().floor;
    assert_eq!(floor, BUILD + DAY + ANSWERS as i64 - 1);
}
