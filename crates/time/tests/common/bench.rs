// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service's two threads around a disk in memory, with the time of
//! a [`World`]. The bench checks what must always hold: when the keeper may
//! write, what it writes, how long and how often it tries, and what
//! `durable` says.

use std::cell::RefCell;

use aspis_interfaces::aspis::time::{
    control::v1::types::{Problem, StoreState},
    v1::types::State,
};
use aspis_object_id::Uuid;
use aspis_time::{
    Date,
    clock::{Agreed, Clock, NotAgreed, Refused, Taken},
    keeper::{
        CALL, Desk, FIRST_DELAY, Failure, Found, Identity, Job, Keeper, Report, Store, TRY, Wait,
    },
    record::{RECORD_MAX, Record, Trust},
};

use super::{MS, Rng, S, World, build};

/// The node's UUID, once it has one.
const NODE: Uuid = Uuid::from_octets([7; 16]);

/// A call of the store or of the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Node,
    /// The commit before a read.
    Settle,
    Read,
    Create,
    Write,
    Commit,
}

/// How a call goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// As it should, in a few milliseconds.
    Good,
    /// It fails at once.
    Fails(Failure),
    /// There is no answer before the call's limit.
    Hangs,
    /// It works, and takes until the call's limit.
    Slow,
}

/// The store and the key service, in memory.
pub struct Disk {
    /// The bench keeps this at the time of the call.
    now: u64,
    pub mode: Mode,
    /// The nth call from here on, and how that one goes.
    pub once: Option<(usize, Mode)>,
    /// How long the last call took.
    took: u64,
    pub node: bool,
    pub changes: u64,
    /// Whether the node's object is there, and its attribute: as written,
    /// and as committed.
    pub object: bool,
    pub written: Option<Vec<u8>>,
    pub kept: Option<Vec<u8>>,
    pub calls: Vec<(u64, Op, Result<(), Failure>)>,
}

impl Disk {
    pub fn new() -> Disk {
        Disk {
            now: 0,
            mode: Mode::Good,
            once: None,
            took: 0,
            node: true,
            changes: 0,
            object: false,
            written: None,
            kept: None,
            calls: Vec::new(),
        }
    }

    pub fn holds(&mut self, octets: &[u8]) {
        self.object = true;
        self.written = Some(octets.to_vec());
        self.kept = self.written.clone();
    }

    /// The same, as an earlier run left it that ended before its commit. The
    /// disk has this one.
    pub fn only_set(&mut self, octets: &[u8], kept: &[u8]) {
        self.holds(octets);
        self.kept = Some(kept.to_vec());
    }

    /// The record on the disk, if it is one.
    pub fn record(&self) -> Option<Record> {
        Record::decode(self.kept.as_deref()?).ok()
    }

    /// Begins a call: how it goes, and how long it takes.
    fn call(&mut self, op: Op, until: u64) -> Result<(), Failure> {
        let room = until.checked_sub(self.now).expect("a limit that is over");
        assert!(room > 0 && room <= CALL, "{op:?} has {room}");
        let mode = match &mut self.once {
            Some((0, mode)) => {
                let mode = *mode;
                self.once = None;
                mode
            }
            Some((n, _)) => {
                *n -= 1;
                self.mode
            }
            None => self.mode,
        };
        let (took, result) = match mode {
            Mode::Good => (3 * MS, Ok(())),
            Mode::Fails(e) => (3 * MS, Err(e)),
            Mode::Hangs => (room, Err(Failure::Unavailable)),
            Mode::Slow => (room, Ok(())),
        };
        self.took = took;
        self.calls.push((self.now, op, result));
        result
    }

    /// The last call failed after all.
    fn fails(&mut self, e: Failure) -> Failure {
        self.calls.last_mut().unwrap().2 = Err(e);
        e
    }
}

impl Store for Disk {
    fn settle(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        assert_eq!(*node, NODE);
        self.call(Op::Settle, until)?;
        if !self.object {
            return Err(self.fails(Failure::NoObject));
        }
        self.kept = self.written.clone();
        Ok(())
    }

    fn read(
        &mut self,
        node: &Uuid,
        into: &mut [u8; RECORD_MAX],
        until: u64,
    ) -> Result<Found, Failure> {
        assert_eq!(*node, NODE);
        self.call(Op::Read, until)?;
        let Some(octets) = &self.written else {
            return Ok(Found::Nothing);
        };
        for (to, from) in into.iter_mut().zip(octets) {
            *to = *from;
        }
        Ok(Found::Octets(octets.len()))
    }

    fn create(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        assert_eq!(*node, NODE);
        self.call(Op::Create, until)?;
        self.object = true;
        Ok(())
    }

    fn write(&mut self, node: &Uuid, octets: &[u8], until: u64) -> Result<(), Failure> {
        assert_eq!(*node, NODE);
        self.call(Op::Write, until)?;
        if !self.object {
            return Err(self.fails(Failure::NoObject));
        }
        self.written = Some(octets.to_vec());
        Ok(())
    }

    fn commit(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        assert_eq!(*node, NODE);
        self.call(Op::Commit, until)?;
        self.kept = self.written.clone();
        Ok(())
    }
}

impl Identity for Disk {
    fn changes(&mut self) -> u64 {
        self.changes
    }

    fn node(&mut self, until: u64) -> Result<Option<Uuid>, Failure> {
        self.call(Op::Node, until)?;
        Ok(self.node.then_some(NODE))
    }
}

/// The disk for the keeper, which takes its two sources apart.
struct Shared(RefCell<Disk>);

impl Store for &Shared {
    fn settle(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        self.0.borrow_mut().settle(node, until)
    }

    fn read(
        &mut self,
        node: &Uuid,
        into: &mut [u8; RECORD_MAX],
        until: u64,
    ) -> Result<Found, Failure> {
        self.0.borrow_mut().read(node, into, until)
    }

    fn create(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        self.0.borrow_mut().create(node, until)
    }

    fn write(&mut self, node: &Uuid, octets: &[u8], until: u64) -> Result<(), Failure> {
        self.0.borrow_mut().write(node, octets, until)
    }

    fn commit(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        self.0.borrow_mut().commit(node, until)
    }
}

impl Identity for &Shared {
    fn changes(&mut self) -> u64 {
        self.0.borrow_mut().changes()
    }

    fn node(&mut self, until: u64) -> Result<Option<Uuid>, Failure> {
        self.0.borrow_mut().node(until)
    }
}

/// Where a stored floor lies when it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Near {
    /// The estimate's earliest end, or its latest.
    Earliest,
    Latest,
    /// The latest that it could be when the last confirmation was given.
    Said,
    /// The time that was vouched for. It is also what the others mean when
    /// there is no estimate.
    Time,
}

/// What became of the stored record, and what the clock knew before.
#[derive(Clone, Copy, Debug)]
pub struct Late {
    pub taken: Taken,
    pub floor: i128,
    /// The estimate's ends when it was taken in.
    pub ends: Option<(i128, i128)>,
    /// The latest that it could be when the last confirmation was given.
    pub said: i128,
    /// What was vouched for, at that moment.
    pub time: i128,
    pub at: u64,
}

pub struct Bench {
    pub world: World,
    /// The time that was vouched for, less the true time.
    pub vouched: i128,
    said: i128,
    /// A record that is on the disk all the time, and whose floor is chosen
    /// when it is read: this far from an end of the estimate of then.
    pub later: Option<(Near, i128, Option<Trust>)>,
    /// That record, as it was last chosen.
    chosen: Option<Vec<u8>>,
    pub clock: Clock,
    pub desk: Desk,
    pub keeper: Keeper,
    disk: Shared,
    /// The place for a job, and the place for a report.
    place: Option<Job>,
    report: Report,
    /// When the keeper's step ends, and what it reports then.
    ready: u64,
    next: Report,
    wait: Wait,
    /// When the main thread looks next.
    look: u64,
    start: u64,
    /// How often the main thread looks while it expects a report.
    pub every: u64,
    /// How often the driver reads the clock, if it does, and when next.
    pub driver: Option<u64>,
    drive: u64,
    /// The job that the keeper was given last.
    given: Option<Job>,
    /// How many calls were looked at.
    seen: usize,
    /// How the reads went: whether one ended, found no record in what is
    /// there, or called it damaged, how often, and at last.
    known: bool,
    unreadable: bool,
    damaged: u32,
    last_damaged: bool,
    /// A write in place of a damaged record was taken, and isn't committed.
    /// If the commit failed, the next read finds that write's record, and
    /// not the one that it replaces.
    replaced: bool,
    /// The newest confirmation in a committed record, and the newest that a
    /// record overruled.
    pub committed: u64,
    pub overruled: u64,
    /// The confirmations that may have lowered the floor. The ones from
    /// before a record was taken in don't count: nobody knew its floor.
    backs: Vec<u64>,
    /// When the last try failed, if nothing has excused the next one since.
    failed: Option<u64>,
    idle: bool,
    changes: u64,
    /// Set when the record was taken in.
    pub late: Option<Late>,
    /// Readings of a trusted clock that were refused: when, why, and how far
    /// the time that was vouched for was below the floor.
    pub refused: Vec<(u64, Problem, i128)>,
    /// The first reading of the run.
    pub first: Option<u64>,
    /// When a trusted clock's reading was last taken.
    pub taken: Option<u64>,
    /// How often the main thread woke to look at what is due.
    pub looks: u64,
    /// How often the driver read the clock.
    pub reads: u64,
}

impl Bench {
    pub fn new(world: World, disk: Disk) -> Bench {
        let start = world.count;
        let keeper = Keeper::new();
        Bench {
            world,
            vouched: 0,
            said: 0,
            later: None,
            chosen: None,
            every: S,
            clock: Clock::new(build()),
            desk: Desk::new(start),
            report: keeper.report(),
            next: keeper.report(),
            keeper,
            changes: disk.changes,
            disk: Shared(RefCell::new(disk)),
            place: None,
            ready: start,
            wait: Wait::No,
            look: start,
            start,
            driver: None,
            drive: start,
            given: None,
            seen: 0,
            known: false,
            unreadable: false,
            damaged: 0,
            last_damaged: false,
            replaced: false,
            committed: 0,
            overruled: 0,
            backs: Vec::new(),
            failed: None,
            idle: true,
            late: None,
            refused: Vec::new(),
            first: None,
            taken: None,
            looks: 0,
            reads: 0,
        }
    }

    pub fn disk(&mut self) -> &mut Disk {
        self.disk.0.get_mut()
    }

    pub fn now(&self) -> u64 {
        self.world.count
    }

    /// The time since the run began.
    pub fn age(&self) -> u64 {
        self.now() - self.start
    }

    pub fn store(&self) -> StoreState {
        self.clock.clock(self.now()).store
    }

    pub fn durable(&self) -> u64 {
        self.clock.clock(self.now()).durable
    }

    /// The calls so far, without their times.
    pub fn ops(&mut self) -> Vec<Op> {
        self.disk().calls.iter().map(|c| c.1).collect()
    }

    /// When the keeper wakes, as its thread would.
    fn wakes(&mut self) -> u64 {
        match self.wait {
            Wait::No => self.ready,
            _ if self.place.is_some() => self.ready,
            Wait::For { until, changes } => {
                if changes.is_some_and(|c| c != self.disk().changes) {
                    return self.ready;
                }
                until.unwrap_or(u64::MAX).max(self.ready)
            }
        }
    }

    /// Lets this time pass.
    pub fn pass(&mut self, rng: &mut Rng, time: u64) {
        let end = self.now() + time;
        loop {
            // No more than a few things happen in a millisecond.
            let mut left = 100;
            let look = if self.desk.expects() {
                self.look
            } else {
                let due = self.desk.due(&self.clock, self.now());
                self.look.max(due.unwrap_or(u64::MAX))
            };
            let drive = self.driver.map_or(u64::MAX, |_| self.drive);
            let next = self.wakes().min(look).min(drive);
            if next > end {
                break;
            }
            self.world.pass(next.saturating_sub(self.now()));
            while self.wakes() <= self.now() {
                left -= 1;
                assert!(left > 0, "the keeper doesn't rest");
                self.keeper();
            }
            if look <= self.now() {
                self.main();
                self.look = self.now() + self.every;
            }
            if drive <= self.now() {
                self.read(rng);
                self.drive = self.now() + self.driver.unwrap_or(0);
            }
        }
        self.world.pass(end.saturating_sub(self.now()));
    }

    /// The main thread looks at what is due.
    pub fn main(&mut self) {
        self.looks += 1;
        let now = self.now();
        let status = self.clock.status(now);
        let ends = status.guess.map(|g| {
            let half = i128::from(g.uncertainty);
            (g.time.as_nanos() - half, g.time.as_nanos() + half)
        });
        let report = self.report;
        if let Some(taken) = self.desk.report(&mut self.clock, &report, now) {
            assert!(self.late.is_none(), "taken in twice");
            assert_eq!(self.committed, 0, "written before it was read");
            self.backs.clear();
            let floor = i128::from(report.found.unwrap().floor) * i128::from(S);
            self.late = Some(Late {
                taken,
                floor,
                ends,
                said: self.said,
                time: self.world.truth + self.vouched,
                at: now,
            });
            let confirmed = self.clock.confirmed();
            let after = self.clock.status(now);
            assert_eq!(after.floor.as_nanos(), floor.max(status.floor.as_nanos()));
            // The rule for a late record (the plan's section 5.5).
            match ends {
                _ if confirmed == 0 => assert_eq!(taken, Taken::Whole),
                Some(_) if floor <= self.said => {
                    assert_eq!(taken, Taken::Floor);
                    assert_ne!(after.state, State::UNSET);
                    let guess = after.guess.unwrap();
                    assert!(guess.time >= after.floor);
                }
                _ => {
                    assert_eq!(taken, Taken::Overruled);
                    assert_eq!(after.state, State::UNSET);
                    let shown = self.clock.clock(now);
                    assert_eq!(shown.problem, Some(Problem::BEFORE_FLOOR));
                    assert!(!shown.trusted);
                    self.overruled = confirmed;
                }
            }
        }
        self.desk.look(&mut self.clock, now);
        self.hand_over();
        let durable = self.durable();
        assert!(durable <= self.committed, "{durable} isn't on the disk");
        if self.age() > TRY + 2 * S {
            assert_ne!(self.store(), StoreState::LOADING);
        }
    }

    fn hand_over(&mut self) {
        if self.place.is_none() {
            self.place = self.desk.job();
        }
    }

    /// A person confirms a time.
    pub fn confirm(&mut self, time: Date, at: u64, go_back: bool) -> Result<u64, Refused> {
        let now = self.now();
        let loading = self.store() == StoreState::LOADING;
        let got = self.desk.confirm(&mut self.clock, time, at, go_back, now);
        assert_eq!(got == Err(Refused::Loading), loading);
        if let Ok(number) = got {
            let guess = self.clock.now(now).unwrap();
            self.said = guess.time.as_nanos() + i128::from(guess.uncertainty);
            if go_back {
                self.backs.push(number);
            }
        }
        self.hand_over();
        got
    }

    /// Public servers agree on a time.
    pub fn agreed(&mut self, time: Date, uncertainty: u64, at: u64) -> Result<Agreed, NotAgreed> {
        let now = self.now();
        let loading = self.store() == StoreState::LOADING;
        let floor = self.clock.status(now).floor;
        let got = self
            .desk
            .agreed(&mut self.clock, time, uncertainty, at, now);
        assert_eq!(got == Err(NotAgreed::Loading), loading);
        assert!(
            self.clock.status(now).floor >= floor,
            "it lowered the floor"
        );
        if got.is_ok() {
            let guess = self.clock.now(now).unwrap();
            self.said = guess.time.as_nanos() + i128::from(guess.uncertainty);
        }
        self.hand_over();
        got
    }

    /// The realm says a time.
    pub fn realm_says(
        &mut self,
        time: Date,
        uncertainty: u64,
        at: u64,
    ) -> Result<Agreed, NotAgreed> {
        let now = self.now();
        let loading = self.store() == StoreState::LOADING;
        let before = self.clock.status(now);
        let number = self.clock.confirmed();
        let got = self
            .desk
            .realm_says(&mut self.clock, time, uncertainty, at, now);
        assert_eq!(got == Err(NotAgreed::Loading), loading);
        let after = self.clock.status(now);
        assert!(after.floor >= before.floor, "it lowered the floor");
        if let Ok(agreed) = got {
            assert_eq!(agreed.number, self.clock.confirmed());
            // One that was a minute unsure a while ago is too unsure for
            // `now`.
            let guess = after.guess.unwrap();
            // An answer that agrees and is no narrower leaves the date.
            if agreed.number > number || Some(guess) != before.guess {
                self.said = guess.time.as_nanos() + i128::from(guess.uncertainty);
            }
        }
        self.hand_over();
        got
    }

    /// The driver reads the clock.
    pub fn read(&mut self, rng: &mut Rng) {
        let trusted = self.clock.clock(self.now()).trusted;
        self.world.submit(rng, &mut self.clock);
        self.reads += 1;
        self.first = self.first.or(Some(self.now()));
        if trusted {
            let now = self.now();
            match self.clock.clock(now).problem {
                Some(problem) => {
                    let floor = self.clock.status(now).floor.as_nanos();
                    let below = floor - self.world.truth - self.vouched;
                    self.refused.push((now, problem, below));
                }
                None => self.taken = Some(now),
            }
        }
    }

    /// The keeper's step before this one is over, and the next one begins.
    fn keeper(&mut self) {
        let now = self.now();
        self.report = self.next;
        if self.keeper.idle() && !self.idle {
            // A try is over.
            self.failed = (self.report.store == StoreState::FAILING).then_some(now);
        }
        self.idle = self.keeper.idle();
        if self.idle
            && let Some(job) = self.place.take()
        {
            if job.number > self.given.map_or(0, |g| g.number) {
                self.failed = None;
            }
            self.keeper.give(job, now);
            self.given = Some(job);
        }
        let changes = self.disk().changes;
        if changes != self.changes {
            self.changes = changes;
            self.failed = None;
        }
        self.choose();
        let disk = self.disk();
        (disk.now, disk.took) = (now, 0);
        let before = disk.record();
        let (mut store, mut identity) = (&self.disk, &self.disk);
        self.wait = self.keeper.step(now, &mut store, &mut identity);
        if self.idle
            && !self.keeper.idle()
            && let Some(failed) = self.failed
        {
            assert!(now - failed >= FIRST_DELAY, "again after {}", now - failed);
        }
        self.next = self.keeper.report();
        let took = self.disk().took;
        self.ready = now + took;
        if took == 0 {
            // The keeper may sleep now, and has said how things stand.
            self.report = self.next;
        }
        self.check(before);
    }

    /// Chooses the floor of the record that is read later.
    fn choose(&mut self) {
        let Some((near, off, trust)) = self.later else {
            return;
        };
        if self.known || self.disk.0.get_mut().written != self.chosen {
            // It was read, or written over.
            self.later = None;
            return;
        }
        let now = self.now();
        let time = self.world.truth + self.vouched;
        let near = match (near, self.clock.status(now).guess) {
            (Near::Said, Some(_)) => self.said,
            (Near::Earliest, Some(g)) => g.time.as_nanos() - i128::from(g.uncertainty),
            (Near::Latest, Some(g)) => g.time.as_nanos() + i128::from(g.uncertainty),
            _ => time,
        };
        let floor = (near + off).div_euclid(S.into()) as i64;
        let record = Record {
            floor,
            trust,
            hops: 0,
        }
        .encode()
        .unwrap();
        let disk = self.disk();
        match disk.kept.clone().filter(|_| disk.kept != disk.written) {
            Some(kept) => disk.only_set(record.octets(), &kept),
            None => disk.holds(record.octets()),
        }
        self.chosen = self.disk().written.clone();
    }

    /// Looks at the calls that the step made, and at what was on the disk
    /// before.
    fn check(&mut self, before: Option<Record>) {
        let disk = self.disk.0.get_mut();
        let new = disk.calls.split_at(self.seen).1.to_vec();
        self.seen = disk.calls.len();
        assert!(new.len() <= 1, "a step makes one call");
        for (at, op, result) in new {
            let job = self.given;
            match op {
                Op::Settle => {
                    assert!(!self.known && !self.unreadable, "settled again");
                    self.known = result == Err(Failure::NoObject);
                    self.last_damaged = result == Err(Failure::Damaged);
                    self.damaged += u32::from(self.last_damaged);
                }
                Op::Read => {
                    assert!(!self.known && !self.unreadable, "read again");
                    self.last_damaged = result == Err(Failure::Damaged);
                    self.damaged += u32::from(self.last_damaged);
                    if result.is_ok() {
                        assert_eq!(disk.written, disk.kept, "read, and not on the disk");
                        let octets = disk.written.as_deref();
                        self.unreadable = octets.is_some_and(|o| Record::decode(o).is_err());
                        self.known = !self.unreadable;
                    }
                }
                Op::Write | Op::Create => {
                    let job = job.expect("a write without a job");
                    let licence = self.unreadable || self.last_damaged && self.damaged >= 2;
                    assert!(
                        self.known || job.number > 0 && licence,
                        "a write at {at} before the record was read"
                    );
                    if self.keeper.report().found.is_some() {
                        assert!(job.after_read, "a job from before the record");
                    }
                    self.replaced |= op == Op::Write && result.is_ok() && !self.known;
                }
                Op::Commit if result.is_ok() => {
                    let job = job.expect("a commit without a job");
                    let record = Record::decode(disk.kept.as_deref().unwrap());
                    assert_eq!(record, Ok(job.record), "not the last job's record");
                    assert!(job.number == 0 || job.number > self.overruled);
                    if before.is_some_and(|r| r.floor > job.record.floor) {
                        let new = self.committed + 1..=job.number;
                        let back = self.backs.iter().any(|n| new.contains(n));
                        let unread = !self.known && self.last_damaged;
                        let unread = unread || self.replaced;
                        assert!(back || unread, "a lower floor is written");
                    }
                    self.replaced = false;
                    self.committed = self.committed.max(job.number);
                    (self.known, self.unreadable) = (true, false);
                }
                _ => {}
            }
        }
    }
}
