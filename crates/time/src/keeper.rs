// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the clock's record is read and written (ADR 0088, rule 5), as two
//! state machines, one for each thread of the time service.
//!
//! **The disk may take a minute, and the clock's callers must not wait for
//! it.** So the [`Keeper`] has a thread of its own, and makes one call in
//! each [`Keeper::step`]. The [`Desk`] belongs to the main thread, beside
//! the [`Clock`]. Two places in memory are between them
//! ([`kept`](crate::kept)):
//!
//! - **A [`Job`]** goes from the desk to the keeper: a record to write. The
//!   keeper takes one between two tries ([`Keeper::idle`]), and it replaces
//!   the one that it has. The main thread holds one more, the newest, until
//!   the place is empty.
//! - **A [`Report`]** goes back, after each step. It says how things stand
//!   and not what just happened, so a newer one may replace one that nobody
//!   has read.
//!
//! **"Not yet" isn't "failed", and neither ends the trying.** A node may
//! have no UUID for minutes, and a disk may come back. The first try has
//! [`TRY`] at most, and until it is over nobody can confirm a time. After it
//! they can, whatever it found.
//!
//! **Nothing is written before the record was read, or known to be
//! missing,** since it may hold a higher floor. Only a person's
//! confirmation, the public servers' agreement or the realm's time may
//! replace a record that can't be read: one that doesn't decode, or one that the store calls
//! damaged twice, the second time right before the write.
//!
//! **What an earlier run set is committed before it is read.** That run may
//! have ended between the two, and the storage server then still shows what
//! it set, which a power cut would lose. After this commit, what is read is
//! on the disk, as [`Report::trust_stored`] says.
//!
//! **A record that is found drops the job at hand.** The clock takes it in
//! first ([`Clock::take_in`]), and the desk then makes a new job, or none.
//! A job that the desk made before it knew of the record is dropped too,
//! which [`Job::after_read`] shows.
//!
//! **A confirmation is written twice.** At once with the floor alone, and
//! again when a later reading has proven the hardware clock's offset
//! ([`Clock::record`]). A run that ends in between has the floor, and asks
//! the person again. **An agreement is a confirmation here,** with a number
//! of the same counter. If it doesn't differ from the date that there was,
//! the first write keeps the trust that was proven before.
//!
//! **The realm is asked every 15 minutes, and that isn't written each time.**
//! A time of the realm's that is taken is written as a confirmation is. One
//! that only agrees with the date is written the first time, since the
//! record then says that the realm vouched, and when it has made the hardware
//! clock trusted.

use aspis_interfaces::aspis::time::control::v1::types::StoreState;
use aspis_object_id::Uuid;

use crate::{
    Date, SECOND,
    clock::{Agreed, Clock, NotAgreed, Refused, Taken},
    record::{BadRecord, FIRST_HAND, RECORD_MAX, Record, Trust},
};

/// The longest that one try may take, with all its calls.
pub const TRY: u64 = 120 * SECOND;
/// The longest that one call may take. The storage server's longest turn is
/// 45 s.
pub const CALL: u64 = 60 * SECOND;
/// How long after a failed try the next one begins, the first time. Each
/// further one takes twice as long, up to [`LAST_DELAY`].
pub const FIRST_DELAY: u64 = 5 * SECOND;
/// The longest delay between two tries.
pub const LAST_DELAY: u64 = 300 * SECOND;
/// How long the keeper waits for the node's UUID before it asks again, if
/// nothing says that it changed.
pub const ASK_AGAIN: u64 = 60 * SECOND;
/// How often the record is written while there is a date.
pub const WRITE_EVERY: u64 = 3600 * SECOND;

/// Why a call of the store or of the identity gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The store doesn't have the node's object, so there is nothing to
    /// write to.
    NoObject,
    /// What the store holds is damaged, or its device failed
    /// (`media_error`).
    Damaged,
    /// Anything else: no answer in time, no session, a volume that is
    /// offline.
    Unavailable,
}

/// What a read found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// A value of this many octets. More than the buffer has: it holds the
    /// first of them, and they are no record.
    Octets(usize),
    /// The store has no such object, or the object no such attribute.
    Nothing,
}

/// A store of one record for each node: an attribute of its object `0xf002`.
/// Each call ends at `until` at the latest, in nanoseconds of the node's
/// count.
pub trait Store {
    /// Makes durable what an earlier run set and didn't commit, if there is
    /// anything. The keeper calls it before each read.
    fn settle(&mut self, node: &Uuid, until: u64) -> Result<(), Failure> {
        self.commit(node, until)
    }
    fn read(
        &mut self,
        node: &Uuid,
        into: &mut [u8; RECORD_MAX],
        until: u64,
    ) -> Result<Found, Failure>;
    /// Creates the object, of size 0, and closes it. It is no failure if it
    /// is there.
    fn create(&mut self, node: &Uuid, until: u64) -> Result<(), Failure>;
    /// Sets the attribute. Nothing is kept until [`Store::commit`].
    fn write(&mut self, node: &Uuid, octets: &[u8], until: u64) -> Result<(), Failure>;
    /// Makes durable what was set. Without a change it does nothing.
    fn commit(&mut self, node: &Uuid, until: u64) -> Result<(), Failure>;
}

/// Where the node's UUID comes from.
pub trait Identity {
    /// The count of an eventcount that advances when the UUID appears. It
    /// asks nobody, and takes no time.
    fn changes(&mut self) -> u64;
    /// The node's UUID, or None while it has none.
    fn node(&mut self, until: u64) -> Result<Option<Uuid>, Failure>;
}

/// A record to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    /// Counts the desk's jobs, from 1.
    pub serial: u64,
    pub record: Record,
    /// The last confirmation that is in the record, 0 for none.
    pub number: u64,
    /// Whether the desk had taken in the stored record.
    pub after_read: bool,
}

/// Why the last try failed: for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// The node's UUID couldn't be asked for.
    Identity(Failure),
    /// The store refused, or didn't answer.
    Store(Failure),
    /// The stored record is none.
    Unreadable(BadRecord),
    /// [`TRY`] was over.
    Late,
}

/// How things stand with the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub store: StoreState,
    pub trouble: Option<Trouble>,
    /// The record that was read, from then on.
    pub found: Option<Record>,
    /// The last confirmation whose record is on the disk.
    pub durable: u64,
    /// Whether the record on the disk trusts the hardware clock.
    pub trust_stored: bool,
    /// The last job that is over: written, or dropped.
    done: u64,
    /// The record is still to be read.
    looking: bool,
}

/// When to call [`Keeper::step`] again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// At once.
    No,
    /// When there is a job, at `until`, or when [`Identity::changes`] is no
    /// longer `changes`, whichever comes first.
    For {
        until: Option<u64>,
        changes: Option<u64>,
    },
}

/// Where the keeper is in a try. Each but `Idle` and the last two is one
/// call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Identity,
    Settle,
    Read,
    /// Whether this try has created the object.
    Write {
        created: bool,
    },
    Create,
    Commit,
    /// The try failed, and the moment at which it did comes with the next
    /// step.
    Failed,
    /// The node has no UUID: the same, with the count to wait past.
    NoNode {
        changes: u64,
    },
}

/// What the keeper knows of the stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stored {
    /// Nothing yet. `damaged` says that the store has called it damaged.
    Unread { damaged: bool },
    /// It is there, and no record.
    Unreadable,
    /// It was read, there was none, or it is this run's.
    Known,
}

/// The keeper's thread (module docs).
#[derive(Clone, Debug)]
pub struct Keeper {
    phase: Phase,
    node: Option<Uuid>,
    stored: Stored,
    found: Option<Record>,
    job: Option<Job>,
    /// The newest confirmation of any job so far.
    newest: u64,
    durable: u64,
    trust_stored: bool,
    done: u64,
    /// When this try has to be over.
    end: u64,
    /// When the next may begin, and how long after a failure that is.
    due: u64,
    delay: u64,
    /// The count to wait past, while the node has no UUID.
    changes: Option<u64>,
    store: StoreState,
    trouble: Option<Trouble>,
}

impl Default for Keeper {
    fn default() -> Self {
        Self::new()
    }
}

impl Keeper {
    pub fn new() -> Keeper {
        Keeper {
            phase: Phase::Idle,
            node: None,
            stored: Stored::Unread { damaged: false },
            found: None,
            job: None,
            newest: 0,
            durable: 0,
            trust_stored: false,
            done: 0,
            end: 0,
            due: 0,
            delay: FIRST_DELAY,
            changes: None,
            store: StoreState::LOADING,
            trouble: None,
        }
    }

    /// Whether it is between two tries. Only then may it be given a job.
    pub fn idle(&self) -> bool {
        self.phase == Phase::Idle
    }

    /// Takes a job in place of the one it has. A new confirmation's begins
    /// at once. Another waits as long as the last did.
    pub fn give(&mut self, job: Job, now: u64) {
        if self.found.is_some() && !job.after_read {
            self.done = job.serial;
            return;
        }
        if job.number > self.newest {
            self.newest = job.number;
            self.due = now;
            self.delay = FIRST_DELAY;
        }
        self.job = Some(job);
    }

    pub fn report(&self) -> Report {
        Report {
            store: self.store,
            trouble: self.trouble,
            found: self.found,
            durable: self.durable,
            trust_stored: self.trust_stored,
            done: self.done,
            looking: matches!(self.stored, Stored::Unread { .. }),
        }
    }

    /// Makes at most one call, and says when to come back.
    pub fn step(&mut self, now: u64, store: &mut impl Store, identity: &mut impl Identity) -> Wait {
        match self.phase {
            Phase::Idle => return self.begin(now, identity),
            Phase::Failed => {
                self.due = now.saturating_add(self.delay);
                self.delay = self.delay.saturating_mul(2).min(LAST_DELAY);
                self.phase = Phase::Idle;
            }
            Phase::NoNode { changes } => {
                self.due = now.saturating_add(ASK_AGAIN);
                self.delay = FIRST_DELAY;
                self.changes = Some(changes);
                self.phase = Phase::Idle;
            }
            _ if now >= self.end => self.fail(Trouble::Late),
            _ => {
                let until = self.end.min(now.saturating_add(CALL));
                self.call(until, store, identity);
            }
        }
        Wait::No
    }

    /// Whether there is anything to do.
    fn wanted(&self) -> bool {
        match self.stored {
            Stored::Unread { .. } => true,
            Stored::Unreadable => self.overwrites(),
            Stored::Known => self.job.is_some(),
        }
    }

    /// Whether the job may replace a record that nobody could read.
    fn overwrites(&self) -> bool {
        self.job.is_some_and(|job| job.number > self.durable)
    }

    fn begin(&mut self, now: u64, identity: &mut impl Identity) -> Wait {
        if !self.wanted() {
            return Wait::For {
                until: None,
                changes: None,
            };
        }
        let changed = self.changes.is_some_and(|c| c != identity.changes());
        if now < self.due && !changed {
            return Wait::For {
                until: Some(self.due),
                changes: self.changes,
            };
        }
        self.changes = None;
        self.end = now.saturating_add(TRY);
        self.phase = if self.node.is_none() {
            Phase::Identity
        } else {
            self.next()
        };
        Wait::No
    }

    /// What a try does once it has the node's UUID.
    fn next(&self) -> Phase {
        match self.stored {
            Stored::Unread { .. } => Phase::Settle,
            _ if self.job.is_some() => Phase::Write { created: false },
            _ => Phase::Idle,
        }
    }

    fn fail(&mut self, trouble: Trouble) {
        self.store = StoreState::FAILING;
        self.trouble = Some(trouble);
        self.phase = Phase::Failed;
    }

    /// The store answered as it should: the next failure is a first one.
    fn well(&mut self) {
        self.store = StoreState::READY;
        self.trouble = None;
        self.stored = Stored::Known;
        self.due = 0;
        self.delay = FIRST_DELAY;
    }

    fn drop_job(&mut self) {
        if let Some(job) = self.job.take() {
            self.done = job.serial;
        }
    }

    /// The phase's one call.
    fn call(&mut self, until: u64, store: &mut impl Store, identity: &mut impl Identity) {
        let Some(node) = self.node else {
            // Read the count first, so that no change is missed.
            let changes = identity.changes();
            match identity.node(until) {
                Ok(Some(node)) => {
                    self.node = Some(node);
                    self.phase = self.next();
                }
                Ok(None) => {
                    self.store = StoreState::NO_IDENTITY;
                    self.trouble = None;
                    self.phase = Phase::NoNode { changes };
                }
                Err(e) => self.fail(Trouble::Identity(e)),
            }
            return;
        };
        match (self.phase, self.job) {
            (Phase::Settle, _) => match store.settle(&node, until) {
                Ok(()) => self.phase = Phase::Read,
                Err(Failure::NoObject) => self.found(None),
                Err(e) => self.unread(e),
            },
            (Phase::Read, _) => self.read(&node, until, store),
            (Phase::Write { created }, Some(job)) => {
                let written = match job.record.encode() {
                    Ok(record) => store.write(&node, record.octets(), until),
                    Err(_) => Err(Failure::Unavailable),
                };
                match written {
                    Ok(()) => self.phase = Phase::Commit,
                    Err(Failure::NoObject) if !created => self.phase = Phase::Create,
                    Err(e) => self.fail(Trouble::Store(e)),
                }
            }
            (Phase::Create, _) => match store.create(&node, until) {
                Ok(()) => self.phase = Phase::Write { created: true },
                Err(e) => self.fail(Trouble::Store(e)),
            },
            (Phase::Commit, Some(job)) => match store.commit(&node, until) {
                Ok(()) => {
                    self.durable = self.durable.max(job.number);
                    self.trust_stored = job.record.trust.is_some();
                    self.drop_job();
                    self.well();
                    self.phase = Phase::Idle;
                }
                Err(e) => self.fail(Trouble::Store(e)),
            },
            // A phase that writes has a job.
            _ => self.phase = Phase::Idle,
        }
    }

    /// The store has this record, or none.
    fn found(&mut self, found: Option<Record>) {
        self.found = found;
        self.trust_stored = found.is_some_and(|r| r.trust.is_some());
        if found.is_some() {
            // The clock takes it in before anything is written.
            self.drop_job();
        }
        self.well();
        self.phase = self.next();
    }

    /// The store didn't say what it has. If it calls that damaged for the
    /// second time, a confirmation takes its place.
    fn unread(&mut self, e: Failure) {
        if e == Failure::Damaged {
            let again = self.stored == Stored::Unread { damaged: true };
            self.stored = Stored::Unread { damaged: true };
            if again && self.overwrites() {
                self.phase = Phase::Write { created: false };
                return;
            }
        }
        self.fail(Trouble::Store(e));
    }

    fn read(&mut self, node: &Uuid, until: u64, store: &mut impl Store) {
        let mut octets = [0; RECORD_MAX];
        let read = match store.read(node, &mut octets, until) {
            Ok(Found::Octets(len)) => match octets.get(..len) {
                Some(octets) => Record::decode(octets).map(Some),
                None => Err(BadRecord::Malformed),
            },
            Ok(Found::Nothing) | Err(Failure::NoObject) => Ok(None),
            Err(e) => return self.unread(e),
        };
        match read {
            Ok(found) => self.found(found),
            Err(e) => {
                self.stored = Stored::Unreadable;
                self.store = StoreState::FAILING;
                self.trouble = Some(Trouble::Unreadable(e));
                self.due = 0;
                // Nothing more to do until somebody confirms a time.
                self.phase = if self.overwrites() {
                    self.next()
                } else {
                    Phase::Idle
                };
            }
        }
    }
}

/// The main thread's part (module docs).
#[derive(Clone, Debug)]
pub struct Desk {
    held: Option<Job>,
    /// The last job made, handed over, and over.
    made: u64,
    sent: u64,
    done: u64,
    looking: bool,
    /// Whether the stored record was taken in.
    taken: bool,
    /// When the next hourly write is due.
    hourly: u64,
    /// The trust and the hops in the last job, or in the record that was
    /// taken in.
    kept: (Option<Trust>, u8),
}

/// What [`Desk::look`] compares of a record: what is written as soon as it is
/// another. The floor is written with it, or once an hour.
fn at_once(record: &Record) -> (Option<Trust>, u8) {
    (record.trust, record.hops)
}

impl Desk {
    /// The desk of a run that begins now.
    pub fn new(now: u64) -> Desk {
        Desk {
            held: None,
            made: 0,
            sent: 0,
            done: 0,
            looking: true,
            taken: false,
            hourly: now.saturating_add(WRITE_EVERY),
            kept: (None, FIRST_HAND),
        }
    }

    /// Makes a job of what the clock says to store.
    fn hold(&mut self, clock: &Clock, now: u64) {
        self.made = self.made.saturating_add(1);
        self.hourly = now.saturating_add(WRITE_EVERY);
        let record = clock.record();
        self.kept = at_once(&record);
        self.held = Some(Job {
            serial: self.made,
            record,
            number: clock.confirmed(),
            after_read: self.taken,
        });
    }

    /// Confirms a time ([`Clock::confirm`]), and has it written.
    pub fn confirm(
        &mut self,
        clock: &mut Clock,
        time: Date,
        at: u64,
        go_back: bool,
        now: u64,
    ) -> Result<u64, Refused> {
        let number = clock.confirm(time, at, go_back, now)?;
        self.hold(clock, now);
        Ok(number)
    }

    /// Hands in the time of public servers ([`Clock::agreed`]), and has it
    /// written. If it is refused and that takes the trust in the hardware
    /// clock away, that is written.
    pub fn agreed(
        &mut self,
        clock: &mut Clock,
        time: Date,
        uncertainty: u64,
        at: u64,
        now: u64,
    ) -> Result<Agreed, NotAgreed> {
        let agreed = clock.agreed(time, uncertainty, at, now);
        if agreed.is_ok() {
            self.hold(clock, now);
        } else {
            self.look(clock, now);
        }
        agreed
    }

    /// Hands in the realm's time ([`Clock::realm_says`]), and has it written
    /// if it was taken. If it only agreed, or was refused, only what changed
    /// is written: that the realm vouched, or that the hardware clock isn't
    /// trusted any more.
    pub fn realm_says(
        &mut self,
        clock: &mut Clock,
        time: Date,
        uncertainty: u64,
        at: u64,
        now: u64,
    ) -> Result<Agreed, NotAgreed> {
        let before = clock.confirmed();
        let said = clock.realm_says(time, uncertainty, at, now);
        if clock.confirmed() == before {
            self.look(clock, now);
        } else {
            self.hold(clock, now);
        }
        said
    }

    /// Has the record written once an hour, if the date may raise the floor,
    /// and at once when a reading has proven the hardware clock's offset or
    /// the realm vouched for the first time. It is to be called at
    /// [`Desk::due`], and harmless at any other time.
    pub fn look(&mut self, clock: &mut Clock, now: u64) {
        let hour = now >= self.hourly && clock.raise_floor(now);
        if hour || at_once(&clock.record()) != self.kept {
            self.hold(clock, now);
        }
    }

    /// Has the floor written before the run ends, if there is a date: the last
    /// write may be an hour old.
    pub fn last(&mut self, clock: &mut Clock, now: u64) {
        if clock.raise_floor(now) {
            self.hold(clock, now);
        }
    }

    /// Whether anything that was to be written isn't on the disk yet.
    pub fn unwritten(&self) -> bool {
        self.held.is_some() || self.sent > self.done
    }

    /// When [`Desk::look`] has something to do: now, at the next hour, or
    /// None. An hourly write that is due while no date may raise the floor
    /// waits for one, and only a reading, somebody's word or a record brings
    /// that. So whoever sleeps until this moment asks again after each of
    /// them. **It must ask what [`Clock::raise_floor`] does:** an hour that
    /// is over, and that [`Desk::look`] does nothing about, would wake them
    /// without end.
    pub fn due(&self, clock: &Clock, now: u64) -> Option<u64> {
        if at_once(&clock.record()) != self.kept {
            return Some(now);
        }
        (now < self.hourly || clock.may_raise_floor(now)).then_some(self.hourly)
    }

    /// Takes what the keeper reports. Says what became of the stored record
    /// when it is the first report that has it.
    pub fn report(&mut self, clock: &mut Clock, report: &Report, now: u64) -> Option<Taken> {
        self.done = report.done;
        self.looking = report.looking;
        clock.store = report.store;
        clock.durable = report.durable;
        clock.trust_stored = report.trust_stored;
        let record = report.found.filter(|_| !self.taken)?;
        self.taken = true;
        self.held = None;
        let taken = clock.take_in(&record, now);
        // What it overruled isn't written, so the disk keeps its own.
        self.kept = at_once(&clock.record());
        if taken == Taken::Floor {
            self.hold(clock, now);
        }
        Some(taken)
    }

    /// The job to hand over. It has all that the ones before it had, so it
    /// may take the place of one that the keeper hasn't taken yet.
    pub fn job(&mut self) -> Option<Job> {
        let job = self.held.take()?;
        self.sent = job.serial;
        Some(job)
    }

    /// Whether a report is expected. The main thread can't be woken by one,
    /// so it looks once a second while this holds.
    pub fn expects(&self) -> bool {
        self.looking || self.unwritten()
    }
}
