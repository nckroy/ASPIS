// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service: `aspis-time`'s clock with its record, over a hardware
//! clock and a record on the disk, and a layer for the public time servers
//! that a later branch asks.

use std::{cell::RefCell, rc::Rc};

use aspis_ceremony::world::{ConfirmError, Network, NowError, Problem, Shown};
use aspis_interfaces::aspis::time::control::v1::types as control;
use aspis_object_id::Uuid;
use aspis_time::{
    Date, SECOND,
    clock::{Clock, Reading, Refused, Source},
    keeper::{Desk, Failure, Found, Identity, Keeper, Store, Wait},
    record::RECORD_MAX,
};

/// When the image was built, 2026-12-01.
pub const BUILT: i64 = 1_796_083_200;
/// How often the hardware clock is read.
const EVERY: u64 = 10 * SECOND;

/// The record on the disk, and what the keeper has around it.
#[derive(Default)]
struct Kept {
    record: Option<Vec<u8>>,
    staged: Option<Vec<u8>>,
    node: Option<Uuid>,
    /// Advances when the node's identity appears.
    identities: u64,
    fails: bool,
}

impl Store for Kept {
    fn read(&mut self, _: &Uuid, into: &mut [u8; RECORD_MAX], _: u64) -> Result<Found, Failure> {
        if self.fails {
            return Err(Failure::Unavailable);
        }
        Ok(match &self.record {
            Some(record) => {
                into[..record.len()].copy_from_slice(record);
                Found::Octets(record.len())
            }
            None => Found::Nothing,
        })
    }

    fn create(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Ok(())
    }

    fn write(&mut self, _: &Uuid, octets: &[u8], _: u64) -> Result<(), Failure> {
        self.staged = Some(octets.to_vec());
        Ok(())
    }

    fn commit(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        if self.fails {
            return Err(Failure::Unavailable);
        }
        if let Some(staged) = self.staged.take() {
            self.record = Some(staged);
        }
        Ok(())
    }
}

/// The node's identity, for the keeper.
struct Named(Option<Uuid>, u64);

impl Identity for Named {
    fn changes(&mut self) -> u64 {
        self.1
    }

    fn node(&mut self, _: u64) -> Result<Option<Uuid>, Failure> {
        Ok(self.0)
    }
}

/// The service, and the machine's clock.
pub struct TimeService {
    clock: Clock,
    desk: Desk,
    keeper: Keeper,
    kept: Kept,
    by_person: u64,
    pub network: Network,
    /// The servers agree on another time than the node's.
    pub differs: bool,
    /// The true date at the count 0 of this boot, in seconds.
    pub epoch: i64,
    /// How far ahead of the truth the hardware clock is, in seconds, or None
    /// if it isn't read.
    pub ahead: Option<i64>,
    next_reading: u64,
    next_step: u64,
    /// The eventcount, and what the service said last.
    pub changes: u64,
    said: Option<Shown>,
    pub confirmed: u32,
}

impl TimeService {
    pub fn new(epoch: i64) -> Self {
        let clock = Clock::new(Date::new(BUILT, 0).unwrap());
        Self {
            clock,
            desk: Desk::new(0),
            keeper: Keeper::new(),
            kept: Kept::default(),
            by_person: 0,
            network: Network::Absent,
            differs: false,
            epoch,
            ahead: Some(0),
            next_reading: 0,
            next_step: 0,
            changes: 0,
            said: None,
            confirmed: 0,
        }
    }

    /// The machine starts again at the true date `epoch`.
    pub fn boot(&mut self, epoch: i64) {
        let old = std::mem::replace(self, Self::new(epoch));
        self.kept.record = old.kept.record;
        self.kept.fails = old.kept.fails;
        self.ahead = old.ahead;
        self.network = old.network;
    }

    /// The record on the disk.
    pub fn stored(&self) -> Option<Vec<u8>> {
        self.kept.record.clone()
    }

    /// The disk is another one.
    pub fn restore(&mut self, record: Option<Vec<u8>>) {
        self.kept.record = record;
    }

    /// Nothing can be stored any more, or again.
    pub fn stores(&mut self, does: bool) {
        self.kept.fails = !does;
    }

    pub fn named(&mut self, node: Option<Uuid>) {
        if self.kept.node != node {
            self.kept.node = node;
            self.kept.identities += 1;
            self.next_step = 0;
        }
    }

    /// The true date at a count.
    pub fn truth(&self, now: u64) -> Date {
        let nanos = i128::from(self.epoch) * i128::from(SECOND) + i128::from(now);
        Date::from_nanos(nanos).unwrap()
    }

    /// Does what is due, and says when something is due next.
    pub fn work(&mut self, now: u64) -> u64 {
        if now >= self.next_reading {
            self.next_reading = now + EVERY;
            if let Some(ahead) = self.ahead {
                // A clock of whole seconds.
                let seconds = self.truth(now).seconds() + ahead;
                let reading = Reading {
                    earliest: Date::new(seconds, 0).unwrap(),
                    width: SECOND,
                    before: now,
                    after: now,
                };
                self.clock
                    .reading(Source::HARDWARE_CLOCK, &reading, now)
                    .unwrap();
            }
        }
        self.desk.look(&mut self.clock, now);
        self.keep(now);
        self.tell(now);
        self.next_reading.min(self.next_step)
    }

    fn keep(&mut self, now: u64) {
        for _ in 0..100 {
            let idle = self.keeper.idle();
            if idle && let Some(job) = self.desk.job() {
                self.keeper.give(job, now);
                self.next_step = now;
            }
            if now < self.next_step {
                return;
            }
            let mut named = Named(self.kept.node, self.kept.identities);
            let wait = self.keeper.step(now, &mut self.kept, &mut named);
            self.desk
                .report(&mut self.clock, &self.keeper.report(), now);
            match wait {
                Wait::No => {}
                Wait::For { until, .. } => {
                    self.next_step = until.unwrap_or(u64::MAX).max(now + 1);
                }
            }
        }
        panic!("the keeper never rests");
    }

    /// Advances the eventcount if the service would say something else.
    fn tell(&mut self, now: u64) {
        let mut says = self.shown(now);
        // They change with every reading, and nobody waits for them.
        (says.time, says.at) = (None, 0);
        if self.said != Some(says) {
            self.said = Some(says);
            self.changes += 1;
        }
    }

    pub fn date(&self, now: u64) -> Result<Date, NowError> {
        if self.differs {
            return Err(NowError::NoTime);
        }
        let answer = self.clock.now(now).map_err(|_| NowError::NoTime)?;
        Ok(answer.time)
    }

    pub fn shown(&self, now: u64) -> Shown {
        let clock = self.clock.clock(now);
        let problem = clock.problem.map(|problem| match problem {
            control::Problem::BEFORE_FLOOR => Problem::BeforeFloor,
            control::Problem::FAR_AHEAD => Problem::FarAhead,
            control::Problem::JUMPED => Problem::Jumped,
            other => Problem::Other(other.0),
        });
        Shown {
            time: clock.time,
            at: clock.at,
            trusted: clock.trusted,
            problem: if self.differs {
                Some(Problem::NetworkDiffers)
            } else {
                problem
            },
            confirmed: clock.confirmed,
            durable: clock.durable,
            trust_stored: clock.trust_stored,
            by_person: self.by_person,
            network: self.network,
        }
    }

    /// What the ceremony, or somebody else, confirms.
    pub fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        now: u64,
    ) -> Result<u64, ConfirmError> {
        let number = self
            .desk
            .confirm(&mut self.clock, time, at, go_back, now)
            .map_err(|refused| match refused {
                Refused::Loading => ConfirmError::Loading,
                Refused::BadMoment => ConfirmError::BadMoment,
                Refused::ClockMoved => ConfirmError::ClockMoved,
                Refused::BeforeBuild(date) => ConfirmError::BeforeBuild(date),
                Refused::BeforeFloor(date) => ConfirmError::BeforeFloor(date),
            })?;
        self.by_person = number;
        self.confirmed += 1;
        self.next_step = self.next_step.min(now);
        self.work(now);
        Ok(number)
    }

    /// Public time servers agree on the true time.
    pub fn agree(&mut self, now: u64) {
        let truth = self.truth(now);
        self.desk
            .confirm(&mut self.clock, truth, now, false, now)
            .unwrap();
        self.network = Network::Agreed;
        self.next_step = self.next_step.min(now);
        self.work(now);
    }

    /// What `state` the asking is in, from now on.
    pub fn says(&mut self, network: Network, now: u64) {
        self.network = network;
        self.tell(now);
    }

    pub fn set_differs(&mut self, now: u64) {
        self.differs = true;
        self.tell(now);
    }

    /// Whether the stored record vouches for the clock.
    pub fn is_shown(&self, now: u64) -> bool {
        self.clock.clock(now).trusted
    }
}

pub type Shared = Rc<RefCell<TimeService>>;
