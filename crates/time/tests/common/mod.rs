// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the clock's tests share: a seeded generator, and a world with a
//! true time, a count that drifts, and a hardware clock.
#![allow(dead_code)] // Each test file uses its own part of it.

pub mod bench;

use aspis_object_id::Uuid;
use aspis_time::{
    Date, SECOND,
    clock::{Clock, PPM, Reading, Source},
    keeper::{Desk, Failure, Found, Identity, Keeper, Store},
    record::RECORD_MAX,
};

pub const S: u64 = SECOND;
pub const MS: u64 = 1_000_000;
pub const MINUTE: u64 = 60 * S;
pub const HOUR: u64 = 3600 * S;
pub const DAY: u64 = 86_400 * S;
/// The build date of every test's clock: 2026-12-22.
pub const BUILD: i64 = 1_797_897_600;

pub fn build() -> Date {
    Date::new(BUILD, 0).unwrap()
}

/// xorshift64*: seeded, so a failure repeats.
pub struct Rng(u64);

impl Rng {
    pub fn seeded(seed: u64) -> Self {
        Self((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// From `-n` to `n`.
    pub fn around(&mut self, n: u64) -> i128 {
        i128::from(self.below(2 * n + 1)) - i128::from(n)
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    pub fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }

    /// A time from `least` to `most`, with every size as likely.
    pub fn time(&mut self, least: u64, most: u64) -> u64 {
        let sizes = (most / least).ilog2() + 1;
        let top = least
            .saturating_mul(2 << self.below(sizes.into()))
            .min(most);
        least + self.below(top - least + 1)
    }
}

/// The number of seeded runs: `n` per change, times `KSCHED_RUNS_SCALE` if
/// it is set, as the nightly workflow sets it.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    n * scale.unwrap_or(1).max(1)
}

/// The true time beside the node's count.
pub struct World {
    /// Nanoseconds of the node's count.
    pub count: u64,
    /// Nanoseconds since 1970.
    pub truth: i128,
    /// How much faster the true time runs than the count, in ppm.
    pub ppm: i128,
    /// How far the hardware clock is ahead of the true time.
    pub off: i128,
}

impl World {
    pub fn new(rng: &mut Rng) -> World {
        World {
            count: rng.below(HOUR),
            truth: i128::from(BUILD) * i128::from(S) + i128::from(DAY + rng.below(100 * DAY)),
            ppm: rng.around(PPM),
            off: rng.around(1_000 * S),
        }
    }

    pub fn pass(&mut self, time: u64) {
        self.count += time;
        // Rounded towards zero, so never more than the drift allows.
        self.truth += i128::from(time) + i128::from(time) * self.ppm / 1_000_000;
    }

    /// The machine stands still, and the world doesn't.
    pub fn pause(&mut self, time: u64) {
        self.truth += i128::from(time);
    }

    /// The hardware clock is set, or jumps by itself.
    pub fn jump(&mut self, by: i128) {
        self.off += by;
    }

    /// Reads the hardware clock, which ticks in whole seconds. A slow read
    /// takes up to the 500 ms that are allowed.
    pub fn read(&mut self, rng: &mut Rng) -> Reading {
        let slow = if rng.one_in(4) { 250 * MS } else { MS };
        let before = self.count;
        self.pass(rng.below(slow + 1));
        let ticked = (self.truth + self.off).div_euclid(S.into());
        self.pass(rng.below(slow + 1));
        Reading {
            earliest: Date::new(ticked as i64, 0).unwrap(),
            width: S,
            before,
            after: self.count,
        }
    }

    /// Reads it, and hands it in up to 100 ms later.
    pub fn submit(&mut self, rng: &mut Rng, clock: &mut Clock) {
        let reading = self.read(rng);
        self.pass(rng.below(100 * MS));
        clock
            .reading(Source::HARDWARE_CLOCK, &reading, self.count)
            .unwrap();
    }
}

/// The date this many nanoseconds after 1970.
pub fn date(nanos: i128) -> Date {
    Date::from_nanos(nanos).unwrap()
}

/// The clock of a run whose first try at the record found none, so that a
/// person may confirm.
pub fn ready() -> (Clock, Desk) {
    ready_from(build())
}

/// The same with an image of this date.
pub fn ready_from(build: Date) -> (Clock, Desk) {
    let mut clock = Clock::new(build);
    let mut desk = Desk::new(0);
    let mut keeper = Keeper::new();
    for _ in 0..8 {
        keeper.step(0, &mut Empty, &mut Empty);
    }
    assert_eq!(desk.report(&mut clock, &keeper.report(), 0), None);
    (clock, desk)
}

/// A store without a record, on a node with a UUID.
struct Empty;

impl Store for Empty {
    fn read(&mut self, _: &Uuid, _: &mut [u8; RECORD_MAX], _: u64) -> Result<Found, Failure> {
        Ok(Found::Nothing)
    }
    fn create(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Ok(())
    }
    fn write(&mut self, _: &Uuid, _: &[u8], _: u64) -> Result<(), Failure> {
        Ok(())
    }
    fn commit(&mut self, _: &Uuid, _: u64) -> Result<(), Failure> {
        Ok(())
    }
}

impl Identity for Empty {
    fn changes(&mut self) -> u64 {
        0
    }
    fn node(&mut self, _: u64) -> Result<Option<Uuid>, Failure> {
        Ok(Some(Uuid::MAX))
    }
}
