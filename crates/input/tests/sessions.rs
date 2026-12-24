// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Drivers that push through `aspis.input.source` at random, on a way that
//! loses whole batches, doubles them and changes their order.
//!
//! A person holds and lets go of keys at each device. The driver numbers its
//! batches, and sends them through the messages of the generated code. A
//! batch may never come, or come twice, or after a later one, or be refused
//! as too much. Sessions end while keys are held and are opened anew. Some
//! drivers lie: about their numbers, the time, the ranges and the events, and
//! some flood. There are more drivers than places.
//!
//! The model of `common/model.rs` says what each call is answered with, and
//! what comes out. Its watcher looks at the outputs alone. Beside them, the
//! plain promise, for a driver that tells the truth: **as soon as one call of
//! it gets through, nothing of its device is down that the hands don't
//! hold**, whatever became of the calls before.
//!
//! 10,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

mod common;

use std::collections::{BTreeSet, VecDeque};

use aspis_input::input::{Input, Output};
use aspis_input::source::Source;
use common::model::{
    AXIS, Answer, BUTTON, Grant, KEY, Kind, MS, Model, Name, Out, Pointing, SECOND, Watcher,
};
use common::plain::plain;
use common::{Rng, seeds, wire};

/// Two letters, Enter, F1, F12, the keypad's 7, the locks, and modifiers.
const KEYS: [u16; 13] = [
    0x04, 0x05, 0x28, 0x3a, 0x45, 0x5f, 0x39, 0x53, 0x47, 0xe0, 0xe1, 0xe2, 0xe6,
];

/// A call on its way.
#[derive(Clone)]
enum Call {
    Submit(u64, Vec<(Name, i32)>),
    Lost(u64),
}

struct Driver {
    source: Source,
    grant: Grant,
    kind: Kind,
    hands: Vec<Name>,
    /// The number of its next call.
    number: u64,
    /// What it sent that didn't come yet.
    way: VecDeque<Call>,
    /// Calls that came, which may come once more.
    old: Vec<Call>,
    liar: bool,
}

#[derive(Default, Debug)]
struct Total {
    taken: u64,
    /// Batches that never came, came again, and came late.
    dropped: u64,
    doubled: u64,
    late: u64,
    refused: u64,
    waits: u64,
    sessions: u64,
    settled: u64,
    /// Keys that were down when a driver had settled.
    down: u64,
    /// And before it.
    down_before: u64,
}

struct Run {
    rng: Rng,
    input: Input,
    model: Model,
    watcher: Watcher,
    drivers: Vec<Driver>,
    now: u64,
}

impl Run {
    fn new(seed: u64) -> Run {
        let mut rng = Rng(seed);
        let count = 1 + rng.below(10);
        let drivers = (0..count)
            .map(|_| Driver {
                source: Source::new(),
                grant: Grant::new(),
                kind: Kind {
                    keyboard: true,
                    pointing: Pointing::Not,
                },
                hands: Vec::new(),
                number: 1,
                way: VecDeque::new(),
                old: Vec::new(),
                liar: rng.one_in(5),
            })
            .collect();
        Run {
            now: rng.below(100 * SECOND),
            rng,
            input: Input::new(1024, 768),
            model: Model::new(1024, 768),
            watcher: Watcher::default(),
            drivers,
        }
    }

    /// Whether what a call gave is what the model says.
    fn same(&mut self, out: &[Out], events: usize) {
        assert_eq!(out, self.model.out, "the crate, and the model");
        self.model.out.clear();
        self.watcher.see(out, events, self.model.now);
        assert_eq!(self.input.next(), self.model.next());
    }

    fn describe(&mut self, at: usize) -> Answer {
        let rng = &mut self.rng;
        let driver = &mut self.drivers[at];
        let mut place = || (rng.next() >> 32) as u32 as i32;
        let pointing = match place() & 7 {
            0 => Pointing::BySteps,
            1 => Pointing::ToPlaces([(0, 0x7fff); 2]),
            // Every other range, half of which can't be.
            2 => Pointing::ToPlaces([(place(), place()), (place(), place())]),
            _ => Pointing::Not,
        };
        driver.kind = Kind {
            keyboard: pointing == Pointing::Not || self.rng.one_in(3),
            pointing,
        };
        if self.rng.one_in(50) {
            driver.kind.keyboard = false;
        }
        let lights = self.rng.next() as u8;
        let kind = driver.kind;
        let got = wire::describe(&mut driver.source, &mut self.input, self.now, kind, lights);
        let want = driver
            .grant
            .describe(&mut self.model, Some(kind), lights, self.now);
        assert_eq!(got, want);
        self.same(&[], 0);
        got
    }

    /// The driver's session ends, and what is on the way with it.
    fn end(&mut self, at: usize) {
        let driver = &mut self.drivers[at];
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        driver.source.end(&mut self.input, self.now, &mut give);
        let both = (&mut self.model, &mut self.watcher);
        driver.grant.end(both, self.now);
        driver.number = 1;
        driver.way.clear();
        driver.old.clear();
        self.same(&out, 0);
    }

    /// A call gets to the server.
    fn come(&mut self, at: usize, call: &Call) -> Answer {
        let driver = &mut self.drivers[at];
        let both = (&mut self.model, &mut self.watcher);
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        let (got, want, events) = match call {
            Call::Submit(number, says) => {
                // Its time is nonsense as often as not.
                let time = self.rng.next() >> self.rng.below(64);
                let octets = wire::submitted(*number, time, says);
                let source = &mut driver.source;
                let got = wire::submit(source, &mut self.input, self.now, &octets, &mut give);
                let want = driver.grant.submit(both, *number, says, self.now);
                (got, want, says.len())
            }
            Call::Lost(number) => {
                let source = &mut driver.source;
                let got = wire::lost(source, &mut self.input, self.now, *number, &mut give);
                (got, driver.grant.lost(both, *number, self.now), 0)
            }
        };
        assert_eq!(got, want);
        self.same(&out, events);
        got
    }

    /// What the person does at the device, as its next batch.
    fn acts(&mut self, at: usize) -> Vec<(Name, i32)> {
        let driver = &mut self.drivers[at];
        let rng = &mut self.rng;
        let points = driver.kind.pointing != Pointing::Not;
        let mut says = Vec::new();
        let most = if rng.one_in(10) { 32 } else { 4 };
        for _ in 0..rng.below(most + 1) {
            match rng.below(8) {
                0..=2 if driver.hands.len() < 6 => {
                    let key = if points && (!driver.kind.keyboard || rng.one_in(2)) {
                        (BUTTON, 1 + rng.below(3) as u16)
                    } else {
                        (KEY, rng.pick(&KEYS))
                    };
                    if !driver.hands.contains(&key) {
                        driver.hands.push(key);
                        says.push((key, 1));
                    }
                }
                3..=5 if !driver.hands.is_empty() => {
                    let key = driver.hands.remove(rng.index(driver.hands.len()));
                    says.push((key, 0));
                }
                6 if !driver.hands.is_empty() => {
                    let key = rng.pick(&driver.hands);
                    says.push((key, 1 + rng.below(2) as i32));
                }
                _ if points => {
                    let axis = (AXIS, rng.pick(&[0x30, 0x31, 0x38]));
                    says.push((axis, (rng.next() as u32 as i32) >> rng.below(32)));
                }
                _ => {}
            }
        }
        says
    }

    /// The driver sends one more call, or lies.
    fn sends(&mut self, at: usize) {
        let mut says = self.acts(at);
        let driver = &mut self.drivers[at];
        let mut number = driver.number;
        driver.number += 1;
        if driver.liar && self.rng.one_in(4) {
            number = self.rng.next() >> self.rng.below(64);
            for (what, value) in &mut says {
                if self.rng.one_in(3) {
                    let page = self.rng.pick(&[KEY, BUTTON, AXIS, 0, 0x0c]);
                    *what = (page, self.rng.next() as u16 >> self.rng.below(16));
                    *value = self.rng.pick(&[-1, 0, 1, 1, 2, 3, i32::MAX]);
                }
            }
        }
        let call = if self.rng.one_in(12) {
            // What the hands did is what got lost.
            Call::Lost(number)
        } else {
            Call::Submit(number, says)
        };
        self.drivers[at].way.push_back(call);
    }

    /// Something becomes of what is on the way.
    fn moves(&mut self, at: usize, total: &mut Total) {
        let driver = &mut self.drivers[at];
        let len = driver.way.len();
        if len == 0 {
            return;
        }
        let call = match self.rng.below(12) {
            0 => {
                driver.way.remove(self.rng.index(len));
                total.dropped += 1;
                return;
            }
            1 if len > 1 => {
                total.late += 1;
                driver.way.remove(1 + self.rng.index(len - 1)).unwrap()
            }
            2 if !driver.old.is_empty() => {
                total.doubled += 1;
                driver.old[self.rng.index(driver.old.len())].clone()
            }
            _ => driver.way.pop_front().unwrap(),
        };
        match self.come(at, &call) {
            Answer::Wait(_) => {
                total.waits += 1;
                let way = &mut self.drivers[at].way;
                match self.rng.below(3) {
                    // The same call again, later.
                    0 => way.push_front(call),
                    1 => {
                        let (Call::Submit(number, _) | Call::Lost(number)) = call;
                        way.push_front(Call::Lost(number));
                    }
                    // It forgets about it.
                    _ => {}
                }
            }
            Answer::No(_) => total.refused += 1,
            Answer::Lights(_) => {
                total.taken += 1;
                let old = &mut self.drivers[at].old;
                old.push(call);
                if old.len() > 5 {
                    old.remove(0);
                }
            }
        }
    }

    /// One more call of the driver gets through, as soon as it may.
    fn settle(&mut self, at: usize, says: Vec<(Name, i32)>, total: &mut Total) {
        let driver = &mut self.drivers[at];
        if driver.liar || driver.grant.open.is_none() {
            return;
        }
        total.down_before += self.watcher.down.len() as u64;
        // All that was on the way is lost, or comes later.
        let call = Call::Submit(driver.number, says);
        driver.number += 1;
        let mut answer = self.come(at, &call);
        if let Answer::Wait(ms) = answer {
            // Not a nanosecond before a millisecond less than it said, and
            // then at once.
            assert!((1..=4).contains(&ms));
            self.now = self.now.max(self.model.now) + u64::from(ms) * MS;
            answer = self.come(at, &call);
        }
        assert!(matches!(answer, Answer::Lights(_)));
        // The others may still have what their drivers didn't take back yet.
        let others: BTreeSet<Name> = (self.drivers.iter().enumerate())
            .filter(|(other, _)| *other != at)
            .filter_map(|(_, driver)| driver.grant.open)
            .flat_map(|(source, _)| self.watcher.pressed_on(source))
            .collect();
        let hands = &self.drivers[at].hands;
        for key in self.watcher.down.keys() {
            assert!(
                hands.contains(key) || others.contains(key),
                "a key stays down that no hand holds"
            );
        }
        total.settled += 1;
        total.down += self.watcher.down.len() as u64;
    }

    fn step(&mut self, total: &mut Total) {
        self.now += match self.rng.below(60) {
            0 => 2 * SECOND + self.rng.below(3) - 1,
            1 => 30 * SECOND + self.rng.below(3) - 1,
            2 => self.rng.below(50 * SECOND),
            3..=30 => 0,
            _ => self.rng.below(20 * MS),
        };
        let at = self.rng.index(self.drivers.len());
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        match self.rng.below(60) {
            0 => {
                self.input.release_all(self.now, &mut give);
                self.model.release_all(self.now);
                self.same(&out, 0);
            }
            1..=6 => {
                self.input.due(self.now, &mut give);
                self.model.due(self.now);
                self.same(&out, 0);
                self.input.taken();
                self.model.taken();
                self.watcher.taken();
            }
            7 => {
                // The driver ends. The hands go on.
                self.end(at);
                total.sessions += 1;
            }
            8 | 9 => {
                self.settle(at, Vec::new(), total);
            }
            10 if self.rng.one_in(3) => {
                // A flood.
                for _ in 0..40 {
                    self.sends(at);
                    self.moves(at, total);
                }
            }
            12..=36 => self.sends(at),
            _ if self.drivers[at].grant.open.is_none() && !self.rng.one_in(10) => {
                self.describe(at);
            }
            11 if self.drivers[at].grant.open.is_some() => {
                // Once more. It has to be refused.
                let kind = self.drivers[at].kind;
                let answer = self.describe(at);
                assert!(!matches!(answer, Answer::Lights(_)));
                self.drivers[at].kind = kind;
            }
            _ => self.moves(at, total),
        }
    }
}

#[test]
fn whatever_becomes_of_the_calls_no_key_stays_down() {
    let mut total = Total::default();
    for seed in seeds(10_000) {
        let mut run = Run::new(seed.0);
        for _ in 0..250 {
            run.step(&mut total);
        }
        // Everybody lets go. Then one call of each honest driver is enough,
        // and the sessions of the others end.
        for at in 0..run.drivers.len() {
            let hands = std::mem::take(&mut run.drivers[at].hands);
            if run.drivers[at].liar {
                run.end(at);
            } else {
                let ups = hands.into_iter().map(|key| (key, 0)).collect();
                run.settle(at, ups, &mut total);
            }
        }
        assert!(run.watcher.down.is_empty(), "nobody holds anything");
    }
    println!("aspis-input, sessions: {total:?}");
    // The runs reach what they are for.
    assert!(total.dropped > 10_000 && total.doubled > 10_000 && total.late > 10_000);
    assert!(total.taken > 100_000 && total.waits > 1_000 && total.refused > 1_000);
    assert!(total.sessions > 10_000 && total.settled > 10_000);
    assert!(total.down > 10_000 && total.down_before > total.down);
}
