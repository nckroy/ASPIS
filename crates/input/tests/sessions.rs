// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Drivers that push through `aspis.input.source` at random, on a way that
//! loses whole batches, doubles them and changes their order.
//!
//! A person holds and lets go of keys at each device. The driver numbers its
//! batches, and sends them through the messages of the generated code. A
//! batch may never come, or come twice, or after a later one, or be refused
//! as too much. Sessions end while keys are held and are opened anew. The
//! server may hear of an end, and get calls of the old session, only after the
//! new one began. Some drivers lie: about their numbers, the time, the ranges
//! and the events, and some flood. There are more drivers than places.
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
    /// Which session it has.
    session: u64,
    /// The number of its next call.
    number: u64,
    /// What it sent that didn't come yet.
    way: VecDeque<Call>,
    /// Calls that came, which may come once more.
    old: Vec<Call>,
    /// Calls of sessions before, which may still come, and the ends of those
    /// that the server didn't hear of yet.
    past: Vec<(u64, Call)>,
    ends: Vec<u64>,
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
    /// Sessions that a newer one took the place of, their ends that came
    /// after its `describe`, and their calls that did.
    replaced: u64,
    late_ends: u64,
    late_calls: u64,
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
                session: 1,
                number: 1,
                way: VecDeque::new(),
                old: Vec::new(),
                past: Vec::new(),
                ends: Vec::new(),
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
        let session = driver.session;
        self.described(at, session, lights)
    }

    fn described(&mut self, at: usize, session: u64, lights: u8) -> Answer {
        let driver = &mut self.drivers[at];
        let kind = driver.kind;
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        let (source, input) = (&mut driver.source, &mut self.input);
        let got = wire::describe(source, input, self.now, session, kind, lights, &mut give);
        let both = (&mut self.model, &mut self.watcher);
        let grant = &mut driver.grant;
        let want = grant.describe(both, session, Some(kind), lights, self.now);
        assert_eq!(got, want);
        self.same(&out, 0);
        got
    }

    /// The driver has a new session. What was on the way in the old one may
    /// still come.
    fn anew(&mut self, at: usize) {
        let driver = &mut self.drivers[at];
        let session = driver.session;
        driver.session += 1;
        driver.number = 1;
        let calls = driver.way.drain(..).chain(driver.old.drain(..));
        driver.past.extend(calls.map(|call| (session, call)));
        let many = driver.past.len().saturating_sub(5);
        driver.past.drain(..many);
    }

    /// The server hears that a session ended.
    fn end(&mut self, at: usize, session: u64) {
        let driver = &mut self.drivers[at];
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        let source = &mut driver.source;
        source.end(&mut self.input, self.now, session, &mut give);
        let both = (&mut self.model, &mut self.watcher);
        driver.grant.end(both, session, self.now);
        self.same(&out, 0);
    }

    /// Something of a session before this one comes after all.
    fn past(&mut self, at: usize, total: &mut Total) {
        let driver = &mut self.drivers[at];
        let open = driver.grant.is_open(driver.session);
        match self.rng.below(4) {
            0 if !driver.ends.is_empty() => {
                let session = driver.ends.remove(self.rng.index(driver.ends.len()));
                self.end(at, session);
                total.late_ends += u64::from(open);
                // Whatever comes late, the session that there is goes on.
                assert_eq!(self.open(at), open);
            }
            1 if driver.session > 1 => {
                let session = driver.session - 1;
                let answer = self.described(at, session, 7);
                assert!(!open || !matches!(answer, Answer::Lights(_)));
            }
            _ if !driver.past.is_empty() => {
                let which = self.rng.index(driver.past.len());
                let (session, call) = driver.past.remove(which);
                let was = driver.grant.is_open(session);
                let answer = self.come(at, session, &call);
                assert!(was || !matches!(answer, Answer::Lights(_)));
                total.late_calls += u64::from(open);
            }
            _ => {}
        }
    }

    /// A call gets to the server.
    fn come(&mut self, at: usize, session: u64, call: &Call) -> Answer {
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
                let input = &mut self.input;
                let got = wire::submit(source, input, self.now, session, &octets, &mut give);
                let grant = &mut driver.grant;
                let want = grant.submit(both, session, *number, says, self.now);
                (got, want, says.len())
            }
            Call::Lost(number) => {
                let source = &mut driver.source;
                let input = &mut self.input;
                let got = wire::lost(source, input, self.now, session, *number, &mut give);
                (got, driver.grant.lost(both, session, *number, self.now), 0)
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
        let session = self.drivers[at].session;
        match self.come(at, session, &call) {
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
        let session = driver.session;
        if driver.liar || !driver.grant.is_open(session) {
            return;
        }
        total.down_before += self.watcher.down.len() as u64;
        // All that was on the way is lost, or comes later.
        let call = Call::Submit(driver.number, says);
        driver.number += 1;
        let mut answer = self.come(at, session, &call);
        if let Answer::Wait(ms) = answer {
            // Not a nanosecond before a millisecond less than it said, and
            // then at once.
            assert!((1..=4).contains(&ms));
            self.now = self.now.max(self.model.now) + u64::from(ms) * MS;
            answer = self.come(at, session, &call);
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

    /// Whether the driver has described its device in the session it has.
    fn open(&self, at: usize) -> bool {
        let driver = &self.drivers[at];
        driver.grant.is_open(driver.session)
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
                let session = self.drivers[at].session;
                self.anew(at);
                if self.rng.one_in(2) {
                    self.end(at, session);
                } else {
                    self.drivers[at].ends.push(session);
                    total.replaced += 1;
                }
                total.sessions += 1;
            }
            8 | 9 => {
                self.settle(at, Vec::new(), total);
            }
            10 if self.rng.one_in(2) => {
                // A flood.
                for _ in 0..40 {
                    self.sends(at);
                    self.moves(at, total);
                }
            }
            12..=36 => self.sends(at),
            37..=39 => self.past(at, total),
            _ if !self.open(at) && !self.rng.one_in(10) => {
                self.describe(at);
            }
            11 if self.open(at) => {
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
            let session = run.drivers[at].session;
            if run.drivers[at].liar || !run.open(at) {
                run.end(at, session);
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
    assert!(total.replaced > 10_000 && total.late_ends > 1_000 && total.late_calls > 10_000);
    assert!(total.down > 10_000 && total.down_before > total.down);
}
