// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Several keyboards and pointers at random, whose events are lost, doubled
//! and out of order, and whose drivers end and start again while keys are
//! held.
//!
//! A person holds and lets go of keys on each device. What the device then
//! sends may miss events, which the driver notices or doesn't, or have them
//! twice or in another order, with the host's repeats in between and now and
//! then an event that no person makes. The focus moves, the layout changes,
//! repeats are taken late, and the clock jumps, also far ahead.
//!
//! **A model** (`common/model.rs`) with sorted maps, which knows the rules and
//! shares no code with the crate, says what each call has to give, output by
//! output. Beside it a **watcher** looks at the outputs alone, with the plain
//! promises:
//!
//! - a down comes only for what is up, and an up or a repeat only for what is
//!   down, at the same place;
//! - what is down was pressed on an open source, which gave a sign less than
//!   30 seconds ago and didn't end, start again or lose events since;
//! - the function keys go to dm and all others to the focus, whatever is
//!   held, and F12 goes down for nobody;
//! - before F12 all keys go up, and right behind it all buttons;
//! - there is never a second repeat before the first one was taken;
//! - a call gives two outputs at most for each event, beside what goes up at
//!   once, and that isn't more than what was down;
//! - after the last source closed, nothing is down.
//!
//! 20,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

mod common;

use std::collections::BTreeMap;

use aspis_input::input::{Device, Input, Output, SourceId};
use aspis_input::layout::{AMERICAN, Locks};
use aspis_input::pointer::{Moves, Range};
use aspis_input::usage::{Event, Usage};
use common::model::{AXIS, BUTTON, KEY, Kind, MS, Model, Name, Out, Pointing, SECOND, Watcher};
use common::plain::{ACCENTS, plain};
use common::{Rng, seeds};

/// The keys that a person presses here: with text, without, a lock, a
/// modifier of each kind and side, and many more to fill a hand.
const KEYS: [u16; 40] = [
    0x04, 0x08, 0x1e, 0x34, 0x5f, 0x28, 0x29, 0x29, 0x2b, 0x39, 0x53, 0x47, 0xe0, 0xe1, 0xe2, 0xe3,
    0xe4, 0xe5, 0xe6, 0xe7, 0xe0, 0xe2, 0x3a, 0x3b, 0x44, 0x45, 0x68, 0x73, 0x46, 0x48, 0x49, 0x50,
    0x51, 0x52, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];

/// Numbers on the page of keys that nobody presses here: at the edges of what
/// the standard has. None of them types anything.
const ODD_KEYS: [u16; 14] = [
    0, 1, 3, 0x65, 0xa4, 0xa5, 0xaf, 0xb0, 0xdd, 0xde, 0xdf, 0xe8, 0xff, 0xffff,
];

/// A person at one device.
struct Desk {
    id: SourceId,
    /// What the hands hold.
    hands: Vec<Name>,
}

#[derive(Default, Debug)]
struct Total {
    calls: u64,
    events: u64,
    downs: u64,
    repeats: u64,
    attentions: u64,
    to_dm: u64,
    lost: u64,
    joined: u64,
    back: u64,
    most_down: usize,
    crowded: u64,
}

struct Run {
    rng: Rng,
    input: Input,
    model: Model,
    watcher: Watcher,
    desks: BTreeMap<usize, Desk>,
    /// Those whose driver ended and may be back, and who they were.
    gone: Vec<(Desk, (usize, u64))>,
    now: u64,
    /// Whether the hands hold more than sixteen keys now and then.
    greedy: bool,
}

fn tablet() -> Moves {
    let range = Range::new(0, 1000).unwrap();
    Moves::Absolute { x: range, y: range }
}

impl Run {
    /// A device, for the crate and for the model.
    fn device(&mut self) -> (Device, Kind) {
        let (pointer, pointing) = match self.rng.below(5) {
            0 => (Some(Moves::Relative), Pointing::BySteps),
            1 => (Some(tablet()), Pointing::ToPlaces([(0, 1000); 2])),
            _ => (None, Pointing::Not),
        };
        let keyboard = pointer.is_none() || self.rng.one_in(3);
        (Device { keyboard, pointer }, Kind { keyboard, pointing })
    }

    /// Holds or lets go of something, or moves the pointer. What the device
    /// would say of it, in order.
    fn acts(&mut self, source: usize) -> Vec<(Name, i32)> {
        let mut says = Vec::new();
        let device = self.model.open[&source];
        let points = device.pointing != Pointing::Not;
        if device.keyboard && self.rng.one_in(12) {
            // Keys that belong together: Shift and a key of dm's or the
            // attention key, or an accent and an e.
            let hands = &mut self.desks.get_mut(&source).unwrap().hands;
            let (keys, hold) = if self.rng.one_in(2) {
                let shift = self.rng.pick(&[0xe1, 0xe5]);
                let key = self.rng.pick(&[0x3b, 0x45]);
                (vec![shift, key], self.rng.one_in(2))
            } else {
                (vec![0x34, 0x08], false)
            };
            for id in keys {
                let what = (KEY, id);
                if hands.contains(&what) {
                    continue;
                }
                says.push((what, 1));
                if hold || id >= 0xe0 {
                    hands.push(what);
                } else {
                    says.push((what, 0));
                }
            }
            return says;
        }
        for _ in 0..1 + self.rng.below(4) {
            let hands = &mut self.desks.get_mut(&source).unwrap().hands;
            let most = if self.greedy { 22 } else { 5 };
            let what = match self.rng.below(10) {
                4..=5 if self.greedy => 0,
                what => what,
            };
            match what {
                0..=3 if hands.len() < most => {
                    let button = !device.keyboard || (points && self.rng.one_in(3));
                    let what = if button {
                        (BUTTON, u16::try_from(1 + self.rng.below(3)).unwrap())
                    } else {
                        (KEY, self.rng.pick(&KEYS))
                    };
                    if !hands.contains(&what) {
                        hands.push(what);
                        says.push((what, 1));
                    }
                }
                4..=6 if !hands.is_empty() => {
                    let at = self.rng.index(hands.len());
                    says.push((hands.remove(at), 0));
                }
                7 if !hands.is_empty() => {
                    // The host's repeat, or the device's own.
                    let what = hands[hands.len() - 1];
                    says.push((what, if self.rng.one_in(3) { 2 } else { 1 }));
                }
                8 if points => {
                    let value = i32::try_from(self.rng.below(1200)).unwrap() - 100;
                    says.push(((AXIS, self.rng.pick(&[0x30, 0x31, 0x38])), value));
                }
                // Nobody does this.
                9 if self.rng.one_in(4) => {
                    let page = self.rng.pick(&[KEY, BUTTON, AXIS, 0, 0x0c]);
                    let id = if page == KEY {
                        self.rng.pick(&ODD_KEYS)
                    } else {
                        u16::try_from(self.rng.below(0x100)).unwrap()
                    };
                    says.push(((page, id), self.rng.pick(&[-1, 0, 1, 2, 3, i32::MIN])));
                }
                _ => {}
            }
        }
        says
    }

    /// What becomes of it on the way. Whether somebody notices.
    fn on_the_way(&mut self, says: &mut Vec<(Name, i32)>) -> bool {
        if says.is_empty() || (self.greedy && !self.rng.one_in(8)) {
            return false;
        }
        let at = self.rng.index(says.len());
        match self.rng.below(12) {
            0 => {
                says.clear();
                true
            }
            1 => {
                says.clear();
                false
            }
            2 => {
                says.remove(at);
                false
            }
            3 => {
                says.insert(at, says[at]);
                false
            }
            4 => {
                let twice = says.clone();
                says.extend(twice);
                false
            }
            5 => {
                says.reverse();
                false
            }
            _ => false,
        }
    }

    fn time(&mut self) {
        let hurry = self.greedy && !self.rng.one_in(20);
        let step = match self.rng.below(40) {
            _ if hurry => self.rng.below(60 * MS),
            0 => 2 * SECOND + self.rng.below(3) - 1,
            1 => 30 * SECOND + self.rng.below(3) - 1,
            2 => self.rng.below(100 * SECOND),
            3 => self
                .model
                .next()
                .map_or(0, |next| next.saturating_sub(self.now)),
            4 => 500 * MS,
            5..=8 => self.rng.below(3 * SECOND),
            _ => self.rng.below(60 * MS),
        };
        self.now = self.now.saturating_add(step);
        if self.rng.one_in(2000) {
            // Far ahead, and to the end of time.
            self.now = self
                .now
                .saturating_add(self.rng.next() >> self.rng.below(20));
        }
    }

    /// One call, to all three.
    fn step(&mut self, total: &mut Total) {
        self.time();
        // A caller's clock that goes back counts as standing still.
        let now = if self.rng.one_in(50) {
            self.now / 2
        } else {
            self.now
        };
        let clock = now.max(self.model.now);
        let mut out = Vec::new();
        let mut give = |output: Output| out.push(plain(&output));
        let sources: Vec<usize> = self.desks.keys().copied().collect();
        let mut count = 0;
        let what = if self.greedy && !self.desks.is_empty() && !self.rng.one_in(8) {
            39
        } else {
            self.rng.below(40)
        };
        match what {
            0 => {
                let (device, kind) = self.device();
                let id = self.input.open(device);
                let place = self.model.opens(kind);
                assert_eq!(id.is_some(), place.is_some());
                if let (Some(id), Some(at)) = (id, place) {
                    let hands = Vec::new();
                    self.desks.insert(at, Desk { id, hands });
                }
                return;
            }
            16 if !self.gone.is_empty() => {
                // A driver is back. The hands still hold what they held.
                let which = self.rng.index(self.gone.len());
                let (mut desk, was) = self.gone.remove(which);
                let (device, kind) = self.device();
                let id = self.input.reopen(desk.id, device, now, &mut give);
                let place = self.model.back(was, kind, clock);
                assert_eq!(id.is_some(), place.is_some());
                if let (Some(id), Some(at)) = (id, place) {
                    total.back += 1;
                    desk.id = id;
                    self.desks.insert(at, desk);
                }
            }
            1 => {
                self.input.release_all(now, &mut give);
                self.model.release_all(clock);
            }
            2 => {
                self.input.taken();
                self.model.taken();
                self.watcher.taken();
                return;
            }
            3 if self.rng.one_in(4) => {
                self.model.other_layout();
                let layout = if self.model.accents {
                    &ACCENTS
                } else {
                    &AMERICAN
                };
                self.input.set_layout(layout);
                return;
            }
            4 if self.rng.one_in(4) => {
                let size = |rng: &mut Rng| u32::try_from(1 + rng.below(1500)).unwrap();
                let (width, height) = (size(&mut self.rng), size(&mut self.rng));
                self.input.resize(width, height, &mut give);
                self.model.resize(width, height);
                count = 1;
            }
            5..=14 => {
                self.input.due(now, &mut give);
                self.model.due(clock);
                if self.rng.one_in(2) {
                    // The client is quick.
                    self.input.taken();
                    self.model.taken();
                }
            }
            what if !sources.is_empty() => {
                let at = self.rng.pick(&sources);
                let id = self.desks[&at].id;
                if what == 15 && self.rng.one_in(2) {
                    self.input.close(id, now, &mut give).unwrap();
                    self.model.close(at, clock);
                    let desk = self.desks.remove(&at).unwrap();
                    self.watcher.forget(at);
                    if self.rng.one_in(2) {
                        self.gone.push((desk, self.model.who(at)));
                    }
                } else {
                    let mut says = self.acts(at);
                    if self.on_the_way(&mut says) {
                        self.input.lost(id, now, &mut give).unwrap();
                        self.model.lost(at, clock);
                        self.watcher.forget(at);
                        total.lost += 1;
                    } else {
                        count = self.events(at, &says, now, clock, &mut give, total);
                    }
                }
            }
            _ => return,
        }
        self.compare(&out, count, total);
    }

    fn events(
        &mut self,
        at: usize,
        says: &[(Name, i32)],
        now: u64,
        clock: u64,
        give: &mut impl FnMut(Output),
        total: &mut Total,
    ) -> usize {
        let events: Vec<Event> = says
            .iter()
            .map(|&((page, id), value)| Event::new(Usage::new(page, id), value))
            .collect();
        let id = self.desks[&at].id;
        self.input.events(id, now, &events, give).unwrap();
        self.model.batch(at, says, clock);
        self.watcher.says(at, says, clock);
        total.events += says.len() as u64;
        says.len()
    }

    fn compare(&mut self, out: &[Out], events: usize, total: &mut Total) {
        assert_eq!(out, self.model.out, "the crate, and the model");
        self.watcher.see(out, events, self.model.now);
        if !self.model.waits() {
            self.watcher.taken();
        }
        assert_eq!(self.input.next(), self.model.next());
        let (x, y) = self.input.pointer();
        assert_eq!((i64::from(x), i64::from(y)), self.model.at);
        let locks = Locks {
            caps: self.model.caps,
            num: self.model.num,
            scroll: self.model.scroll,
        };
        assert_eq!(self.input.locks(), locks);
        total.calls += 1;
        total.most_down = total.most_down.max(self.watcher.down.len());
        for one in out {
            match one {
                Out::Down(_, _, text, dm) => {
                    total.downs += 1;
                    total.to_dm += u64::from(*dm);
                    total.joined += u64::from(text == "\u{e9}");
                }
                Out::Repeat(..) => total.repeats += 1,
                Out::Attention => total.attentions += 1,
                _ => {}
            }
        }
        self.model.out.clear();
    }

    /// All sources close, one after the other.
    fn end(mut self, total: &mut Total) {
        for (at, desk) in std::mem::take(&mut self.desks) {
            let mut out = Vec::new();
            let mut give = |output: Output| out.push(plain(&output));
            self.input.close(desk.id, self.now, &mut give).unwrap();
            self.model.close(at, self.now);
            self.watcher.forget(at);
            self.compare(&out, 0, total);
        }
        total.crowded += self.model.crowded;
        assert!(self.watcher.down.is_empty());
        // The last keys are forgotten, without a word.
        let quiet = &mut |_| panic!("nothing comes from nobody");
        if let Some(end) = self.model.now.checked_add(30 * SECOND) {
            assert!(self.input.next().is_none_or(|next| next <= end));
            self.input.due(end, quiet);
            assert_eq!(self.input.next(), None, "nothing repeats");
        }
    }
}

#[test]
fn whatever_becomes_of_the_events_no_key_stays_down() {
    let mut total = Total::default();
    for seed in seeds(20_000) {
        let mut rng = Rng(seed.0);
        let now = rng.below(100 * SECOND);
        let greedy = rng.one_in(6);
        let mut run = Run {
            rng,
            input: Input::new(1024, 768),
            model: Model::new(1024, 768),
            watcher: Watcher::default(),
            desks: BTreeMap::new(),
            gone: Vec::new(),
            now,
            greedy,
        };
        for _ in 0..200 {
            run.step(&mut total);
        }
        run.end(&mut total);
    }
    println!("aspis-input: {total:?}");
    // The runs reach what they are for.
    assert!(total.attentions > 1_000 && total.to_dm > 10_000);
    assert!(total.repeats > 10_000 && total.lost > 10_000);
    assert!(total.joined > 1_000 && total.crowded > 1_000 && total.back > 1_000);
}
