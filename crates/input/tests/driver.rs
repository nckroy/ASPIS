// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! From the device to the clients: a keyboard that drops whole groups of
//! events as QEMU's does, a driver that reads its octets and counts its
//! buffers, and `Input` behind it.
//!
//! The promise: whenever the driver has read all that the device wrote,
//! nothing is down that the hands don't hold, unless a drop is still to be
//! said, which the next poll does. So a dropped up leaves no key down.
//!
//! 5,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

mod common;

use std::collections::{BTreeSet, VecDeque};

use aspis_input::evdev::{Read, Reader};
use aspis_input::input::{Device, Input, Output};
use aspis_input::room::{BUFFERS, Room};
use aspis_input::usage::Usage;
use common::{Rng, seeds};

/// Linux's codes and the usages of the same keys: two letters, Enter, the
/// left Shift, Control and Alt, and Escape.
const KEYS: [(u16, u8); 7] = [
    (30, 0x04),
    (48, 0x05),
    (28, 0x28),
    (42, 0xe1),
    (29, 0xe0),
    (56, 0xe2),
    (1, 0x29),
];

#[derive(Default)]
struct Keyboard {
    hands: BTreeSet<usize>,
    free: usize,
    used: VecDeque<[u8; 8]>,
    dropped: bool,
}

fn octets(kind: u8, code: u16, value: u8) -> [u8; 8] {
    let [low, high] = code.to_le_bytes();
    [kind, 0, low, high, value, 0, 0, 0]
}

impl Keyboard {
    /// A key's change, or the host's repeat: a group of two.
    fn runs(&mut self, rng: &mut Rng, busy: u64) {
        while rng.below(100) < busy {
            let key = rng.index(KEYS.len());
            let down = if self.hands.contains(&key) && rng.one_in(3) {
                true
            } else if self.hands.remove(&key) {
                false
            } else {
                self.hands.insert(key)
            };
            if self.free < 2 {
                self.dropped = true;
                continue;
            }
            self.free -= 2;
            self.used.push_back(octets(1, KEYS[key].0, u8::from(down)));
            self.used.push_back(octets(0, 0, 0));
        }
    }
}

/// What the clients think is down.
#[derive(Default)]
struct Clients {
    down: BTreeSet<Usage>,
}

impl Clients {
    fn get(&mut self, output: &Output) {
        match output {
            Output::Down(press) => assert!(self.down.insert(press.usage)),
            Output::Up { usage, .. } => assert!(self.down.remove(usage)),
            _ => {}
        }
    }
}

#[derive(Default, Debug)]
struct Total {
    /// Polls in which a drop came to light.
    drops: u64,
    /// Polls after which all was read.
    read: u64,
    /// Keys that were down then.
    down: u64,
}

fn run(seed: u64, total: &mut Total) {
    let mut rng = Rng(seed);
    let mut keyboard = Keyboard {
        free: BUFFERS,
        ..Keyboard::default()
    };
    let (mut reader, mut room) = (Reader::new(false), Room::new());
    let mut input = Input::new(1, 1);
    let device = Device {
        keyboard: true,
        pointer: None,
    };
    let source = input.open(device).unwrap();
    let mut clients = Clients::default();
    let mut now = 0;
    let busy = [5, 30, 60, 90][rng.index(4)];
    for _ in 0..40 {
        // More than 2 s now and then: a second down is a new press.
        now += rng.pick(&[1_000_000, 20_000_000, 3_000_000_000]);
        for _ in 0..rng.below(30) {
            keyboard.runs(&mut rng, busy);
        }
        let mut took = 0;
        let mut dropped = std::mem::take(&mut keyboard.dropped);
        while took < 4 * BUFFERS
            && let Some(event) = keyboard.used.pop_front()
        {
            took += 1;
            dropped |= std::mem::take(&mut keyboard.dropped);
            let mut out = |output: Output| clients.get(&output);
            match reader.read(&event) {
                Read::More => {}
                Read::Group => input.events(source, now, reader.group(), &mut out).unwrap(),
                Read::Lost => panic!("no group of this keyboard is too long"),
            }
            if rng.one_in(4) {
                keyboard.runs(&mut rng, busy);
            }
        }
        // All of them are posted again at the end.
        keyboard.free += took;
        let mut out = |output: Output| clients.get(&output);
        if room.may_have_lost(took) {
            input.lost(source, now, &mut out).unwrap();
        } else {
            assert!(!dropped);
        }
        input.due(now, &mut out);
        input.taken();
        total.drops += u64::from(dropped);
        if keyboard.used.is_empty() && !keyboard.dropped {
            let held: BTreeSet<Usage> = keyboard
                .hands
                .iter()
                .map(|key| Usage::key(KEYS[*key].1))
                .collect();
            assert!(clients.down.is_subset(&held), "a key stays down");
            total.read += 1;
            total.down += clients.down.len() as u64;
        }
    }
}

#[test]
fn a_dropped_up_leaves_no_key_down() {
    let mut total = Total::default();
    for seed in seeds(5_000) {
        run(seed.0, &mut total);
    }
    println!("aspis-input, driver: {total:?}");
    assert!(total.drops > 10_000 && total.read > 10_000 && total.down > 10_000);
}
