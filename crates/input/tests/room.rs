// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whenever a device dropped a group, `Room` says so, whatever the device
//! does between any two steps of the driver.
//!
//! The model of the device does what QEMU 11.1.3's does: it puts a group
//! together, and if the buffers don't suffice for all of it, it drops all of
//! it without a sign. The driver polls: it takes the used buffers one by one,
//! then posts each again, one by one. After each step of it the device may
//! send any number of groups of any size up to the largest.
//!
//! 20,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

mod common;

use aspis_input::evdev::GROUP;
use aspis_input::room::{BUFFERS, Room};
use common::{Rng, seeds};

/// The device's side of the queue.
struct Device {
    /// Buffers that it may still fill.
    free: usize,
    /// Buffers that it filled and the driver didn't take.
    used: usize,
    /// Whether it dropped a group that the driver knows nothing of.
    dropped: bool,
    drops: u64,
}

impl Device {
    fn group(&mut self, size: usize) {
        if size > self.free {
            self.dropped = true;
            self.drops += 1;
        } else {
            self.free -= size;
            self.used += size;
        }
    }

    /// Between two steps of the driver: mostly nothing, sometimes a burst.
    fn runs(&mut self, rng: &mut Rng, busy: u64) {
        while rng.below(100) < busy {
            // One buffer alone is an empty group, its end.
            self.group(1 + rng.index(GROUP));
        }
    }
}

#[derive(Default, Debug)]
struct Total {
    drops: u64,
    said: u64,
    polls: u64,
    /// Polls that said so with nothing dropped.
    for_nothing: u64,
}

fn run(seed: u64, total: &mut Total) {
    let mut rng = Rng(seed);
    let mut device = Device {
        free: BUFFERS,
        used: 0,
        dropped: false,
        drops: 0,
    };
    let mut room = Room::new();
    // From a quiet keyboard to a flood.
    let busy = [2, 10, 30, 60, 90][rng.index(5)];
    for _ in 0..30 {
        device.runs(&mut rng, busy);
        // Another device's work, during which this one goes on.
        if rng.one_in(4) {
            for _ in 0..rng.below(40) {
                device.runs(&mut rng, busy);
            }
        }
        // What was dropped before the driver took the last buffer has to be
        // said by this poll. A drop after that may wait for the next one.
        let mut took = 0;
        let mut dropped = std::mem::take(&mut device.dropped);
        while device.used > 0 && took < 4 * BUFFERS {
            device.used -= 1;
            took += 1;
            dropped |= std::mem::take(&mut device.dropped);
            device.runs(&mut rng, busy);
        }
        for _ in 0..took {
            device.free += 1;
            device.runs(&mut rng, busy);
        }
        let said = room.may_have_lost(took);
        assert!(said || !dropped, "a group was dropped and nobody said so");
        total.polls += 1;
        total.said += u64::from(said);
        total.for_nothing += u64::from(said && !dropped && !device.dropped);
    }
    total.drops += device.drops;
}

#[test]
fn whatever_was_dropped_is_said() {
    let mut total = Total::default();
    for seed in seeds(20_000) {
        run(seed.0, &mut total);
    }
    println!("aspis-input, room: {total:?}");
    // The runs are worth something: both answers come, and both are right.
    assert!(total.drops > 10_000);
    assert!(total.polls - total.said > 10_000);
}

#[test]
fn a_person_s_typing_never_counts_as_a_loss() {
    let mut room = Room::new();
    // A key's group has two events. Ten keys at once, in each poll.
    for _ in 0..1000 {
        assert!(!room.may_have_lost(20));
    }
    assert!(!room.may_have_lost(28));
    assert!(room.may_have_lost(21));
    assert!(!room.may_have_lost(0));
}
