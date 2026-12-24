// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs: 2,000 sequences of 200 operations, on the service and on a
//! model that keeps everything it was given (`src/model.rs`). They must come
//! to the same: every answer, every octet, every signal and the status. The
//! property above all is checked beside the model: no output before 384
//! credited bits. A failure prints its seed.
//!
//! The number of runs is per change, times `KSCHED_RUNS_SCALE` nightly.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use aspis_entropy::fuzz::{self, Event, STEP, flags, op, shape};
use common::{Rng, each, runs};

/// Operations of a sequence.
const STEPS: u64 = 200;

/// A sequence in which most things go well, so that it gets past the gate. In
/// one of eight the service is stopped somewhere on the way.
fn sequence(rng: &mut Rng) -> Vec<u8> {
    let stop = (rng.below(8) == 0).then(|| rng.below(STEPS));
    let mut data = vec![rng.below(4) as u8 & (flags::FIRMWARE | flags::MACHINE)];
    // How often something goes wrong is each sequence's own.
    let trouble = [0, 40, 12, 4][rng.below(4) as usize];
    // So is what its hardware gives at a time.
    let lengths = [0, 0, 1, 2, 3, 4, 5, 6][rng.below(8) as usize];
    for step in 0..STEPS {
        if stop == Some(step) {
            data.extend([op::STOP, 0, 0, 0]);
        }
        let wrong = trouble > 0 && rng.below(trouble) == 0;
        let step: [u8; STEP] = match rng.below(16) {
            0..=6 => {
                let source = [0, 0, 0, 1, 1, 2, 3, 4, 5][rng.below(9) as usize];
                let session = if wrong { rng.below(4) as u8 } else { 0 };
                let how = if wrong {
                    1 + rng.below(5) as u8
                } else {
                    shape::FRESH
                };
                let length = if rng.below(4) == 0 {
                    rng.below(8) as u8
                } else {
                    lengths
                };
                [
                    op::SUBMIT,
                    source | session << 3,
                    how << 4 | length,
                    rng.next() as u8,
                ]
            }
            7 | 8 => [
                op::TICK,
                rng.next() as u8,
                rng.below(8) as u8,
                rng.below(5) as u8,
            ],
            9 | 10 => [op::GENERATE, rng.next() as u8, rng.below(3) as u8, 0],
            11 | 12 => [op::GENERATE_PR, 1 + rng.below(80) as u8, 0, 0],
            13 => [op::CHILD, 0, 0, 0],
            14 => [op::STATUS, 0, 0, 0],
            _ if wrong || rng.below(20) == 0 => [
                [op::RESUME, op::MACHINE][rng.below(2) as usize],
                rng.below(3) as u8,
                0,
                0,
            ],
            _ => [op::STATUS, 0, 0, 0],
        };
        data.extend(step);
    }
    data
}

#[test]
fn sequences_against_the_model() {
    let met = Mutex::new(BTreeMap::<Event, u64>::new());
    each(2_000, |rng| {
        let events = fuzz::run(&sequence(rng));
        let mut met = met.lock().unwrap();
        for e in events {
            *met.entry(e).or_default() += 1;
        }
    });
    let met = met.into_inner().unwrap();
    // Each thing happens, and often.
    let n = runs(2_000);
    for (event, least) in [
        (Event::Taken, n * 8),
        (Event::Enough, n * 8),
        (Event::NotWanted, n * 4),
        (Event::Stopped, n * 4),
        (Event::Healthy, n),
        (Event::Alarm, n / 2),
        (Event::Output, n * 4),
        (Event::Physical, n / 2),
        (Event::Child, n * 2),
        (Event::BadLength, n / 100),
        (Event::WaitsForGate, n * 4),
        (Event::WaitsForPhysical, n * 2),
        (Event::WaitsForReseed, n * 2),
        (Event::Resumed, n / 2),
        (Event::NewMachine, n / 2),
        (Event::Dead, n / 200),
        (Event::Ended, n / 16),
    ] {
        let count = met.get(&event).copied().unwrap_or(0);
        assert!(count > least, "{event:?}: {count} in {n} runs");
    }
}

/// What the first run of the fuzzer found, a mistake in the model's own
/// rules: a request with a bad length doesn't look for a restore, so a
/// machine's ID that changes before it and back after it is never noticed.
#[test]
fn a_change_that_nobody_sees() {
    let open = [2 << 4 | op::SUBMIT, 0, 0, 0];
    let steps = [
        open,
        [op::MACHINE, 7, 0, 0],
        [op::GENERATE_PR, 0, 3, 0],
        [op::MACHINE, 0, 1, 0],
        [op::GENERATE, 32, 0, 0],
    ];
    let events = fuzz::run(&[&[0][..], &steps.concat()].concat());
    assert_eq!(events.last(), Some(&Event::Output));
}

/// Noise, and every short length of it.
#[test]
fn noise() {
    each(300, |rng| {
        let n = rng.below(fuzz::INPUT as u64 + 10) as usize;
        fuzz::run(&rng.octets(n));
    });
    for n in 0..64 {
        fuzz::run(&vec![0; n]);
        fuzz::run(&vec![0xff; n]);
    }
}
