// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs: honest devices, whose every answer is checked, and hostile
//! ones through the fuzz target's entry function, which holds the driver to
//! its rules and ends each run with an honest device. A failure prints its
//! seed.
//!
//! 1,000 to 20,000 cases per change each, times `KSCHED_RUNS_SCALE` nightly.
//! Each has a number of steps, and the model gives up after 1,000,000
//! accesses.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use aspis_virtio::fuzz::{self, Event, flags, op};
use aspis_virtio::model::{BAR_SIZE, DATA, MEMORY};
use aspis_virtio::{Refused, Segment, Shared};
use common::{Driver, Rng, device, each, runs, slot};

/// Requests of random shapes, sizes and order, against a model of what must
/// come back.
#[test]
fn honest_devices() {
    each(1_000, |rng| {
        let device = device(|d| {
            d.queue_size = 4 + rng.below(100) as u16;
            d.reset_looks = rng.below(5) as u32;
            d.no_notify = rng.below(4) == 0;
        });
        let mut driver = Driver::new(&device);
        driver.start().unwrap();
        let mut out: [Vec<(u32, Vec<Segment>)>; 2] = [vec![], vec![]];
        let mut finished: [Vec<(u32, Vec<Segment>, u32)>; 2] = [vec![], vec![]];
        let mut free: Vec<usize> = (0..(MEMORY - DATA) / 64).collect();
        for tag in 0..300 {
            let q = rng.below(2) as usize;
            match rng.below(5) {
                0 | 1 => {
                    let count = 1 + rng.below(5) as usize;
                    let reads = rng.below(count as u64 + 1) as usize;
                    if free.len() < count {
                        continue;
                    }
                    let segments: Vec<Segment> = (0..count)
                        .map(|i| Segment {
                            at: slot(free[free.len() - 1 - i]),
                            octets: 1 + rng.below(64) as u32,
                            writable: i >= reads,
                        })
                        .collect();
                    for s in segments.iter().filter(|s| !s.writable) {
                        let data: Vec<u8> = (0..s.octets).map(|_| rng.next() as u8).collect();
                        driver.bench.copy_in(s.at, &data);
                    }
                    let room = usize::from(driver.queues[q].free());
                    let size = usize::from(driver.queues[q].size());
                    let result = driver.queues[q].submit(&mut driver.bench, &segments, tag);
                    if count > size {
                        assert_eq!(result, Err(Refused::Segments));
                    } else if count > room {
                        assert_eq!(result, Err(Refused::Full));
                    } else {
                        assert_eq!(result, Ok(()));
                        free.truncate(free.len() - count);
                        out[q].push((tag, segments));
                    }
                }
                2 => {
                    driver.notify(q);
                }
                3 => {
                    let pick = rng.below(8) as usize;
                    let limit = [u32::MAX, rng.below(100) as u32][rng.below(2) as usize];
                    let octets = driver.serve(q, pick, limit);
                    assert_eq!(octets.is_some(), !out[q].is_empty());
                    if let Some(octets) = octets {
                        let n = pick % out[q].len();
                        let (tag, segments) = out[q].remove(n);
                        let most: u32 = segments
                            .iter()
                            .filter(|s| s.writable)
                            .map(|s| s.octets)
                            .sum();
                        assert_eq!(octets, most.min(limit));
                        finished[q].push((tag, segments, octets));
                    }
                }
                _ => {
                    let done = driver.poll(q).unwrap();
                    let all: Vec<_> = finished[q].iter().map(|f| (f.0, f.2)).collect();
                    assert_eq!(done, all);
                    for (_, segments, octets) in std::mem::take(&mut finished[q]) {
                        driver.is_answered(&segments, octets);
                        free.extend(segments.iter().map(|s| (s.at - DATA) / 64));
                    }
                }
            }
        }
    });
}

/// A change that a hostile device makes, most of them where it matters.
fn change(rng: &mut Rng) -> [u8; 8] {
    let wait = rng.below(8) as u8;
    let q = rng.below(2) as usize;
    let small = rng.below(70) as u32;
    let any = rng.next() as u32;
    let (what, place, value) = match rng.below(12) {
        // Any octet, half word or word of the memory.
        0 | 1 => (rng.below(3) as u8, rng.next() as u16, any),
        // The used index, a little or anything.
        2 => (3, q as u16, [1, small, any][rng.below(3) as usize]),
        // An entry of the used ring, of a head that may be out.
        3..=5 => {
            let length = [0, 1, small, any >> 8][rng.below(4) as usize];
            (4, q as u16, length << 8 | rng.below(12) as u32)
        }
        // An entry in place, in the first few.
        6 => {
            let at = q * 4096 + 0x804 + 4 * rng.below(16) as usize;
            (2, at as u16, small)
        }
        // A register.
        7 | 8 => {
            let register = [0x04, 0x14, 0x14, 0x15, 0x18, 0x1a, 0x1c, 0x1e][rng.below(8) as usize];
            let times = (rng.below(4) as u8) << 3;
            let value = [0, 1, 2, 0x4f, small, any][rng.below(6) as usize];
            (5 | times, register, value)
        }
        9 => (5 | 1 << 3, rng.below(BAR_SIZE) as u16, any),
        10 => (6, rng.below(16) as u16, [u32::MAX, small][q]),
        _ => (7, 0, 0),
    };
    let ([p0, p1], [a, b, c, d]) = (place.to_le_bytes(), value.to_le_bytes());
    [what, wait, p0, p1, a, b, c, d]
}

/// An input for the fuzz entry: a device that is mostly fine, and a script.
fn hostile(rng: &mut Rng) -> Vec<u8> {
    let mut data = vec![0u8; fuzz::HEAD];
    if rng.below(4) == 0 {
        data[0] = 1 << rng.below(7);
    }
    data[0] |= [0, flags::SERVES][rng.below(2) as usize];
    let looks = if rng.below(8) == 0 { 5 } else { 4 };
    let sizes = if rng.below(4) == 0 { 6 } else { 4 };
    data[1] = [0, 0, 3, 200, 255][rng.below(looks) as usize];
    // The size: 256 as it is, or 4, 8, 3 or 0.
    let size = [256u16, 256, 4, 8, 3, 0][rng.below(sizes) as usize];
    data[2..4].copy_from_slice(&(size ^ 256).to_le_bytes());
    if rng.below(16) == 0 {
        data[4 + rng.below(8) as usize] = rng.next() as u8;
    }
    if rng.below(16) == 0 {
        data[12 + rng.below(4) as usize] = rng.next() as u8;
    }
    if rng.below(8) == 0 {
        let words = 1 + rng.below(3);
        data[16] = words as u8;
        for _ in 0..words {
            let word = [0x34 / 4, 16 + rng.below(24)][rng.below(2) as usize] as u8;
            data.extend([word, 0, 0, 0, 0]);
            let n = data.len();
            data[n - 1 - rng.below(4) as usize] = 1 << rng.below(8);
        }
    }
    for _ in 0..rng.below(20) {
        let second = [0, op::SECOND][rng.below(2) as usize];
        // One thing, or a request's whole life on one queue.
        let one = [
            op::SUBMIT,
            op::POLL,
            op::CONFIGURATION,
            op::WRONG,
            op::NOTHING,
            op::START,
        ];
        let life = [op::SUBMIT, op::SUBMIT, op::NOTIFY, op::SERVE, op::POLL];
        let from = rng.below(6) as usize;
        let whats = match rng.below(2) {
            0 => &one[from..=from],
            _ => &life[..],
        };
        for &what in whats {
            let a = match what {
                op::CONFIGURATION if rng.below(4) > 0 => 8 * rng.below(8) as u8,
                // Most starts are the driver's best.
                op::START if rng.below(4) > 0 => 0,
                _ => rng.next() as u8,
            };
            let b = [255, rng.next() as u8][rng.below(2) as usize];
            // Most steps are without a change, so that something works.
            let some = [1, 1, 2, rng.below(16)][rng.below(4) as usize];
            let changes = if rng.below(6) == 0 { some } else { 0 };
            data.extend([what | second, a, b, changes as u8]);
            for _ in 0..changes {
                data.extend(change(rng));
            }
        }
    }
    data
}

#[test]
fn hostile_devices() {
    let met = Mutex::new(BTreeMap::<String, u64>::new());
    each(20_000, |rng| {
        let out = fuzz::run(&hostile(rng));
        let mut met = met.lock().unwrap();
        for e in out.events() {
            let name = match e {
                // Not the values that a device chose.
                Event::Fault(f) => format!("{f:?}").split('(').next().unwrap().to_string(),
                e => format!("{e:?}"),
            };
            *met.entry(name).or_default() += 1;
        }
    });
    let met = met.into_inner().unwrap();
    // The devices are neither all fine nor all broken, and each rule is met
    // often.
    let n = runs(20_000);
    for (name, least) in [
        ("Started", n / 2),
        ("Completed", n / 4),
        ("Short", n / 20),
        ("Quiet", n / 20),
        ("Configured", n / 10),
        ("Broken(Index)", n / 10),
        ("Broken(Id)", n / 25),
        ("Broken(Length)", n / 200),
        ("Refused(Broken)", n / 10),
        ("Reset", n / 50),
        ("Generation", n / 200),
        ("FeaturesRefused", n / 50),
        ("NeedsReset", n / 2000),
        ("Region", n / 100),
        ("Missing", n / 100),
        ("List", n / 1000),
        ("Queue", n / 20),
        ("Notify", n / 100),
        ("Vector", n / 50),
        ("Features", n / 50),
    ] {
        let count = met.get(name).copied().unwrap_or(0);
        assert!(count > least, "{name}: {count} in {n} runs");
    }
}

/// Noise, and every short length of it.
#[test]
fn noise() {
    each(5_000, |rng| {
        let len = rng.below(2_000);
        let mut data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Half of them get past the registers.
        if rng.below(2) == 0 && data.len() > fuzz::HEAD {
            data[..fuzz::HEAD].fill(0);
        }
        fuzz::run(&data);
    });
    for len in 0..64 {
        fuzz::run(&vec![0; len]);
        fuzz::run(&vec![0xff; len]);
    }
}
