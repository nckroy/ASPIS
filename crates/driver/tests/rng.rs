// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The random number generator's requests, against a device that answers
//! late, not at all, with nothing or with zeros when a test says so.

mod common;

use std::collections::VecDeque;

use aspis_driver::rng::{ANSWER_MS, Failed, OCTETS, Rng, SHAPE};
use aspis_virtio::Broken;

use common::{Back, Bus, Model, Request};

/// What the device does with a request.
#[derive(Clone, Copy, Debug)]
enum Mood {
    /// It writes so many octets, after so many milliseconds.
    Gives(u32, u64),
    /// It says that it wrote so many, and did nothing.
    Lies(u32),
    Silent,
    /// It says that it finished a request that isn't out.
    Breaks,
}

#[derive(Default)]
struct Source {
    /// What it does with the next requests. After those it gives all.
    moods: VecDeque<Mood>,
    held: Vec<(Request, u32, u64)>,
    given: u8,
}

impl Back for Source {
    fn configuration(&mut self) -> Vec<u8> {
        Vec::new()
    }

    fn work(&mut self, bus: &mut Bus<'_>, now: u64) {
        while let Some(mut r) = bus.take(0) {
            let [(_, OCTETS, true)] = r.parts[..] else {
                panic!("a buffer to fill: {r:?}");
            };
            let all = Mood::Gives(OCTETS as u32, 0);
            match self.moods.pop_front().unwrap_or(all) {
                Mood::Gives(n, after) => self.held.push((r, n, now + after)),
                Mood::Lies(n) => bus.finish(&r, n),
                Mood::Silent => {}
                Mood::Breaks => {
                    r.misname();
                    bus.finish(&r, 1);
                }
            }
        }
        for (r, n, at) in std::mem::take(&mut self.held) {
            if at > now {
                self.held.push((r, n, at));
                continue;
            }
            self.given += 1;
            bus.store(r.parts[0].0, &vec![self.given; n as usize]);
            bus.finish(&r, n);
        }
    }

    fn reset(&mut self) {
        self.held.clear();
    }
}

type Driver = Rng<Model<Source, 1>>;

fn started(moods: &[Mood]) -> Driver {
    let source = Source {
        moods: moods.iter().copied().collect(),
        ..Source::default()
    };
    let mut rng = Rng::of(Model::new(SHAPE, source, 0));
    rng.start().expect("it starts");
    rng
}

fn read(rng: &mut Driver) -> (Result<usize, Failed>, u64) {
    let from = rng.device.now();
    let mut out = [0; OCTETS];
    let r = rng.read(&mut out);
    if let Ok(n) = r {
        let what = rng.device.back(|b| b.given);
        assert!(out[..n].iter().all(|&o| o == what) && out[n..].iter().all(|&o| o == 0));
        assert!(rng.device.memory().iter().all(|&o| o == 0), "a copy stays");
    }
    (r, rng.device.now() - from)
}

#[test]
fn it_gives_what_came() {
    let mut rng = started(&[Mood::Gives(OCTETS as u32, 0), Mood::Gives(7, 1_200)]);
    assert_eq!(read(&mut rng).0, Ok(OCTETS));
    let (r, ms) = read(&mut rng);
    assert_eq!(r, Ok(7));
    assert!((1_200..1_510).contains(&ms), "{ms} ms");
}

#[test]
fn what_is_no_answer() {
    let all = OCTETS as u32;
    let moods = [Mood::Lies(0), Mood::Lies(all), Mood::Breaks, Mood::Silent];
    let mut rng = started(&moods);
    let ends = [
        (Failed::Empty, 0),
        (Failed::Unwritten(OCTETS), 0),
        (Failed::Broken(Broken::Id), 0),
        (Failed::Late, ANSWER_MS),
    ];
    for (why, ms) in ends {
        assert_eq!(read(&mut rng), (Err(why), ms));
        rng.start().expect("a reset");
    }
    assert_eq!(read(&mut rng).0, Ok(OCTETS));
}

/// Interrupts that come for nothing take none of the device's time: it is
/// given all of it, and no more.
#[test]
fn interrupts_for_nothing() {
    for wakes in [0, 1, 3] {
        let slow = Mood::Gives(OCTETS as u32, ANSWER_MS - 100);
        let mut rng = started(&[slow, Mood::Silent]);
        rng.device.wakes = Some(wakes);
        let (r, ms) = read(&mut rng);
        assert_eq!(r, Ok(OCTETS), "a wake after {wakes} ms, {ms} ms");
        assert!(ms < ANSWER_MS);
        let waits = u64::from(rng.device.waits);
        assert!(waits <= ms + 1, "{waits} waits in {ms} ms");
        let (r, ms) = read(&mut rng);
        assert_eq!(r, Err(Failed::Late));
        assert!((ANSWER_MS..ANSWER_MS + 2).contains(&ms), "{ms} ms");
    }
}

#[test]
fn one_failure_costs_a_reset() {
    let mut rng = started(&[Mood::Silent]);
    let mut out = [0; OCTETS];
    assert_eq!(rng.read_or_end(&mut out), OCTETS);
    assert_eq!(rng.device.resets, 2);
    let said = ["it didn't answer in time", "the device was reset"];
    assert_eq!(rng.device.lines, said);
}

#[test]
#[should_panic(expected = "the device failed again after its reset")]
fn a_second_failure_ends_the_driver() {
    started(&[Mood::Silent, Mood::Silent]).read_or_end(&mut [0; OCTETS]);
}
