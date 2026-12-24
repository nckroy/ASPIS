// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `entropy-core` wraps [`run`] in libFuzzer inside `fuzz/`,
//! its own workspace; nothing here depends on a fuzz crate. This crate's
//! tests run it too.
//!
//! **The input** is a script: what sources, clients, the platform and the
//! clock do. What it lacks at its end reads as 0.
//!
//! | Octets | What |
//! |---|---|
//! | 1 | [`flags`]: whether the firmware gave a seed, and whether the platform has a generation ID |
//! | 4 each | [`STEPS`] steps at most |
//!
//! A step is an operation ([`op`]) in its low four bits, with how often it is
//! repeated, less one, in the high four; and three arguments `a`, `b` and
//! `c`.
//!
//! [`run`] makes every step on the service and on the
//! [`model`](crate::model), and checks with `assert!` that they come to the
//! same: each answer, each octet of output, each signal, and the status. The
//! five rules of [`Pair`] are checked beside that, most of all that there is
//! no output before 384 credited bits. At the end, a source that isn't
//! stopped must get the service to answer within a number of submissions
//! that has a limit, unless the service itself was stopped: then no source
//! gets it to answer.

use crate::{
    limits::SUBMISSION,
    model::Pair,
    service::{Refusal, Refused, Waits},
    source::{Kind, State},
};

/// The octets of a step.
pub const STEP: usize = 4;
/// The steps of an input that are done.
pub const STEPS: usize = 256;
/// The octets of an input that are read.
pub const INPUT: usize = 1 + STEP * STEPS;

/// What the platform has.
pub mod flags {
    pub const FIRMWARE: u8 = 1;
    pub const MACHINE: u8 = 2;
}

/// What a step does.
pub mod op {
    /// A source submits. `a` mod 8 is its [`KINDS`](super::KINDS) place, and
    /// `a` / 8 mod 4 its session; `b` mod 8 is the [length](super::LENGTHS),
    /// and `b` / 16 the [`shape`](super::shape) of the samples, with `c` as
    /// its value.
    pub const SUBMIT: u8 = 0;
    /// The clock moves on by (`a` + 256 `b`) << (`c` mod 8) ms.
    pub const TICK: u8 = 1;
    /// A client asks for `a` + 256 (`b` mod 4) octets.
    pub const GENERATE: u8 = 2;
    /// The same, right after a reseed from physical sources.
    pub const GENERATE_PR: u8 = 3;
    pub const CHILD: u8 = 4;
    pub const STATUS: u8 = 5;
    /// The restore eventcount moves by 1 + `a`.
    pub const RESUME: u8 = 6;
    /// The machine's generation ID becomes `a`, or goes away if `b` is odd.
    pub const MACHINE: u8 = 7;
    /// The node shuts down.
    pub const STOP: u8 = 8;
}

/// What a source hands in.
pub mod shape {
    /// The next octets of its stream, which never repeats.
    pub const FRESH: u8 = 0;
    /// `c`, again and again.
    pub const CONSTANT: u8 = 1;
    /// What it handed in last, once more.
    pub const AGAIN: u8 = 2;
    /// Its stream from its beginning.
    pub const FROM_THE_START: u8 = 3;
    /// Its stream with every octet but each eighth replaced by `c`: too many
    /// equal ones for the proportion test, and few in a row.
    pub const HEAVY: u8 = 4;
    /// Its stream, cut to `c` + 1 octets.
    pub const SHORT: u8 = 5;
}

/// The kinds of source that a step can name. The last place is taken twice.
pub const KINDS: [Kind; 8] = [
    Kind::VirtioRng,
    Kind::Rndrrs,
    Kind::Jitter,
    Kind::PersistedSeed,
    Kind::Operator,
    Kind::Pi4Rng,
    Kind::VirtioRng,
    Kind::Rndrrs,
];

/// The lengths of a submission.
pub const LENGTHS: [usize; 8] = [SUBMISSION, 256, 128, 64, 100, 8, 1, 0];

/// What a run met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Taken,
    /// A submission after which no more was wanted.
    Enough,
    NotWanted,
    Stopped,
    /// A source passed its start-up test.
    Healthy,
    Alarm,
    Output,
    Physical,
    Child,
    BadLength,
    WaitsForGate,
    WaitsForPhysical,
    WaitsForReseed,
    Resumed,
    NewMachine,
    /// Every source that earns credit is stopped at the end.
    Dead,
    /// The service was stopped.
    Ended,
}

/// A source's stream: 64-bit words, no two alike.
#[derive(Default)]
struct Stream {
    at: u64,
    last: Vec<u8>,
}

/// The `n`th word of the stream of source `of`: a permutation of the 64-bit
/// numbers (splitmix64), so no word comes twice.
fn word(of: u64, n: u64) -> [u8; 8] {
    let mut z = (n + (of << 56)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)).to_be_bytes()
}

impl Stream {
    fn octets(&mut self, of: usize, length: usize) -> Vec<u8> {
        let words = length.div_ceil(8) as u64;
        let from = self.at;
        self.at += words;
        let mut out: Vec<u8> = (from..self.at).flat_map(|n| word(of as u64, n)).collect();
        out.truncate(length);
        out
    }

    fn samples(&mut self, of: usize, length: usize, how: u8, value: u8) -> Vec<u8> {
        let samples = match how {
            shape::CONSTANT => vec![value; length],
            shape::AGAIN => self.last.clone(),
            shape::FROM_THE_START => {
                self.at = 0;
                self.octets(of, length)
            }
            shape::HEAVY => {
                let mut octets = self.octets(of, length);
                for (i, x) in octets.iter_mut().enumerate() {
                    if i % 8 != 7 {
                        *x = value;
                    }
                }
                octets
            }
            shape::SHORT => self.octets(of, length.min(usize::from(value) + 1)),
            _ => self.octets(of, length),
        };
        self.last.clone_from(&samples);
        samples
    }
}

/// Runs an input, and says what it met, in order. It panics on a broken
/// property.
pub fn run(data: &[u8]) -> Vec<Event> {
    let data = &data[..data.len().min(INPUT)];
    let (&head, steps) = data.split_first().unwrap_or((&0, &[]));
    let firmware = (head & flags::FIRMWARE != 0).then_some(&b"the firmware's seed"[..]);
    let machine = (head & flags::MACHINE != 0).then_some([0; 16]);
    let mut pair = Pair::new(firmware, machine);
    let mut streams: [Stream; 8] = Default::default();
    let mut events = Vec::new();
    for step in steps.chunks(STEP) {
        let mut full = [0; STEP];
        full[..step.len()].copy_from_slice(step);
        for _ in 0..=full[0] >> 4 {
            one(&mut pair, &mut streams, full, &mut events);
        }
    }
    ends_well(&mut pair, &mut streams, &mut events);
    events
}

fn refusal(r: Refusal) -> Event {
    match r {
        Refusal::BadLength => Event::BadLength,
        Refusal::NotYet(Waits::Gate) => Event::WaitsForGate,
        Refusal::NotYet(Waits::Physical) => Event::WaitsForPhysical,
        Refusal::NotYet(Waits::Reseed) => Event::WaitsForReseed,
    }
}

fn one(
    pair: &mut Pair,
    streams: &mut [Stream; 8],
    [what, a, b, c]: [u8; STEP],
    events: &mut Vec<Event>,
) {
    let length = usize::from(a) | usize::from(b % 4) << 8;
    let drawn = |got: Result<Vec<u8>, Refusal>, is: Event| got.map_or_else(refusal, |_| is);
    let event = match what & 15 {
        op::SUBMIT => {
            let place = usize::from(a % 8);
            // Both places of a kind are one device.
            let kind = KINDS[place];
            let of = KINDS.iter().position(|&k| k == kind).unwrap();
            let length = LENGTHS[usize::from(b % 8)];
            let samples = streams[of].samples(of, length, b >> 4, c);
            let row = |pair: &Pair| kind.row().map(|at| pair.model.sources()[at]);
            let before = row(pair);
            let got = pair.submit(kind, u64::from(a / 8 % 4), &samples);
            let after = row(pair);
            if let (Some(before), Some(after)) = (before, after) {
                if after.0 > before.0 {
                    events.push(Event::Alarm);
                }
                if after.1 && !before.1 {
                    events.push(Event::Healthy);
                }
            }
            match got {
                Ok(true) => Event::Taken,
                Ok(false) => Event::Enough,
                Err(Refused::NotWanted) => Event::NotWanted,
                Err(Refused::Stopped) => Event::Stopped,
            }
        }
        op::TICK => {
            let ms = (u64::from(a) | u64::from(b) << 8) << (c % 8);
            pair.now += ms;
            return;
        }
        op::GENERATE => drawn(pair.generate(length), Event::Output),
        op::GENERATE_PR => drawn(pair.generate_pr(length), Event::Physical),
        op::CHILD => drawn(pair.child(), Event::Child),
        op::RESUME => {
            pair.world.restores += 1 + u64::from(a);
            Event::Resumed
        }
        op::MACHINE => {
            pair.world.machine = (b % 2 == 0).then_some([a; 16]);
            Event::NewMachine
        }
        op::STOP => {
            pair.stop();
            Event::Ended
        }
        _ => {
            pair.status();
            return;
        }
    };
    events.push(event);
}

/// Whatever happened, a source that isn't stopped gets the service to answer
/// again, with fresh octets alone: at most a start-up test and a first seed,
/// so three submissions of the longest length, and one more for the last one
/// of its words that a short submission left. After a stop, nothing does.
fn ends_well(pair: &mut Pair, streams: &mut [Stream; 8], events: &mut Vec<Event>) {
    let sources = pair.status().sources;
    if pair.is_stopped() {
        for of in 0..KINDS.len() {
            streams[of].at = 1 << 40;
            for _ in 0..4 {
                let samples = streams[of].octets(of, SUBMISSION);
                assert_eq!(pair.submit(KINDS[of], 9, &samples), Err(Refused::Stopped));
            }
        }
        let refused = Err(Refusal::NotYet(Waits::Gate));
        assert_eq!(pair.generate(32), refused);
        assert_eq!(pair.generate_pr(32), refused);
        assert_eq!(pair.child(), refused);
        assert!(!pair.status().open);
        return;
    }
    let alive = sources
        .iter()
        .find(|s| s.kind.credit() > 0 && s.state != State::Stopped);
    let Some(alive) = alive else {
        events.push(Event::Dead);
        return;
    };
    let of = KINDS.iter().position(|&k| k == alive.kind).unwrap();
    // Not the words that it gave already, wherever its stream was put back.
    streams[of].at = 1 << 40;
    for _ in 0..4 {
        if pair.generate(32).is_ok() {
            return;
        }
        let samples = streams[of].octets(of, SUBMISSION);
        let _ = pair.submit(alive.kind, 9, &samples);
    }
    assert!(pair.generate(32).is_ok(), "the service doesn't recover");
}
