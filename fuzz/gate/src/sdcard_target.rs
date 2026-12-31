// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The SD card's target: `sdcard-answers`, for `aspis-sdcard`, which the Raspberry
//! Pi 4's boot loader and its driver run a card with (ADR 0068, rules 1, 4 and 5:
//! a card is removable media).
//!
//! **An input** is a card, and then a script. What it lacks at its end reads as 0,
//! and zeros are an honest card.
//!
//! | Octets | What |
//! |---|---|
//! | 1 | What the card is from the start: [`flags`] |
//! | 1 | How long it takes to get ready, in units of 12 ms |
//! | 1 | How long it is busy after a block that is written, in units of 25 ms |
//! | 3, and 7 for each lie | Steps, up to 16 |
//!
//! A step's first octet has what is done in its low two bits ([`op`]), where in the
//! next two ([`place`]), and how many lies come with it in its high four. Its
//! second is how many sectors, where 255 is one more than a request may have, and
//! its third how far from that place.
//!
//! A lie is the command of the step that it belongs to, from 0, what the card does
//! ([`lie`]), an octet for it, and a value, a little-endian `u32`.
//!
//! **Only the card lies.** The controller is a part of the chip, and does as the SD
//! Association's specification says, in the model of the crate's own tests
//! (`crates/sdcard/tests/model`). It is stricter than that where it costs nothing:
//! a card may keep the line busy at any command, and stay silent for longer than a
//! controller would wait.
//!
//! **What is checked:**
//!
//! - all that the model watches: no DMA, no command while the line is busy, none
//!   that the card's place in its life doesn't allow, no clock that it can't take;
//! - each call ends in the time that `aspis_driver::sd` reckons with;
//! - what a start says of the card is what a second reader, [`expect`], finds in
//!   the card's answers, and a refusal has its reason there;
//! - a read hands over the sectors as the card sent them, in their order, and all
//!   of them if it went well;
//! - a write that went well is on the card, which said last that it is at rest and
//!   found no error;
//! - no transfer went well whose end the card answered with an error, but for the
//!   one that a read to the card's end may give;
//! - nothing is written, and nothing read, but by the call for it, and there alone;
//! - after all of it an honest card starts, and keeps what is written.

use std::collections::BTreeSet;

use aspis_sdcard::register::CAPABILITIES;
use aspis_sdcard::{Card, Facts, Failed, MOST, REQUEST_US, SILENCE_US, START_US, Unusable};

#[allow(clippy::new_without_default)]
#[path = "../../../crates/sdcard/tests/model/mod.rs"]
pub mod model;

use model::{Fault, IDENTITY, Lie, Model, SECTORS, Sector, field};

/// The octets before the steps.
const HEAD: usize = 3;
/// The octets of a step without its lies, and of a lie.
const STEP: usize = 3;
const LIE: usize = 7;
/// The most steps, and the most lies of one.
const STEPS: usize = 16;
const LIES: usize = 15;
/// The longest input that is read in full.
pub const INPUT_MAX: usize = HEAD + STEPS * (STEP + LIES * LIE);
/// How long a look at the clock takes, in nanoseconds. With the 50 of the crate's
/// tests the target runs a third as fast.
const LOOK_NS: u64 = 1_000;
/// The longest that a lie makes the card take, in microseconds.
const LONGEST: u32 = 3_000_000;

/// What the card is from the start.
pub mod flags {
    /// There is none.
    pub const ABSENT: u8 = 1;
    /// It doesn't know the question for its voltage, as old ones don't.
    pub const OLD: u8 = 2;
    /// It is addressed in octets.
    pub const SMALL: u8 = 4;
    /// It has no high speed.
    pub const SLOW: u8 = 8;
    /// It offers high speed, and doesn't switch.
    pub const STAYS_SLOW: u8 = 0x10;
    pub const LOCKED: u8 = 0x20;
    pub const PROTECTED: u8 = 0x40;
    /// The controller doesn't say its clock. The card has no part in that.
    pub const NO_CLOCK: u8 = 0x80;
}

/// What a step does.
pub mod op {
    pub const START: u8 = 0;
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    /// Asks whether the card is at rest, if the last start went well.
    pub const CHECK: u8 = 3;
}

/// From where a step's sector is counted.
pub mod place {
    pub const FIRST: u8 = 0;
    /// Back from the end of the card, as it said its size.
    pub const LAST: u8 = 1 << 2;
    /// On from 2^32, which no command can have.
    pub const FAR: u8 = 2 << 2;
    /// Back from the largest number.
    pub const FARTHEST: u8 = 3 << 2;
}

/// What the card does, modulo 16. The rest do nothing.
pub mod lie {
    /// The value's bits are changed in the answer's word, by the octet modulo 4.
    pub const ANSWER: u8 = 0;
    /// It doesn't answer.
    pub const NO_ANSWER: u8 = 1;
    /// The controller finds a fault, by the value's bits: at the command, if the
    /// octet is 0, or at the block of that number, from 1, or at the end after them.
    pub const FAULT: u8 = 2;
    /// Nothing comes, at the same places.
    pub const SILENT: u8 = 3;
    /// It keeps the line busy for so many microseconds.
    pub const HOLDS: u8 = 4;
    /// Each block comes so many microseconds later.
    pub const LATE: u8 = 5;
    /// The value's bits are changed in the word of that number of each block.
    pub const DATA: u8 = 6;
    /// It is taken out.
    pub const GONE: u8 = 7;
    /// It is put in again.
    pub const BACK: u8 = 8;
    /// The value's bits are changed in its answer to the command that ends the
    /// transfer.
    pub const ENDS: u8 = 9;
}

kinds! {
    /// The kinds `sdcard-answers` reaches: what went well, and each reason for
    /// which something didn't.
    pub const SDCARD_KINDS = ["started", "slow", "read-only", "read", "written", "at-rest"];
    fn failed_kind(f: Failed) {
        Failed::NoCard => "no-card",
        Failed::Unusable(Unusable::Size) => "size",
        Failed::Unusable(Unusable::Voltage) => "voltage",
        Failed::Unusable(Unusable::Locked) => "locked",
        Failed::Unusable(Unusable::NeverReady) => "never-ready",
        Failed::Unusable(Unusable::NoClock) => "no-clock",
        Failed::OutOfRange => "out-of-range",
        Failed::NoAnswer => "no-answer",
        Failed::Controller(_) => "controller",
        Failed::Card(_) => "card",
        Failed::Late => "late",
    }
}

/// The crate's side of a run. The tests of this target's checks put wrong ones in
/// its place.
pub trait Side {
    fn start(&mut self) -> Result<Facts, Failed>;
    fn read(
        &mut self,
        sector: u64,
        count: u32,
        give: &mut dyn FnMut(usize, &Sector),
    ) -> Result<(), Failed>;
    fn write(
        &mut self,
        sector: u64,
        count: u32,
        take: &mut dyn FnMut(usize, &mut Sector),
    ) -> Result<(), Failed>;
    fn check(&mut self) -> Result<(), Failed>;
    fn model(&mut self) -> &mut Model;
}

impl Side for Card<Model> {
    fn start(&mut self) -> Result<Facts, Failed> {
        Card::start(self)
    }

    fn read(
        &mut self,
        sector: u64,
        count: u32,
        give: &mut dyn FnMut(usize, &Sector),
    ) -> Result<(), Failed> {
        Card::read(self, sector, count, give)
    }

    fn write(
        &mut self,
        sector: u64,
        count: u32,
        take: &mut dyn FnMut(usize, &mut Sector),
    ) -> Result<(), Failed> {
        Card::write(self, sector, count, take)
    }

    fn check(&mut self) -> Result<(), Failed> {
        Card::check(self)
    }

    fn model(&mut self) -> &mut Model {
        self.host()
    }
}

/// The input, from the front, with zeros after its end.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (now, rest) = self.0.split_at(N.min(self.0.len()));
        self.0 = rest;
        let mut octets = [0; N];
        octets[..now.len()].copy_from_slice(now);
        octets
    }

    /// A lie, and the command that it is for.
    fn lie(&mut self) -> Option<(usize, Lie)> {
        let [at, what, which, value @ ..] = self.take::<LIE>();
        let value = u32::from_le_bytes(value);
        let time = u64::from(value % LONGEST);
        let block = u32::from(which).checked_sub(1);
        let lie = match what & 0xf {
            lie::ANSWER => Lie::Answer(which.into(), value),
            lie::NO_ANSWER => Lie::Fault(None, Fault::NoAnswer),
            // The faults that a command, data or the command after data may have.
            lie::FAULT => Lie::Fault(block, Fault::Status(value & 0x017f_0000)),
            lie::SILENT => Lie::Fault(block, Fault::Silent),
            lie::HOLDS => Lie::Holds(time),
            lie::LATE => Lie::Slow(time),
            lie::DATA => Lie::Data(which.into(), value),
            lie::GONE => Lie::Gone(true),
            lie::BACK => Lie::Gone(false),
            lie::ENDS => Lie::Ends(value),
            _ => return None,
        };
        Some((at.into(), lie))
    }
}

/// The card that an input begins with.
fn card(head: [u8; HEAD]) -> Model {
    let [is, ready, busy] = head;
    let has = |flag: u8| is & flag != 0;
    let mut m = Model::new();
    m.look_ns = LOOK_NS;
    m.present = !has(flags::ABSENT);
    m.knows_voltage = !has(flags::OLD);
    m.large = !has(flags::SMALL);
    m.fast = !has(flags::SLOW);
    m.switches = !has(flags::STAYS_SLOW);
    m.locked = has(flags::LOCKED);
    m.protected = has(flags::PROTECTED);
    if has(flags::NO_CLOCK) {
        m.registers.insert(CAPABILITIES, 0x45ee_0032);
    }
    m.ready_after_us = u64::from(ready) * 12_000;
    m.busy_us = u64::from(busy) * 25_000;
    m
}

/// The same controller, as it was left, with an honest card.
fn honest(m: &mut Model) {
    let new = Model::new();
    m.registers
        .insert(CAPABILITIES, new.registers[&CAPABILITIES]);
    *m = Model {
        now: m.now,
        look_ns: LOOK_NS,
        registers: std::mem::take(&mut m.registers),
        written_at: std::mem::take(&mut m.written_at),
        status: m.status,
        events: std::mem::take(&mut m.events),
        place: m.place,
        high_speed: m.high_speed,
        data: m.data,
        stuck: m.stuck,
        held_until: m.held_until,
        ..new
    };
}

/// Whether the card said, when it was asked last, that it is at rest, takes data
/// and found no error (PLS 4.10.1). The bits are written out here, and not taken
/// from the crate.
fn at_rest(m: &Model) -> bool {
    m.told
        .get(&13)
        .is_some_and(|[s, ..]| s >> 9 & 0xf == 4 && s >> 8 & 1 == 1 && !has_error(*s))
}

/// Whether a state has an error in it.
fn has_error(state: u32) -> bool {
    const ERRORS: [u32; 14] = [31, 30, 29, 28, 27, 26, 24, 23, 22, 21, 20, 19, 16, 3];
    ERRORS.iter().any(|bit| state >> bit & 1 == 1)
}

/// What a start must say of a card that gave these answers: the second reader,
/// written from the card's specification (PLS 4.2, 4.3.10, 5.2 and 5.3.3).
fn expect(m: &Model) -> Facts {
    let (identity, about) = (m.told[&2], m.told[&9]);
    let all = field(identity, 127, 8).to_be_bytes();
    Facts {
        sectors: (field(about, 69, 48) as u64 + 1) * 1024,
        read_only: field(about, 13, 12) != 0,
        identity: *all.last_chunk().expect("15 octets of 16"),
        fast: m.high_speed,
    }
}

/// Whether a card that gave these answers can be used.
fn usable(m: &Model) -> bool {
    m.told[&8][0] & 0xfff == 0x1aa
        && m.told[&41][0] >> 30 == 3
        && m.told[&7][0] >> 25 & 1 == 0
        && field(m.told[&9], 127, 126) == 1
        && at_rest(m)
}

/// Whether the answers give this reason not to use the card, or not to go on.
fn has_reason(m: &Model, why: Failed) -> bool {
    let told = |command: u32| m.told.get(&command).map(|words| words[0]);
    match why {
        // It is an empty slot only if nothing knew the first question.
        Failed::NoCard => told(8).is_none(),
        Failed::Unusable(Unusable::Voltage) => told(8).is_some_and(|w| w & 0xfff != 0x1aa),
        Failed::Unusable(Unusable::NeverReady) => told(41).is_some_and(|w| w >> 31 == 0),
        Failed::Unusable(Unusable::Locked) => told(7).is_some_and(|w| w >> 25 & 1 == 1),
        Failed::Unusable(Unusable::Size) => {
            told(8).is_none()
                || told(41).is_some_and(|w| w >> 30 == 2)
                || m.told.get(&9).is_some_and(|w| field(*w, 127, 126) != 1)
        }
        Failed::Unusable(Unusable::NoClock) => m.registers[&CAPABILITIES] >> 8 & 0xff == 0,
        Failed::Card(state) => has_error(state),
        Failed::OutOfRange | Failed::NoAnswer | Failed::Controller(_) | Failed::Late => true,
    }
}

/// What is written: other octets for each sector of each step.
fn pattern(step: usize, n: usize) -> Sector {
    std::array::from_fn(|i| (step * 89 + n * 31 + i * 7 + i / 256) as u8)
}

/// Runs an input on a side made around its card, and gives the kinds that it
/// reached. It panics if one of the module's properties is broken.
pub fn run<S: Side>(data: &[u8], make: impl FnOnce(Model) -> S) -> Vec<&'static str> {
    let mut input = Reader(data);
    let mut side = make(card(input.take()));
    let mut kinds = BTreeSet::new();
    // The card's sectors, if the last start went well.
    let mut known = None;
    for step in 0..STEPS {
        if input.0.is_empty() {
            break;
        }
        let [what, count, at] = input.take::<STEP>();
        let lies = (0..what >> 4).filter_map(|_| input.lie()).collect();
        let (count, at) = (u32::from(count), u64::from(at));
        let count = if count == 255 { MOST + 1 } else { count };
        let sector = match what & 0xc {
            place::FIRST => at,
            place::LAST => known.unwrap_or(0_u64).wrapping_sub(at),
            place::FAR => (1 << 32) + at,
            _ => u64::MAX - at,
        };
        let m = side.model();
        m.lies = lies;
        m.fault = None;
        m.commands.clear();
        m.moved.clear();
        m.sent.clear();
        m.told.clear();
        let before = m.now;
        let (limit, done) = match what & 3 {
            op::START => (START_US, start(&mut side, &mut known, &mut kinds)),
            op::READ => (REQUEST_US, read(&mut side, known, sector, count)),
            op::WRITE => (REQUEST_US, write(&mut side, known, sector, count, step)),
            _ if known.is_some() => (REQUEST_US, check(&mut side)),
            _ => continue,
        };
        kinds.insert(match done {
            Ok(kind) => kind,
            Err(why) => failed_kind(why),
        });
        let m = side.model();
        let took = (m.now - before) / 1_000;
        assert!(took < limit + SILENCE_US, "{took} us for step {step}");
        if let Err(why) = done {
            assert!(has_reason(m, why), "{why:?} after {:x?}", m.told);
        }
    }
    ends_well(&mut side);
    kinds.into_iter().collect()
}

type Done = Result<&'static str, Failed>;

fn start(
    side: &mut impl Side,
    known: &mut Option<u64>,
    kinds: &mut BTreeSet<&'static str>,
) -> Done {
    let done = side.start();
    let m = side.model();
    assert_eq!(m.moved, [], "a start moves no sectors");
    *known = done.as_ref().ok().map(|f| f.sectors);
    let facts = done?;
    assert!(usable(m), "it started with {:x?}", m.told);
    assert_eq!(facts, expect(m));
    let hz = if facts.fast { 50_000_000 } else { 25_000_000 };
    assert_eq!(m.hz(), Some(hz));
    if !facts.fast {
        kinds.insert("slow");
    }
    if facts.read_only {
        kinds.insert("read-only");
    }
    Ok("started")
}

/// Holds what was sent to the card for a request to what was asked, and says
/// whether it had to be refused.
fn is_what_was_asked(
    m: &Model,
    known: Option<u64>,
    done: Result<(), Failed>,
    [one, many]: [u32; 2],
    sector: u64,
    count: u32,
) {
    let end = u128::from(sector) + u128::from(count);
    let fits = (1..=MOST).contains(&count) && end <= known.unwrap_or(0).into();
    assert_eq!(done != Err(Failed::OutOfRange), fits, "{sector} {count}");
    if !fits {
        assert!(m.commands.is_empty(), "something is sent");
    }
    let command = if count == 1 { one } else { many };
    match m.moved[..] {
        [] => assert!(done.is_err()),
        [moved] => assert_eq!(moved, (command, sector, count)),
        _ => panic!("more than one transfer: {:?}", m.moved),
    }
    if done.is_ok() {
        assert!(!has_error(m.told[&command][0]));
        if count > 1 {
            // PLS 4.3.3: a read to the card's end may be out of range.
            let past = command == many && many == 18 && end == known.unwrap_or(0).into();
            let state = m.told[&12][0] & !(u32::from(past) << 31);
            assert!(!has_error(state), "it ended with {state:#x}");
        }
    }
}

fn read(side: &mut impl Side, known: Option<u64>, sector: u64, count: u32) -> Done {
    let mut given: Vec<Sector> = Vec::new();
    let done = side.read(sector, count, &mut |n, block| {
        assert_eq!(n, given.len(), "out of order");
        given.push(*block);
    });
    let m = side.model();
    is_what_was_asked(m, known, done, [17, 18], sector, count);
    assert!(m.sent.starts_with(&given), "not what the card sent");
    if done.is_ok() {
        assert_eq!(given.len(), count as usize);
        // Nothing else says how one sector ended.
        assert!(
            count > 1 || at_rest(m),
            "it says that it read: {:x?}",
            m.told
        );
    }
    done.map(|()| "read")
}

fn write(side: &mut impl Side, known: Option<u64>, sector: u64, count: u32, step: usize) -> Done {
    let mut taken = 0;
    let done = side.write(sector, count, &mut |n, block| {
        assert_eq!(n, taken, "out of order");
        taken += 1;
        *block = pattern(step, n);
    });
    let m = side.model();
    is_what_was_asked(m, known, done, [24, 25], sector, count);
    if done.is_ok() {
        for n in 0..count as usize {
            let kept = m.kept.get(&(sector + n as u64));
            assert!(kept == Some(&pattern(step, n)), "sector {n} isn't there");
        }
        assert_eq!(m.commands.last(), Some(&13));
        assert!(at_rest(m), "it says that it wrote: {:x?}", m.told);
    }
    done.map(|()| "written")
}

fn check(side: &mut impl Side) -> Done {
    let done = side.check();
    let m = side.model();
    assert_eq!(m.moved, []);
    assert!(done.is_err() || at_rest(m), "{:x?}", m.told);
    done.map(|()| "at-rest")
}

/// Whatever was before, an honest card starts and keeps what it is given.
fn ends_well(side: &mut impl Side) {
    honest(side.model());
    let facts = Facts {
        sectors: SECTORS,
        read_only: false,
        identity: IDENTITY,
        fast: true,
    };
    assert_eq!(side.start(), Ok(facts), "an honest card");
    let known = Some(SECTORS);
    assert_eq!(write(side, known, SECTORS - 2, 2, STEPS), Ok("written"));
    side.model().moved.clear();
    side.model().sent.clear();
    assert_eq!(read(side, known, SECTORS - 2, 2), Ok("read"));
    let kept = [0, 1].map(|n| pattern(STEPS, n));
    assert!(side.model().sent == kept, "what was written");
}

/// The `sdcard-answers` target's entry.
pub fn answers(data: &[u8]) {
    run(data, Card::new);
}

/// The kinds an input reaches.
pub fn answers_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data, Card::new)
}

/// A step with its lies.
fn step(what: u8, count: u8, at: u8, lies: &[[u8; LIE]]) -> Vec<u8> {
    assert!(lies.len() <= LIES);
    let mut octets = vec![what | (lies.len() as u8) << 4, count, at];
    octets.extend(lies.as_flattened());
    octets
}

/// A lie at a command.
fn lies(at: u8, what: u8, which: u8, value: u32) -> [u8; LIE] {
    let [a, b, c, d] = value.to_le_bytes();
    [at, what, which, a, b, c, d]
}

/// The commands of a start of a card that is ready at once, by their places.
const START: [&str; 13] = [
    "reset",
    "voltage",
    "announces-ready",
    "ready",
    "identity",
    "address",
    "about",
    "select",
    "announces-width",
    "width",
    "asks-speed",
    "switches",
    "state",
];

/// The generated seeds: an honest card's life, each way in which each command of a
/// start fails, each kind of card, and each way in which a request goes wrong.
pub fn answers_seeds() -> Vec<(String, Vec<u8>)> {
    let join = |head: [u8; HEAD], steps: &[Vec<u8>]| [&head[..], &steps.concat()].concat();
    let ready = |steps: &[Vec<u8>]| join([0; HEAD], steps);
    let start = || step(op::START, 0, 0, &[]);
    let starts = |lie: [u8; LIE]| ready(&[step(op::START, 0, 0, &[lie]), start()]);
    let is = |flag: u8| join([flag, 0, 0], &[start()]);
    let reads = |lies: &[[u8; LIE]]| ready(&[start(), step(op::READ, 4, 7, lies), start()]);
    let writes = |lies: &[[u8; LIE]]| ready(&[start(), step(op::WRITE, 4, 7, lies), start()]);
    let asks = |what: u8, count: u8, at: u8| ready(&[start(), step(what, count, at, &[])]);
    let most = LONGEST - 1;
    // Just less than the card may be silent.
    let long = SILENCE_US as u32 * 9 / 10;

    let mut seeds = vec![
        ("empty".to_string(), Vec::new()),
        (
            "honest".into(),
            ready(&[
                start(),
                step(op::WRITE, 3, 5, &[]),
                step(op::READ, 4, 4, &[]),
                step(op::WRITE | place::LAST, 1, 1, &[]),
                step(op::READ | place::LAST, 8, 8, &[]),
                step(op::CHECK, 0, 0, &[]),
            ]),
        ),
        ("absent".into(), is(flags::ABSENT)),
        ("old".into(), is(flags::OLD)),
        ("small".into(), is(flags::SMALL)),
        ("slow".into(), is(flags::SLOW)),
        ("stays-slow".into(), is(flags::STAYS_SLOW)),
        ("locked".into(), is(flags::LOCKED)),
        ("protected".into(), is(flags::PROTECTED)),
        ("no-clock".into(), is(flags::NO_CLOCK)),
        ("ready-late".into(), join([0, 20, 0], &[start()])),
        ("never-ready".into(), join([0, 255, 0], &[start()])),
        // Its answers: another voltage, not large, not ready, another identity,
        // address, layout and size, and that it can't be written.
        (
            "other-voltage".into(),
            starts(lies(1, lie::ANSWER, 0, 0xff)),
        ),
        (
            "says-small".into(),
            starts(lies(3, lie::ANSWER, 0, 1 << 30)),
        ),
        (
            "ready-later".into(),
            starts(lies(3, lie::ANSWER, 0, 1 << 31)),
        ),
        ("other-identity".into(), starts(lies(4, lie::ANSWER, 2, !0))),
        ("other-address".into(), starts(lies(5, lie::ANSWER, 0, !0))),
        (
            "other-layout".into(),
            starts(lies(6, lie::ANSWER, 3, 3 << 22)),
        ),
        ("other-size".into(), starts(lies(6, lie::ANSWER, 1, !0))),
        (
            "says-protected".into(),
            starts(lies(6, lie::ANSWER, 0, 0x30)),
        ),
        (
            "no-high-speed".into(),
            starts(lies(10, lie::DATA, 3, 2 << 8)),
        ),
        ("switch-refused".into(), starts(lies(11, lie::DATA, 4, 0xe))),
        // What it says of its speed never comes, or never ends.
        ("speed-no-block".into(), starts(lies(10, lie::SILENT, 1, 0))),
        ("speed-no-end".into(), starts(lies(10, lie::SILENT, 2, 0))),
        // It holds the line at each command, which must not add up.
        (
            "holds-at-each".into(),
            ready(&[step(
                op::START,
                0,
                0,
                &std::array::from_fn::<_, 13, _>(|n| lies(n as u8, lie::HOLDS, 0, long)),
            )]),
        ),
        // It is taken out, and put in again before the next start.
        (
            "gone-and-back".into(),
            ready(&[
                start(),
                step(op::READ, 2, 0, &[lies(0, lie::GONE, 0, 0)]),
                start(),
                step(op::START, 0, 0, &[lies(0, lie::BACK, 0, 0)]),
                step(op::READ, 2, 0, &[]),
            ]),
        ),
        // What isn't on the card, or no request.
        ("none".into(), asks(op::READ, 0, 0)),
        ("too-many".into(), asks(op::WRITE, 255, 0)),
        ("past-the-end".into(), asks(op::READ | place::LAST, 2, 1)),
        ("at-the-end".into(), asks(op::WRITE | place::LAST, 1, 0)),
        ("far".into(), asks(op::READ | place::FAR, 1, 0)),
        ("farthest".into(), asks(op::WRITE | place::FARTHEST, 1, 0)),
        ("not-started".into(), ready(&[step(op::READ, 1, 0, &[])])),
        // Requests that fail or take long.
        (
            "reads-no-answer".into(),
            reads(&[lies(0, lie::NO_ANSWER, 0, 0)]),
        ),
        (
            "reads-error".into(),
            reads(&[lies(0, lie::ANSWER, 0, 1 << 19)]),
        ),
        (
            "reads-crc".into(),
            reads(&[lies(0, lie::FAULT, 3, 1 << 21)]),
        ),
        ("reads-silent".into(), reads(&[lies(0, lie::SILENT, 3, 0)])),
        ("reads-no-end".into(), reads(&[lies(0, lie::SILENT, 5, 0)])),
        ("reads-late".into(), reads(&[lies(0, lie::LATE, 0, long)])),
        (
            "reads-too-late".into(),
            reads(&[lies(0, lie::LATE, 0, most)]),
        ),
        ("reads-other".into(), reads(&[lies(0, lie::DATA, 127, !0)])),
        (
            "writes-error".into(),
            writes(&[lies(0, lie::ANSWER, 0, 1 << 26)]),
        ),
        (
            "writes-crc".into(),
            writes(&[lies(0, lie::FAULT, 2, 1 << 21)]),
        ),
        (
            "writes-no-end".into(),
            writes(&[lies(0, lie::SILENT, 5, 0)]),
        ),
        (
            "writes-not-kept".into(),
            writes(&[lies(1, lie::ANSWER, 0, 1 << 21)]),
        ),
        // The error is in the answer to the command that ends the transfer, alone.
        (
            "reads-end-error".into(),
            reads(&[lies(0, lie::ENDS, 0, 1 << 21)]),
        ),
        (
            "writes-end-error".into(),
            writes(&[lies(0, lie::ENDS, 0, 1 << 20)]),
        ),
        (
            "writes-holds".into(),
            writes(&[lies(1, lie::HOLDS, 0, most)]),
        ),
        (
            "busy".into(),
            join([0, 0, 40], &[start(), step(op::WRITE, 1, 0, &[])]),
        ),
        (
            "busy-for-good".into(),
            join([0, 0, 255], &[start(), step(op::WRITE, 1, 0, &[])]),
        ),
        // The most that an input can have: each step waits as long as it may.
        (
            "longest".into(),
            join([0, 0, 255], &{
                let holds = lies(1, lie::HOLDS, 0, most);
                let wait = |what: u8| step(what, 254, 0, &[holds; LIES]);
                let steps = (0..STEPS / 2).flat_map(|_| [start(), wait(op::WRITE)]);
                steps.collect::<Vec<_>>()
            }),
        ),
    ];
    for (n, name) in START.iter().enumerate() {
        for (how, what, value) in [
            ("no-answer", lie::NO_ANSWER, 0),
            ("fault", lie::FAULT, 1 << 17),
            ("silent", lie::SILENT, 0),
            ("holds", lie::HOLDS, long),
        ] {
            let lie = lies(n as u8, what, 0, value);
            seeds.push((format!("{name}-{how}"), starts(lie)));
        }
    }
    seeds
}
