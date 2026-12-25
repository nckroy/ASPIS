// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of keyboards and pointers (C86; ADR 0068, rules 1, 4 and 5).
//!
//! **`input-events`** runs `aspis-input` by a script of what up to nine
//! drivers do, one more than there are places, and of what the server does
//! beside it: sessions that begin and end, also in an order that a way with
//! delays gives them, batches with the next number, an
//! old one or one that leaves some out, bodies of the calls as octets, events
//! as a virtio device writes them, changes of the focus, repeats that are
//! asked for, another layout, another size of the screen, and times.
//!
//! After each of them all of this has to hold:
//!
//! - the answer, each output, the pointer, the lights and when something is
//!   due next are those of a reference model, which shares no code with the
//!   crate (`crates/input/tests/common/model.rs`);
//! - to a watcher, which sees only what the drivers' calls said and what came
//!   out: nothing goes down twice, or up or repeats without being down;
//!   nothing stays down that no working source holds; the attention key goes
//!   down for nobody, and only dm gets the other keys of the system's; a call
//!   gives no more outputs than is stated; one repeat waits at most;
//! - a virtio device's events are the usages that another table gives them,
//!   and a group that is too long or that the device broke off is lost.
//!
//! And after the last session nothing is down. There is no grammar: the
//! bodies have generated decoders, which are targets themselves, and an event
//! may be any number.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use aspis_input::evdev::{Read, Reader};
use aspis_input::input::{Input, Output};
use aspis_input::layout::AMERICAN;
use aspis_input::room::Room;
use aspis_input::source::{Refusal, Source};
use aspis_interfaces::aspis::input::source::v1::{
    methods::{describe, lost, submit},
    types::{Area, Event, Lights, Range, Reason},
};
use idl_rt::view::Seq;
use idl_rt::wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader as Wire, Writer};

#[path = "../../../crates/input/tests/common/model.rs"]
pub mod model;
#[path = "../../../crates/input/tests/common/plain.rs"]
pub mod plain;

use model::{AXIS, Answer, BUTTON, Grant, KEY, Kind, MS, Model, Name, Out, Pointing, Watcher};
use plain::{ACCENTS, answer, plain};

/// The longest input that is read in full.
pub const INPUT_MAX: usize = 4096;
/// The most calls of drivers in one run.
const CALLS: usize = 2048;
/// One more than there are places.
const DRIVERS: usize = 9;
/// The latest time. A clock in nanoseconds gets there after 146 years.
const LAST: u64 = 1 << 62;

/// What an octet does, in its low four bits. The high four say which driver.
pub mod op {
    /// What the device is: an octet of flags, and with `RANGES` four numbers
    /// of 4 octets.
    pub const DESCRIBE: u8 = 0;
    /// A number, how many events, and these.
    pub const SUBMIT: u8 = 1;
    /// A number.
    pub const LOST: u8 = 2;
    /// A method, a length in 2 octets, and a body.
    pub const BODY: u8 = 3;
    /// How many events of a virtio device, and these.
    pub const VIRTIO: u8 = 4;
    /// The session ends.
    pub const END: u8 = 5;
    /// The focus moves.
    pub const RELEASE: u8 = 6;
    /// The server looks at what is due.
    pub const DUE: u8 = 7;
    /// The last repeat was taken.
    pub const TAKEN: u8 = 8;
    /// Time passes: how, and how much in 1 octet, or 8 for a time.
    pub const CLOCK: u8 = 9;
    /// The other layout.
    pub const LAYOUT: u8 = 10;
    /// Another size of the screen, 2 octets for each side.
    pub const SIZE: u8 = 11;
    /// So many batches at once, of so many moves.
    pub const FLOOD: u8 = 12;
    /// So many keys in a row, from this one: a value, the first key, how many.
    pub const KEYS: u8 = 13;
    /// The driver has a new session, and the server didn't hear yet that the
    /// old one ended.
    pub const AGAIN: u8 = 14;
    /// What the next octet says of this driver comes from a session before
    /// this one: 1 to 4 sessions, by an octet.
    pub const LATE: u8 = 15;
}

/// How time passes, after [`op::CLOCK`].
pub mod clock {
    /// So many milliseconds.
    pub const MILLISECONDS: u8 = 0;
    /// So many seconds.
    pub const SECONDS: u8 = 1;
    /// So many times 65,536 nanoseconds.
    pub const SHORT: u8 = 2;
    /// 30 seconds, less one nanosecond, sharp, and one more.
    pub const SILENCE: u8 = 3;
    /// 2 seconds in the same way.
    pub const HOST_REPEAT: u8 = 4;
    /// Up to a time, which may have been before.
    pub const TIME: u8 = 5;
}

/// Flags of a device, after [`op::DESCRIBE`]. Bits 4 to 6 are its lights.
pub mod device {
    /// It has keys.
    pub const KEYBOARD: u8 = 1;
    /// It moves the pointer.
    pub const POINTER: u8 = 2;
    /// To places, from 0 to 0x7FFF.
    pub const PLACES: u8 = 4;
    /// Or in ranges that follow.
    pub const RANGES: u8 = 8;
    /// All lights.
    pub const LIGHTS: u8 = 0x70;
}

/// A call's number: the next one, one that leaves some out, an old one, or
/// any, by the first octet modulo 4.
pub mod number {
    /// The next one.
    pub const NEXT: u8 = 0;
    /// Past the next one by the octet after it.
    pub const SKIP: u8 = 1;
    /// Before it by one and by the octet after it.
    pub const OLD: u8 = 2;
    /// The 8 octets after it.
    pub const ANY: u8 = 3;
}

/// Everything that a run can meet.
pub const INPUT_KINDS: &[&str] = &[
    "described",
    "not-described",
    "already-described",
    "replaced",
    "late-call",
    "late-end",
    "bad-device",
    "too-many-devices",
    "too-fast",
    "next",
    "old",
    "gap",
    "lost-call",
    "no-body",
    "group",
    "broken-group",
    "no-room",
    "down",
    "text",
    "repeat",
    "up",
    "to-dm",
    "attention",
    "button",
    "moved",
    "wheel",
    "lost",
    "silent",
    "crowded",
];

/// The crate's side of a run. The tests of this target's oracle put wrong
/// ones in its place.
pub trait Side {
    /// A driver's `describe`.
    fn describe(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &describe::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer;
    /// Its `submit`.
    fn submit(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &submit::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer;
    /// Its `lost`.
    fn lost(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &lost::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer;
    /// A session of it ended.
    fn end(&mut self, driver: usize, now: u64, session: u64, out: &mut Vec<Out>);
    /// What is due.
    fn due(&mut self, now: u64, out: &mut Vec<Out>);
    /// The rest is asked of the crate itself.
    fn input(&mut self) -> &mut Input;
}

/// The crate, as the server uses it.
pub struct Server {
    input: Input,
    sources: [Source; DRIVERS],
}

impl Default for Server {
    fn default() -> Server {
        Server {
            input: Input::new(1024, 768),
            sources: [const { Source::new() }; DRIVERS],
        }
    }
}

fn said(got: Result<Lights, Refusal>) -> Answer {
    answer(got)
}

impl Side for Server {
    fn describe(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &describe::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer {
        let give = &mut |output: Output| out.push(plain(&output));
        said(self.sources[driver].describe(&mut self.input, now, session, request, give))
    }

    fn submit(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &submit::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer {
        let give = &mut |output: Output| out.push(plain(&output));
        said(self.sources[driver].submit(&mut self.input, now, session, request, give))
    }

    fn lost(
        &mut self,
        driver: usize,
        now: u64,
        session: u64,
        request: &lost::Request<'_>,
        out: &mut Vec<Out>,
    ) -> Answer {
        let give = &mut |output: Output| out.push(plain(&output));
        said(self.sources[driver].lost(&mut self.input, now, session, request, give))
    }

    fn end(&mut self, driver: usize, now: u64, session: u64, out: &mut Vec<Out>) {
        let give = &mut |output: Output| out.push(plain(&output));
        self.sources[driver].end(&mut self.input, now, session, give);
    }

    fn due(&mut self, now: u64, out: &mut Vec<Out>) {
        self.input
            .due(now, &mut |output: Output| out.push(plain(&output)));
    }

    fn input(&mut self) -> &mut Input {
        &mut self.input
    }
}

/// The script. What it doesn't have any more is None, and then it ends.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*first)
    }

    fn octet(&mut self) -> Option<u8> {
        self.take::<1>().map(|[octet]| octet)
    }

    fn word(&mut self) -> Option<i32> {
        self.take().map(i32::from_le_bytes)
    }

    /// An event of a call: which page and how the value is written, then
    /// both.
    fn event(&mut self) -> Option<(Name, i32)> {
        let how = self.octet()?;
        let (page, id) = match how & 3 {
            0 => (KEY, u16::from(self.octet()?)),
            1 => (BUTTON, u16::from(self.octet()?)),
            2 => (AXIS, 0x30 + u16::from(self.octet()?) % 9),
            _ => {
                let [a, b, c, d] = self.take()?;
                (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]))
            }
        };
        let value = match how >> 2 & 3 {
            low @ 0..=2 => i32::from(low),
            _ => self.word()?,
        };
        Some(((page, id), value))
    }

    /// An event of a virtio device: whole in 8 octets, or a common one in
    /// fewer.
    fn raw(&mut self) -> Option<[u8; 8]> {
        let (kind, code, value) = match self.octet()? % 6 {
            0 => (0, 0, 0),
            1 => (0, 3, 0),
            2 => (1, u16::from(self.octet()?), i32::from(self.octet()?)),
            3 => (1, 0x110 + u16::from(self.octet()?), 1),
            4 => {
                let [how, value] = self.take()?;
                (
                    2 + u16::from(how >> 7),
                    u16::from(how & 0x0f),
                    i32::from(value as i8),
                )
            }
            _ => return self.take(),
        };
        let mut octets = [0; 8];
        octets[..2].copy_from_slice(&u16::to_le_bytes(kind));
        octets[2..4].copy_from_slice(&code.to_le_bytes());
        octets[4..].copy_from_slice(&value.to_le_bytes());
        Some(octets)
    }
}

/// Linux's codes and the numbers of the same keys on the page of keyboards,
/// from keycodemapdb's table, but where the standard says otherwise. Why is
/// in `crates/input/tests/evdev.rs`.
fn usage_of(code: u16) -> Option<u16> {
    static TABLE: OnceLock<Vec<Option<u16>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = vec![None; 0x100];
        for line in include_str!("../../../crates/input/tests/data/linux-usb.csv")
            .lines()
            .skip(1)
        {
            let (code, usage) = line.split_once(',').unwrap();
            let usage: u16 = usage.parse().unwrap();
            table[code.parse::<usize>().unwrap()] = (usage < 0xe8).then_some(usage);
        }
        for (code, usage) in [
            (43, 0x31),
            (113, 0x7f),
            (114, 0x81),
            (115, 0x80),
            (118, 0xd7),
            (128, 0x78),
            (130, 0xa3),
            (136, 0x7e),
            (222, 0x99),
            (223, 0x9b),
        ] {
            table[code] = Some(usage);
        }
        table
    });
    table.get(usize::from(code)).copied().flatten()
}

/// A virtio device's events since the last end of a group, once more.
#[derive(Default)]
pub struct Group {
    came: Vec<(u16, u16, i32)>,
}

impl Group {
    /// One more event. At the end of a group, what it says, or None if it is
    /// lost.
    pub fn read(&mut self, octets: [u8; 8], places: bool) -> Option<Option<Vec<(Name, i32)>>> {
        let [a, b, c, d, value @ ..] = octets;
        let event = (
            u16::from_le_bytes([a, b]),
            u16::from_le_bytes([c, d]),
            i32::from_le_bytes(value),
        );
        self.came.push(event);
        if (event.0, event.1) != (0, 0) {
            return None;
        }
        let came = std::mem::take(&mut self.came);
        if came.len() > 16 || came.iter().any(|(kind, code, _)| (*kind, *code) == (0, 3)) {
            return Some(None);
        }
        let says = came.iter().filter_map(|&(kind, code, value)| {
            let name = match (kind, code) {
                (1, _) if !(0..=2).contains(&value) => return None,
                (1, 0x110..=0x117) => (BUTTON, code - 0x10f),
                (1, _) => (KEY, usage_of(code)?),
                (2, 0..=1) if !places => (AXIS, 0x30 + code),
                (3, 0..=1) if places => (AXIS, 0x30 + code),
                (2, 8) => (AXIS, 0x38),
                _ => return None,
            };
            Some((name, value))
        });
        Some(Some(says.collect()))
    }
}

/// A driver: its grant, and how it reads its device.
struct Driver {
    grant: Grant,
    /// The session it has, from 1.
    session: u64,
    places: bool,
    reader: Reader,
    group: Group,
    room: Room,
    took: usize,
}

impl Driver {
    fn new() -> Driver {
        Driver {
            grant: Grant::new(),
            session: 1,
            places: false,
            reader: Reader::new(false),
            group: Group::default(),
            room: Room::new(),
            took: 0,
        }
    }
}

struct Run<'a, S> {
    side: &'a mut S,
    drivers: Vec<Driver>,
    model: Model,
    watcher: Watcher,
    now: u64,
    /// How many sessions before this one the next step is of.
    late: u64,
    calls: usize,
    met: BTreeSet<&'static str>,
}

/// The `input-events` target's entry.
pub fn events(data: &[u8]) {
    judge(data, &mut Server::default());
}

/// The kinds an input reaches.
pub fn events_kinds(data: &[u8]) -> Vec<&'static str> {
    judge(data, &mut Server::default()).into_iter().collect()
}

/// Runs a script on this side, and panics where it isn't what the model
/// says. Gives what it met.
pub fn judge(data: &[u8], side: &mut impl Side) -> BTreeSet<&'static str> {
    let mut run = Run {
        side,
        drivers: (0..DRIVERS).map(|_| Driver::new()).collect(),
        model: Model::new(1024, 768),
        watcher: Watcher::default(),
        now: 0,
        late: 0,
        calls: 0,
        met: BTreeSet::new(),
    };
    let mut script = Script(&data[..data.len().min(INPUT_MAX)]);
    while run.calls < CALLS && run.step(&mut script).is_some() {}
    run.late = 0;
    for driver in 0..DRIVERS {
        run.end(driver);
    }
    assert!(run.watcher.down.is_empty(), "nobody is there any more");
    assert_eq!(run.side.input().next(), run.model.next());
    run.met
}

impl<S: Side> Run<'_, S> {
    /// None at the script's end.
    fn step(&mut self, script: &mut Script<'_>) -> Option<()> {
        let what = script.octet()?;
        let driver = usize::from(what >> 4) % DRIVERS;
        let mut out = Vec::new();
        match what & 0x0f {
            op::DESCRIBE => {
                let how = script.octet()?;
                let mut area = None;
                if how & device::RANGES != 0 {
                    let mut range = || {
                        let (min, max) = (script.word()?, script.word()?);
                        Some(Range { min, max })
                    };
                    let (x, y) = (range()?, range()?);
                    area = Some(Area { x, y });
                } else if how & device::PLACES != 0 {
                    let all = || Range {
                        min: 0,
                        max: 0x7fff,
                    };
                    area = Some(Area { x: all(), y: all() });
                }
                self.describe(
                    driver,
                    &describe::Request {
                        keyboard: how & device::KEYBOARD != 0,
                        pointer: how & device::POINTER != 0,
                        lights: Lights((how & device::LIGHTS) >> 4),
                        area,
                        unknown_: Default::default(),
                    },
                );
            }
            op::SUBMIT => {
                let number = self.number(driver, script)?;
                let count = script.octet()? % 33;
                let says: Option<Vec<_>> = (0..count).map(|_| script.event()).collect();
                self.says(driver, number, &says?);
            }
            op::LOST => {
                let number = self.number(driver, script)?;
                self.loses(driver, number);
            }
            op::BODY => {
                let [method, low, high] = script.take()?;
                let length = usize::from(u16::from_le_bytes([low, high]));
                let (body, rest) = script.0.split_at_checked(length)?;
                script.0 = rest;
                self.body(driver, method, body);
            }
            op::VIRTIO => {
                let count = script.octet()? % 65;
                let events: Option<Vec<_>> = (0..count).map(|_| script.raw()).collect();
                self.virtio(driver, &events?);
            }
            op::END => self.end(driver),
            op::RELEASE => {
                let give = &mut |output: Output| out.push(plain(&output));
                self.side.input().release_all(self.now, give);
                self.model.release_all(self.now);
                self.same(&out, 0);
            }
            op::DUE => {
                self.side.due(self.now, &mut out);
                self.model.due(self.now);
                self.same(&out, 0);
            }
            op::TAKEN => {
                self.side.input().taken();
                self.model.taken();
                self.watcher.taken();
                self.same(&[], 0);
            }
            op::CLOCK => {
                let how = script.octet()? % 6;
                let edge = |base: u64, by: u8| base + u64::from(by % 3) - 1;
                let on = match how {
                    clock::TIME => {
                        self.now = u64::from_le_bytes(script.take()?) % LAST;
                        0
                    }
                    clock::MILLISECONDS => u64::from(script.octet()?) * MS,
                    clock::SECONDS => u64::from(script.octet()?) * 1000 * MS,
                    clock::SHORT => u64::from(script.octet()?) << 16,
                    clock::SILENCE => edge(30_000 * MS, script.octet()?),
                    _ => edge(2_000 * MS, script.octet()?),
                };
                self.now = (self.now + on).min(LAST);
            }
            op::LAYOUT => {
                self.model.other_layout();
                let layout = if self.model.accents {
                    &ACCENTS
                } else {
                    &AMERICAN
                };
                self.side.input().set_layout(layout);
                self.same(&[], 0);
            }
            op::SIZE => {
                let [a, b, c, d] = script.take()?;
                let side = |low, high| u32::from(u16::from_le_bytes([low, high])).max(1);
                let (width, height) = (side(a, b), side(c, d));
                let give = &mut |output: Output| out.push(plain(&output));
                self.side.input().resize(width, height, give);
                self.model.resize(width, height);
                // A move beside the events.
                self.same(&out, 1);
            }
            op::FLOOD => {
                let [times, count] = script.take()?;
                let says = vec![((AXIS, 0x30), 1); usize::from(count % 33)];
                for _ in 0..times {
                    let number = self.next(driver);
                    self.says(driver, number, &says);
                }
            }
            op::KEYS => {
                let [value, first, count] = script.take()?;
                let says: Vec<_> = (0..u16::from(count % 33))
                    .map(|at| ((KEY, u16::from(first) + at), i32::from(value % 3)))
                    .collect();
                let number = self.next(driver);
                self.says(driver, number, &says);
            }
            op::AGAIN => {
                self.met.insert("replaced");
                self.drivers[driver].session += 1;
            }
            _ => {
                self.late = 1 + u64::from(script.octet()? % 4);
                return Some(());
            }
        }
        self.late = 0;
        Some(())
    }

    /// The session that the step is of. There is none before the first.
    fn session(&self, driver: usize) -> u64 {
        self.drivers[driver].session.saturating_sub(self.late)
    }

    fn next(&self, driver: usize) -> u64 {
        self.drivers[driver].grant.newest().saturating_add(1)
    }

    fn number(&self, driver: usize, script: &mut Script<'_>) -> Option<u64> {
        let next = self.next(driver);
        Some(match script.octet()? % 4 {
            number::NEXT => next,
            number::SKIP => next.saturating_add(u64::from(script.octet()?)),
            number::OLD => next.saturating_sub(1 + u64::from(script.octet()?)),
            _ => u64::from_le_bytes(script.take()?),
        })
    }

    /// The crate and the model have to say the same after a call.
    fn same(&mut self, out: &[Out], events: usize) {
        assert_eq!(out, self.model.out, "what comes out");
        self.model.out.clear();
        self.watcher.see(out, events, self.model.now);
        let input = self.side.input();
        assert_eq!(input.next(), self.model.next(), "when something is due");
        let (x, y) = input.pointer();
        assert_eq!((x.into(), y.into()), self.model.at, "the pointer");
        let locks = input.locks();
        let model = &self.model;
        assert_eq!(
            [locks.num, locks.caps, locks.scroll],
            [model.num, model.caps, model.scroll],
            "the locks"
        );
        for one in out {
            let (kind, dm) = match one {
                Out::Down(_, _, text, dm) => {
                    if !text.is_empty() {
                        self.met.insert("text");
                    }
                    ("down", *dm)
                }
                Out::Repeat(_, _, _, dm) => ("repeat", *dm),
                Out::Up(_, _, dm) => ("up", *dm),
                Out::Button(..) => ("button", false),
                Out::Moved(..) => ("moved", false),
                Out::Wheel(_) => ("wheel", false),
                Out::Lost => ("lost", false),
                Out::Attention => ("attention", false),
            };
            self.met.insert(kind);
            if dm {
                self.met.insert("to-dm");
            }
        }
        if self.model.silent > 0 {
            self.met.insert("silent");
        }
        if self.model.crowded > 0 {
            self.met.insert("crowded");
        }
    }

    fn answers(&mut self, got: Answer, want: Answer, taken: &'static str) {
        assert_eq!(got, want, "the answer");
        self.calls += 1;
        if self.late > 0 {
            self.met.insert("late-call");
        }
        self.met.insert(match got {
            Answer::Lights(_) => taken,
            Answer::No(1) => "not-described",
            Answer::No(2) => "already-described",
            Answer::No(3) => "bad-device",
            Answer::No(_) => "too-many-devices",
            Answer::Wait(ms) => {
                // It has never spent more than it may at once. So what is
                // missing is at most the price of this call: 40 with a full
                // batch, which take 3.2 milliseconds to earn.
                assert!((1..=4).contains(&ms));
                "too-fast"
            }
        });
    }

    fn describe(&mut self, driver: usize, request: &describe::Request<'_>) {
        let session = self.session(driver);
        let mut out = Vec::new();
        let got = self
            .side
            .describe(driver, self.now, session, request, &mut out);
        let range = |of: &Range| (of.min, of.max);
        // Places without a pointer are no device.
        let pointing = match (request.pointer, &request.area) {
            (false, None) => Some(Pointing::Not),
            (true, None) => Some(Pointing::BySteps),
            (true, Some(area)) => Some(Pointing::ToPlaces([range(&area.x), range(&area.y)])),
            (false, Some(_)) => None,
        };
        let kind = pointing.map(|pointing| Kind {
            keyboard: request.keyboard,
            pointing,
        });
        let to = &mut self.drivers[driver];
        let both = (&mut self.model, &mut self.watcher);
        let lights = request.lights.0;
        let want = to.grant.describe(both, session, kind, lights, self.now);
        if let Answer::Lights(_) = want {
            to.places = request.area.is_some();
            to.reader = Reader::new(to.places);
            to.group = Group::default();
            to.room = Room::new();
            to.took = 0;
        }
        self.answers(got, want, "described");
        self.same(&out, 0);
    }

    /// What a number means before the call.
    fn meaning(&self, driver: usize, number: u64) -> &'static str {
        let newest = self.drivers[driver].grant.newest();
        if number <= newest {
            "old"
        } else if number - 1 == newest {
            "next"
        } else {
            "gap"
        }
    }

    fn says(&mut self, driver: usize, sequence: u64, says: &[(Name, i32)]) {
        let events: Vec<Event> = says
            .iter()
            .map(|&((page, usage), value)| Event { page, usage, value })
            .collect();
        self.submit(
            driver,
            &submit::Request {
                sequence,
                // Nobody looks at it.
                at: sequence.reverse_bits(),
                events: Seq::from(&events[..]),
                unknown_: Default::default(),
            },
        );
    }

    fn submit(&mut self, driver: usize, request: &submit::Request<'_>) {
        let says: Vec<_> = request
            .events
            .iter()
            .map(|event| ((event.page, event.usage), event.value))
            .collect();
        let meaning = self.meaning(driver, request.sequence);
        let mut out = Vec::new();
        let session = self.session(driver);
        let got = self
            .side
            .submit(driver, self.now, session, request, &mut out);
        let both = (&mut self.model, &mut self.watcher);
        let grant = &mut self.drivers[driver].grant;
        let want = grant.submit(both, session, request.sequence, &says, self.now);
        self.answers(got, want, meaning);
        self.same(&out, says.len());
    }

    fn loses(&mut self, driver: usize, sequence: u64) {
        self.lost(
            driver,
            &lost::Request {
                sequence,
                reason: Reason::NO_BUFFERS,
                unknown_: Default::default(),
            },
        );
    }

    fn lost(&mut self, driver: usize, request: &lost::Request<'_>) {
        let mut out = Vec::new();
        let session = self.session(driver);
        let got = self.side.lost(driver, self.now, session, request, &mut out);
        let both = (&mut self.model, &mut self.watcher);
        let grant = &mut self.drivers[driver].grant;
        let want = grant.lost(both, session, request.sequence, self.now);
        self.answers(got, want, "lost-call");
        self.same(&out, 0);
    }

    /// A call as it comes in a message.
    fn body(&mut self, driver: usize, method: u8, body: &[u8]) {
        let mut wire = Wire::new(body);
        let mut cx = DecodeCx::new(0, Mode::Strict, 0);
        macro_rules! decoded {
            ($method:ident, $then:ident) => {
                match $method::Request::decode(&mut wire, &mut cx) {
                    Ok(request) if wire.is_empty() && cx.finish().is_ok() => {
                        self.$then(driver, &request);
                    }
                    _ => {
                        self.calls += 1;
                        self.met.insert("no-body");
                    }
                }
            };
        }
        match method % 3 {
            0 => decoded!(describe, describe),
            1 => decoded!(submit, submit),
            _ => decoded!(lost, lost),
        }
    }

    /// One poll of a virtio device's queue, as its driver does it.
    fn virtio(&mut self, driver: usize, events: &[[u8; 8]]) {
        for octets in events {
            let to = &mut self.drivers[driver];
            let read = to.reader.read(octets);
            let group: Vec<_> = to
                .reader
                .group()
                .iter()
                .map(|event| ((event.usage.page(), event.usage.id()), event.value))
                .collect();
            match (read, to.group.read(*octets, to.places)) {
                (Read::More, None) => assert!(group.is_empty()),
                (Read::Lost, Some(None)) => {
                    assert!(group.is_empty());
                    self.met.insert("broken-group");
                    self.loses(driver, self.next(driver));
                }
                (Read::Group, Some(Some(want))) => {
                    assert_eq!(group, want, "a group's events");
                    self.met.insert("group");
                    self.says(driver, self.next(driver), &group);
                }
                (read, _) => panic!("a reader says {read:?}"),
            }
        }
        let to = &mut self.drivers[driver];
        // 64 buffers, of which a group may take 16.
        let full = to.took + events.len() > 48;
        to.took = events.len();
        assert_eq!(to.room.may_have_lost(events.len()), full, "the buffers");
        if full {
            self.met.insert("no-room");
            self.loses(driver, self.next(driver));
        }
    }

    fn end(&mut self, driver: usize) {
        let mut out = Vec::new();
        let session = self.session(driver);
        self.side.end(driver, self.now, session, &mut out);
        let both = (&mut self.model, &mut self.watcher);
        let to = &mut self.drivers[driver];
        to.grant.end(both, session, self.now);
        if self.late > 0 {
            self.met.insert("late-end");
        } else {
            to.session += 1;
        }
        self.same(&out, 0);
    }
}

const KEYBOARD: u8 = device::KEYBOARD | device::LIGHTS;
const MOUSE: u8 = device::POINTER;
const TABLET: u8 = device::POINTER | device::PLACES;

/// A batch with the next number, of keys that go down (1) or up (0).
pub fn keys(driver: u8, events: &[(u8, u8)]) -> Vec<u8> {
    let count = u8::try_from(events.len()).unwrap();
    let mut octets = vec![driver << 4 | op::SUBMIT, number::NEXT, count];
    octets.extend(events.iter().flat_map(|(key, value)| [value << 2, *key]));
    octets
}

fn describe_as(driver: u8, how: u8) -> Vec<u8> {
    vec![driver << 4 | op::DESCRIBE, how]
}

fn passes(how: u8, much: u8) -> Vec<u8> {
    vec![op::CLOCK, how, much]
}

/// A call's body, written by the generated code.
fn body_of(
    driver: u8,
    method: u8,
    write: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Vec<u8> {
    let mut octets = [0; 704];
    let mut writer = Writer::new(&mut octets);
    write(&mut writer).unwrap();
    let body = writer.written();
    let length = u16::try_from(body.len()).unwrap().to_le_bytes();
    let mut all = vec![driver << 4 | op::BODY, method, length[0], length[1]];
    all.extend(body);
    all
}

/// The generated seeds: a person who types and one who points, and one for
/// each way in which something goes wrong.
pub fn events_seeds() -> Vec<(String, Vec<u8>)> {
    const A: u8 = 0x04;
    const E: u8 = 0x08;
    const ACCENT: u8 = 0x34;
    const F1: u8 = 0x3a;
    const F12: u8 = 0x45;
    const CAPS: u8 = 0x39;
    const CONTROL: u8 = 0xe0;
    const SHIFT: u8 = 0xe1;
    const ALT: u8 = 0xe2;
    let keyboard = || describe_as(0, KEYBOARD);
    let a = |value| keys(0, &[(A, value)]);
    let due = || vec![op::DUE];
    let release = || vec![op::RELEASE];
    let short = |events: &[&[u8]]| {
        let count = u8::try_from(events.len()).unwrap();
        [&[op::VIRTIO, count][..], &events.concat()].concat()
    };
    // Linux's codes for A, the left button and the wheel.
    let (end, dropped) = (&[0_u8][..], &[1_u8][..]);
    let (linux_down, linux_up) = (&[2_u8, 30, 1][..], &[2_u8, 30, 0][..]);
    let whole = |kind: u16, code: u16, value: i32| {
        let mut octets = vec![5];
        octets.extend(kind.to_le_bytes());
        octets.extend(code.to_le_bytes());
        octets.extend(value.to_le_bytes());
        octets
    };
    let ranges = |words: [i32; 4]| {
        let mut octets = describe_as(0, MOUSE | device::RANGES);
        octets.extend(words.iter().flat_map(|word| word.to_le_bytes()));
        octets
    };
    let typed: Vec<Event> = [(SHIFT, 1), (A, 1), (A, 0), (SHIFT, 0)]
        .map(|(usage, value)| Event {
            page: KEY,
            usage: usage.into(),
            value,
        })
        .to_vec();
    let bodies = || {
        let device = describe::Request {
            keyboard: true,
            pointer: false,
            lights: Lights(7),
            area: None,
            unknown_: Default::default(),
        };
        let batch = submit::Request {
            sequence: 1,
            at: 77,
            events: Seq::from(&typed[..]),
            unknown_: Default::default(),
        };
        let gone = lost::Request {
            sequence: 2,
            reason: Reason::RESET,
            unknown_: Default::default(),
        };
        [
            body_of(0, 0, |w| device.encode(w, &EncodeCx::ANY)),
            body_of(0, 1, |w| batch.encode(w, &EncodeCx::ANY)),
            body_of(0, 2, |w| gone.encode(w, &EncodeCx::ANY)),
        ]
        .concat()
    };
    let nine: Vec<u8> = (0..9).flat_map(|at| describe_as(at, KEYBOARD)).collect();
    let mut seeds: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            "typing",
            vec![
                keyboard(),
                keys(0, &[(SHIFT, 1), (A, 1), (A, 0), (SHIFT, 0)]),
                keys(0, &[(CAPS, 1), (CAPS, 0), (E, 1)]),
                passes(clock::MILLISECONDS, 200),
                keys(0, &[(E, 0)]),
            ],
        ),
        (
            "accents",
            vec![
                vec![op::LAYOUT],
                keyboard(),
                keys(0, &[(ACCENT, 1), (ACCENT, 0), (E, 1), (E, 0)]),
                keys(0, &[(ACCENT, 1), (ACCENT, 0), (A, 1), (A, 0)]),
            ],
        ),
        (
            "attention",
            vec![
                keyboard(),
                describe_as(1, KEYBOARD),
                keys(1, &[(CONTROL, 1), (ALT, 1)]),
                keys(0, &[(A, 1), (F12, 1), (F12, 0), (E, 1)]),
                keys(0, &[(F1, 1), (F1, 0)]),
            ],
        ),
        (
            "repeats",
            vec![
                keyboard(),
                a(1),
                passes(clock::MILLISECONDS, 250),
                due(),
                passes(clock::MILLISECONDS, 250),
                due(),
                passes(clock::MILLISECONDS, 40),
                due(),
                vec![op::TAKEN],
                due(),
                a(0),
                passes(clock::SECONDS, 1),
                due(),
            ],
        ),
        (
            "focus",
            vec![
                keyboard(),
                keys(0, &[(SHIFT, 1), (A, 1)]),
                release(),
                a(1),
                keys(0, &[(F1, 1), (A, 0), (SHIFT, 0)]),
            ],
        ),
        (
            "old-numbers",
            vec![
                keyboard(),
                a(1),
                a(0),
                vec![op::SUBMIT, number::OLD, 0, 1, 1 << 2, A],
                vec![op::SUBMIT, number::OLD, 1, 1, 1 << 2, A],
                vec![op::LOST, number::OLD, 0],
            ],
        ),
        (
            "gaps",
            vec![
                keyboard(),
                keys(0, &[(SHIFT, 1), (A, 1)]),
                vec![op::SUBMIT, number::SKIP, 1, 1, 1 << 2, E],
                vec![op::LOST, number::NEXT],
                vec![op::LOST, number::SKIP, 9],
                [&[op::SUBMIT, number::ANY][..], &[0xff; 8], &[0]].concat(),
                a(1),
            ],
        ),
        // Another keyboard still holds the key, so it doesn't go up. It repeats
        // no more, and the accent doesn't wait for a letter.
        (
            "gap-of-one-of-two",
            vec![
                vec![op::LAYOUT],
                keyboard(),
                describe_as(1, KEYBOARD),
                a(1),
                keys(1, &[(A, 1)]),
                vec![op::LOST, number::NEXT],
                passes(clock::SECONDS, 1),
                due(),
                keys(0, &[(ACCENT, 1), (ACCENT, 0)]),
                vec![op::LOST, number::NEXT],
                keys(0, &[(E, 1), (E, 0)]),
            ],
        ),
        (
            "sessions",
            vec![
                a(1),
                vec![op::LOST, number::NEXT],
                keyboard(),
                keyboard(),
                a(1),
                vec![op::END],
                a(0),
                keyboard(),
                a(1),
            ],
        ),
        // The new session's `describe` ends the old one, which then calls and
        // ends. The A is held all the time, and the host repeats it.
        (
            "sessions-in-disorder",
            vec![
                keyboard(),
                keys(0, &[(SHIFT, 1), (A, 1)]),
                vec![op::AGAIN],
                a(1),
                vec![op::LATE, 0],
                a(0),
                keyboard(),
                vec![op::LATE, 0, op::SUBMIT, number::ANY],
                [&99_u64.to_le_bytes()[..], &[1, 1 << 2, E]].concat(),
                vec![op::LATE, 0, op::LOST, number::SKIP, 9],
                vec![op::LATE, 0],
                keyboard(),
                a(1),
                vec![op::LATE, 0, op::END],
                vec![op::LATE, 3, op::END],
                a(0),
                keys(0, &[(E, 1)]),
            ],
        ),
        // The hand holds Control and A, and Shift and F1, over a loss and the
        // start of another session. The host repeats the last key alone.
        (
            "chords-after-a-loss",
            vec![
                keyboard(),
                keys(0, &[(CONTROL, 1), (A, 1), (A, 1)]),
                vec![op::LOST, number::NEXT],
                passes(clock::HOST_REPEAT, 1),
                a(1),
                release(),
                vec![op::LOST, number::NEXT],
                a(1),
                keys(0, &[(A, 0), (SHIFT, 1), (F1, 1)]),
                vec![op::END],
                keyboard(),
                keys(0, &[(F1, 1)]),
                passes(clock::HOST_REPEAT, 2),
                keys(0, &[(F1, 1), (F12, 1)]),
                vec![op::LOST, number::NEXT],
                keys(0, &[(F12, 1)]),
            ],
        ),
        // What counts for nobody is forgotten after 2 seconds, but for the Shift
        // that dm still sees.
        (
            "forgotten",
            vec![
                keyboard(),
                keys(0, &[(SHIFT, 1), (A, 1)]),
                release(),
                passes(clock::HOST_REPEAT, 2),
                keys(0, &[(F1, 1), (F1, 0), (SHIFT, 0)]),
                a(1),
                vec![op::LOST, number::NEXT],
                passes(clock::HOST_REPEAT, 2),
                due(),
            ],
        ),
        // Only whoever gets its own place back knows what it held: the first
        // driver does, then not as a mouse, and then not after another one.
        (
            "places",
            vec![
                keyboard(),
                a(1),
                vec![op::END],
                describe_as(1, KEYBOARD),
                keyboard(),
                a(1),
                vec![op::END],
                describe_as(0, MOUSE),
                vec![op::END],
                keyboard(),
                a(1),
                vec![op::END],
                (2..9).flat_map(|at| describe_as(at, KEYBOARD)).collect(),
                keys(8, &[(A, 1)]),
                vec![8 << 4 | op::END],
                vec![op::LATE, 0],
                keyboard(),
                keyboard(),
                a(1),
            ],
        ),
        (
            "no-devices",
            vec![
                describe_as(0, 0),
                describe_as(0, device::KEYBOARD | device::PLACES),
                ranges([5, 5, 0, 9]),
                ranges([0, 9, 1, 0]),
                ranges([i32::MIN, i32::MAX, -1, 0]),
                vec![op::SUBMIT, number::NEXT, 1, 0x0e, 0, 0, 0, 0, 0x80],
            ],
        ),
        (
            "nine",
            vec![nine.clone(), vec![3 << 4 | op::END], describe_as(8, MOUSE)],
        ),
        (
            "both-keyboards",
            vec![
                keyboard(),
                describe_as(1, KEYBOARD),
                a(1),
                keys(1, &[(A, 1)]),
                a(0),
                vec![1 << 4 | op::END],
            ],
        ),
        (
            "silence",
            vec![
                keyboard(),
                a(1),
                passes(clock::SILENCE, 0),
                due(),
                passes(clock::SHORT, 1),
                due(),
                a(1),
                passes(clock::HOST_REPEAT, 1),
                a(1),
                passes(clock::HOST_REPEAT, 2),
                a(1),
            ],
        ),
        (
            "crowded",
            vec![
                keyboard(),
                vec![op::KEYS, 1, A, 20],
                vec![op::KEYS, 0, A, 20],
            ],
        ),
        (
            "mouse",
            vec![
                describe_as(0, MOUSE),
                vec![op::SUBMIT, number::NEXT, 4],
                // One step along each axis, one of the wheel, and a click.
                vec![0x06, 0, 0x06, 1, 0x06, 8, 0x05, 1],
                vec![op::SIZE, 10, 0, 10, 0],
            ],
        ),
        (
            "flood",
            vec![describe_as(0, MOUSE), vec![op::FLOOD, 20, 32], {
                let mut on = passes(clock::MILLISECONDS, 3);
                on.extend([op::FLOOD, 3, 32]);
                on
            }],
        ),
        // A new session is no way around the limit.
        (
            "flood-of-sessions",
            vec![
                describe_as(0, MOUSE),
                vec![op::FLOOD, 20, 32],
                vec![op::END],
                describe_as(0, MOUSE),
                vec![op::END],
                passes(clock::MILLISECONDS, 2),
                describe_as(0, MOUSE),
                vec![op::FLOOD, 3, 32],
            ],
        ),
        (
            "bodies",
            vec![bodies(), vec![op::BODY, 1, 3, 0, 1, 2, 3], a(1)],
        ),
        (
            "virtio-keys",
            vec![
                keyboard(),
                short(&[linux_down, end, linux_up, end]),
                short(&[linux_down, dropped, end, linux_up, end]),
                short(&[linux_down, linux_up].repeat(8)),
            ],
        ),
        (
            "virtio-tablet",
            vec![
                describe_as(0, TABLET),
                short(&[
                    &whole(3, 0, 0x7fff),
                    &whole(3, 1, 0x4000),
                    &whole(1, 0x110, 1),
                    end,
                    &whole(2, 0, 5),
                    &whole(2, 8, -1),
                    &whole(4, 4, 30),
                    end,
                ]),
            ],
        ),
        (
            "virtio-long",
            vec![
                keyboard(),
                short(&[&[linux_down; 16][..], &[end]].concat()),
                short(&[end; 49]),
            ],
        ),
    ];
    let life = [
        keys(0, &[(SHIFT, 1), (A, 1)]),
        vec![op::RELEASE, op::DUE],
        passes(clock::MILLISECONDS, 5),
        keys(3, &[(A, 0), (E, 1), (F12, 1), (F12, 0)]),
        vec![op::LOST, number::SKIP, 1],
    ]
    .concat();
    let mut max = nine;
    while max.len() + life.len() <= INPUT_MAX {
        max.extend(&life);
    }
    max.resize(INPUT_MAX, op::DUE);
    seeds.push(("max-len", vec![max]));
    seeds
        .into_iter()
        .map(|(name, steps)| (name.to_owned(), steps.concat()))
        .collect()
}
