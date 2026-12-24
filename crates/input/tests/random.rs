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
//! **A model** with sorted maps, which knows the rules and shares no code with
//! the crate, says what each call has to give, output by output. Beside it a
//! **watcher** looks at the outputs alone, with the plain promises:
//!
//! - a down comes only for what is up, and an up or a repeat only for what is
//!   down, at the same place;
//! - what is down was pressed on an open source, which gave a sign less than
//!   30 seconds ago and didn't end, start again or lose events since;
//! - while Control and Alt are pressed on open sources, no Escape goes down
//!   for anybody;
//! - there is never a second repeat before the first one was taken;
//! - a call gives two outputs at most for each event, beside what goes up at
//!   once, and that isn't more than what was down;
//! - after the last source closed, nothing is down.
//!
//! 20,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_input::input::{Device, Input, Output, SourceId};
use aspis_input::keys::To;
use aspis_input::layout::{AMERICAN, Join, Key, Layout, Lock, Locks, Sign};
use aspis_input::pointer::{Moves, Range};
use aspis_input::usage::{Event, Usage};
use common::{Rng, seeds};

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;

/// A usage as the model has it: its page and number.
type Name = (u16, u16);

const KEY: u16 = 7;
const BUTTON: u16 = 9;
const AXIS: u16 = 1;

const ESCAPE: Name = (KEY, 0x29);
const CAPS: Name = (KEY, 0x39);
const NUM: Name = (KEY, 0x53);
const SCROLL: Name = (KEY, 0x47);

/// Left and right Control, Shift, Alt and GUI, as bits of a report.
const CONTROL: u8 = 0x11;
const SHIFT: u8 = 0x22;
const ALT: u8 = 0x44;
const GUI: u8 = 0x88;

const fn letter(id: u8, plain: Sign, shifted: Sign, lock: Lock) -> Key {
    Key {
        usage: Usage::key(id),
        plain,
        shifted,
        lock,
    }
}

/// A layout with two accents, one of which joins with nothing.
const ACCENTS: Layout = Layout {
    name: "a test's",
    keys: &[
        letter(0x04, Sign::Char('a'), Sign::Char('A'), Lock::Caps),
        letter(0x08, Sign::Char('e'), Sign::Char('E'), Lock::Caps),
        letter(0x1e, Sign::Char('1'), Sign::Char('!'), Lock::None),
        letter(0x34, Sign::Dead('\u{b4}'), Sign::Dead('"'), Lock::None),
        letter(0x5f, Sign::Char('7'), Sign::Char('7'), Lock::Num),
    ],
    joins: &[
        Join {
            dead: '\u{b4}',
            with: 'e',
            gives: '\u{e9}',
        },
        Join {
            dead: '\u{b4}',
            with: '\u{b4}',
            gives: '\u{b4}',
        },
    ],
};

/// The keys that a person presses here: with text, without, a lock, a
/// modifier of each kind and side, and many more to fill a hand.
const KEYS: [u16; 40] = [
    0x04, 0x08, 0x1e, 0x34, 0x5f, 0x28, 0x29, 0x29, 0x2b, 0x39, 0x53, 0x47, 0xe0, 0xe1, 0xe2, 0xe3,
    0xe4, 0xe5, 0xe6, 0xe7, 0xe0, 0xe2, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43,
    0x44, 0x45, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];

/// Numbers on the page of keys that nobody presses here: at the edges of what
/// the standard has. None of them types anything.
const ODD_KEYS: [u16; 14] = [
    0, 1, 3, 0x65, 0xa4, 0xa5, 0xaf, 0xb0, 0xdd, 0xde, 0xdf, 0xe8, 0xff, 0xffff,
];

/// An output as the model writes it.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Out {
    /// A key, its modifiers, what it types, and whether it goes to dm.
    Down(Name, u8, String, bool),
    Repeat(Name, u8, String, bool),
    Up(Name, u8, bool),
    Button(u16, bool, u8),
    Moved(u32, u32),
    Wheel(i32),
    Lost,
    Attention,
}

fn name(usage: Usage) -> Name {
    (usage.page(), usage.id())
}

fn plain(output: &Output) -> Out {
    let dm = output.to() == To::Dm;
    let press = |press: &aspis_input::repeat::Press| {
        (
            name(press.usage),
            press.modifiers.bits(),
            press.text.chars().iter().collect::<String>(),
        )
    };
    match output {
        Output::Down(of) => {
            let (key, modifiers, text) = press(of);
            Out::Down(key, modifiers, text, dm)
        }
        Output::Repeat(of) => {
            let (key, modifiers, text) = press(of);
            Out::Repeat(key, modifiers, text, dm)
        }
        Output::Up {
            usage, modifiers, ..
        } => Out::Up(name(*usage), modifiers.bits(), dm),
        Output::Button {
            number,
            down,
            modifiers,
        } => Out::Button(*number, *down, modifiers.bits()),
        Output::Moved { x, y } => Out::Moved(*x, *y),
        Output::Wheel { steps } => Out::Wheel(*steps),
        Output::Lost => Out::Lost,
        Output::Attention => Out::Attention,
    }
}

/// Where a key that is held went: to dm or not, or it counts for nobody.
#[derive(Clone, Copy, PartialEq)]
enum Went {
    Nowhere,
    Focus,
    Dm,
}

struct Pressed {
    went: Went,
    sign: u64,
    /// Its number among all presses.
    order: u64,
}

struct Repeating {
    key: Name,
    modifiers: u8,
    text: String,
    dm: bool,
    next: u64,
}

/// What each call has to give.
struct Model {
    open: BTreeMap<usize, Device>,
    held: BTreeMap<(usize, Name), Pressed>,
    signs: BTreeMap<usize, u64>,
    presses: u64,
    accents: bool,
    caps: bool,
    num: bool,
    scroll: bool,
    dead: Option<char>,
    repeating: Option<Repeating>,
    waits: bool,
    screen: (i64, i64),
    at: (i64, i64),
    now: u64,
    out: Vec<Out>,
    /// How often a source had no place for one more key.
    crowded: u64,
}

fn bit((page, id): Name) -> u8 {
    if page == KEY && (0xe0..=0xe7).contains(&id) {
        1 << (id - 0xe0)
    } else {
        0
    }
}

impl Model {
    fn modifiers(&self, really: bool) -> u8 {
        self.held
            .iter()
            .filter(|(_, pressed)| really || pressed.went != Went::Nowhere)
            .fold(0, |all, ((_, key), _)| all | bit(*key))
    }

    /// Where the down of this key went, if it is down for somebody.
    fn went(&self, key: Name) -> Option<Went> {
        self.held
            .iter()
            .find(|((_, of), pressed)| *of == key && pressed.went != Went::Nowhere)
            .map(|(_, pressed)| pressed.went)
    }

    /// An up comes out if nobody holds the key any more.
    fn gone(&mut self, key: Name, went: Went) {
        if went == Went::Nowhere || self.went(key).is_some() {
            return;
        }
        if self.repeating.as_ref().is_some_and(|r| r.key == key) {
            self.repeating = None;
        }
        let modifiers = self.modifiers(went == Went::Dm);
        self.out.push(if key.0 == BUTTON {
            Out::Button(key.1, false, modifiers)
        } else {
            Out::Up(key, modifiers, went == Went::Dm)
        });
    }

    fn lift(&mut self, source: usize) {
        let mut all: Vec<(u64, Name)> = self
            .held
            .iter()
            .filter(|((of, _), _)| *of == source)
            .map(|((_, key), pressed)| (pressed.order, *key))
            .collect();
        all.sort_unstable();
        for (_, key) in all {
            let pressed = self.held.remove(&(source, key)).unwrap();
            self.gone(key, pressed.went);
        }
    }

    fn pass(&mut self, now: u64) {
        self.now = self.now.max(now);
        for source in 0..8 {
            let sign = self.signs.get(&source).copied().unwrap_or(0);
            if self.now - sign >= 30 * SECOND {
                self.lift(source);
            }
        }
    }

    fn release(&mut self) {
        // In the order of the sources, and in each of the presses.
        let mut all: Vec<(usize, u64, Name)> = self
            .held
            .iter()
            .map(|((source, key), pressed)| (*source, pressed.order, *key))
            .collect();
        all.sort_unstable();
        for (source, _, key) in all {
            let pressed = self.held.get_mut(&(source, key)).unwrap();
            let went = std::mem::replace(&mut pressed.went, Went::Nowhere);
            self.gone(key, went);
        }
        self.repeating = None;
        self.dead = None;
    }

    /// The end of a source, or a gap in its events.
    fn empty(&mut self, source: usize) {
        self.lift(source);
        if self.open[&source].keyboard {
            self.repeating = None;
            self.dead = None;
        }
    }

    fn text(&mut self, key: Name, modifiers: u8) -> String {
        if bit(key) != 0 || [CAPS, NUM, SCROLL].contains(&key) {
            return String::new();
        }
        let dead = self.dead.take();
        if modifiers & (CONTROL | ALT | GUI) != 0 {
            return String::new();
        }
        let shift = modifiers & SHIFT != 0;
        let typed = match (key.1, shift, shift != self.caps) {
            (0x04, _, upper) => {
                if upper {
                    'A'
                } else {
                    'a'
                }
            }
            (0x08, _, upper) => {
                if upper {
                    'E'
                } else {
                    'e'
                }
            }
            (0x1e, shift, _) => {
                if shift {
                    '!'
                } else {
                    '1'
                }
            }
            (0x5f, _, _) if self.num => '7',
            (0x34, shift, _) => match (self.accents, shift) {
                (false, false) => '\'',
                (_, true) => '"',
                (true, false) => '\u{b4}',
            },
            _ => return String::new(),
        };
        match dead {
            None if self.accents && key.1 == 0x34 => {
                self.dead = Some(typed);
                String::new()
            }
            None => typed.to_string(),
            Some('\u{b4}') if typed == 'e' => "\u{e9}".into(),
            Some('\u{b4}') if typed == '\u{b4}' => "\u{b4}".into(),
            Some(dead) => format!("{dead}{typed}"),
        }
    }

    fn down(&mut self, source: usize, key: Name) {
        let now = self.now;
        if let Some(pressed) = self.held.get_mut(&(source, key)) {
            let quiet = now - pressed.sign;
            pressed.sign = now;
            if quiet <= 2 * SECOND || (bit(key) != 0 && pressed.went != Went::Nowhere) {
                return;
            }
            let pressed = self.held.remove(&(source, key)).unwrap();
            self.gone(key, pressed.went);
        }
        if bit(key) == 0 {
            // Sixteen at most: the one with the oldest sign makes room.
            let mut others: Vec<(u64, u64, Name)> = self
                .held
                .iter()
                .filter(|((of, key), _)| *of == source && bit(*key) == 0)
                .map(|((_, key), pressed)| (pressed.sign, pressed.order, *key))
                .collect();
            others.sort_unstable();
            if others.len() == 16 {
                let pressed = self.held.remove(&(source, others[0].2)).unwrap();
                self.gone(others[0].2, pressed.went);
                self.crowded += 1;
            }
        }
        let really = self.modifiers(true);
        let alt = really & ALT != 0 && bit(key) == 0 && key.0 == KEY;
        let attention = alt && key == ESCAPE && really & CONTROL != 0;
        if attention {
            self.release();
        }
        let already = self.went(key);
        let went = match (attention, already) {
            (true, _) => Went::Nowhere,
            (false, Some(went)) => went,
            (false, None) if alt => Went::Dm,
            (false, None) => Went::Focus,
        };
        self.presses += 1;
        let pressed = Pressed {
            went,
            sign: now,
            order: self.presses,
        };
        self.held.insert((source, key), pressed);
        if attention {
            self.out.push(Out::Attention);
            return;
        }
        if already.is_some() {
            return;
        }
        let modifiers = self.modifiers(alt);
        if key.0 == BUTTON {
            self.out.push(Out::Button(key.1, true, modifiers));
            return;
        }
        let lock = [CAPS, NUM, SCROLL].contains(&key);
        match key {
            CAPS => self.caps = !self.caps,
            NUM => self.num = !self.num,
            SCROLL => self.scroll = !self.scroll,
            _ => {}
        }
        let text = if alt {
            self.dead = None;
            String::new()
        } else {
            self.text(key, modifiers)
        };
        self.repeating = (bit(key) == 0 && !lock).then(|| Repeating {
            key,
            modifiers,
            text: text.chars().last().map(String::from).unwrap_or_default(),
            dm: alt,
            next: now.saturating_add(500 * MS),
        });
        self.out.push(Out::Down(key, modifiers, text, alt));
    }

    fn event(&mut self, source: usize, (page, id): Name, value: i32, shown: &mut (i64, i64)) {
        let device = self.open[&source];
        let key = (page, id);
        let is_key = page == KEY
            && (0x04..=0xe7).contains(&id)
            && !(0xa5..=0xaf).contains(&id)
            && !(0xde..=0xdf).contains(&id);
        let is_button = page == BUTTON && (1..=8).contains(&id);
        if let (AXIS, 0x30 | 0x31, Some(moves)) = (page, id, device.pointer) {
            let (at, size) = if id == 0x30 {
                (&mut self.at.0, self.screen.0)
            } else {
                (&mut self.at.1, self.screen.1)
            };
            *at = match moves {
                Moves::Relative => (*at + i64::from(value)).clamp(0, size - 1),
                // Every tablet here goes from 0 to 1000.
                Moves::Absolute { .. } => {
                    (2 * i64::from(value).clamp(0, 1000) * (size - 1) + 1000) / 2000
                }
            };
            return;
        }
        let turns = page == AXIS && id == 0x38 && value != 0;
        if device.pointer.is_some() && (turns || is_button) {
            self.show(shown);
        }
        if device.pointer.is_some() && turns {
            self.out.push(Out::Wheel(value));
        }
        if !(is_key && device.keyboard || is_button && device.pointer.is_some()) {
            return;
        }
        match value {
            0 => {
                if let Some(pressed) = self.held.remove(&(source, key)) {
                    self.gone(key, pressed.went);
                }
            }
            1 => self.down(source, key),
            2 => {
                if let Some(pressed) = self.held.get_mut(&(source, key)) {
                    pressed.sign = self.now;
                }
            }
            _ => {}
        }
    }

    fn show(&mut self, shown: &mut (i64, i64)) {
        if self.at != *shown {
            *shown = self.at;
            let (x, y) = self.at;
            self.out
                .push(Out::Moved(x.try_into().unwrap(), y.try_into().unwrap()));
        }
    }

    fn due(&mut self) {
        let Some(r) = self.repeating.as_mut().filter(|_| !self.waits) else {
            return;
        };
        if r.next <= self.now {
            r.next = self.now.saturating_add(SECOND / 30);
            self.waits = true;
            let r = Out::Repeat(r.key, r.modifiers, r.text.clone(), r.dm);
            self.out.push(r);
        }
    }

    fn next(&self) -> Option<u64> {
        let mut all: Vec<u64> = self
            .held
            .keys()
            .map(|(source, _)| self.signs[source].saturating_add(30 * SECOND))
            .collect();
        all.extend(
            self.repeating
                .iter()
                .filter(|_| !self.waits)
                .map(|r| r.next),
        );
        all.into_iter().min()
    }
}

/// Looks at the outputs alone.
#[derive(Default)]
struct Watcher {
    /// What is down, and whether at dm.
    down: BTreeMap<Name, bool>,
    /// What was pressed on each source since it last ended or lost events.
    pressed: BTreeMap<usize, BTreeSet<Name>>,
    signs: BTreeMap<usize, u64>,
    now: u64,
    waits: bool,
}

impl Watcher {
    fn really(&self, modifiers: u8) -> bool {
        self.pressed
            .iter()
            .filter(|(source, _)| self.now - self.signs[source] < 30 * SECOND)
            .any(|(_, keys)| keys.iter().any(|key| bit(*key) & modifiers != 0))
    }

    fn see(&mut self, out: &[Out], events: usize) {
        let mut most = 2 * events + self.down.len();
        for one in out {
            match one {
                Out::Down(key, _, _, dm) => {
                    assert_eq!(self.down.insert(*key, *dm), None, "down twice");
                }
                Out::Button(number, true, _) => {
                    let button = (BUTTON, *number);
                    assert_eq!(self.down.insert(button, false), None, "down twice");
                }
                Out::Up(key, _, dm) => {
                    assert_eq!(self.down.remove(key), Some(*dm), "an up without its down");
                }
                Out::Button(number, false, _) => {
                    let button = (BUTTON, *number);
                    assert_eq!(self.down.remove(&button), Some(false), "a button's too");
                }
                Out::Repeat(key, _, _, dm) => {
                    assert_eq!(self.down.get(key), Some(dm), "it repeats and isn't down");
                    assert!(!self.waits, "two repeats wait");
                    self.waits = true;
                    most += 1;
                }
                Out::Attention => assert!(self.down.is_empty(), "attention lifts all"),
                Out::Lost => most += 1,
                Out::Moved(..) | Out::Wheel(_) => {}
            }
        }
        assert!(out.len() <= most, "{} outputs, {most} at most", out.len());
        for key in self.down.keys() {
            assert!(
                self.pressed.iter().any(|(source, keys)| {
                    keys.contains(key) && self.now - self.signs[source] < 30 * SECOND
                }),
                "a key stays down that no working source holds"
            );
        }
    }
}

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
    most_down: usize,
    crowded: u64,
}

struct Run {
    rng: Rng,
    input: Input,
    model: Model,
    watcher: Watcher,
    desks: BTreeMap<usize, Desk>,
    now: u64,
    /// Whether the hands hold more than sixteen keys now and then.
    greedy: bool,
}

fn tablet() -> Moves {
    let range = Range::new(0, 1000).unwrap();
    Moves::Absolute { x: range, y: range }
}

impl Run {
    fn device(&mut self) -> Device {
        let pointer = match self.rng.below(5) {
            0 => Some(Moves::Relative),
            1 => Some(tablet()),
            _ => None,
        };
        Device {
            keyboard: pointer.is_none() || self.rng.one_in(3),
            pointer,
        }
    }

    /// Holds or lets go of something, or moves the pointer. What the device
    /// would say of it, in order.
    fn acts(&mut self, source: usize) -> Vec<(Name, i32)> {
        let mut says = Vec::new();
        let device = self.model.open[&source];
        if device.keyboard && self.rng.one_in(12) {
            // Keys that belong together: attention, or an accent and an e.
            let hands = &mut self.desks.get_mut(&source).unwrap().hands;
            let (keys, hold) = if self.rng.one_in(2) {
                let control = self.rng.pick(&[0xe0, 0xe4]);
                let alt = self.rng.pick(&[0xe2, 0xe6]);
                (vec![control, alt, 0x29], self.rng.one_in(2))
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
                    let button =
                        !device.keyboard || (device.pointer.is_some() && self.rng.one_in(3));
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
                8 if device.pointer.is_some() => {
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
                let device = self.device();
                let id = self.input.open(device);
                let free = (0..8).find(|at| !self.desks.contains_key(at));
                assert_eq!(id.is_some(), free.is_some());
                if let (Some(id), Some(at)) = (id, free) {
                    let hands = Vec::new();
                    self.desks.insert(at, Desk { id, hands });
                    self.model.open.insert(at, device);
                }
                return;
            }
            1 => {
                self.input.release_all(now, &mut give);
                self.model.pass(clock);
                self.model.release();
            }
            2 => {
                self.input.taken();
                self.model.waits = false;
                self.watcher.waits = false;
                return;
            }
            3 if self.rng.one_in(4) => {
                self.model.accents = !self.model.accents;
                let layout = if self.model.accents {
                    &ACCENTS
                } else {
                    &AMERICAN
                };
                self.input.set_layout(layout);
                self.model.dead = None;
                return;
            }
            4 if self.rng.one_in(4) => {
                let size = |rng: &mut Rng| u32::try_from(1 + rng.below(1500)).unwrap();
                let (width, height) = (size(&mut self.rng), size(&mut self.rng));
                self.input.resize(width, height, &mut give);
                let mut shown = self.model.at;
                self.model.screen = (width.into(), height.into());
                self.model.at.0 = shown.0.min(i64::from(width) - 1);
                self.model.at.1 = shown.1.min(i64::from(height) - 1);
                self.model.show(&mut shown);
                count = 1;
            }
            5..=14 => {
                self.input.due(now, &mut give);
                self.model.pass(clock);
                self.model.due();
                if self.rng.one_in(2) {
                    // The client is quick.
                    self.input.taken();
                    self.model.waits = false;
                }
            }
            what if !sources.is_empty() => {
                let at = self.rng.pick(&sources);
                let id = self.desks[&at].id;
                if what == 15 && self.rng.one_in(2) {
                    self.input.close(id, now, &mut give).unwrap();
                    self.model.pass(clock);
                    self.model.empty(at);
                    self.model.open.remove(&at);
                    self.desks.remove(&at);
                    self.watcher.pressed.remove(&at);
                } else if what == 16 && self.rng.one_in(2) {
                    // The hands still hold what they held.
                    let keyboard = self.model.open[&at].keyboard;
                    let device = self.device();
                    self.input.restart(id, device, now, &mut give).unwrap();
                    self.model.pass(clock);
                    self.model.empty(at);
                    self.model.signs.insert(at, clock);
                    self.model.open.insert(at, device);
                    if keyboard {
                        self.model.out.push(Out::Lost);
                    }
                    self.watcher.pressed.remove(&at);
                } else {
                    let mut says = self.acts(at);
                    if self.on_the_way(&mut says) {
                        self.input.lost(id, now, &mut give).unwrap();
                        self.model.pass(clock);
                        self.model.empty(at);
                        self.model.signs.insert(at, clock);
                        if self.model.open[&at].keyboard {
                            self.model.out.push(Out::Lost);
                        }
                        self.watcher.pressed.remove(&at);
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
        self.model.pass(clock);
        if !says.is_empty() {
            self.model.signs.insert(at, clock);
            // What it held before it was silent for so long isn't pressed.
            if clock - self.watcher.signs.get(&at).copied().unwrap_or(0) >= 30 * SECOND {
                self.watcher.pressed.remove(&at);
            }
            self.watcher.signs.insert(at, clock);
        }
        let mut shown = self.model.at;
        for &(what, value) in says {
            self.model.event(at, what, value, &mut shown);
            let pressed = self.watcher.pressed.entry(at).or_default();
            match value {
                0 => {
                    pressed.remove(&what);
                }
                1 => {
                    pressed.insert(what);
                }
                _ => {}
            }
        }
        self.model.show(&mut shown);
        total.events += says.len() as u64;
        says.len()
    }

    fn compare(&mut self, out: &[Out], events: usize, total: &mut Total) {
        assert_eq!(out, self.model.out, "the crate, and the model");
        self.watcher.now = self.model.now;
        // Escape goes down while nobody presses Control and Alt. Over a batch
        // that isn't plain to see, so it is looked at for one event alone.
        let escape = |one: &Out| matches!(one, Out::Down(key, ..) if *key == ESCAPE);
        if events == 1 && out.iter().any(escape) {
            assert!(!(self.watcher.really(CONTROL) && self.watcher.really(ALT)));
        }
        self.watcher.see(out, events);
        if !self.model.waits {
            self.watcher.waits = false;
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
            self.model.pass(self.now);
            self.model.empty(at);
            self.model.open.remove(&at);
            self.watcher.pressed.remove(&at);
            self.compare(&out, 0, total);
        }
        total.crowded += self.model.crowded;
        assert!(self.watcher.down.is_empty());
        assert_eq!(self.input.next(), None, "nothing repeats");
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
            model: Model {
                open: BTreeMap::new(),
                held: BTreeMap::new(),
                signs: BTreeMap::new(),
                presses: 0,
                accents: false,
                caps: false,
                num: true,
                scroll: false,
                dead: None,
                repeating: None,
                waits: false,
                screen: (1024, 768),
                at: (512, 384),
                now: 0,
                out: Vec::new(),
                crowded: 0,
            },
            watcher: Watcher::default(),
            desks: BTreeMap::new(),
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
    assert!(total.joined > 1_000 && total.crowded > 1_000);
}
