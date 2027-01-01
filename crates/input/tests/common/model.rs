// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-input` has to do, once more: a model with sorted maps, which
//! knows the rules, and a watcher, which looks at the outputs alone. The
//! seeded tests use it, and the fuzz target `input-events` of the fuzz
//! workspace, which includes this file.
//!
//! It takes no code from the crate. `plain.rs` beside it reads the crate's
//! outputs in the words of this file.

#![allow(dead_code, reason = "each user takes a part")]

use std::collections::{BTreeMap, BTreeSet};

pub const MS: u64 = 1_000_000;
pub const SECOND: u64 = 1_000 * MS;

/// The most sources.
const PLACES: usize = 8;

/// A usage as the model has it: its page and number.
pub type Name = (u16, u16);

pub const KEY: u16 = 7;
pub const BUTTON: u16 = 9;
pub const AXIS: u16 = 1;

/// The attention key, F12.
pub const ATTENTION: Name = (KEY, 0x45);
const CAPS: Name = (KEY, 0x39);
const NUM: Name = (KEY, 0x53);
const SCROLL: Name = (KEY, 0x47);

/// Left and right Control, Shift, Alt and GUI, as bits of a report.
const CONTROL: u8 = 0x11;
const SHIFT: u8 = 0x22;
const ALT: u8 = 0x44;
const GUI: u8 = 0x88;

/// F1 to F24, which are the system's.
fn is_function_key((page, id): Name) -> bool {
    page == KEY && ((0x3a..0x46).contains(&id) || (0x68..0x74).contains(&id))
}

/// The keys beside the letters and the keypad's digits, by the first key of a
/// row, without Shift and with it.
const ROWS: [(u16, &str, &str); 7] = [
    (0x1e, "1234567890", "!@#$%^&*()"),
    (0x2c, " -=[]\\\\;'`,./", " _+{}||:\"~<>?"),
    (0x54, "/*-+", "/*-+"),
    (0x64, "\\", "|"),
    (0x67, "=", "="),
    (0x85, ",=", ",="),
    (0xb6, "()", "()"),
];

fn in_row(first: u16, row: &str, id: u16) -> Option<char> {
    row.chars().nth(usize::from(id.checked_sub(first)?))
}

/// What a key types with the American layout.
fn american(id: u16, shift: bool, caps: bool, num: bool) -> Option<char> {
    if let Some(small) = in_row(0x04, "abcdefghijklmnopqrstuvwxyz", id) {
        return Some(if shift != caps {
            small.to_ascii_uppercase()
        } else {
            small
        });
    }
    if let Some(digit) = in_row(0x59, "1234567890.", id) {
        return num.then_some(digit);
    }
    ROWS.iter()
        .find_map(|(first, plain, shifted)| in_row(*first, if shift { shifted } else { plain }, id))
}

/// And with `ACCENTS` in `plain.rs`, a layout with two accents, one of which
/// joins with nothing.
fn accented(id: u16, shift: bool, caps: bool, num: bool) -> Option<char> {
    match id {
        0x04 | 0x08 | 0x1e | 0x5f => american(id, shift, caps, num),
        0x34 if shift => Some('"'),
        0x34 => Some('\u{b4}'),
        _ => None,
    }
}

/// An output as the model writes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Out {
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

/// How a device moves the pointer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pointing {
    Not,
    BySteps,
    /// To places between the smallest and the largest, for X and for Y.
    ToPlaces([(i32, i32); 2]),
}

/// What a device is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kind {
    pub keyboard: bool,
    pub pointing: Pointing,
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
pub struct Model {
    pub open: BTreeMap<usize, Kind>,
    /// How often each place was given to a source.
    given: [u64; PLACES],
    held: BTreeMap<(usize, Name), Pressed>,
    signs: BTreeMap<usize, u64>,
    presses: u64,
    pub accents: bool,
    pub caps: bool,
    pub num: bool,
    pub scroll: bool,
    dead: Option<char>,
    repeating: Option<Repeating>,
    waits: bool,
    screen: (i64, i64),
    pub at: (i64, i64),
    /// The latest time that it was given.
    pub now: u64,
    /// What the last call gives.
    pub out: Vec<Out>,
    /// How often a source had no place for one more key.
    pub crowded: u64,
    /// How often one was silent for too long.
    pub silent: u64,
}

fn bit((page, id): Name) -> u8 {
    if page == KEY && (0xe0..=0xe7).contains(&id) {
        1 << (id - 0xe0)
    } else {
        0
    }
}

impl Model {
    pub fn new(width: u32, height: u32) -> Model {
        let screen = (i64::from(width), i64::from(height));
        Model {
            open: BTreeMap::new(),
            given: [0; PLACES],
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
            screen,
            at: (screen.0 / 2, screen.1 / 2),
            now: 0,
            out: Vec::new(),
            crowded: 0,
            silent: 0,
        }
    }

    /// A new source, if there is a place. One where a source that is gone held
    /// something is the last choice.
    pub fn opens(&mut self, kind: Kind) -> Option<usize> {
        let mut free: Vec<usize> = (0..PLACES)
            .filter(|at| !self.open.contains_key(at))
            .collect();
        free.sort_by_key(|at| self.held.keys().any(|(of, _)| of == at));
        let at = *free.first()?;
        self.held.retain(|(of, _), _| *of != at);
        self.open.insert(at, kind);
        self.given[at] += 1;
        Some(at)
    }

    /// Who has this place, or had it last.
    pub fn who(&self, at: usize) -> (usize, u64) {
        (at, self.given[at])
    }

    /// The source is gone.
    pub fn close(&mut self, source: usize, now: u64) {
        self.pass(now);
        self.empty(source);
        self.open.remove(&source);
    }

    /// One that was gone is back, at its place if nobody else had that.
    pub fn back(&mut self, was: (usize, u64), kind: Kind, now: u64) -> Option<usize> {
        self.pass(now);
        let at = if self.given[was.0] == was.1 && !self.open.contains_key(&was.0) {
            if !kind.keyboard {
                self.held.retain(|(of, _), _| *of != was.0);
            }
            self.open.insert(was.0, kind);
            self.given[was.0] += 1;
            was.0
        } else {
            self.opens(kind)?
        };
        self.lost(at, now);
        Some(at)
    }

    /// Events of the source are missing.
    pub fn lost(&mut self, source: usize, now: u64) {
        self.pass(now);
        self.empty(source);
        self.signs.insert(source, self.now);
        if self.open[&source].keyboard {
            self.out.push(Out::Lost);
        }
    }

    pub fn batch(&mut self, source: usize, says: &[(Name, i32)], now: u64) {
        self.pass(now);
        if !says.is_empty() {
            self.signs.insert(source, self.now);
        }
        let mut shown = self.at;
        for &(what, value) in says {
            self.event(source, what, value, &mut shown);
        }
        self.show(&mut shown);
    }

    /// The focus moves, which is nothing to the pointer.
    pub fn release_all(&mut self, now: u64) {
        self.pass(now);
        self.release(|key| key.0 != BUTTON);
    }

    pub fn due(&mut self, now: u64) {
        self.pass(now);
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

    /// A repeat was taken.
    pub fn taken(&mut self) {
        self.waits = false;
    }

    /// Whether a repeat waits.
    pub fn waits(&self) -> bool {
        self.waits
    }

    pub fn other_layout(&mut self) {
        self.accents = !self.accents;
        self.dead = None;
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let mut shown = self.at;
        self.screen = (width.into(), height.into());
        self.at.0 = shown.0.min(self.screen.0 - 1);
        self.at.1 = shown.1.min(self.screen.1 - 1);
        self.show(&mut shown);
    }

    /// When something is due next.
    pub fn next(&self) -> Option<u64> {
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

    /// The lights that are on, as `aspis.input.source` has them: Num Lock,
    /// Caps Lock and Scroll Lock, from the lowest bit.
    pub fn lights(&self) -> u8 {
        u8::from(self.num) | u8::from(self.caps) << 1 | u8::from(self.scroll) << 2
    }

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

    /// Everything of a source goes up. The keys that a host repeats, which are
    /// all but modifiers and the attention key, may be remembered.
    fn lift(&mut self, source: usize, remember: bool) {
        let mut all: Vec<(u64, Name)> = self
            .held
            .iter()
            .filter(|((of, _), _)| *of == source)
            .map(|((_, key), pressed)| (pressed.order, *key))
            .collect();
        all.sort_unstable();
        for (_, key) in all {
            let mut pressed = self.held.remove(&(source, key)).unwrap();
            let went = std::mem::replace(&mut pressed.went, Went::Nowhere);
            if remember && key.0 == KEY && bit(key) == 0 && key != ATTENTION {
                self.held.insert((source, key), pressed);
            }
            self.gone(key, went);
        }
    }

    fn pass(&mut self, now: u64) {
        self.now = self.now.max(now);
        for source in 0..PLACES {
            let sign = self.signs.get(&source).copied().unwrap_or(0);
            if self.now - sign >= 30 * SECOND {
                self.silent += u64::from(self.held.keys().any(|(of, _)| *of == source));
                self.lift(source, false);
            }
        }
        // What counts for nobody is only of use for as long as a down of it
        // may be the host's. A modifier is one for dm.
        let now = self.now;
        self.held.retain(|(_, key), pressed| {
            pressed.went != Went::Nowhere || bit(*key) != 0 || now - pressed.sign <= 2 * SECOND
        });
    }

    fn release(&mut self, which: impl Fn(&Name) -> bool) {
        // In the order of the sources, and in each of the presses.
        let mut all: Vec<(usize, u64, Name)> = self
            .held
            .iter()
            .filter(|((_, key), _)| which(key))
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
        self.lift(source, true);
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
        let sign = if self.accents { accented } else { american };
        let Some(typed) = sign(key.1, modifiers & SHIFT != 0, self.caps, self.num) else {
            return String::new();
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
        let system = is_function_key(key);
        let attention = key == ATTENTION;
        if attention {
            self.release(|key| key.0 != BUTTON);
        }
        let already = self.went(key);
        let went = match (attention, already) {
            (true, _) => Went::Nowhere,
            (false, Some(went)) => went,
            (false, None) if system => Went::Dm,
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
            self.release(|key| key.0 == BUTTON);
            return;
        }
        if already.is_some() {
            return;
        }
        let modifiers = self.modifiers(system);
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
        let text = if system {
            self.dead = None;
            String::new()
        } else {
            self.text(key, modifiers)
        };
        self.repeating = (bit(key) == 0 && !lock).then(|| Repeating {
            key,
            modifiers,
            text: text.chars().last().map(String::from).unwrap_or_default(),
            dm: system,
            next: now.saturating_add(500 * MS),
        });
        self.out.push(Out::Down(key, modifiers, text, system));
    }

    fn event(&mut self, source: usize, (page, id): Name, value: i32, shown: &mut (i64, i64)) {
        let kind = self.open[&source];
        let points = kind.pointing != Pointing::Not;
        let key = (page, id);
        let is_key = page == KEY
            && (0x04..=0xe7).contains(&id)
            && !(0xa5..=0xaf).contains(&id)
            && !(0xde..=0xdf).contains(&id);
        let is_button = page == BUTTON && (1..=8).contains(&id);
        if let (AXIS, 0x30 | 0x31, true) = (page, id, points) {
            let y = id == 0x31;
            let (at, size) = if y {
                (&mut self.at.1, self.screen.1)
            } else {
                (&mut self.at.0, self.screen.0)
            };
            *at = match kind.pointing {
                Pointing::ToPlaces(axes) => {
                    // The nearest pixel, half a pixel up.
                    let (least, most) = axes[usize::from(y)];
                    let from = i128::from(value.clamp(least, most)) - i128::from(least);
                    let all = i128::from(most) - i128::from(least);
                    let pixel = (2 * from * i128::from(size - 1) + all) / (2 * all);
                    i64::try_from(pixel).unwrap()
                }
                _ => (*at + i64::from(value)).clamp(0, size - 1),
            };
            return;
        }
        let turns = page == AXIS && id == 0x38 && value != 0;
        if points && (turns || is_button) {
            self.show(shown);
        }
        if points && turns {
            self.out.push(Out::Wheel(value));
        }
        if !(is_key && kind.keyboard || is_button && points) {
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
}

/// Looks at the outputs alone.
#[derive(Default)]
pub struct Watcher {
    /// What is down, and whether at dm.
    pub down: BTreeMap<Name, bool>,
    /// What was pressed on each source since it last ended or lost events.
    pressed: BTreeMap<usize, BTreeSet<Name>>,
    signs: BTreeMap<usize, u64>,
    now: u64,
    waits: bool,
}

impl Watcher {
    /// The source ended, started again or lost events.
    pub fn forget(&mut self, source: usize) {
        self.pressed.remove(&source);
    }

    pub fn taken(&mut self) {
        self.waits = false;
    }

    /// What was pressed on the source and is still held, as far as it said.
    pub fn pressed_on(&self, source: usize) -> impl Iterator<Item = Name> {
        self.pressed.get(&source).into_iter().flatten().copied()
    }

    /// The source said this, at this time.
    pub fn says(&mut self, source: usize, says: &[(Name, i32)], now: u64) {
        if says.is_empty() {
            return;
        }
        // What it held before it was silent for so long isn't pressed.
        if now - self.signs.get(&source).copied().unwrap_or(0) >= 30 * SECOND {
            self.pressed.remove(&source);
        }
        self.signs.insert(source, now);
        let pressed = self.pressed.entry(source).or_default();
        for &(what, value) in says {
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
    }

    /// What a call gave, at this time, after so many events.
    pub fn see(&mut self, out: &[Out], events: usize, now: u64) {
        self.now = now;
        let mut most = 2 * events + self.down.len();
        let mut lifts = false;
        for one in out {
            // Behind the attention key all buttons go up before anything else comes.
            lifts &= !self.down.is_empty();
            assert!(!lifts || matches!(one, Out::Button(_, false, _)));
            match one {
                Out::Down(key, _, text, dm) => {
                    // No program sees a key of the system's, and nobody the
                    // attention key.
                    assert_ne!(*key, ATTENTION);
                    assert_eq!(*dm, is_function_key(*key), "whose key it is");
                    assert!(text.is_empty() || !dm);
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
                Out::Attention => {
                    let no_key = self.down.keys().all(|key| key.0 == BUTTON);
                    assert!(no_key, "attention lifts all keys");
                    lifts = true;
                }
                Out::Lost => most += 1,
                Out::Moved(..) | Out::Wheel(_) => {}
            }
        }
        assert!(!lifts || self.down.is_empty());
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

/// What a driver's call is answered with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// The lights to turn on.
    Lights(u8),
    /// The number of the error in `aspis.input.source`.
    No(u32),
    /// `too_fast`, and how many milliseconds to wait.
    Wait(u32),
}

const NOT_DESCRIBED: Answer = Answer::No(1);
const ALREADY_DESCRIBED: Answer = Answer::No(2);
const BAD_DEVICE: Answer = Answer::No(3);
const TOO_MANY_DEVICES: Answer = Answer::No(4);

/// How long a driver earns for one event, and what it can have at most, in
/// nanoseconds: 12,500 a second, and 512.
const EARN: u64 = 80_000;
const MOST: u64 = 512 * EARN;

/// One driver's grant, over its sessions: the rules of `aspis.input.source`.
pub struct Grant {
    /// Which source it is, and the lights that the device has.
    pub open: Option<(usize, u8)>,
    /// The session in which it said so.
    pub session: u64,
    /// The sessions that ended, or that a newer one took the place of, are
    /// all up to this one.
    over: u64,
    /// Which source it was before.
    was: Option<(usize, u64)>,
    /// The numbers that were taken in this session. It has only the largest
    /// ones in it: all below the smallest are too old.
    taken: BTreeSet<u64>,
    /// What it has to spend.
    purse: u64,
    seen: u64,
}

impl Default for Grant {
    fn default() -> Grant {
        Grant::new()
    }
}

impl Grant {
    pub fn new() -> Grant {
        Grant {
            open: None,
            session: 0,
            over: 0,
            was: None,
            taken: BTreeSet::new(),
            purse: MOST,
            seen: 0,
        }
    }

    fn pay(&mut self, events: usize, now: u64) -> Option<Answer> {
        let now = now.max(self.seen);
        self.purse = self.purse.saturating_add(now - self.seen).min(MOST);
        self.seen = now;
        let price = (8 + events as u64) * EARN;
        if price <= self.purse {
            self.purse -= price;
            return None;
        }
        let short = price - self.purse;
        Some(Answer::Wait(
            u32::try_from(short / MS + u64::from(!short.is_multiple_of(MS))).unwrap(),
        ))
    }

    /// Whether this call counts, and then whether some are missing before it.
    fn counts(&mut self, number: u64) -> Option<bool> {
        let newest = self.newest();
        if number == 0 || number <= newest {
            return None;
        }
        self.taken.insert(number);
        while self.taken.len() > 4 {
            self.taken.pop_first();
        }
        Some(number - 1 != newest)
    }

    /// The last number that was taken.
    pub fn newest(&self) -> u64 {
        self.taken.last().copied().unwrap_or(0)
    }

    /// None is a device that says of itself what can't be.
    pub fn describe(
        &mut self,
        (model, watcher): (&mut Model, &mut Watcher),
        session: u64,
        kind: Option<Kind>,
        lights: u8,
        now: u64,
    ) -> Answer {
        let kind = kind.filter(|kind| match kind.pointing {
            Pointing::Not => kind.keyboard,
            Pointing::BySteps => true,
            Pointing::ToPlaces([x, y]) => x.0 < x.1 && y.0 < y.1,
        });
        if let Some(wait) = self.pay(0, now) {
            return wait;
        }
        if session <= self.over || self.open.is_some() && session <= self.session {
            return ALREADY_DESCRIBED;
        }
        // Those before it are over, whoever says so.
        self.end((&mut *model, &mut *watcher), session - 1, now);
        let Some(kind) = kind else {
            return BAD_DEVICE;
        };
        let place = match self.was {
            Some(was) => model.back(was, kind, now),
            None => model.opens(kind),
        };
        let Some(at) = place else {
            return TOO_MANY_DEVICES;
        };
        self.session = session;
        self.open = Some((at, lights));
        Answer::Lights(model.lights() & lights)
    }

    /// The watcher is told of what counts.
    pub fn submit(
        &mut self,
        (model, watcher): (&mut Model, &mut Watcher),
        session: u64,
        number: u64,
        says: &[(Name, i32)],
        now: u64,
    ) -> Answer {
        if let Some(wait) = self.pay(says.len(), now) {
            return wait;
        }
        let Some((at, lights)) = self.open.filter(|_| self.session == session) else {
            return NOT_DESCRIBED;
        };
        if let Some(missing) = self.counts(number) {
            if missing {
                model.lost(at, now);
                watcher.forget(at);
            }
            model.batch(at, says, now);
            watcher.says(at, says, model.now);
        }
        Answer::Lights(model.lights() & lights)
    }

    pub fn lost(
        &mut self,
        (model, watcher): (&mut Model, &mut Watcher),
        session: u64,
        number: u64,
        now: u64,
    ) -> Answer {
        if let Some(wait) = self.pay(0, now) {
            return wait;
        }
        let Some((at, lights)) = self.open.filter(|_| self.session == session) else {
            return NOT_DESCRIBED;
        };
        if self.counts(number).is_some() {
            model.lost(at, now);
            watcher.forget(at);
        }
        Answer::Lights(model.lights() & lights)
    }

    /// A session ended, and so did all before it.
    pub fn end(&mut self, (model, watcher): (&mut Model, &mut Watcher), session: u64, now: u64) {
        self.over = self.over.max(session);
        if self.session > session {
            return;
        }
        if let Some((at, _)) = self.open.take() {
            model.close(at, now);
            watcher.forget(at);
            self.was = Some(model.who(at));
        }
        self.taken.clear();
    }

    /// Whether this session is the one that is open.
    pub fn is_open(&self, session: u64) -> bool {
        self.open.is_some() && self.session == session
    }
}
