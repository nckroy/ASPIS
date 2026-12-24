// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-input` has to do, once more: a model with sorted maps, which
//! knows the rules and shares no code with the crate, and a watcher, which
//! looks at the outputs alone. The seeded tests use it.
//!
//! The crate's types appear here to be read ([`plain`]) and in the layout with
//! accents ([`ACCENTS`]), and nowhere in the model.

#![allow(dead_code, reason = "each user takes a part")]

use std::collections::{BTreeMap, BTreeSet};

use aspis_input::input::Output;
use aspis_input::keys::To;
use aspis_input::layout::{Join, Key, Layout, Lock, Sign};
use aspis_input::usage::Usage;

pub const MS: u64 = 1_000_000;
pub const SECOND: u64 = 1_000 * MS;

/// The most sources.
const PLACES: usize = 8;

/// A usage as the model has it: its page and number.
pub type Name = (u16, u16);

pub const KEY: u16 = 7;
pub const BUTTON: u16 = 9;
pub const AXIS: u16 = 1;

pub const ESCAPE: Name = (KEY, 0x29);
const CAPS: Name = (KEY, 0x39);
const NUM: Name = (KEY, 0x53);
const SCROLL: Name = (KEY, 0x47);

/// Left and right Control, Shift, Alt and GUI, as bits of a report.
pub const CONTROL: u8 = 0x11;
const SHIFT: u8 = 0x22;
pub const ALT: u8 = 0x44;
const GUI: u8 = 0x88;

const fn letter(id: u8, plain: Sign, shifted: Sign, lock: Lock) -> Key {
    Key {
        usage: Usage::key(id),
        plain,
        shifted,
        lock,
    }
}

/// A layout with two accents, one of which joins with nothing. The model
/// types the same in [`accented`].
pub const ACCENTS: Layout = Layout {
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

/// And with [`ACCENTS`].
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

fn name(usage: Usage) -> Name {
    (usage.page(), usage.id())
}

pub fn plain(output: &Output) -> Out {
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
        }
    }

    /// Where the next source goes, if there is a place.
    pub fn free(&self) -> Option<usize> {
        (0..PLACES).find(|at| !self.open.contains_key(at))
    }

    /// The source is gone.
    pub fn close(&mut self, source: usize, now: u64) {
        self.pass(now);
        self.empty(source);
        self.open.remove(&source);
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

    /// The source's driver started again, with a device of another kind.
    pub fn restart(&mut self, source: usize, kind: Kind, now: u64) {
        self.lost(source, now);
        self.open.insert(source, kind);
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

    /// The focus moves.
    pub fn release_all(&mut self, now: u64) {
        self.pass(now);
        self.release();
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
        for source in 0..PLACES {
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

    fn really(&self, modifiers: u8) -> bool {
        self.pressed
            .iter()
            .filter(|(source, _)| self.now - self.signs[source] < 30 * SECOND)
            .any(|(_, keys)| keys.iter().any(|key| bit(*key) & modifiers != 0))
    }

    /// What a call gave, at this time, after so many events.
    pub fn see(&mut self, out: &[Out], events: usize, now: u64) {
        self.now = now;
        // Escape goes down while nobody presses Control and Alt. Over a batch
        // that isn't plain to see, so it is looked at for one event alone.
        let escape = |one: &Out| matches!(one, Out::Down(key, ..) if *key == ESCAPE);
        if events == 1 && out.iter().any(escape) {
            assert!(!(self.really(CONTROL) && self.really(ALT)));
        }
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
