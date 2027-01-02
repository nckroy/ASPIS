// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the windows are, which lies on which, and which one has the focus.
//!
//! - **None is ever outside the screen, over the bar or over the row at the
//!   bottom.** All that gives a window a place goes through [`Windows::fit`].
//! - **One of those that are shown has the focus,** if there is any. It changes
//!   by a key, a command or a click, and never because the pointer is
//!   somewhere.
//! - **Something of the window with the focus can always be seen,** or somebody
//!   would type into the dark. If it ends up wholly under others, the topmost
//!   window gets the focus.
//! - **A pair of colors goes to each new window in turn,** whatever it is, and
//!   a window keeps it. One that was closed doesn't bring its pair back sooner.
//!
//! Nothing here knows a text or draws.

use alloc::vec::Vec;

use crate::{
    limits::WINDOWS,
    look::{CORNER, EDGE_IN, EDGE_OUT, MOST_HIGH, MOST_WIDE, PAIRS, Pair, SIGN, Sizes},
};

/// Some of the screen, in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub wide: i32,
    pub high: i32,
}

impl Area {
    pub const fn new(x: i32, y: i32, wide: i32, high: i32) -> Self {
        Self { x, y, wide, high }
    }

    /// The first column to the right of it.
    pub const fn right(&self) -> i32 {
        self.x + self.wide
    }

    /// The first row below it.
    pub const fn below(&self) -> i32 {
        self.y + self.high
    }

    pub const fn is_empty(&self) -> bool {
        self.wide <= 0 || self.high <= 0
    }

    pub const fn has(&self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.below()
    }

    /// Whether all of `other` is in it.
    pub const fn holds(&self, other: &Area) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.below() <= self.below()
    }

    pub const fn meets(&self, other: &Area) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.below()
            && other.y < self.below()
    }

    /// The parts of it that `other` leaves free, at most four.
    fn without(self, other: &Area) -> impl Iterator<Item = Area> {
        let (top, low) = (self.y.max(other.y), self.below().min(other.below()));
        let parts = if self.meets(other) {
            [
                Area::new(self.x, self.y, self.wide, top - self.y),
                Area::new(self.x, low, self.wide, self.below() - low),
                Area::new(self.x, top, other.x - self.x, low - top),
                Area::new(other.right(), top, self.right() - other.right(), low - top),
            ]
        } else {
            [self, Area::default(), Area::default(), Area::default()]
        };
        parts.into_iter().filter(|part| !part.is_empty())
    }
}

/// What a window shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    /// A pad, by its number.
    Pad(u32),
    /// The console, which Display SVG draws itself.
    Console,
}

/// One window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Window {
    pub number: u32,
    pub holds: Holds,
    pub pair: Pair,
    pub area: Area,
    /// Where it goes back to when it no longer fills the screen.
    before: Option<Area>,
    /// When it was hidden: the last one has the highest number.
    hidden: Option<u64>,
}

impl Window {
    pub fn is_hidden(&self) -> bool {
        self.hidden.is_some()
    }

    pub fn is_full(&self) -> bool {
        self.before.is_some()
    }

    fn is_shown(&self) -> bool {
        self.hidden.is_none()
    }
}

/// Which of two sides that lie across from each other goes along. The other one
/// stays where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The left or the upper one.
    First,
    /// The right or the lower one.
    Last,
    /// Both stay.
    Neither,
}

/// The sides of a window that go along when it gets another size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sides {
    pub across: Side,
    pub down: Side,
}

impl Sides {
    /// Those that the arrows move.
    pub const LOWER_RIGHT: Sides = Sides {
        across: Side::Last,
        down: Side::Last,
    };

    /// Those that somebody takes hold of who presses here, so far from each side
    /// of a window. Near a corner it is both.
    const fn near(left: i32, right: i32, top: i32, low: i32) -> Sides {
        const fn of(first: i32, last: i32) -> Side {
            if first < CORNER {
                Side::First
            } else if last < CORNER {
                Side::Last
            } else {
                Side::Neither
            }
        }
        Sides {
            across: of(left, right),
            down: of(top, low),
        }
    }
}

/// What a person does with a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Move,
    Size(Sides),
}

/// Who holds the hollow rectangle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// Each press of an arrow moves it on from where it is.
    Keys,
    /// A button that is down since the pointer was at `from`, and the window's
    /// place then. **Where the rectangle is follows from these two and from where
    /// the pointer is now,** so nothing comes of a movement that was lost.
    Mouse { from: (i32, i32), start: Area },
}

/// A window that is about to have another place. It stays where it is, and a
/// hollow rectangle shows the new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hollow {
    pub window: u32,
    pub change: Change,
    pub area: Area,
    held: Held,
}

impl Hollow {
    /// Whether the mouse holds it, and not the arrows.
    pub fn is_mouses(&self) -> bool {
        self.held != Held::Keys
    }
}

/// What a press takes hold of at this place of the screen, which is in this
/// window or right beside it. None in the middle of it.
pub fn grip(sizes: &Sizes, area: &Area, (x, y): (i32, i32)) -> Option<Change> {
    let (left, top) = (x - area.x, y - area.y);
    let (right, low) = (area.right() - 1 - x, area.below() - 1 - y);
    if left.min(right).min(top).min(low) < EDGE_IN {
        return Some(Change::Size(Sides::near(left, right, top, low)));
    }
    if top < sizes.inside_top {
        return Some(Change::Move);
    }
    // The frame is outside of the sign.
    let is_sign = right <= SIGN && low <= SIGN;
    is_sign.then_some(Change::Size(Sides::LOWER_RIGHT))
}

/// See the [module](self).
#[derive(Debug)]
pub struct Windows {
    wide: i32,
    high: i32,
    /// What goes by the letters.
    sizes: Sizes,
    /// The lowest first.
    all: Vec<Window>,
    focus: Option<u32>,
    hollow: Option<Hollow>,
    /// How many windows took a pair since the login.
    made: usize,
    number: u32,
    hides: u64,
}

/// Where a window begins and how long it is in one direction once one of its
/// sides has gone by so much. The room is from `first` up to `end`. What is
/// smaller than the least already becomes no smaller.
fn sized(
    (at, long): (i32, i32),
    side: Side,
    by: i32,
    (first, end, least, most): (i32, i32, i32, i32),
) -> (i32, i32) {
    let most = most.min(end - first);
    let fits = |long: i32| long.clamp(least.min(most), most);
    match side {
        Side::Neither => (at, long),
        Side::Last => (at, fits(long.saturating_add(by).min(end - at))),
        Side::First => {
            let stays = at + long;
            let long = fits(long.saturating_sub(by).min(stays - first));
            (stays - long, long)
        }
    }
}

impl Windows {
    pub fn new(wide: i32, high: i32) -> Self {
        Self {
            wide,
            high,
            sizes: Sizes::default(),
            all: Vec::new(),
            focus: None,
            hollow: None,
            made: 0,
            number: 0,
            hides: 0,
        }
    }

    /// Where windows may be: between the bar and the row at the bottom.
    pub fn room(&self) -> Area {
        let high = (self.high - self.sizes.bar - self.sizes.bottom).max(1);
        Area::new(0, self.sizes.bar, self.wide.max(1), high)
    }

    /// The nearest place and size to this one that a window may have.
    pub fn fit(&self, area: Area) -> Area {
        let room = self.room();
        let side = |long: i32, least: i32, most: i32, room: i32| long.clamp(least, most).min(room);
        let wide = side(area.wide, self.sizes.least_wide, MOST_WIDE, room.wide);
        let high = side(area.high, self.sizes.least_high, MOST_HIGH, room.high);
        Area {
            x: area.x.clamp(room.x, room.right() - wide),
            y: area.y.clamp(room.y, room.below() - high),
            wide,
            high,
        }
    }

    // What there is.

    /// All of them, the lowest first, with the hidden ones.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Window> + ExactSizeIterator {
        self.all.iter()
    }

    /// Those that aren't hidden, the lowest first.
    pub fn shown(&self) -> impl DoubleEndedIterator<Item = &Window> {
        self.all.iter().filter(|w| w.is_shown())
    }

    pub fn get(&self, number: u32) -> Option<&Window> {
        self.all.iter().find(|w| w.number == number)
    }

    fn get_mut(&mut self, number: u32) -> Option<&mut Window> {
        self.all.iter_mut().find(|w| w.number == number)
    }

    pub fn of(&self, holds: Holds) -> Option<&Window> {
        self.all.iter().find(|w| w.holds == holds)
    }

    /// The window that has the focus.
    pub fn focus(&self) -> Option<&Window> {
        self.get(self.focus?)
    }

    pub fn hollow(&self) -> Option<Hollow> {
        self.hollow
    }

    /// The topmost window at a place of the screen.
    pub fn at(&self, x: i32, y: i32) -> Option<&Window> {
        self.shown().rev().find(|w| w.area.has(x, y))
    }

    /// The window that a press takes hold of at a place of the screen, and what
    /// for. **The topmost one there decides.** Beside a window it is that one only
    /// where none lies.
    pub fn grip(&self, x: i32, y: i32) -> Option<(u32, Change)> {
        let beside = |w: &&Window| {
            let area = w.area;
            let wider = Area::new(
                area.x - EDGE_OUT,
                area.y - EDGE_OUT,
                area.wide + 2 * EDGE_OUT,
                area.high + 2 * EDGE_OUT,
            );
            self.room().has(x, y) && wider.has(x, y)
        };
        let window = match self.at(x, y) {
            Some(window) => window,
            None => self.shown().rev().find(beside)?,
        };
        Some((window.number, grip(&self.sizes, &window.area, (x, y))?))
    }

    /// The windows that lie above this one.
    fn above(&self, number: u32) -> impl Iterator<Item = &Window> {
        let after = self.all.iter().position(|w| w.number == number);
        let after = after.map_or(self.all.len(), |at| at + 1);
        self.all.iter().skip(after).filter(|w| w.is_shown())
    }

    /// Whether it is all there to be seen: neither hidden nor partly covered.
    pub fn is_clear(&self, number: u32) -> bool {
        self.get(number).is_some_and(|w| {
            w.is_shown() && self.above(number).all(|other| !other.area.meets(&w.area))
        })
    }

    /// Whether a window that lies above this one has some of an area of the
    /// screen.
    pub fn covers(&self, number: u32, area: &Area) -> bool {
        self.above(number).any(|other| other.area.meets(area))
    }

    /// Whether anything of it can be seen.
    pub fn is_seen(&self, number: u32) -> bool {
        let Some(window) = self.get(number).filter(|w| w.is_shown()) else {
            return false;
        };
        let mut free = Vec::from([window.area]);
        for other in self.above(number) {
            free = free
                .into_iter()
                .flat_map(|part| part.without(&other.area))
                .collect();
        }
        !free.is_empty()
    }

    // How they come and go.

    /// A new window at a free place, in front of all others and with the focus.
    /// None if there are [`WINDOWS`].
    pub fn open(&mut self, holds: Holds) -> Option<u32> {
        let number = self.make(holds)?;
        self.focus = Some(number);
        Some(number)
    }

    /// The same behind all others, for what nobody asked for. It has the focus
    /// only if no other window can have it.
    pub fn open_behind(&mut self, holds: Holds) -> Option<u32> {
        let number = self.make(holds)?;
        self.all.rotate_right(1);
        self.focus = self.focus.or(Some(number));
        Some(number)
    }

    fn make(&mut self, holds: Holds) -> Option<u32> {
        if self.all.len() >= WINDOWS {
            return None;
        }
        let area = self.place();
        self.number = self.number.wrapping_add(1).max(1);
        let pair = PAIRS.get(self.made % PAIRS.len()).copied()?;
        self.made += 1;
        self.all.push(Window {
            number: self.number,
            holds,
            pair,
            area,
            before: None,
            hidden: None,
        });
        Some(self.number)
    }

    /// The large column if it is free, or else the narrow one. If neither is,
    /// it is that with fewer windows, and further down for each of them, so
    /// that their titles can be read.
    fn place(&self) -> Area {
        let room = self.room();
        let Sizes {
            large,
            least_wide,
            least_high,
            lower,
            ..
        } = self.sizes;
        let has_two = room.wide >= large + least_wide;
        let left = if has_two { large } else { room.wide };
        let columns = [
            Some(Area::new(room.x, room.y, left, room.high)),
            has_two.then(|| Area::new(room.x + left, room.y, room.wide - left, room.high)),
        ];
        let count = |column: &Area| self.shown().filter(|w| w.area.meets(column)).count();
        let columns = columns.into_iter().flatten();
        let Some((lies, column)) = columns
            .map(|column| (count(&column), column))
            .min_by_key(|(lies, _)| *lies)
        else {
            return self.fit(room);
        };
        // So many steps down leave a window that is high enough.
        let steps = ((column.high - least_high) / lower).max(0) + 1;
        let down = lies as i32 % steps * lower;
        self.fit(Area {
            y: column.y + down,
            high: column.high - down,
            ..column
        })
    }

    /// Takes a window away for good.
    pub fn close(&mut self, number: u32) {
        self.all.retain(|w| w.number != number);
        self.lose(number);
    }

    /// Takes all of them away. The next one has the first pair again.
    pub fn close_all(&mut self) {
        self.all.clear();
        self.focus = None;
        self.hollow = None;
        self.made = 0;
    }

    /// This one can't have the focus any more.
    fn lose(&mut self, number: u32) {
        self.hollow = self.hollow.filter(|h| h.window != number);
        self.heed();
    }

    /// If nothing can be seen of the window with the focus, the topmost one gets
    /// it. So this follows whatever covers or takes away a window.
    fn heed(&mut self) {
        if self.focus.is_some_and(|number| !self.is_seen(number)) {
            let top = self.shown().next_back().map(|w| w.number);
            self.focus = top;
        }
    }

    pub fn hide(&mut self, number: u32) {
        self.hides += 1;
        let hides = self.hides;
        if let Some(window) = self.get_mut(number)
            && window.hidden.is_none()
        {
            window.hidden = Some(hides);
            self.lose(number);
        }
    }

    /// Brings a window back, in front of all others and with the focus.
    pub fn show(&mut self, number: u32) {
        if let Some(window) = self.get_mut(number) {
            window.hidden = None;
            self.focus = Some(number);
            self.pop(number);
        }
    }

    /// The one that was hidden last.
    pub fn last_hidden(&self) -> Option<&Window> {
        let hidden = self.all.iter().filter(|w| w.is_hidden());
        hidden.max_by_key(|w| w.hidden)
    }

    /// The hidden ones, by their numbers.
    pub fn hidden(&self) -> Vec<&Window> {
        let mut all: Vec<_> = self.all.iter().filter(|w| w.is_hidden()).collect();
        all.sort_unstable_by_key(|w| w.number);
        all
    }

    // Which lies on which, and the focus.

    /// Brings a window in front of all others.
    pub fn pop(&mut self, number: u32) {
        if let Some(at) = self.all.iter().position(|w| w.number == number)
            && let Some(rest) = self.all.get_mut(at..)
        {
            rest.rotate_left(1);
        }
        self.heed();
    }

    /// Puts it behind them. It keeps the focus if something of it can still be
    /// seen.
    pub fn push(&mut self, number: u32) {
        if let Some(at) = self.all.iter().position(|w| w.number == number)
            && let Some(rest) = self.all.get_mut(..=at)
        {
            rest.rotate_right(1);
        }
        self.heed();
    }

    /// Gives the focus to a window that is shown. One that nothing can be seen
    /// of comes to the front, or somebody would type into the dark. So does one
    /// whose input line is covered, for which dm looks itself.
    pub fn go_to(&mut self, number: u32) {
        if self.get(number).is_some_and(Window::is_shown) {
            self.focus = Some(number);
            if !self.is_seen(number) {
                self.pop(number);
            }
        }
    }

    /// To the next window in the order in which they were made, or to the one
    /// before, and around at the end.
    pub fn go_on(&mut self, back: bool) {
        let mut numbers: Vec<u32> = self.shown().map(|w| w.number).collect();
        numbers.sort_unstable();
        let Some(at) = numbers.iter().position(|n| Some(*n) == self.focus) else {
            return;
        };
        let step = if back { numbers.len() - 1 } else { 1 };
        if let Some(next) = numbers.get((at + step) % numbers.len()) {
            self.go_to(*next);
        }
    }

    // Places.

    /// Fills the room between the bar and the bottom row, or goes back.
    pub fn fill(&mut self, number: u32) {
        let full = self.fit(self.room());
        if let Some(window) = self.get_mut(number) {
            let area = window.area;
            match window.before.take() {
                Some(before) => window.area = before,
                None => (window.area, window.before) = (full, Some(area)),
            }
            // The screen may have another size since.
            let area = self.get(number).map(|w| self.fit(w.area));
            if let (Some(area), Some(window)) = (area, self.get_mut(number)) {
                window.area = area;
            }
            self.heed();
        }
    }

    /// Begins to move a window or to give it another size, with the arrows.
    pub fn begin(&mut self, number: u32, change: Change) {
        self.hold(number, change, |_| Held::Keys);
    }

    /// The same with the mouse, whose button went down at this place.
    pub fn take(&mut self, number: u32, change: Change, from: (i32, i32)) {
        self.hold(number, change, |start| Held::Mouse { from, start });
    }

    fn hold(&mut self, number: u32, change: Change, held: impl FnOnce(Area) -> Held) {
        if let Some(area) = self.get(number).filter(|w| w.is_shown()).map(|w| w.area) {
            self.hollow = Some(Hollow {
                window: number,
                change,
                area,
                held: held(area),
            });
        }
    }

    /// The arrows move the hollow rectangle, or the sides of it that go along.
    pub fn go(&mut self, right: i32, down: i32) {
        if let Some(hollow) = self.hollow.filter(|h| !h.is_mouses()) {
            let area = self.changed(hollow.area, hollow.change, (right, down));
            self.hollow = Some(Hollow { area, ..hollow });
        }
    }

    /// The mouse is at this place now, counted as where its button went down.
    pub fn drag(&mut self, (x, y): (i32, i32)) {
        if let Some(hollow) = self.hollow
            && let Held::Mouse { from, start } = hollow.held
        {
            let by = (x.saturating_sub(from.0), y.saturating_sub(from.1));
            let area = self.changed(start, hollow.change, by);
            self.hollow = Some(Hollow { area, ..hollow });
        }
    }

    /// Where a window from here goes with such a change, as far as it may.
    fn changed(&self, area: Area, change: Change, (right, down): (i32, i32)) -> Area {
        let room = self.room();
        let to = match change {
            Change::Move => Area {
                x: area.x.saturating_add(right),
                y: area.y.saturating_add(down),
                ..area
            },
            Change::Size(sides) => {
                let across = (room.x, room.right(), self.sizes.least_wide, MOST_WIDE);
                let along = (room.y, room.below(), self.sizes.least_high, MOST_HIGH);
                let (x, wide) = sized((area.x, area.wide), sides.across, right, across);
                let (y, high) = sized((area.y, area.high), sides.down, down, along);
                Area { x, y, wide, high }
            }
        };
        self.fit(to)
    }

    /// The window goes where the hollow rectangle is, or stays.
    pub fn end(&mut self, keeps: bool) {
        let hollow = self.hollow.take().filter(|_| keeps);
        if let Some(hollow) = hollow
            && let Some(window) = self.get_mut(hollow.window)
            && window.area != hollow.area
        {
            window.area = hollow.area;
            window.before = None;
            self.heed();
        }
    }

    /// What goes by the letters, for all that a window has.
    pub const fn sizes(&self) -> &Sizes {
        &self.sizes
    }

    /// The letters have another size. Each window stays where it is, as far as it
    /// may, and has another number of cells.
    pub fn set_sizes(&mut self, sizes: Sizes) {
        self.sizes = sizes;
        self.resize(self.wide, self.high);
    }

    /// The screen has another size. Each window goes to the nearest place that
    /// it may have now.
    pub fn resize(&mut self, wide: i32, high: i32) {
        (self.wide, self.high) = (wide, high);
        self.hollow = None;
        let full = self.fit(self.room());
        for at in 0..self.all.len() {
            let Some(area) = self.all.get(at).map(|w| self.fit(w.area)) else {
                break;
            };
            if let Some(window) = self.all.get_mut(at) {
                window.area = if window.is_full() { full } else { area };
            }
        }
        self.heed();
    }
}
