// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A person who types and clicks, a window manager that starts again now and
//! then, and clients that come and go, against a plain model of who is to see
//! what (C45a, step D1; docs/design/build-plan.md). What they do is chosen by a
//! seed (`tests/whole.rs`) or by the octets of an input (`fuzz-gate`'s target
//! `surface-batch`).
//!
//! The model is written from the rules, not from the crate. It has lists that
//! grow, and works everything out anew. It takes what the halves tell each
//! other as given, and [`Truth`] checks each of these messages against the
//! pictures: whether a pad that is said to be on the screen is there.
//!
//! The messages between the halves wait for as long as the seed says, in their
//! order.
//!
//! Every key has a text and a number that no other has. So one that turns up
//! where it doesn't belong is known. After each step, what each reader sees is
//! compared, and what the crate still has in its memory.
//!
//! Which calls are refused for want of a place or of time is `random.rs`' to
//! test.

#![allow(dead_code, reason = "each user has a part of it")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aspis_display_svg::{
    Action, Bell, Bound, Cursor, Desk, Font, Key, Kind, Limit, MANAGER, Mode, NotDone, Owner,
    Point, Problem, Refusal, Size, Studio, ToDesk, ToStudio, Turn, Unchanged, Under, Whose,
    limits::SECOND,
    testing::{Drawn, Element, Flat, Op, What, batch},
};
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, u1::Modifiers as Beside},
    surface::v1::types::{Modifiers, PointerAction},
};

use super::common::{self, F12, PATIENCE, PIXEL, Pictures, Reader, Rng, Told};

/// What may happen in a run. Each is reached by many seeds, and by a seed of
/// the fuzz target.
pub const SEEN: &[&str] = &[
    "a-batch-of-nonsense",
    "a-batch-past-the-client",
    "a-batch-past-the-document",
    "a-batch-too-long",
    "a-batch-with-a-new-number-twice",
    "a-batch-with-no-element",
    "a-batch-with-what-is-the-roots",
    "a-block",
    "a-click-that-arrives",
    "a-click-that-is-dropped",
    "a-click-without-the-focus",
    "a-client-that-ends",
    "a-done-batch",
    "a-drag",
    "a-drag-of-nobodys",
    "a-drag-that-ends-early",
    "a-drag-whose-surface-ends",
    "a-held-key-goes-up-with-the-focus",
    "a-key-for-a-window",
    "a-key-for-the-pad",
    "a-key-that-is-dropped",
    "a-key-that-is-missing",
    "a-key-without-a-focus",
    "a-last-word",
    "a-letter-behind-a-click",
    "a-newer-stream",
    "a-press",
    "a-refused-focus",
    "a-repeat",
    "a-reserved-key",
    "a-screen-that-opens",
    "a-stale-frame",
    "a-text-cursor",
    "a-window-manager-that-ends",
    "an-entry",
    "an-up-that-was-lost",
    "lost",
    "no-place",
    "the-focus-ends",
];

// ---- The model --------------------------------------------------------------

/// What somebody is told. Of a state the value comes when it is read.
#[derive(Clone, Debug, PartialEq)]
enum Item {
    Key(Told),
    /// A key that is still down.
    Repeat(Told),
    Pointer(Told),
    State(State),
    Lost(u64),
    /// The input side says that keys are missing here.
    Missing,
    /// Something of the pointer's may come here. Nobody reads past it until then.
    Held,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Focus,
    Resized,
    Shown,
    Visible,
    Answered,
    Attention,
    Clicked,
    Screen,
    Overrun(u64),
    Ended(u64),
}

#[derive(Default)]
struct List {
    /// Each with a number that goes up.
    items: Vec<(u64, Item)>,
    last: u64,
    /// Lost since it was full.
    missed: u64,
}

impl List {
    fn add(&mut self, item: Item) {
        self.last += 1;
        self.items.push((self.last, item));
    }

    fn places(&self) -> usize {
        let takes = |i: &&(u64, Item)| !matches!(i.1, Item::State(_) | Item::Lost(_));
        self.items.iter().filter(takes).count()
    }

    fn state(&mut self, s: State) {
        self.items.retain(|(_, i)| *i != Item::State(s));
        self.add(Item::State(s));
    }

    /// False if it is lost.
    fn event(&mut self, item: Item) -> bool {
        if self.missed == 0 {
            let older = match &item {
                // One repeat waits.
                Item::Repeat(_) => self
                    .items
                    .iter()
                    .position(|(_, i)| matches!(i, Item::Repeat(_))),
                // A move takes the place of the last thing that the pointer
                // did, if that was a move.
                Item::Pointer(Told::Pointer(1, ..)) => self
                    .items
                    .iter()
                    .rposition(|(_, i)| matches!(i, Item::Pointer(_)))
                    .filter(|at| matches!(self.items[*at].1, Item::Pointer(Told::Pointer(1, ..)))),
                _ => None,
            };
            if let Some(at) = older {
                self.items.remove(at);
            }
            if self.places() < 128 {
                self.add(item);
                return true;
            }
        }
        self.missed += 1;
        false
    }

    fn missing(&mut self) {
        // Once is enough, if nothing came between.
        let last = self.items.last();
        if self.missed > 0 || last != Some(&(self.last, Item::Missing)) {
            self.event(Item::Missing);
        }
    }

    fn read_to(&mut self, number: u64) {
        self.items.retain(|(n, _)| *n > number);
        if self.missed > 0 && self.places() == 0 {
            let missed = std::mem::take(&mut self.missed);
            self.add(Item::Lost(missed));
        }
    }

    fn holds(&self) -> bool {
        self.items.iter().any(|(_, i)| *i == Item::Held)
    }

    /// Holds a place, and says which. None if it is lost.
    fn hold(&mut self) -> Option<u64> {
        self.event(Item::Held).then_some(self.last)
    }

    /// What came there, or nothing. False if the place isn't held any more.
    fn settle(&mut self, number: u64, item: Option<Item>) -> bool {
        let Some(at) = self.items.iter().position(|i| *i == (number, Item::Held)) else {
            return false;
        };
        match item {
            Some(item) => self.items[at].1 = item,
            None => drop(self.items.remove(at)),
        }
        true
    }

    fn wipe(&mut self, more: u64, keeps_held: bool) {
        let mut lost = std::mem::take(&mut self.missed) + more;
        if !keeps_held {
            self.items.retain(|(_, i)| *i != Item::Held);
        }
        let held = self.items.iter().filter(|(_, i)| *i == Item::Held).count();
        lost += (self.places() - held) as u64;
        self.items.retain(|(_, i)| match i {
            Item::Lost(n) => {
                lost += n;
                false
            }
            i => matches!(i, Item::State(_) | Item::Held),
        });
        if lost > 0 {
            self.add(Item::Lost(lost));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum To {
    Nobody,
    Manager,
    Surface(u64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Keys {
    Locked,
    Pressed,
    Waiting(u64),
    Entry(u64),
    Open,
}

struct Surf {
    client: u32,
    kind: Kind,
    size: Size,
    list: List,
    shown: u64,
    placed: bool,
    visible: bool,
    /// The numbers of the last call, and of the last with an answer.
    change: (u64, u64),
    measure: (u64, u64),
    overruns: u64,
    cursor: Option<Cursor>,
}

/// A surface that has ended, and what is over of it.
#[derive(Default)]
struct Ended {
    /// The program was told to end its sessions.
    told: bool,
    /// The studio has let its document go.
    gone: bool,
}

/// A thing of the pointer's, and the pad with the number of the place there that
/// is held for it.
#[derive(Clone, Copy)]
struct Waits {
    p: Point,
    held: Option<(u64, u64)>,
}

struct Model {
    manager: Option<u64>,
    surfaces: BTreeMap<u64, Surf>,
    /// Those that have ended.
    ending: BTreeMap<u64, Ended>,
    mode: Keys,
    focus: Option<u64>,
    /// The keys that are down, the first one first.
    held: Vec<(u32, To)>,
    chords: Vec<(u8, u32)>,
    list: List,
    presses: u64,
    /// The last window that was clicked without the focus.
    clicked: u64,
    size: Size,
    points: VecDeque<Waits>,
    asked: Option<Option<Waits>>,
    /// The buttons whose downs were taken, and those that were handed out.
    down: Vec<u16>,
    pressed: Vec<u16>,
    /// Who has the pointer while one is pressed, with the place on the screen
    /// and in the surface where that went down.
    holder: Option<(u64, [i32; 2], [i32; 2])>,
    /// Counted in what each surface ended with, for `ended`.
    seen: BTreeMap<&'static str, u64>,
}

impl Model {
    fn new() -> Model {
        Model {
            manager: None,
            surfaces: BTreeMap::new(),
            ending: BTreeMap::new(),
            mode: Keys::Locked,
            focus: None,
            held: vec![],
            chords: vec![],
            list: List::default(),
            presses: 0,
            clicked: 0,
            size: Size {
                width: 0,
                height: 0,
            },
            points: VecDeque::new(),
            asked: None,
            down: vec![],
            pressed: vec![],
            holder: None,
            seen: BTreeMap::new(),
        }
    }

    fn saw(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn target(&self) -> Option<u64> {
        match self.mode {
            Keys::Entry(pad) => Some(pad),
            Keys::Open => self.focus,
            _ => None,
        }
    }

    fn state(&mut self, surface: u64, s: State) {
        if let Some(of) = self.surfaces.get_mut(&surface) {
            of.list.state(s);
        }
    }

    fn tell(&mut self, to: To, item: Item) {
        let kept = match to {
            To::Nobody => true,
            To::Manager => self.list.event(item),
            To::Surface(s) => self.surfaces.get_mut(&s).unwrap().list.event(item),
        };
        if !kept {
            self.saw("lost");
            self.forget(to);
        }
    }

    /// Nobody is told of these keys any more. Returns which they were.
    fn forget(&mut self, to: To) -> Vec<u32> {
        let mut gone = vec![];
        for (usage, told) in &mut self.held {
            if *told == to {
                *told = To::Nobody;
                gone.push(*usage);
            }
        }
        gone
    }

    fn key(&mut self, usage: u32, action: Action, held: u8, text: &str, to: To) {
        let told = match (to, action) {
            (To::Manager, _) => Told::Reserved(usage, held, action != Action::Up),
            (_, Action::Down) => Told::Down(usage, held, text.into()),
            (_, Action::Repeat) => Told::Repeat(usage, held, text.into()),
            (_, Action::Up) => Told::Up(usage, held),
        };
        self.tell(
            to,
            match action {
                Action::Repeat => Item::Repeat(told),
                _ => Item::Key(told),
            },
        );
    }

    fn typed(&mut self, usage: u32, action: Action, held: u8, text: &str) {
        if usage == F12 {
            if action == Action::Down {
                self.presses += 1;
                self.dark(Keys::Pressed);
                self.list.state(State::Attention);
            }
            return;
        }
        let row = self.held.iter().position(|(u, _)| *u == usage);
        match action {
            Action::Down => {
                if let Some(row) = row {
                    let (_, to) = self.held.remove(row);
                    self.key(usage, Action::Up, 0, "", to);
                }
                let reserved = |(m, u): &(u8, u32)| *u == usage && held & m == *m;
                let to = match self.target() {
                    _ if !matches!(self.mode, Keys::Open | Keys::Entry(_)) => To::Nobody,
                    _ if [common::F1, F24].contains(&usage) => To::Manager,
                    _ if self.chords.iter().any(reserved) => To::Manager,
                    Some(s) => To::Surface(s),
                    None => To::Nobody,
                };
                self.saw(match (to, self.mode) {
                    (To::Nobody, Keys::Open) => "a-key-without-a-focus",
                    (To::Nobody, _) => "a-key-that-is-dropped",
                    (To::Manager, _) => "a-reserved-key",
                    (_, Keys::Entry(_)) => "a-key-for-the-pad",
                    _ => "a-key-for-a-window",
                });
                self.held.push((usage, to));
                if self.held.len() > 32 {
                    let (usage, to) = self.held.remove(0);
                    self.key(usage, Action::Up, 0, "", to);
                }
                self.key(usage, action, held, text, to);
            }
            Action::Repeat => {
                if let Some(row) = row {
                    let to = self.held[row].1;
                    if to != To::Nobody {
                        self.saw("a-repeat");
                    }
                    self.key(usage, action, held, text, to);
                }
            }
            Action::Up => {
                if let Some(row) = row {
                    let (_, to) = self.held.remove(row);
                    self.key(usage, action, held, "", to);
                }
            }
        }
    }

    /// Whoever has the keys loses them.
    fn lift(&mut self) {
        let Some(from) = self.target() else { return };
        let to = To::Surface(from);
        if self.surfaces[&from].kind == Kind::Pad {
            let held = self.forget(to).len() as u64;
            self.surfaces.get_mut(&from).unwrap().list.wipe(held, false);
        } else if self.up(to) {
            self.saw("a-held-key-goes-up-with-the-focus");
        }
        self.state(from, State::Focus);
    }

    /// All that this one was told is down goes up. Whether there was any.
    fn up(&mut self, to: To) -> bool {
        let mut any = false;
        // If one is lost, no other is told either.
        while let Some(row) = self.held.iter().position(|(_, t)| *t == to) {
            self.held[row].1 = To::Nobody;
            self.key(self.held[row].0, Action::Up, 0, "", to);
            any = true;
        }
        any
    }

    /// The input side lost some keys.
    fn lost(&mut self) {
        if let Some(target) = self.target() {
            let to = To::Surface(target);
            if self.surfaces[&target].kind == Kind::Pad {
                let held = self.forget(to).len() as u64;
                self.surfaces
                    .get_mut(&target)
                    .unwrap()
                    .list
                    .wipe(held + 1, true);
            } else {
                self.up(to);
                self.surfaces.get_mut(&target).unwrap().list.missing();
            }
            self.saw("a-key-that-is-missing");
        }
        if self.up(To::Manager) {
            self.list.missing();
        }
    }

    fn dark(&mut self, mode: Keys) {
        self.lift();
        self.up(To::Manager);
        self.focus = None;
        self.mode = mode;
        self.unclick();
        self.points.clear();
        if let Some(p) = &mut self.asked {
            *p = None;
        }
        self.pressed = self.down.clone();
        self.let_go();
        self.look();
    }

    /// Whoever has the pointer has it no more, and is told so.
    fn let_go(&mut self) {
        let Some((surface, ..)) = self.holder.take() else {
            return;
        };
        self.saw("a-drag-that-ends-early");
        if self.surfaces[&surface].kind != Kind::Pad {
            self.up(To::Surface(surface));
            self.surfaces.get_mut(&surface).unwrap().list.missing();
        }
    }

    fn unclick(&mut self) {
        let clicked = Item::State(State::Clicked);
        self.list.items.retain(|(_, i)| *i != clicked);
    }

    /// Where the text cursor is, if it is anywhere.
    fn cursor(&self) -> Option<(u64, Cursor)> {
        let has = self.target()?;
        Some((has, self.surfaces[&has].cursor?))
    }

    fn may_show(&self, s: &Surf) -> bool {
        self.mode == Keys::Open || s.client == MANAGER
    }

    fn look(&mut self) {
        let all: Vec<_> = self.surfaces.keys().copied().collect();
        for n in all {
            let s = &self.surfaces[&n];
            let visible = s.placed && self.may_show(s);
            if visible != s.visible {
                self.surfaces.get_mut(&n).unwrap().visible = visible;
                if !visible && self.holder.is_some_and(|(s, ..)| s == n) {
                    self.let_go();
                }
                self.state(n, State::Visible);
            }
        }
    }

    fn focused(&mut self, to: Option<u64>) -> Result<(), NotDone> {
        let kind = match to {
            None => None,
            Some(to) => Some(self.surfaces.get(&to).ok_or(NotDone::NoSuchSurface)?.kind),
        };
        match (self.mode, to, kind == Some(Kind::Pad)) {
            (Keys::Open, _, false) => {
                if self.focus != to {
                    self.lift();
                    self.focus = to;
                    if let Some(to) = to {
                        self.state(to, State::Focus);
                    }
                }
            }
            (Keys::Waiting(_), None, _) => self.mode = Keys::Pressed,
            (Keys::Entry(_), None, _) => self.dark(Keys::Locked),
            (_, None, _) => {}
            (Keys::Waiting(pad) | Keys::Entry(pad), Some(to), true) if pad == to => {}
            (Keys::Pressed | Keys::Waiting(_), Some(to), true) => self.mode = Keys::Waiting(to),
            (Keys::Entry(_), Some(to), false) => {
                self.lift();
                self.mode = Keys::Open;
                self.focus = Some(to);
                self.state(to, State::Focus);
                self.look();
                self.saw("a-screen-that-opens");
            }
            _ => {
                self.saw("a-refused-focus");
                return Err(NotDone::AttentionFirst);
            }
        }
        Ok(())
    }

    fn end(&mut self, surface: u64) {
        let had = self.target() == Some(surface);
        match self.mode {
            Keys::Waiting(pad) if pad == surface => self.mode = Keys::Pressed,
            Keys::Entry(pad) if pad == surface => self.dark(Keys::Locked),
            _ => {}
        }
        if had {
            self.saw("the-focus-ends");
            self.focus = None;
        }
        self.forget(To::Surface(surface));
        self.surfaces.remove(&surface);
        if self.holder.is_some_and(|(s, ..)| s == surface) {
            self.saw("a-drag-whose-surface-ends");
            self.holder = None;
        }
        self.ending.insert(surface, Ended::default());
        let overrun = Item::State(State::Overrun(surface));
        self.list.items.retain(|(_, i)| *i != overrun);
        if self.clicked == surface {
            self.unclick();
        }
    }

    fn end_manager(&mut self) {
        self.dark(Keys::Locked);
        for surface in std::mem::take(&mut self.surfaces).into_keys() {
            self.ending.insert(surface, Ended::default());
        }
        for (_, to) in &mut self.held {
            *to = To::Nobody;
        }
        self.manager = None;
        self.chords.clear();
        self.list = List::default();
    }

    /// How many places for surfaces are taken. One that has ended keeps its own
    /// until its sessions and its document are gone, and the window manager has
    /// read of the end if it didn't ask for that.
    fn places(&self) -> usize {
        let unread = |s: u64| {
            let is = Item::State(State::Ended(s));
            self.list.items.iter().any(|(_, i)| *i == is)
        };
        let kept = |(s, e): &(&u64, &Ended)| !e.told || !e.gone || unread(**s);
        self.surfaces.len() + self.ending.iter().filter(kept).count()
    }

    fn pointed(&mut self, p: Point) {
        // It stays on the screen, once that has a size.
        let near = |v: i32, side: u32| match side {
            0 => v,
            side => v.min(side as i32 * PIXEL - 1),
        };
        let p = Point {
            x: near(p.x, self.size.width),
            y: near(p.y, self.size.height),
            ..p
        };
        let moved = |p: &Point| p.action == PointerAction::MOVED;
        if moved(&p) && self.points.back().is_some_and(|w| moved(&w.p)) {
            self.points.back_mut().unwrap().p = p;
        } else {
            let was = self.down.contains(&p.button);
            let room = self.points.len() < 32;
            let takes = match p.action {
                PointerAction::UP => {
                    self.down.retain(|b| *b != p.button);
                    was
                }
                PointerAction::DOWN if room && !was => {
                    self.down.push(p.button);
                    true
                }
                _ => room,
            };
            if takes {
                let held = self.holds(p.action == PointerAction::DOWN);
                self.points.push_back(Waits { p, held });
            }
        }
        self.ask();
    }

    /// While a pad has the keys, a button's down and all that waits beside it or
    /// behind it have their places among them.
    fn holds(&mut self, is_down: bool) -> Option<(u64, u64)> {
        let Keys::Entry(pad) = self.mode else {
            return None;
        };
        let list = &mut self.surfaces.get_mut(&pad).unwrap().list;
        if !list.holds() {
            if !is_down {
                return None;
            }
            for w in self.asked.iter_mut().flatten().chain(&mut self.points) {
                w.held = list.hold().map(|n| (pad, n));
            }
        }
        let held = list.hold().map(|n| (pad, n));
        if held.is_none() {
            self.saw("lost");
            self.forget(To::Surface(pad));
        }
        held
    }

    fn release(&mut self, held: Option<(u64, u64)>) {
        if let Some((pad, n)) = held
            && let Some(s) = self.surfaces.get_mut(&pad)
        {
            s.list.settle(n, None);
        }
    }

    /// Hands out what waits, up to the next one that the studio is asked about.
    fn ask(&mut self) {
        while self.asked.is_none()
            && let Some(w) = self.points.pop_front()
        {
            let Waits { p, held } = w;
            let again = self.pressed.contains(&p.button);
            if p.action == PointerAction::DOWN && again {
                self.saw("an-up-that-was-lost");
                // Whoever had it hears so once the studio has answered.
                self.pressed.clear();
            }
            if self.pressed.is_empty() {
                if p.action == PointerAction::DOWN {
                    self.pressed.push(p.button);
                }
                self.asked = Some(Some(w));
                return;
            }
            if p.action == PointerAction::DOWN {
                self.pressed.push(p.button);
            }
            match self.holder {
                Some((surface, from, at)) => {
                    let to = [p.x - from[0] + at[0], p.y - from[1] + at[1]];
                    self.saw("a-drag");
                    self.told(surface, &p, to, None, held);
                }
                None => {
                    self.saw("a-drag-of-nobodys");
                    self.release(held);
                }
            }
            if p.action == PointerAction::UP {
                self.pressed.retain(|b| *b != p.button);
            }
            if self.pressed.is_empty() {
                self.holder = None;
            }
        }
    }

    fn told(
        &mut self,
        surface: u64,
        p: &Point,
        at: [i32; 2],
        element: Option<u32>,
        held: Option<(u64, u64)>,
    ) {
        let told = Told::Pointer(p.action.0, at, p.button, p.wheel, p.modifiers.0, element);
        match held {
            Some((pad, n)) if pad == surface => {
                let list = &mut self.surfaces.get_mut(&pad).unwrap().list;
                let has_later = list
                    .items
                    .iter()
                    .any(|(m, i)| *m > n && matches!(i, Item::Key(Told::Down(..))));
                if list.settle(n, Some(Item::Pointer(told.clone()))) {
                    if has_later {
                        self.saw("a-letter-behind-a-click");
                    }
                    return;
                }
            }
            held => self.release(held),
        }
        self.tell(To::Surface(surface), Item::Pointer(told));
    }

    /// What the studio said, as it reaches the desk.
    fn heard(&mut self, m: ToDesk) {
        match m {
            ToDesk::Gone { surface } => self.ending.get_mut(&surface).unwrap().gone = true,
            ToDesk::Changed { surface, .. } => {
                if let Some(s) = self.surfaces.get_mut(&surface) {
                    s.change.1 = s.change.0;
                    s.list.state(State::Answered);
                }
            }
            ToDesk::Measured { surface, .. } => {
                if let Some(s) = self.surfaces.get_mut(&surface) {
                    s.measure.1 = s.measure.0;
                    s.list.state(State::Answered);
                }
            }
            ToDesk::Shown { surface, change } => {
                if let Some(s) = self.surfaces.get_mut(&surface) {
                    s.shown = change;
                    s.list.state(State::Shown);
                }
            }
            ToDesk::Overrun { surface, frames } => {
                if let Some(s) = self.surfaces.get_mut(&surface) {
                    s.overruns = frames;
                    self.list.state(State::Overrun(surface));
                }
            }
            ToDesk::Placed { surface, placed } => {
                if let Some(s) = self.surfaces.get_mut(&surface) {
                    s.placed = placed;
                }
                self.look();
            }
            ToDesk::PadShown { .. } | ToDesk::Fonts { .. } => unreachable!(),
            ToDesk::Hit { under, .. } => {
                let w = self.asked.take().unwrap();
                let (p, held) = (w.map(|w| w.p), w.and_then(|w| w.held));
                let new = under.as_ref().map(|u| u.surface).filter(|n| {
                    let there = self.surfaces.get(n);
                    there.is_some_and(|s| self.may_show(s))
                });
                if p.is_some_and(|p| p.action == PointerAction::DOWN)
                    && self.holder.is_some_and(|(s, ..)| Some(s) != new)
                {
                    self.let_go();
                }
                if let (Some(p), Some(u)) = (p, under)
                    && let Some(s) = self.surfaces.get(&u.surface)
                    && self.may_show(s)
                {
                    let at = [u.x, u.y];
                    let window = s.kind == Kind::Window;
                    self.saw("a-click-that-arrives");
                    if p.action == PointerAction::DOWN {
                        self.holder = Some((u.surface, [p.x, p.y], at));
                    }
                    self.told(u.surface, &p, at, u.element, held);
                    let asks = p.action == PointerAction::DOWN && self.mode == Keys::Open;
                    if asks && window && self.focus != Some(u.surface) {
                        self.clicked = u.surface;
                        self.list.state(State::Clicked);
                        self.saw("a-click-without-the-focus");
                    }
                } else {
                    self.saw("a-click-that-is-dropped");
                    self.release(held);
                }
                self.ask();
            }
        }
    }

    fn pad_shown(&mut self, pad: u64, now: bool) {
        if now && self.mode == Keys::Waiting(pad) {
            self.mode = Keys::Entry(pad);
            self.state(pad, State::Focus);
            self.saw("an-entry");
        } else {
            self.saw("a-stale-frame");
        }
    }

    fn value(&self, whose: Option<u64>, s: State) -> Told {
        let of = whose.map(|n| (n, &self.surfaces[&n]));
        match (s, of) {
            (State::Attention, _) => Told::Attention(self.presses),
            (State::Clicked, _) => Told::Clicked(self.clicked),
            (State::Screen, _) => Told::Screen(self.size.width, self.size.height),
            (State::Overrun(n), _) => Told::Overrun(n, self.surfaces[&n].overruns),
            (State::Ended(n), _) => Told::Ended(n),
            (State::Focus, Some((n, _))) => Told::Focus(self.target() == Some(n)),
            (State::Resized, Some((_, s))) => Told::Resized(s.size.width, s.size.height),
            (State::Shown, Some((_, s))) => Told::Shown(s.shown),
            (State::Visible, Some((_, s))) => Told::Visible(s.visible),
            (State::Answered, Some((_, s))) => Told::Answered(s.change.1, s.measure.1),
            (s, None) => panic!("{s:?}"),
        }
    }

    fn list_of(&mut self, whose: Option<u64>) -> &mut List {
        match whose {
            None => &mut self.list,
            Some(n) => &mut self.surfaces.get_mut(&n).unwrap().list,
        }
    }

    /// What its reader is to see now.
    fn sees(&self, whose: Option<u64>) -> Vec<(u64, Told)> {
        let list = match whose {
            None => &self.list,
            Some(n) => &self.surfaces[&n].list,
        };
        let told = |i: &Item| match i {
            Item::Key(t) | Item::Repeat(t) | Item::Pointer(t) => t.clone(),
            Item::State(s) => self.value(whose, *s),
            Item::Lost(n) => Told::Lost(*n),
            Item::Missing => Told::Lost(1),
            Item::Held => unreachable!(),
        };
        let known = list.items.iter().take_while(|(_, i)| *i != Item::Held);
        known.map(|(n, i)| (*n, told(i))).collect()
    }
}

// ---- Whether the studio says the truth --------------------------------------

type Elements = Vec<(u32, Element)>;

/// A document, as its changes make it.
struct Doc {
    client: u32,
    kind: Kind,
    /// What it was after each change, from the empty one on, with its size.
    versions: Vec<(Size, Elements)>,
    /// The number of the last change that is in it.
    applied: Vec<u64>,
    /// A change has reached the studio, which hasn't answered it.
    waits: bool,
}

impl Doc {
    fn now(&self) -> &(Size, Elements) {
        self.versions.last().unwrap()
    }
}

/// What a document takes, as the interfaces count it.
fn octets(all: &Elements) -> u64 {
    512 + 128 * all.len() as u64 + letters(all)
}

fn letters(all: &Elements) -> u64 {
    let of = |e: &Element| match e.what {
        What::Text(n) => n.into(),
        _ => 0,
    };
    all.iter().map(|(_, e)| of(e)).sum()
}

/// What a batch makes of a document, by itself: a second reader of the test
/// document's operations, which are written in `testing.rs`.
fn read(root: bool, all: &Elements, batch: &[u8]) -> Result<Elements, Unchanged> {
    let mut all = all.clone();
    let mut left = batch;
    while !left.is_empty() {
        let at = (batch.len() - left.len()) as u32;
        let no = |problem| Unchanged::Bad { problem, at };
        let long = match left[0] {
            1..=3 => 33,
            4 => 5,
            5 => 13,
            _ => return Err(no(Problem::Malformed)),
        };
        if left.len() < long {
            return Err(no(Problem::Malformed));
        }
        let (op, rest) = left.split_at(long);
        left = rest;
        let four = |i: usize| u32::from_be_bytes(op[i..i + 4].try_into().unwrap());
        let n = four(1);
        let there = all.iter().position(|(m, _)| *m == n);
        if op[0] <= 3 {
            let more = u64::from(four(25)) << 32 | u64::from(four(29));
            let e = Element {
                what: match op[0] {
                    1 => What::Rect,
                    2 => What::Text(more as u32),
                    _ => What::Surface(more),
                },
                x: four(5) as i32,
                y: four(9) as i32,
                width: four(13) as i32,
                height: four(17) as i32,
                cost: four(21),
            };
            let most = [0, 0, u32::MAX.into(), u64::MAX][op[0] as usize];
            if more > most || e.width < 0 || e.height < 0 {
                return Err(no(Problem::Malformed));
            }
            if there.is_some() {
                return Err(no(Problem::ElementExists));
            }
            if op[0] == 3 && !root {
                return Err(no(Problem::NotAllowed));
            }
            all.push((n, e));
        } else {
            let there = there.ok_or(no(Problem::NoSuchElement))?;
            if op[0] == 4 {
                all.remove(there);
            } else {
                let e = &mut all[there].1;
                (e.x, e.y) = (four(5) as i32, four(9) as i32);
            }
        }
    }
    let work = 1 + all.iter().map(|(_, e)| u64::from(e.cost)).sum::<u64>();
    for (bound, is, maximum) in [
        (Bound::Elements, all.len() as u64, 8_192),
        (Bound::Text, letters(&all), 1 << 20),
        (Bound::Work, work, 1_000_000),
    ] {
        if is > maximum {
            let limit = Limit::Document(bound);
            return Err(Unchanged::Over { limit, maximum });
        }
    }
    Ok(all)
}

/// The topmost element at a place, and the place in it.
fn topmost(all: &Elements, x: i32, y: i32) -> Option<(u32, What, i32, i32)> {
    let inside = |at: i32, from: i32, long: i32| {
        let off = i64::from(at) - i64::from(from);
        (0..i64::from(long)).contains(&off).then_some(off as i32)
    };
    all.iter().rev().find_map(|(n, e)| {
        let at = (inside(x, e.x, e.width)?, inside(y, e.y, e.height)?);
        Some((*n, e.what, at.0, at.1))
    })
}

/// What is on the screen, or in the frame that the program still has.
#[derive(Default)]
struct Glass {
    /// The root's picture and those of the surfaces that a person sees there.
    pictures: BTreeMap<u64, Option<Drawn>>,
    /// The surfaces that the root document names there, with the hidden ones.
    named: BTreeSet<u64>,
    /// The epoch in which it was drawn.
    epoch: Option<u64>,
}

/// The documents and the pictures, beside the studio.
#[derive(Default)]
struct Truth {
    docs: BTreeMap<u64, Doc>,
    /// The surfaces that the root document names, of those that there were when
    /// it changed last.
    shows: BTreeSet<u64>,
    batches: BTreeMap<u64, Vec<u8>>,
    /// The last epoch that reached it, and whether clients are shown.
    show: (u64, bool),
    front: Option<Glass>,
    glass: Glass,
    /// The hit test that waits, and its answer.
    hit: Option<(u64, i32, i32)>,
    answer: Option<Option<Under>>,
}

impl Truth {
    fn root(&self) -> Option<(&u64, &Doc)> {
        self.docs.iter().find(|(_, d)| d.kind == Kind::Root)
    }

    fn under(&self, x: i32, y: i32) -> Option<Under> {
        let (root, doc) = self.root()?;
        let hit = topmost(&doc.now().1, x, y);
        if let Some((_, What::Surface(n), x, y)) = hit
            && n != *root
            && let Some(doc) = self.docs.get(&n)
            // Where one is hidden, the root document is what is there.
            && (self.show.1 || doc.client == MANAGER)
        {
            return Some(Under {
                surface: n,
                x,
                y,
                element: topmost(&doc.now().1, x, y).map(|h| h.0),
            });
        }
        Some(Under {
            surface: *root,
            x,
            y,
            element: hit.map(|h| h.0),
        })
    }

    /// What reaches the studio.
    fn told(&mut self, m: &ToStudio) {
        match m {
            ToStudio::Create {
                surface,
                client,
                kind,
                size,
            } => {
                let versions = vec![(*size, vec![])];
                let doc = Doc {
                    client: *client,
                    kind: *kind,
                    versions,
                    applied: vec![0],
                    waits: false,
                };
                self.docs.insert(*surface, doc);
            }
            ToStudio::Close { surface } => {
                let gone = self.docs.remove(surface);
                self.batches.remove(surface);
                self.shows.remove(surface);
                if gone.is_some_and(|d| d.kind == Kind::Root) {
                    self.shows.clear();
                }
            }
            ToStudio::Resize { surface, size } => {
                if let Some(d) = self.docs.get_mut(surface) {
                    let all = d.now().1.clone();
                    d.versions.push((*size, all));
                    d.applied.push(*d.applied.last().unwrap());
                    if d.kind == Kind::Root {
                        self.name();
                    }
                }
            }
            ToStudio::Change { surface, .. } => {
                if let Some(d) = self.docs.get_mut(surface) {
                    d.waits = true;
                }
            }
            ToStudio::Measure { .. }
            | ToStudio::Focus(_)
            | ToStudio::Cursor(_)
            | ToStudio::Stirred { .. } => {}
            // The pictures are new, so nothing is there until the next frame
            // is, and one from before brings nothing.
            ToStudio::Screen { .. } => {
                self.glass.pictures.clear();
                self.glass.epoch = None;
                if let Some(front) = &mut self.front {
                    front.pictures.clear();
                    front.named.clone_from(&self.glass.named);
                    front.epoch = None;
                }
            }
            ToStudio::Show { epoch, clients } => {
                assert!(*epoch > self.show.0);
                self.show = (*epoch, *clients);
            }
            ToStudio::Hit { ticket, x, y } => self.hit = Some((*ticket, *x, *y)),
        }
    }

    /// The root document has changed.
    fn name(&mut self) {
        let Some((root, doc)) = self.root() else {
            return;
        };
        let named = doc.now().1.iter().filter_map(|(_, e)| match e.what {
            What::Surface(n) => Some(n),
            _ => None,
        });
        let there = named.filter(|n| n != root && self.docs.contains_key(n));
        self.shows = there.collect();
    }

    /// What the check of a batch must say.
    fn answer(&self, surface: u64, batch: &[u8]) -> Result<Elements, Unchanged> {
        const MIB: u64 = 1 << 20;
        let d = &self.docs[&surface];
        let all = read(d.kind == Kind::Root, &d.now().1, batch)?;
        let others = || {
            self.docs
                .iter()
                .filter(|(n, _)| **n != surface)
                .map(|(_, d)| d)
        };
        let of_it = others().filter(|o| o.client == d.client);
        let used: u64 = of_it.map(|o| octets(&o.now().1)).sum();
        let most = if d.client == MANAGER {
            4 * MIB
        } else {
            2 * MIB
        };
        if used + octets(&all) > most {
            let limit = Limit::ClientMemory;
            return Err(Unchanged::Over {
                limit,
                maximum: most,
            });
        }
        // Each surface has 32 KiB for itself, and the clients share what the
        // window manager and these leave of 8 MiB.
        let beyond = |octets: u64| octets.saturating_sub(MIB / 32);
        let clients = others().filter(|o| o.client != MANAGER);
        let used: u64 = clients.map(|o| beyond(octets(&o.now().1))).sum();
        let shared = 4 * MIB - 31 * (MIB / 32);
        if d.client != MANAGER && used + beyond(octets(&all)) > shared {
            let limit = Limit::SharedMemory;
            return Err(Unchanged::Over {
                limit,
                maximum: shared,
            });
        }
        Ok(all)
    }

    /// What is to be on the screen: the root and what it shows, without the
    /// clients' while they are hidden.
    fn visible(&self) -> BTreeSet<u64> {
        let root = self.root().map(|(n, _)| *n);
        let shown = self.shows.iter().copied().filter(|n| self.may_show(*n));
        root.into_iter().chain(shown).collect()
    }

    fn may_show(&self, surface: u64) -> bool {
        self.show.1 || self.docs[&surface].client == MANAGER
    }

    /// Of these, the surfaces of which a pixel lies in the root document.
    fn within(&self, all: &BTreeSet<u64>) -> BTreeSet<u64> {
        let Some((root, doc)) = self.root() else {
            return BTreeSet::new();
        };
        let (size, elements) = doc.now();
        let inside = |from: i32, long: i32, most: u32| {
            let end = i64::from(from) + i64::from(long);
            long > 0 && end > 0 && i64::from(from) < i64::from(most) * i64::from(PIXEL)
        };
        let there = elements.iter().filter_map(|(_, e)| match e.what {
            What::Surface(n) => {
                let x = inside(e.x, e.width, size.width);
                (x && inside(e.y, e.height, size.height)).then_some(n)
            }
            _ => None,
        });
        there.filter(|n| n != root && all.contains(n)).collect()
    }

    /// A frame is whole. It has the root document as it is now, drawn after the
    /// last word of who may be seen.
    fn frame(&mut self, pictures: &Pictures) {
        assert!(self.front.is_none(), "the one before isn't on the screen");
        let root = self.root().map(|(_, d)| d.now().clone());
        let drawn = pictures.front.root.clone().map(|d| (d.size, d.elements));
        assert_eq!(drawn, root);
        let visible = self.visible();
        let there: BTreeSet<_> = pictures.front.surfaces.keys().copied().collect();
        assert_eq!(there, self.within(&visible), "whose pictures are in it");
        let of = |n: u64| (n, pictures.at_front[&n].clone());
        self.front = Some(Glass {
            pictures: visible.into_iter().map(of).collect(),
            named: self.shows.clone(),
            epoch: Some(self.show.0),
        });
    }

    /// The program has put it on the screen.
    fn presented(&mut self) {
        self.glass = self.front.take().expect("there is one");
    }

    /// The newest version that is on the screen.
    fn on_screen(&self, surface: u64) -> Option<usize> {
        let shown = self.glass.pictures.get(&surface)?.as_ref()?;
        let is = |v: &(Size, Elements)| v.0 == shown.size && v.1 == shown.elements;
        let d = &self.docs[&surface];
        Some(d.versions.iter().rposition(is).expect("a state it was in"))
    }

    /// Whether a person sees this pad and the root around it as they are now,
    /// and nothing more is to come, and no client's surface beside them.
    fn is_pad_there(&self, pad: u64) -> bool {
        let whole = |n: u64| {
            let d = &self.docs[&n];
            !d.waits && self.on_screen(n) == Some(d.versions.len() - 1)
        };
        // In a frame from before the clients would still be there.
        let now = self.glass.epoch == Some(self.show.0);
        now && whole(pad) && self.root().is_some_and(|(root, _)| whole(*root))
    }

    /// What the studio says, as soon as it does.
    fn says(&mut self, m: &ToDesk) {
        match m {
            ToDesk::Changed {
                surface,
                number,
                answer,
            } => {
                let batch = self.batches.remove(surface).unwrap();
                let want = self.answer(*surface, &batch);
                assert_eq!(*answer, want.as_ref().map(|_| ()).map_err(|e| *e));
                self.docs.get_mut(surface).unwrap().waits = false;
                if let Ok(all) = want {
                    let d = self.docs.get_mut(surface).unwrap();
                    d.versions.push((d.now().0, all));
                    d.applied.push(*number);
                    if d.kind == Kind::Root {
                        self.name();
                    }
                }
            }
            ToDesk::Shown { surface, change } => {
                assert!(self.may_show(*surface), "it is hidden");
                let v = self.on_screen(*surface);
                assert!(v.is_some_and(|v| self.docs[surface].applied[v] >= *change));
            }
            ToDesk::PadShown { surface, epoch } => {
                assert_eq!(*epoch, self.show.0);
                assert!(self.is_pad_there(*surface), "it isn't there");
            }
            ToDesk::Placed { surface, placed } => {
                assert_eq!(*placed, self.glass.named.contains(surface));
            }
            ToDesk::Hit { ticket, under } => {
                assert_eq!(self.hit.take().map(|h| h.0), Some(*ticket));
                assert_eq!(self.answer.take(), Some(*under));
            }
            _ => {}
        }
    }
}

// ---- A run ------------------------------------------------------------------

/// Somebody who reads, and what the model knows of it.
struct Reads {
    r: Reader,
    /// None for the window manager.
    whose: Option<u64>,
    what: Has,
    /// How far it is, in the model's numbers. The model hears of it with the
    /// next pull.
    to: u64,
    bell: Bell,
    /// Its last pull was empty, and its bell didn't ring since. So it waits.
    waits: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Has {
    /// All events.
    Events,
    /// One last word, with the reason.
    End(u8),
    /// Nothing any more.
    Nothing,
}

/// What a reader got wrong on the way, to show that the model sees it.
pub type Lie = fn(&mut Vec<(u64, Told)>);

pub struct Run {
    rng: Rng,
    pub lie: Option<Lie>,
    /// How many turns it may still wait for the halves to come to rest, if it
    /// needn't.
    turns: Option<u32>,
    desk: Desk<u8>,
    studio: Studio<Flat>,
    pictures: Pictures,
    truth: Truth,
    model: Model,
    readers: Vec<Reads>,
    /// What is on its way.
    to_studio: VecDeque<ToStudio>,
    to_desk: VecDeque<ToDesk>,
    /// The keys that a person holds down.
    fingers: Vec<u32>,
    /// The last key's number, the last badge, and the time.
    keys: u32,
    badges: u64,
    now: u64,
    /// [`Desk::moves`] after the last step, and who had the keys then.
    moves: (u64, Option<u64>),
}

const SIZES: [u32; 4] = [40, 100, 130, 200];
/// The keys that may be reserved, of which the last two always are: F1 and F24,
/// from the system's table. Others have larger numbers.
const FEW: [u32; 6] = [1, 2, 3, 4, common::F1, F24];
const F24: u32 = 0x7_0073;

impl Run {
    /// `turns` is for a script, which may have the halves draw for long. None if
    /// they must come to rest.
    pub fn new(rng: Rng, turns: Option<u32>) -> Run {
        Run {
            rng,
            lie: None,
            turns,
            desk: Desk::new(),
            studio: Studio::new(),
            pictures: Pictures::default(),
            truth: Truth::default(),
            model: Model::new(),
            readers: vec![],
            to_studio: VecDeque::new(),
            to_desk: VecDeque::new(),
            fingers: vec![],
            keys: 1_000,
            badges: 0,
            now: 0,
            moves: (0, None),
        }
    }

    /// How often what happened ([`SEEN`]).
    pub fn seen(&self) -> &BTreeMap<&'static str, u64> {
        &self.model.seen
    }

    /// The script that does the same, if it was to be written.
    pub fn script(self) -> Option<Vec<u8>> {
        match self.rng {
            Rng::Record { script, .. } => Some(script),
            _ => None,
        }
    }

    /// Whether its script is over.
    pub fn is_over(&self) -> bool {
        self.rng.is_over()
    }

    fn badge(&self) -> u64 {
        self.model.manager.unwrap_or(0)
    }

    fn any(&mut self) -> Option<u64> {
        let all: Vec<_> = self.model.surfaces.keys().copied().collect();
        self.rng.of(&all)
    }

    fn of_kind(&self, kind: Kind) -> Option<u64> {
        let mut all = self.model.surfaces.iter();
        all.find(|(_, s)| s.kind == kind).map(|(n, _)| *n)
    }

    pub fn step(&mut self) {
        self.now += SECOND;
        match self.rng.step() {
            0..30 => self.type_a_key(),
            30..33 => self.flood(),
            33..36 => self.press(),
            36..44 => self.sane(),
            44..50 => self.click(),
            50..54 => self.manage(),
            54..60 => self.create(),
            60..63 => self.close(),
            63..74 => self.change(),
            74..76 => self.measure(),
            76..79 => self.listen(),
            79..88 => self.read(),
            88..89 if self.rng.one_in(6) => self.restart(),
            88..90 => self.client_ends(),
            90..96 => self.strange_batch(),
            96..98 => self.set_cursor(),
            98..99 => {
                self.desk.lost();
                self.model.lost();
            }
            _ => {}
        }
        for _ in 0..self.rng.below(4) {
            self.carry();
        }
        self.check();
    }

    // ---- The person ------------------------------------------------------

    fn type_a_key(&mut self) {
        let held = [0, 0, 1, 4, 16, 20][self.rng.below(6) as usize];
        let (usage, action) = match self.rng.below(12) {
            // Another down of a key that is down: its up was lost.
            0 => (self.finger(), Some(Action::Down)),
            1..4 => (self.finger(), Some(Action::Up)),
            4..6 => (self.finger(), Some(Action::Repeat)),
            6..8 => (self.rng.of(&FEW), Some(Action::Down)),
            _ => {
                self.keys += 1;
                (Some(self.keys), None)
            }
        };
        let Some(usage) = usage else { return };
        let action = action.unwrap_or(Action::Down);
        self.typed(usage, action, held);
        if self.rng.one_in(3) {
            self.typed(usage, Action::Up, held);
        }
    }

    fn finger(&mut self) -> Option<u32> {
        let all = self.fingers.clone();
        self.rng.of(&all)
    }

    fn typed(&mut self, usage: u32, action: Action, held: u8) {
        match action {
            Action::Down if !self.fingers.contains(&usage) => self.fingers.push(usage),
            Action::Up => self.fingers.retain(|u| *u != usage),
            _ => {}
        }
        self.keys += 1;
        let text = match action {
            Action::Up => String::new(),
            _ => format!("t{}", self.keys),
        };
        let key = Key::new(usage, action, Modifiers(held), &text).unwrap();
        self.desk.key(&key);
        self.model.typed(usage, action, held, &text);
    }

    fn flood(&mut self) {
        for _ in 0..self.rng.below(200) {
            self.type_a_key();
        }
    }

    fn press(&mut self) {
        let held = self.rng.below(256) as u8;
        self.typed(F12, Action::Down, held);
        self.model.saw("a-press");
        // It is right behind.
        for _ in 0..self.rng.below(20) {
            self.type_a_key();
        }
        self.typed(F12, Action::Up, held);
    }

    fn click(&mut self) {
        for _ in 0..1 + self.rng.below(4) {
            let action = PointerAction(1 + self.rng.below(4) as u8);
            let pressed = matches!(action, PointerAction::DOWN | PointerAction::UP);
            let p = Point {
                action,
                x: self.rng.below(500 * PIXEL as u64) as i32,
                y: self.rng.below(60 * PIXEL as u64) as i32,
                button: if pressed {
                    self.rng.of(&[1, 1, 1, 2]).unwrap()
                } else {
                    0
                },
                wheel: i32::from(action == PointerAction::WHEEL),
                modifiers: Modifiers(self.rng.below(4) as u8),
            };
            self.desk.point(p);
            self.model.pointed(p);
        }
    }

    // ---- The window manager ------------------------------------------------

    /// What a window manager does next that wants its screen open.
    fn sane(&mut self) {
        if self.model.manager.is_none() {
            return self.restart();
        }
        let to = match self.model.mode {
            Keys::Locked => return self.press(),
            Keys::Pressed | Keys::Waiting(_) => self.of_kind(Kind::Pad),
            Keys::Entry(_) | Keys::Open => self.of_kind(Kind::Window),
        };
        if to.is_none() || self.of_kind(Kind::Root).is_none() {
            return self.create();
        }
        self.focus(to);
        if matches!(self.model.mode, Keys::Waiting(_)) && self.rng.one_in(2) {
            self.place_all();
            self.rest();
        }
    }

    fn focus(&mut self, to: Option<u64>) {
        let got = self.desk.focus(self.badge(), to);
        assert_eq!(got, self.model.focused(to));
    }

    fn manage(&mut self) {
        if self.model.manager.is_none() {
            return;
        }
        let badge = self.badge();
        match self.rng.below(5) {
            0 => {
                self.desk.lock(badge).unwrap();
                if self.model.mode != Keys::Locked {
                    self.model.dark(Keys::Locked);
                }
            }
            1 => {
                let mut chords = vec![];
                for usage in FEW {
                    if self.rng.one_in(3) {
                        chords.push(([0, 1, 4][self.rng.below(3) as usize], usage));
                    }
                }
                let all = chords.iter().map(|(m, usage)| Chord {
                    // The locks don't count.
                    modifiers: Beside(m | 16),
                    usage: *usage,
                });
                self.desk.reserve(badge, all).unwrap();
                self.model.chords = chords;
            }
            2 => {
                let size = self.size();
                self.desk.set_screen(size);
                if self.model.size != size {
                    self.model.size = size;
                    self.model.list.state(State::Screen);
                }
            }
            3 => {
                let to = self.any();
                self.focus(to);
            }
            _ => {
                let (Some(s), size) = (self.any(), self.size()) else {
                    return;
                };
                self.desk.resize(badge, s, size).unwrap();
                let of = self.model.surfaces.get_mut(&s).unwrap();
                if of.size != size {
                    of.size = size;
                    of.list.state(State::Resized);
                }
            }
        }
    }

    fn size(&mut self) -> Size {
        Size {
            width: self.rng.of(&SIZES).unwrap(),
            height: self.rng.of(&SIZES).unwrap(),
        }
    }

    fn create(&mut self) {
        if self.model.manager.is_none() || self.model.surfaces.len() >= 9 {
            return;
        }
        let kind = match (self.of_kind(Kind::Root), self.of_kind(Kind::Pad)) {
            (None, _) => Kind::Root,
            (_, None) => Kind::Pad,
            _ => Kind::Window,
        };
        let client = match kind {
            Kind::Window => self.rng.below(4) as u32,
            _ => MANAGER,
        };
        let size = self.size();
        let made = self.desk.create(self.badge(), client, Some(kind), size);
        // One of the 32 places is the console's.
        if self.model.places() >= 31 {
            assert_eq!(made, Err(NotDone::Later));
            // Somebody needs the places, so whoever hasn't read its last word
            // by now gets none.
            for r in &mut self.readers {
                if matches!(r.what, Has::End(_)) {
                    r.what = Has::Nothing;
                }
            }
            self.model.saw("no-place");
            return;
        }
        let s = Surf {
            client,
            kind,
            size,
            list: List::default(),
            shown: 0,
            placed: false,
            visible: false,
            change: (0, 0),
            measure: (0, 0),
            overruns: 0,
            cursor: None,
        };
        self.model.surfaces.insert(made.unwrap(), s);
    }

    /// The root document shows all, in some order.
    fn place_all(&mut self) {
        let Some(root) = self.of_kind(Kind::Root) else {
            return;
        };
        self.batch_of(root, true);
    }

    fn close(&mut self) {
        let Some(s) = self.any() else { return };
        if self.rng.one_in(3) {
            self.end_told(s, 1);
            self.desk.close(self.badge(), s).unwrap();
            self.model.end(s);
        }
    }

    /// The window manager ends, or starts anew before that.
    fn restart(&mut self) {
        let newer = self.rng.one_in(2);
        if self.model.manager.is_some() {
            let all: Vec<_> = self.model.surfaces.keys().copied().collect();
            for s in all {
                self.end_told(s, 2);
            }
            self.model.end_manager();
            self.model.saw("a-window-manager-that-ends");
            for r in &mut self.readers {
                if r.whose.is_none() {
                    r.what = Has::Nothing;
                }
            }
            if !newer {
                self.desk.settle(|_| false, |_| true);
            }
        }
        if newer || self.rng.one_in(2) {
            self.badges += 1;
            let n = self.badges;
            let by = Owner {
                badge: n,
                session: n,
                grant: 1,
            };
            self.desk.open(by).unwrap();
            self.model.manager = Some(n);
            let size = Item::State(State::Screen);
            self.model.list.items.retain(|(_, i)| *i != size);
        }
    }

    // ---- The clients -----------------------------------------------------

    fn change(&mut self) {
        if let Some(s) = self.any() {
            let all = self.rng.one_in(3);
            self.batch_of(s, all);
        }
    }

    /// Changes a document, unless a change of it waits. A root document then
    /// shows all surfaces, or some.
    fn batch_of(&mut self, s: u64, all: bool) {
        let of = &self.model.surfaces[&s];
        if of.change.0 != of.change.1 {
            return;
        }
        // The last answer came, so the document is as the studio's, or it was
        // never made.
        let now = match self.truth.docs.get(&s) {
            Some(d) => d.now().1.clone(),
            None => vec![],
        };
        let (kind, number) = (of.kind, of.change.0 + 1);
        let mut ops = vec![];
        for (n, _) in &now {
            if kind == Kind::Root || self.rng.one_in(3) {
                ops.push(Op::Remove(*n));
            }
        }
        let last = now.iter().map(|(n, _)| *n).max();
        // Past a number that a strange batch chose it may be taken.
        let first = last.map_or(0, |n| n.wrapping_add(1));
        if kind == Kind::Root {
            let shown: Vec<_> = self.model.surfaces.keys().copied().collect();
            for (i, n) in shown.into_iter().enumerate() {
                if all || !self.rng.one_in(4) {
                    let e = common::shows(n, 60 * i as i32, 0);
                    ops.push(Op::Create(first.wrapping_add(i as u32), e));
                }
            }
        }
        for i in 0..self.rng.below(4) as u32 {
            let cost = [1, 500, 9_000][self.rng.below(3) as usize];
            let mut e = common::rect(5 + 10 * i as i32, cost);
            e.x = self.rng.below(50) as i32 * PIXEL;
            ops.push(Op::Create(first.wrapping_add(100 + i), e));
        }
        self.send(s, number, batch(&ops));
    }

    fn send(&mut self, s: u64, number: u64, octets: Vec<u8>) {
        let got = self.desk.change(self.now, s, number, &octets);
        assert_eq!(got, Err(Refusal::Checking));
        self.model.surfaces.get_mut(&s).unwrap().change.0 = number;
        self.truth.batches.insert(s, octets);
    }

    /// A batch that isn't what an honest client sends: any octets, good
    /// operations with an octet changed, large texts, or one that is too long.
    fn strange_batch(&mut self) {
        let Some(s) = self.any() else { return };
        let of = &self.model.surfaces[&s];
        if of.change.0 != of.change.1 {
            return;
        }
        let number = of.change.0 + 1;
        let kind = self.rng.below(8);
        if kind == 0 {
            let limit = Limit::Batch;
            let maximum = 65_536;
            let no = Err(Refusal::Unchanged(Unchanged::Over { limit, maximum }));
            // It gets its answer at once, and the same one again.
            for long in [65_537, 0] {
                let got = self.desk.change(self.now, s, number, &vec![4; long]);
                assert_eq!(got, no);
            }
            self.model.surfaces.get_mut(&s).unwrap().change = (number, number);
            self.model.saw("a-batch-too-long");
            return;
        }
        if kind == 1 {
            let octets = (0..self.rng.below(100)).map(|_| self.rng.below(256) as u8);
            let octets = octets.collect();
            return self.send(s, number, octets);
        }
        let mut ops = vec![];
        // Two that are nearly as large as they may be fill a client's memory.
        let many = if kind < 5 { 1 + self.rng.below(4) } else { 0 };
        if many == 0 {
            let large = Element {
                what: What::Text(1_040_000),
                ..common::rect(1, 1)
            };
            ops.push(Op::Create(100 + number as u32, large));
        }
        for _ in 0..many {
            let n = self.rng.below(8) as u32;
            let what = match self.rng.below(8) {
                0 => What::Rect,
                1 => What::Surface(self.rng.below(40)),
                2 => What::Text(self.rng.below(100) as u32),
                _ => What::Text(1 << (17 + self.rng.below(3))),
            };
            let place = [0, PIXEL, -PIXEL, i32::MAX, i32::MIN];
            let mut any = || self.rng.of(&place).unwrap();
            let (x, y) = (any(), any());
            ops.push(match self.rng.below(5) {
                0 => Op::Remove(n),
                1 => Op::Move(n, x, y),
                _ => Op::Create(
                    n,
                    Element {
                        what,
                        x,
                        y,
                        width: 100 * PIXEL,
                        height: i32::MAX,
                        cost: self.rng.below(200) as u32,
                    },
                ),
            });
        }
        let mut octets = batch(&ops);
        if kind == 2 {
            let at = self.rng.below(octets.len() as u64) as usize;
            octets[at] = self.rng.below(256) as u8;
        }
        self.send(s, number, octets);
    }

    fn measure(&mut self) {
        let Some(s) = self.any() else { return };
        let of = self.model.surfaces.get_mut(&s).unwrap();
        if of.measure.0 == of.measure.1 {
            of.measure.0 += 1;
            let got = self
                .desk
                .measure(self.now, s, of.measure.0, Font::INITIAL, "text", None);
            assert_eq!(got, Err(Refusal::Checking));
        }
    }

    /// Any one, or none.
    fn set_cursor(&mut self) {
        let Some(s) = self.any() else { return };
        let mut any = || self.rng.below(1 << 32) as u32;
        let [x, y, width, height] = [any(), any(), any(), any()];
        let (x, y) = (x as i32, y as i32);
        let cursor = Cursor {
            x,
            y,
            width,
            height,
        };
        let cursor = (!self.rng.one_in(4)).then_some(cursor);
        self.desk.set_cursor(self.now, s, cursor).unwrap();
        self.model.surfaces.get_mut(&s).unwrap().cursor = cursor;
    }

    /// Nobody holds it any more.
    fn client_ends(&mut self) {
        let Some(s) = self.any() else { return };
        // Its streams have ended with it, before the server is told.
        let mut gone = vec![];
        self.readers.retain(|r| {
            let its = r.whose == Some(s);
            if its {
                gone.push(r.r.cookie);
            }
            !its
        });
        for cookie in gone {
            self.desk.ended(cookie);
        }
        self.desk.settle(|_| true, |n| n != s);
        self.model.end(s);
        self.model.list.state(State::Ended(s));
        self.model.saw("a-client-that-ends");
    }

    /// A surface ends while its holder is there, who is told why if it reads.
    fn end_told(&mut self, s: u64, why: u8) {
        for r in &mut self.readers {
            if r.whose == Some(s) {
                r.what = match r.what {
                    Has::Events => Has::End(why),
                    _ => Has::Nothing,
                };
            }
        }
    }

    // ---- Readers -----------------------------------------------------------

    /// Opens a stream, which takes the events over.
    fn listen(&mut self) {
        let whose = match self.rng.below(4) {
            0 => None,
            _ => match self.any() {
                Some(s) => Some(s),
                None => return,
            },
        };
        let who = match whose {
            None => Whose::Manager(self.badge()),
            Some(s) => Whose::Surface(s),
        };
        let Some(r) = Reader::open(&mut self.desk, who, None) else {
            assert!(self.model.manager.is_none());
            return;
        };
        for old in &mut self.readers {
            if old.whose == whose && old.what == Has::Events {
                old.what = Has::Nothing;
                self.model.saw("a-newer-stream");
            }
        }
        let bell = match whose {
            None => Bell::Manager,
            Some(s) => self.desk.bell(s).unwrap(),
        };
        self.readers.push(Reads {
            r,
            whose,
            what: Has::Events,
            to: 0,
            bell,
            waits: false,
        });
    }

    /// Somebody reads on.
    fn read(&mut self) {
        if self.readers.is_empty() {
            return;
        }
        let at = self.rng.below(self.readers.len() as u64) as usize;
        let credit = 1 + self.rng.below(40) as u32;
        self.look_at(at, credit, true);
        if self.readers[at].what == Has::Nothing {
            let r = self.readers.swap_remove(at);
            self.desk.ended(r.r.cookie);
        }
    }

    /// Compares one pull with the model. Its answer is lost, unless `goes_on`.
    fn look_at(&mut self, at: usize, credit: u32, goes_on: bool) {
        let r = &mut self.readers[at];
        let mut got = r.r.peek(&mut self.desk, credit);
        if let Some(lie) = self.lie {
            lie(&mut got);
        }
        assert!(got.is_empty() || !r.waits, "nobody woke it");
        r.waits = got.is_empty();
        match r.what {
            Has::Nothing => {
                assert_eq!(got, [(u64::MAX, Told::End(5))]);
                return;
            }
            Has::End(why) => {
                assert_eq!(got.len(), 1);
                assert!(got[0].1 == Told::Closed(why) && got[0].0 > r.r.after);
                r.what = Has::Nothing;
                self.model.saw("a-last-word");
                return;
            }
            Has::Events => {}
        }
        // What it said that it has is gone.
        self.model.list_of(r.whose).read_to(r.to);
        let want = self.model.sees(r.whose);
        let told = |all: &[(u64, Told)]| all.iter().map(|(_, t)| t.clone()).collect::<Vec<_>>();
        assert!(got.len() <= credit as usize);
        assert_eq!(told(&got), told(&want[..got.len().min(want.len())]));
        assert_eq!(got.is_empty(), want.is_empty());
        assert!(got.is_sorted_by(|a, b| a.0 < b.0));
        assert!(got.iter().all(|(n, _)| *n > r.r.after));
        if goes_on && let Some((last, _)) = got.last() {
            r.r.after = *last;
            r.to = want[got.len() - 1].0;
        }
    }

    // ---- Between the halves ----------------------------------------------

    /// One thing of what goes on between the halves.
    fn carry(&mut self) {
        match self.rng.below(5) {
            0 => {
                if let Some(m) = self.desk.next_message() {
                    if let ToStudio::Show { clients, .. } = m {
                        assert_eq!(clients, self.model.mode == Keys::Open);
                    }
                    self.to_studio.push_back(m);
                }
            }
            1 => {
                if let Some(m) = self.to_studio.pop_front() {
                    self.truth.told(&m);
                    self.studio.take(m, &mut self.pictures);
                }
            }
            2 => {
                self.turn();
            }
            3 => {
                if let Some(m) = self.to_desk.pop_front() {
                    self.arrives(m);
                }
            }
            // The program does what comes after each message, and the screen has
            // the frame.
            _ => {
                self.clear();
                self.present();
            }
        }
    }

    fn turn(&mut self) -> Turn {
        if let Some((_, x, y)) = self.truth.hit {
            self.truth.answer = Some(self.truth.under(x, y));
        }
        let work = |run: &Run| -> u64 {
            let clients = run
                .model
                .surfaces
                .iter()
                .filter(|(_, s)| s.client != MANAGER);
            let of = |n| run.pictures.of.get(n).map_or(0, |p| p.work);
            clients.map(|(n, _)| of(n)).sum()
        };
        let before = work(self);
        // `screen.rs` has when the arrow and the block are there, and where.
        self.studio.time(self.now);
        let turn = self.studio.turn(&mut self.pictures);
        let block = self.pictures.front.block;
        // A change may have been done in the same turn, and is drawn then.
        self.hear();
        if let Some((at, _)) = self.studio.cursor() {
            let kind = self.truth.docs[&at].kind;
            let there = self.truth.visible().contains(&at);
            assert!(kind == Kind::Root || there, "a cursor on what is hidden");
        }
        if !self.truth.show.1 {
            assert_eq!(work(self), before, "a client is drawn while it is hidden");
        }
        if let Turn::Frame { .. } = turn {
            self.truth.frame(&self.pictures);
            assert_eq!(self.studio.front_has_block(), block.is_some());
            if let Some(surface) = block.and_then(|b| b.surface) {
                let there = self.truth.visible().contains(&surface);
                assert!(there, "a block over what is hidden");
                self.model.saw("a-block");
            }
        }
        turn
    }

    /// The program puts the frame that it has on the screen, if it has one. One
    /// from before the last word of who may be seen is on its way already, or is
    /// let go of.
    fn present(&mut self) -> bool {
        let Some(front) = &self.truth.front else {
            return false;
        };
        let epoch = self.truth.show.0;
        let is_old = front.epoch.is_some_and(|e| e != epoch);
        assert!(!is_old || !self.studio.may_put());
        if !self.studio.may_put() && epoch.is_multiple_of(2) {
            self.truth.front = None;
            self.studio.drop_frame();
            return true;
        }
        self.truth.presented();
        self.studio.presented();
        let root = self.truth.root().map(|(n, _)| *n);
        let glass = &self.truth.glass.pictures;
        let there = glass.keys().filter(|n| self.truth.docs.contains_key(n));
        let seen = there.filter(|n| self.truth.may_show(**n));
        let seen: BTreeSet<_> = seen.copied().filter(|n| Some(*n) != root).collect();
        // One that was hidden in that frame and isn't any more comes in the next.
        let shown: BTreeSet<_> = self.studio.shown().collect();
        assert!(seen.is_subset(&shown), "{seen:?} and {shown:?}");
        self.hear();
        true
    }

    fn hear(&mut self) {
        while let Some(m) = self.studio.next_message() {
            self.truth.says(&m);
            self.to_desk.push_back(m);
        }
    }

    fn arrives(&mut self, m: ToDesk) {
        self.desk.take(m);
        match m {
            ToDesk::PadShown { surface, epoch } => {
                // The desk's own epoch isn't to be seen, but what it asked for
                // last is: the last one on its way or there.
                let on_its_way = self.to_studio.iter().rev().find_map(|m| match m {
                    ToStudio::Show { epoch, .. } => Some(*epoch),
                    _ => None,
                });
                let last = on_its_way.unwrap_or(self.truth.show.0);
                let mut waits = false;
                // One that it still has is newer than either.
                let more: Vec<_> = std::iter::from_fn(|| self.desk.next_message()).collect();
                for m in more {
                    waits |= matches!(m, ToStudio::Show { .. });
                    self.to_studio.push_back(m);
                }
                self.model.pad_shown(surface, epoch == last && !waits);
            }
            ToDesk::Changed {
                surface,
                number,
                answer,
            } => {
                self.model.heard(m);
                self.model.saw(match answer {
                    Ok(()) => "a-done-batch",
                    Err(Unchanged::Bad { problem, .. }) => match problem {
                        Problem::Malformed => "a-batch-of-nonsense",
                        Problem::NoSuchElement => "a-batch-with-no-element",
                        Problem::ElementExists => "a-batch-with-a-new-number-twice",
                        Problem::NotAllowed => "a-batch-with-what-is-the-roots",
                        // The small document has no more.
                        p => panic!("{p:?}"),
                    },
                    Err(Unchanged::Over { limit, .. }) => match limit {
                        Limit::Document(_) => "a-batch-past-the-document",
                        _ => "a-batch-past-the-client",
                    },
                });
                if self.model.surfaces.contains_key(&surface) {
                    // Whoever asks again is told the same.
                    let again = self.desk.change(self.now, surface, number, &[]);
                    assert_eq!(again, answer.map_err(Refusal::Unchanged));
                }
            }
            m => self.model.heard(m),
        }
    }

    fn clear(&mut self) {
        while let Some(s) = self.desk.next_ended() {
            assert!(!self.model.surfaces.contains_key(&s));
            let ended = self.model.ending.get_mut(&s).unwrap();
            assert!(!std::mem::replace(&mut ended.told, true), "it is told once");
            let desk = &mut self.desk;
            // The runtime ends its streams with the sessions.
            self.readers.retain(|r| {
                let its = r.whose == Some(s);
                if its {
                    assert_eq!(r.what, Has::Nothing);
                    desk.ended(r.r.cookie);
                }
                !its
            });
        }
    }

    /// Everything arrives, and there is nothing left to do.
    pub fn rest(&mut self) {
        for _ in 0..PATIENCE {
            if let Some(left) = &mut self.turns {
                if *left == 0 {
                    return;
                }
                *left -= 1;
            }
            while let Some(m) = self.desk.next_message() {
                self.to_studio.push_back(m);
            }
            while let Some(m) = self.to_studio.pop_front() {
                self.truth.told(&m);
                self.studio.take(m, &mut self.pictures);
            }
            let turn = self.turn();
            // After that more may be to do.
            let whole = self.present();
            while let Some(m) = self.to_desk.pop_front() {
                self.arrives(m);
            }
            self.check();
            // What arrived may have made another.
            self.to_studio.extend(self.desk.next_message());
            let quiet = self.to_studio.is_empty() && turn == Turn::Idle && !whole;
            if quiet {
                return self.at_rest();
            }
        }
        panic!("it never comes to rest");
    }

    /// What is on the screen is what it says, and nothing waits that could
    /// come.
    fn at_rest(&mut self) {
        assert!(self.model.asked.is_none() && self.model.points.is_empty());
        let glass = &self.truth.glass;
        let there: BTreeSet<_> = glass.pictures.keys().copied().collect();
        assert_eq!(there, self.truth.visible());
        for (n, picture) in &glass.pictures {
            let (size, elements) = self.truth.docs[n].now().clone();
            assert_eq!(*picture, Some(Drawn { size, elements }), "{n}");
        }
        let shows = &self.truth.shows;
        for (n, s) in &self.model.surfaces {
            let is = s.kind != Kind::Root && shows.contains(n) && self.model.may_show(s);
            assert_eq!(s.visible, is, "{n}");
            assert_eq!(s.change.0, s.change.1);
            assert_eq!(s.measure.0, s.measure.1);
            if is || s.kind == Kind::Root {
                assert_eq!(Some(&s.shown), self.truth.docs[n].applied.last());
            }
        }
        let cursor = self.model.cursor().filter(|(n, _)| {
            let s = &self.model.surfaces[n];
            s.visible || s.kind == Kind::Root
        });
        assert_eq!(self.studio.cursor(), cursor);
        if cursor.is_some() {
            self.model.saw("a-text-cursor");
        }
        if let Keys::Waiting(pad) = self.model.mode {
            assert!(!shows.contains(&pad), "the pad is there, and gets no keys");
        }
        let there: BTreeSet<_> = self.model.surfaces.keys().copied().collect();
        assert_eq!(
            self.truth.docs.keys().copied().collect::<BTreeSet<_>>(),
            there
        );
        assert!(self.model.ending.values().all(|e| e.gone));
    }

    fn check(&mut self) {
        let mode = match self.desk.mode() {
            Mode::Locked => Keys::Locked,
            Mode::Pressed => Keys::Pressed,
            Mode::Waiting { pad } => Keys::Waiting(pad),
            Mode::Entry { pad } => Keys::Entry(pad),
            Mode::Open => Keys::Open,
        };
        assert_eq!(mode, self.model.mode);
        assert_eq!(self.desk.target(), self.model.target());
        // The input side lets go of all keys when this number changes.
        let moves = (self.desk.moves(), self.desk.target());
        assert!(moves.0 > self.moves.0 || moves == self.moves);
        self.moves = moves;
        let surfaces: Vec<_> = self.desk.surfaces().collect();
        let surfaces: BTreeSet<_> = surfaces.into_iter().collect();
        assert!(surfaces.iter().eq(self.model.surfaces.keys()));
        while let Some(bell) = self.desk.next_bell() {
            for r in &mut self.readers {
                r.waits &= r.bell != bell;
            }
        }
        for at in 0..self.readers.len() {
            // Its last word comes once.
            if self.readers[at].what == Has::Events {
                self.look_at(at, 64, false);
            } else {
                assert!(!self.readers[at].waits, "nobody woke it");
            }
        }
        // Exactly the keys that wait are in the memory, and no other octet.
        let mut left: Vec<_> = self.desk.remains();
        left.sort_unstable();
        let mut want = vec![];
        let own = std::iter::once((0, &self.model.list));
        let theirs = self.model.surfaces.iter().map(|(n, s)| (*n, &s.list));
        for (n, list) in own.chain(theirs) {
            for (_, i) in &list.items {
                let (Item::Key(t) | Item::Repeat(t)) = i else {
                    continue;
                };
                let (usage, text) = match t {
                    Told::Down(u, _, t) | Told::Repeat(u, _, t) => (*u, t.as_str()),
                    Told::Up(u, _) => (*u, ""),
                    // Nobody is told of the text, and nobody has it.
                    Told::Reserved(u, ..) => (*u, ""),
                    t => panic!("{t:?}"),
                };
                let mut octets = [0; aspis_display_svg::KEY_TEXT];
                octets[..text.len()].copy_from_slice(text.as_bytes());
                want.push((n, usage, octets));
            }
        }
        want.sort_unstable();
        assert_eq!(left, want);
    }
}
