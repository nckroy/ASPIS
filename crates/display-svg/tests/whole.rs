// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of a person who types and clicks, a window manager that starts
//! again now and then, and clients that come and go, against a plain model of
//! who is to see what (C45a, step D1; docs/design/build-plan.md).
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
//! Which calls are refused for want of a place, of memory or of time is
//! `random.rs`' to test.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aspis_display_svg::{
    Action, Bell, Desk, Key, Kind, MANAGER, Mode, NotDone, Owner, Point, Refusal, Size, Studio,
    ToDesk, ToStudio, Turn, Under, Whose,
    limits::SECOND,
    testing::{Element, Flat, Op, What, batch},
};
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, u1::Modifiers as Beside},
    surface::v1::types::{Modifiers, PointerAction},
};
use common::{F12, PATIENCE, PIXEL, Pictures, Reader, Rng, Told};

/// Steps of a run.
const STEPS: u64 = 500;

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    200 * scale
}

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
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Focus,
    Resized,
    Shown,
    Visible,
    Answered,
    Attention,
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
        let takes =
            |i: &&(u64, Item)| matches!(i.1, Item::Key(_) | Item::Repeat(_) | Item::Pointer(_));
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

    fn read_to(&mut self, number: u64) {
        self.items.retain(|(n, _)| *n > number);
        if self.missed > 0 && self.places() == 0 {
            let missed = std::mem::take(&mut self.missed);
            self.add(Item::Lost(missed));
        }
    }

    fn wipe(&mut self, more: u64) {
        let mut lost = std::mem::take(&mut self.missed) + more + self.places() as u64;
        self.items.retain(|(_, i)| match i {
            Item::Lost(n) => {
                lost += n;
                false
            }
            i => matches!(i, Item::State(_)),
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
}

struct Model {
    manager: Option<u64>,
    surfaces: BTreeMap<u64, Surf>,
    mode: Keys,
    focus: Option<u64>,
    /// The keys that are down, the first one first.
    held: Vec<(u32, To)>,
    chords: Vec<(u8, u32)>,
    list: List,
    presses: u64,
    size: Size,
    points: VecDeque<Point>,
    asked: Option<Option<Point>>,
    /// Counted in what each surface ended with, for `ended`.
    seen: BTreeMap<&'static str, u64>,
}

impl Model {
    fn new() -> Model {
        Model {
            manager: None,
            surfaces: BTreeMap::new(),
            mode: Keys::Locked,
            focus: None,
            held: vec![],
            chords: vec![],
            list: List::default(),
            presses: 0,
            size: Size {
                width: 0,
                height: 0,
            },
            points: VecDeque::new(),
            asked: None,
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
                    _ if self.chords.iter().any(reserved) => To::Manager,
                    Some(s) => To::Surface(s),
                    None => To::Nobody,
                };
                self.saw(match (to, self.mode) {
                    (To::Nobody, Keys::Open) => "a key without a focus",
                    (To::Nobody, _) => "a key that is dropped",
                    (To::Manager, _) => "a reserved key",
                    (_, Keys::Entry(_)) => "a key for the pad",
                    _ => "a key for a window",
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
                    self.key(usage, action, held, text, self.held[row].1);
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
            self.surfaces.get_mut(&from).unwrap().list.wipe(held);
        } else {
            // If one is lost, no other is told either.
            while let Some(row) = self.held.iter().position(|(_, t)| *t == to) {
                self.held[row].1 = To::Nobody;
                self.key(self.held[row].0, Action::Up, 0, "", to);
                self.saw("a held key goes up with the focus");
            }
        }
        self.state(from, State::Focus);
    }

    fn dark(&mut self, mode: Keys) {
        self.lift();
        while let Some(row) = self.held.iter().position(|(_, t)| *t == To::Manager) {
            self.held[row].1 = To::Nobody;
            self.key(self.held[row].0, Action::Up, 0, "", To::Manager);
        }
        self.focus = None;
        self.mode = mode;
        self.points.clear();
        if let Some(p) = &mut self.asked {
            *p = None;
        }
        self.look();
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
                self.saw("a screen that opens");
            }
            _ => {
                self.saw("a refused focus");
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
            self.saw("the focus ends");
            self.focus = None;
        }
        self.forget(To::Surface(surface));
        self.surfaces.remove(&surface);
        let overrun = Item::State(State::Overrun(surface));
        self.list.items.retain(|(_, i)| *i != overrun);
    }

    fn end_manager(&mut self) {
        self.dark(Keys::Locked);
        self.surfaces.clear();
        for (_, to) in &mut self.held {
            *to = To::Nobody;
        }
        self.manager = None;
        self.chords.clear();
        self.list = List::default();
    }

    fn pointed(&mut self, p: Point) {
        let moved = |p: &Point| p.action == PointerAction::MOVED;
        if moved(&p) && self.points.back().is_some_and(moved) {
            *self.points.back_mut().unwrap() = p;
        } else if self.points.len() < 32 {
            self.points.push_back(p);
        }
        self.ask();
    }

    fn ask(&mut self) {
        if self.asked.is_none() && !self.points.is_empty() {
            self.asked = Some(self.points.pop_front());
        }
    }

    /// What the studio said, as it reaches the desk.
    fn heard(&mut self, m: ToDesk) {
        match m {
            ToDesk::Gone { .. } => {}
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
            ToDesk::PadShown { .. } => unreachable!(),
            ToDesk::Hit { under, .. } => {
                let p = self.asked.take().unwrap();
                if let (Some(p), Some(u)) = (p, under)
                    && let Some(s) = self.surfaces.get(&u.surface)
                    && self.may_show(s)
                {
                    let at = [u.x, u.y];
                    let told =
                        Told::Pointer(p.action.0, at, p.button, p.wheel, p.modifiers.0, u.element);
                    self.saw("a click that arrives");
                    self.tell(To::Surface(u.surface), Item::Pointer(told));
                } else {
                    self.saw("a click that is dropped");
                }
                self.ask();
            }
        }
    }

    fn pad_shown(&mut self, pad: u64, now: bool) {
        if now && self.mode == Keys::Waiting(pad) {
            self.mode = Keys::Entry(pad);
            self.state(pad, State::Focus);
            self.saw("an entry");
        } else {
            self.saw("a stale frame");
        }
    }

    fn value(&self, whose: Option<u64>, s: State) -> Told {
        let of = whose.map(|n| (n, &self.surfaces[&n]));
        match (s, of) {
            (State::Attention, _) => Told::Attention(self.presses),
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
        };
        list.items.iter().map(|(n, i)| (*n, told(i))).collect()
    }
}

// ---- Whether the studio says the truth --------------------------------------

type Elements = Vec<(u32, Element)>;

/// A document, as its changes make it.
struct Doc {
    kind: Kind,
    /// What it was after each change, from the empty one on, with its size.
    versions: Vec<(Size, Elements)>,
    /// How many changes made it.
    applied: Vec<u64>,
    /// The versions that there were when the last epoch reached the studio.
    at_epoch: usize,
}

impl Doc {
    fn now(&self) -> &(Size, Elements) {
        self.versions.last().unwrap()
    }
}

fn changed(mut all: Elements, ops: &[Op]) -> Elements {
    for op in ops {
        match *op {
            Op::Create(n, e) => all.push((n, e)),
            Op::Remove(n) => all.retain(|(m, _)| *m != n),
            Op::Move(n, x, y) => {
                let (_, e) = all.iter_mut().find(|(m, _)| *m == n).unwrap();
                (e.x, e.y) = (x, y);
            }
        }
    }
    all
}

/// The topmost element at a place, and the place in it.
fn topmost(all: &Elements, x: i32, y: i32) -> Option<(u32, What, i32, i32)> {
    let (n, e) = all
        .iter()
        .rev()
        .find(|(_, e)| (e.x..e.x + e.width).contains(&x) && (e.y..e.y + e.height).contains(&y))?;
    Some((*n, e.what, x - e.x, y - e.y))
}

/// The documents and the pictures, beside the studio.
#[derive(Default)]
struct Truth {
    docs: BTreeMap<u64, Doc>,
    batches: BTreeMap<u64, Vec<Op>>,
    /// The last epoch that reached it, and whether clients are shown.
    show: (u64, bool),
    /// The pads that a frame showed, with its epoch.
    pads: BTreeSet<(u64, u64)>,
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
                kind,
                size,
                ..
            } => {
                let versions = vec![(*size, vec![])];
                let doc = Doc {
                    kind: *kind,
                    versions,
                    applied: vec![0],
                    at_epoch: 0,
                };
                self.docs.insert(*surface, doc);
            }
            ToStudio::Close { surface } => {
                self.docs.remove(surface);
                self.batches.remove(surface);
            }
            ToStudio::Resize { surface, size } => {
                if let Some(d) = self.docs.get_mut(surface) {
                    let all = d.now().1.clone();
                    d.versions.push((*size, all));
                    d.applied.push(*d.applied.last().unwrap());
                }
            }
            ToStudio::Change { .. } | ToStudio::Measure { .. } => {}
            ToStudio::Show { epoch, clients } => {
                assert!(*epoch > self.show.0);
                self.show = (*epoch, *clients);
                for d in self.docs.values_mut() {
                    d.at_epoch = d.versions.len() - 1;
                }
            }
            ToStudio::Hit { ticket, x, y } => self.hit = Some((*ticket, *x, *y)),
        }
    }

    /// The newest version that is on this picture, if any.
    fn drawn(&self, surface: u64, pictures: &Pictures) -> Option<usize> {
        let d = &self.docs[&surface];
        let shown = pictures.0.get(&surface)?.shown.as_ref()?;
        let is = |v: &(Size, Elements)| v.0 == shown.size && v.1 == shown.elements;
        Some(d.versions.iter().rposition(is).expect("a state it was in"))
    }

    fn shows(&self, pictures: &Pictures) -> BTreeSet<u64> {
        let Some((root, _)) = self.root() else {
            return BTreeSet::new();
        };
        let shown = pictures.0.get(root).and_then(|p| p.shown.as_ref());
        let all = shown.iter().flat_map(|d| &d.elements);
        all.filter_map(|(_, e)| match e.what {
            What::Surface(n) if self.docs.contains_key(&n) => Some(n),
            _ => None,
        })
        .collect()
    }

    /// A frame has ended.
    fn frame(&mut self, pictures: &Pictures) {
        let Some((root, r)) = self.root() else { return };
        let whole = |n: u64, d: &Doc| self.drawn(n, pictures) >= Some(d.at_epoch);
        let pad = self.docs.iter().find(|(_, d)| d.kind == Kind::Pad);
        if let Some((pad, p)) = pad
            && whole(*root, r)
            && whole(*pad, p)
            && self.shows(pictures).contains(pad)
        {
            self.pads.insert((*pad, self.show.0));
        }
    }

    /// What the studio says, as soon as it does.
    fn says(&mut self, m: &ToDesk, pictures: &Pictures) {
        match m {
            ToDesk::Changed {
                surface, answer, ..
            } => {
                assert_eq!(*answer, Ok(()));
                let ops = self.batches.remove(surface).unwrap();
                let d = self.docs.get_mut(surface).unwrap();
                let (size, all) = d.now().clone();
                d.versions.push((size, changed(all, &ops)));
                d.applied.push(d.applied.last().unwrap() + 1);
            }
            ToDesk::Shown { surface, change } => {
                let v = self.drawn(*surface, pictures);
                assert!(v.is_some_and(|v| self.docs[surface].applied[v] >= *change));
            }
            ToDesk::PadShown { surface, epoch } => {
                assert!(self.pads.contains(&(*surface, *epoch)), "it isn't there");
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

struct Run {
    rng: Rng,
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
    /// Places whose surfaces haven't gone quite.
    ending: BTreeSet<u64>,
}

const SIZES: [u32; 4] = [40, 100, 130, 200];
/// The keys that may be reserved. Others have larger numbers.
const FEW: u64 = 6;

impl Run {
    fn new(seed: u64) -> Run {
        Run {
            rng: Rng(seed),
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
            ending: BTreeSet::new(),
        }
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

    fn step(&mut self) {
        self.now += SECOND;
        match self.rng.below(100) {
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
            6..8 => (Some(1 + self.rng.below(FEW) as u32), Some(Action::Down)),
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
        self.model.saw("a press");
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
                button: if pressed { 1 } else { 0 },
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
                for usage in 1..=FEW as u32 {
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
        // There is always a place, so `later` is never the answer.
        if self.model.manager.is_none() || self.model.surfaces.len() >= 9 || self.ending.len() > 12
        {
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
            self.model.saw("a window manager that ends");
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
        let first = now.iter().map(|(n, _)| n + 1).max().unwrap_or(0);
        if kind == Kind::Root {
            let shown: Vec<_> = self.model.surfaces.keys().copied().collect();
            for (i, n) in shown.into_iter().enumerate() {
                if all || !self.rng.one_in(4) {
                    let e = common::shows(n, 60 * i as i32, 0);
                    ops.push(Op::Create(first + i as u32, e));
                }
            }
        }
        for i in 0..self.rng.below(4) as u32 {
            let cost = [1, 500, 9_000][self.rng.below(3) as usize];
            let mut e = common::rect(5 + 10 * i as i32, cost);
            e.x = self.rng.below(50) as i32 * PIXEL;
            ops.push(Op::Create(first + 100 + i, e));
        }
        let octets = batch(&ops);
        let got = self.desk.change(self.now, s, number, &octets);
        assert_eq!(got, Err(Refusal::Checking));
        self.model.surfaces.get_mut(&s).unwrap().change.0 = number;
        self.truth.batches.insert(s, ops);
    }

    fn measure(&mut self) {
        let Some(s) = self.any() else { return };
        let of = self.model.surfaces.get_mut(&s).unwrap();
        if of.measure.0 == of.measure.1 {
            of.measure.0 += 1;
            let got = self
                .desk
                .measure(self.now, s, of.measure.0, 0, "text", None);
            assert_eq!(got, Err(Refusal::Checking));
        }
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
        self.model.saw("a client that ends");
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
                self.model.saw("a newer stream");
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
        let got = r.r.peek(&mut self.desk, credit);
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
                self.model.saw("a last word");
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
                    self.studio.take(m);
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
            // The program does what comes after each message.
            _ => self.clear(),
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
            let of = |n| run.pictures.0.get(n).map_or(0, |p| p.work);
            clients.map(|(n, _)| of(n)).sum()
        };
        let before = work(self);
        let turn = self.studio.turn(&mut self.pictures);
        if !self.truth.show.1 {
            assert_eq!(work(self), before, "a client is drawn while it is hidden");
        }
        if matches!(turn, Turn::Frame { .. }) {
            self.truth.frame(&self.pictures);
        }
        while let Some(m) = self.studio.next_message() {
            self.truth.says(&m, &self.pictures);
            if let ToDesk::Gone { surface } = m {
                self.pictures.0.remove(&surface);
            }
            self.to_desk.push_back(m);
        }
        turn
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
            m => self.model.heard(m),
        }
    }

    fn clear(&mut self) {
        while let Some(s) = self.desk.next_ended() {
            assert!(!self.model.surfaces.contains_key(&s));
            assert!(self.ending.insert(s), "it is told once");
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
    fn rest(&mut self) {
        for _ in 0..PATIENCE {
            while let Some(m) = self.desk.next_message() {
                self.to_studio.push_back(m);
            }
            while let Some(m) = self.to_studio.pop_front() {
                self.truth.told(&m);
                self.studio.take(m);
            }
            let turn = self.turn();
            while let Some(m) = self.to_desk.pop_front() {
                self.arrives(m);
            }
            self.check();
            // What arrived may have made another.
            self.to_studio.extend(self.desk.next_message());
            let quiet = self.to_studio.is_empty() && turn == Turn::Idle;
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
        let shows = self.truth.shows(&self.pictures);
        for (n, s) in &self.model.surfaces {
            let is = s.kind != Kind::Root && shows.contains(n) && self.model.may_show(s);
            assert_eq!(s.visible, is, "{n}");
            assert_eq!(s.change.0, s.change.1);
            assert_eq!(s.measure.0, s.measure.1);
            if is || s.kind == Kind::Root {
                assert_eq!(s.shown, s.change.0);
            }
        }
        if let Keys::Waiting(pad) = self.model.mode {
            assert!(!shows.contains(&pad), "the pad is there, and gets no keys");
        }
        let there: BTreeSet<_> = self.model.surfaces.keys().copied().collect();
        assert_eq!(
            self.truth.docs.keys().copied().collect::<BTreeSet<_>>(),
            there
        );
        self.ending.retain(|s| there.contains(s));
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

#[test]
fn everybody_sees_what_a_plain_model_says() {
    let mut seen: BTreeMap<&str, u64> = BTreeMap::new();
    for seed in 0..runs() {
        // It says which seed failed.
        let told = std::panic::catch_unwind(|| {
            let mut run = Run::new(seed);
            for step in 0..STEPS {
                run.step();
                if step % 50 == 49 {
                    run.rest();
                }
            }
            run.model.seen
        });
        let Ok(of_run) = told else {
            panic!("seed {seed}")
        };
        for (what, n) in of_run {
            *seen.entry(what).or_default() += n;
        }
    }
    println!("{seen:#?}");
    // The runs reach every rule, many times each.
    for what in [
        "a click that arrives",
        "a click that is dropped",
        "a client that ends",
        "a held key goes up with the focus",
        "a key for a window",
        "a key for the pad",
        "a key that is dropped",
        "a key without a focus",
        "a last word",
        "a newer stream",
        "a press",
        "a refused focus",
        "a reserved key",
        "a screen that opens",
        "a stale frame",
        "a window manager that ends",
        "an entry",
        "lost",
        "the focus ends",
    ] {
        assert!(
            seen.get(what).is_some_and(|n| *n > 50),
            "few runs have {what}"
        );
    }
}
