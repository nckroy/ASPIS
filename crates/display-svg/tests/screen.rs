// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both halves with real documents and pictures: a window
//! manager that places, moves, resizes and closes, types a passphrase and
//! opens the screen again, clients that draw, send nonsense and end, and a
//! person who moves the pointer and types while time goes by.
//!
//! Each frame is held against two things, pixel by pixel:
//!
//! - a picture drawn from nothing, by fresh documents that do the batches which
//!   were kept (`wall`);
//! - whose pixel it may be. Every surface draws in a hue of its own, by its
//!   number, and the window manager's root document in gray. A list of
//!   rectangles says which surface is on top at a pixel, so nobody's pixel may
//!   be anywhere else: not after a move, a new size, an end, when a place is
//!   used again, nor after the attention key.
//!
//! What reaches the glass is what the hand-over writes, which must be the whole
//! front with the arrow over it, whatever the glass had before. The display's
//! driver often takes its time, and nothing is written until it is done. In
//! every second run the display has a layer of its own for the pointer. Then
//! the glass never has the arrow, and the layer has it where it must be.
//!
//! **When the arrow and the text cursor are there** is worked out here from what
//! the person did. They are never in one picture, and the text cursor is
//! nowhere while the screen is locked.
//!
//! The runs say what they reached.

mod stage;
mod wall;

use std::collections::{BTreeMap, BTreeSet};

use aspis_display_svg::{
    Action, Block, By, Cursor, Document, Fixed, Font, Key, Kind, MANAGER, Mode, NotDone, PIXEL,
    Point, Refusal, Size, ToDesk, ToStudio, Turn, Unchanged,
    layer::{Layer, Pointer},
    limits::SECOND,
};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use aspis_raster::{Color, PixelRect};
use aspis_svg::{Attribute, FontFamily, Ink, Kind as Shape, List, Op, Segment, Step};
use stage::{DM, Random, Stage, create, insert, line, n, octets, rect, set, shows};
use wall::{Paper, Wall, Watched};

const STEPS: u32 = 150;

/// The rows of a client's text that scrolls, and what they say.
const ROWS: u32 = 16;
const SAYS: [&str; 11] = [
    "total 12",
    "notes of today",
    "",
    "a longer line, past the edge",
    "\u{e9}\u{20ac} and more",
    "$ ls",
    "one",
    "another one",
    "$ list files here",
    "  with spaces",
    "end",
];

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    300 * scale
}

const SCREEN: Size = Size {
    width: 160,
    height: 120,
};

/// Which of red, green and blue a surface draws in, all as strong. The root
/// document has all three.
fn hue(surface: u64) -> [bool; 3] {
    let bits = surface % 6 + 1;
    [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0]
}

const GRAY: [bool; 3] = [true; 3];

fn color(hue: [bool; 3], strong: u8) -> Color {
    let [r, g, b] = hue.map(|has| if has { strong } else { 0 });
    Color::rgb(r, g, b)
}

/// What the root document has at a place: a surface or its own rectangle.
#[derive(Clone, Copy, Debug)]
struct Item {
    handle: u32,
    at: PixelRect,
    surface: Option<u64>,
}

struct Run {
    s: Stage<Watched>,
    r: Random,
    /// The root document, its size and what it has, the topmost last. And what
    /// it has if the batch that waits is kept.
    root: Option<u64>,
    items: Vec<Item>,
    next_items: Option<(u64, Vec<Item>)>,
    root_batches: usize,
    /// The surfaces that it names since it changed last.
    named: BTreeSet<u64>,
    clients: BTreeMap<u64, u32>,
    /// Whether clients may be seen, as the studio knows.
    open: bool,
    epoch: u64,
    /// The elements that each surface has, as far as its client knows.
    known: BTreeMap<u64, Vec<(u32, Shape)>>,
    next_known: BTreeMap<u64, Vec<(u32, Shape)>>,
    /// For each surface, how many batches were kept up to each change.
    numbers: BTreeMap<u64, BTreeMap<u64, usize>>,
    /// What is on the screen, and whether the driver still reads that, with a
    /// new frame in it or only another arrow.
    glass: Paper,
    busy: Option<bool>,
    person: Person,
    size: Size,
    /// How many batches of each surface are on it and in which size they were
    /// drawn, and in the frame that waits, with the epoch.
    on_glass: (u64, BTreeMap<u64, (usize, Size)>),
    in_frame: (u64, BTreeMap<u64, (usize, Size)>),
    pad_epochs: BTreeSet<u64>,
    seen: BTreeMap<&'static str, u64>,
    /// Whether the display has a layer for the pointer, what the program knows of
    /// it, and where the display has the pointer.
    has_layer: bool,
    layer: Layer,
    pointer: Option<(u32, u32)>,
}

/// What the person did, and what is to be seen of it.
#[derive(Debug)]
struct Person {
    now: u64,
    /// The screen's size as the desk has it, the place of the pointer there, and
    /// the pixel of that, there and at the studio.
    screen: Size,
    place: Option<(i32, i32)>,
    mouse: Option<(i32, i32)>,
    at: Option<(i32, i32)>,
    /// What the desk was given since the studio heard of it last.
    last: Option<By>,
    /// The studio was told since it was asked for the time.
    told: Option<By>,
    cursor: Option<(u64, Cursor)>,
    cursor_is_new: bool,
    /// The last movement, if no key came after it and its second isn't over.
    moved: Option<u64>,
    /// When the text cursor began to blink.
    blinks: u64,
}

impl Person {
    fn new(screen: Size) -> Self {
        Self {
            now: 0,
            screen,
            place: None,
            mouse: None,
            at: None,
            last: None,
            told: None,
            cursor: None,
            cursor_is_new: false,
            moved: None,
            blinks: 0,
        }
    }

    /// The pointer stays on the screen, at the nearest pixel.
    fn on(&mut self, screen: Size) {
        self.screen = screen;
        let near = |v: i32, side: u32| v.clamp(0, side as i32 * PIXEL - 1);
        let near = |(x, y)| (near(x, screen.width), near(y, screen.height));
        self.place = self.place.map(near);
        self.mouse = self.place.map(|(x, y)| (x / PIXEL, y / PIXEL));
    }

    /// The studio is told the time. Returns when it must want to be told next.
    fn time(&mut self, sees_cursor: bool) -> Option<u64> {
        match self.told.take() {
            Some(By::Pointer) => self.moved = Some(self.now),
            Some(By::Key) => (self.moved, self.blinks) = (None, self.now),
            None => {}
        }
        if self.moved.is_some_and(|at| self.now - at >= SECOND) {
            (self.moved, self.blinks) = (None, self.now);
        }
        if std::mem::take(&mut self.cursor_is_new) {
            self.blinks = self.now;
        }
        if let Some(at) = self.moved {
            return Some(at + SECOND);
        }
        let half = SECOND / 2;
        let halves = (self.now - self.blinks) / half;
        // Half a second on, two halves off.
        let next = if halves.is_multiple_of(3) {
            halves + 1
        } else {
            halves + 3 - halves % 3
        };
        sees_cursor.then_some(self.blinks + next * half)
    }

    fn is_on(&self) -> bool {
        self.moved.is_none() && ((self.now - self.blinks) / (SECOND / 2)).is_multiple_of(3)
    }
}

impl Run {
    fn new(seed: u64) -> Self {
        let mut s = Stage::new(Wall::new(), SCREEN);
        s.listens = true;
        let has_layer = seed % 2 == 1;
        let mut layer = Layer::default();
        layer.begins(has_layer);
        Self {
            s,
            r: Random(seed),
            root: None,
            items: vec![],
            next_items: None,
            root_batches: 0,
            named: BTreeSet::new(),
            clients: BTreeMap::new(),
            open: false,
            epoch: 0,
            known: BTreeMap::new(),
            next_known: BTreeMap::new(),
            numbers: BTreeMap::new(),
            glass: Paper::new(SCREEN),
            busy: None,
            person: Person::new(SCREEN),
            size: SCREEN,
            on_glass: (0, BTreeMap::new()),
            in_frame: (0, BTreeMap::new()),
            pad_epochs: BTreeSet::new(),
            seen: BTreeMap::new(),
            has_layer,
            layer,
            pointer: None,
        }
    }

    fn saw(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn all(&self) -> Vec<u64> {
        self.s.desk.surfaces().collect()
    }

    fn of_kind(&self, kind: Kind) -> Vec<u64> {
        let is = |s: &u64| self.s.desk.describe(*s).unwrap().kind == kind;
        self.all().into_iter().filter(is).collect()
    }

    fn some_size(&mut self) -> Size {
        let mut side = || match self.r.below(8) {
            0 => 1,
            1 => 170,
            _ => 5 + self.r.below(90) as u32,
        };
        Size {
            width: side(),
            height: side(),
        }
    }

    // ---- What they do ------------------------------------------------------

    fn create(&mut self) {
        let (kind, client) = if self.of_kind(Kind::Root).is_empty() {
            (Kind::Root, MANAGER)
        } else if self.of_kind(Kind::Pad).is_empty() {
            (Kind::Pad, MANAGER)
        } else {
            (Kind::Window, self.r.below(4) as u32)
        };
        if self.all().len() >= 9 {
            return;
        }
        // Mostly the root document is as large as the screen.
        let size = if kind == Kind::Root && !self.r.one_in(4) {
            self.size
        } else {
            self.some_size()
        };
        match self.s.make(client, kind, size) {
            Ok(surface) => {
                self.clients.insert(surface, client);
                self.known.insert(surface, vec![]);
                self.numbers.insert(surface, BTreeMap::new());
            }
            Err(e) => assert_eq!(e, NotDone::Later),
        }
    }

    fn end(&mut self) {
        let all = self.all();
        let Some(s) = self.r.of(&all) else { return };
        if self.r.one_in(2) {
            self.s.desk.close(DM, s).unwrap();
        } else {
            self.s.desk.settle(|_| true, |n| n != s);
            self.s.read();
        }
        self.saw("an end");
    }

    fn resize(&mut self) {
        let all = self.all();
        if let Some(s) = self.r.of(&all) {
            let mut size = self.some_size();
            if Some(&s) == self.of_kind(Kind::Root).first() {
                size = self.size;
            }
            self.s.desk.resize(DM, s, size).unwrap();
        }
    }

    /// The window manager places everything anew, or moves one thing.
    fn arrange(&mut self) {
        let Some(root) = self.of_kind(Kind::Root).first().copied() else {
            return;
        };
        if matches!(self.s.answer(root), Err(Refusal::Checking)) {
            return;
        }
        self.sync();
        let mut items = if Some(root) == self.root {
            self.items.clone()
        } else {
            vec![]
        };
        let mut ops = vec![];
        let corner = |r: &mut Random| (r.within(-30, 150), r.within(-30, 110));
        let steps;
        if self.r.one_in(2) && !items.is_empty() {
            // A step to one side, on both ends.
            let i = self.r.below(items.len() as u64) as usize;
            let (x, y) = corner(&mut self.r);
            let item = &mut items[i];
            steps = [item.handle];
            let (w, h) = (item.at.x1 - item.at.x0, item.at.y1 - item.at.y0);
            item.at = PixelRect::new(x, y, x + w, y + h);
            ops.push(set(steps[0], Attribute::X(n(x))));
            ops.push(set(steps[0], Attribute::Y(n(y))));
            self.saw("a move");
        } else {
            ops.extend(items.drain(..).map(|i| Op::Remove { element: i.handle }));
            let mut all = self.all();
            all.retain(|s| *s != root);
            // A number that nobody has yet.
            if self.r.one_in(6) {
                all.push(all.iter().max().map_or(2, |n| n + 1).max(root + 1));
            }
            let mut handle = 0;
            for _ in 0..all.len() + 3 {
                let (x, y) = corner(&mut self.r);
                let (w, h) = (self.r.within(1, 120), self.r.within(1, 100));
                let at = PixelRect::new(x, y, x + w, y + h);
                handle += 1;
                let surface = match self.r.below(4) {
                    0 => None,
                    // Perhaps twice, and perhaps not at all.
                    1 => self.r.of(&all),
                    _ => all.get(handle as usize - 1).copied(),
                };
                ops.extend(match surface {
                    Some(s) => shows(handle, s, at),
                    None => {
                        let strong = 30 + self.r.below(200) as u8;
                        rect(handle, at, color(GRAY, strong))
                    }
                });
                items.push(Item {
                    handle,
                    at,
                    surface,
                });
            }
        }
        self.next_items = Some((root, items));
        self.send(root, &octets(&ops));
    }

    fn send(&mut self, surface: u64, batch: &[u8]) {
        assert_eq!(self.s.send(surface, batch), Err(Refusal::Checking));
    }

    /// A client's batch, mostly a good one.
    fn draw(&mut self) {
        let mut all = self.all();
        all.retain(|s| self.s.desk.describe(*s).unwrap().kind != Kind::Root);
        let Some(s) = self.r.of(&all) else { return };
        if matches!(self.s.answer(s), Err(Refusal::Checking)) {
            return;
        }
        let r = &mut self.r;
        let mut known = self.known[&s].clone();
        let free = known.iter().map(|(h, _)| *h).max().unwrap_or(0) + 1;
        let strong = 40 + r.below(216) as u8;
        let ink = color(hue(s), strong);
        let at = {
            let (x, y) = (r.within(-20, 90), r.within(-20, 90));
            PixelRect::new(x, y, x + r.within(0, 80), y + r.within(0, 80))
        };
        let points: Vec<_> = (0..6)
            .map(|_| aspis_raster::Point::new(n(r.within(-20, 100)), n(r.within(-20, 100))))
            .collect();
        let mut path = vec![Segment::Move(points[0])];
        path.push(Segment::Cubic(points[1], points[2], points[3]));
        path.push(Segment::Quad(points[4], points[5]));
        path.push(Segment::Close);
        let by = [
            Step::Translate(n(r.within(-20, 60)), n(r.within(-20, 60))),
            Step::Rotate(n(r.within(-30, 30))),
        ];
        let words = ["a", "some words", "Wide WORDS", "", "\u{e9}\u{20ac}"];
        let word = r.of(&words).unwrap();
        let some = r.of(&known);
        let mut ops = vec![];
        match (r.below(12), some) {
            (0..3, _) => {
                known.push((free, Shape::Rect));
                ops = rect(free, at, ink);
            }
            (3, _) => {
                known.push((free, Shape::Path));
                ops = vec![
                    create(free, Shape::Path),
                    set(free, Attribute::Path(List::new(&path))),
                    set(free, Attribute::Fill(Ink::Color(ink))),
                    set(free, Attribute::Stroke(Ink::Color(ink))),
                    set(free, Attribute::StrokeWidth(n(3))),
                    insert(free),
                ];
            }
            (4..6, _) => {
                known.push((free, Shape::Text));
                ops = line(free, at.x0, at.y0 + 20, word, ink);
            }
            (6, Some((h, _))) => {
                known.retain(|(k, _)| *k != h);
                ops = vec![Op::Remove { element: h }];
            }
            (7, Some((h, _))) => ops = vec![stage::moves(h, &by)],
            (8, Some((h, _))) => {
                let less = aspis_raster::Opacity(u16::from(strong) * 257);
                ops = vec![set(h, Attribute::FillOpacity(less))];
            }
            (9, Some((h, Shape::Text))) => {
                ops = vec![Op::Text {
                    element: h,
                    text: word,
                }];
            }
            (10, _) => {
                ops.extend(known.drain(..).map(|(h, _)| Op::Remove { element: h }));
                known.push((free, Shape::Rect));
                ops.extend(rect(free, at, ink));
            }
            _ => {}
        }
        self.next_known.insert(s, known);
        self.send(s, &octets(&ops));
    }

    /// A client's text goes on, in one of the two ways that programs have: the
    /// group around it is moved, or each row gets the text of another one.
    fn scroll(&mut self) {
        let mut all = self.all();
        all.retain(|s| self.s.desk.describe(*s).unwrap().kind != Kind::Root);
        let Some(s) = self.r.of(&all) else { return };
        if matches!(self.s.answer(s), Err(Refusal::Checking)) {
            return;
        }
        let mut known = self.known[&s].clone();
        let group = known.iter().find(|(_, shape)| *shape == Shape::Group);
        let of = |group: u32, row: u32| 10_000 + group * ROWS + row;
        let far = self.r.below(9) as i32;
        let says = |row: u32| SAYS[(row as usize + far as usize) % SAYS.len()];
        let by = [Step::Translate(n(0), n(-13 * far))];
        let mut ops = vec![];
        match group {
            None => {
                let free = known.iter().map(|(h, _)| *h).max().unwrap_or(0) + 1;
                known.push((free, Shape::Group));
                ops.push(create(free, Shape::Group));
                for row in 0..ROWS {
                    let (element, y) = (of(free, row), 13 * row as i32);
                    ops.extend(line(element, 2, y, says(row), color(hue(s), 200)));
                    ops.push(Op::Insert {
                        element,
                        into: free,
                        before: None,
                    });
                }
                ops.push(insert(free));
            }
            Some((group, _)) if self.r.one_in(2) => ops.push(stage::moves(*group, &by)),
            Some((group, _)) => {
                ops.extend((0..ROWS).map(|row| Op::Text {
                    element: of(*group, row),
                    text: says(row),
                }));
            }
        }
        self.next_known.insert(s, known);
        self.send(s, &octets(&ops));
    }

    /// Batches that no honest client sends. None may leave anything.
    fn hostile(&mut self) {
        let all = self.all();
        let Some(s) = self.r.of(&all) else { return };
        if matches!(self.s.answer(s), Err(Refusal::Checking)) {
            return;
        }
        self.sync();
        let at = PixelRect::new(0, 0, 200, 200);
        // In a color that is nobody's.
        let wrong = Color::rgb(200, 100, 50);
        let mut good = octets(&rect(900, at, wrong));
        let is_root = self.s.desk.describe(s).unwrap().kind == Kind::Root;
        match self.r.below(5) {
            0 => {
                let last = good.len() - 1;
                good[last] ^= 0x80;
                good.push(self.r.next() as u8);
            }
            1 => good.extend(octets(&[Op::Remove { element: 901 }])),
            2 if !is_root => good.extend(octets(&shows(901, 1, at))),
            3 if !is_root => {
                // Where little of it is seen it is cheap, and is kept.
                let points = stage::zigzag(7_000, 4_000, 4_000);
                good = octets(&stage::lines(902, &points, color(hue(s), 99)));
            }
            _ => good.extend(octets(&rect(900, at, wrong))),
        }
        self.send(s, &good);
    }

    /// The way to an open screen and back.
    fn sane(&mut self) {
        let to = match self.s.desk.mode() {
            Mode::Locked => return self.press(),
            Mode::Pressed => self.of_kind(Kind::Pad),
            Mode::Waiting { .. } => return self.arrange(),
            Mode::Entry { .. } => {
                self.saw("an entry");
                self.of_kind(Kind::Window)
            }
            // The keys go to somebody else, the root document too.
            Mode::Open => self.all(),
        };
        if let Some(to) = self.r.of(&to) {
            match self.s.desk.focus(DM, Some(to)) {
                Ok(()) => {}
                // The pad gets none while the screen is open.
                Err(e) => assert_eq!(
                    (self.s.desk.mode(), e),
                    (Mode::Open, NotDone::AttentionFirst)
                ),
            }
        }
    }

    // ---- The person --------------------------------------------------------

    /// Anywhere, also past the screen's edges.
    fn point(&mut self) {
        let r = &mut self.r;
        let mut place = |side: u32| r.within(-20 * PIXEL, (side as i32 + 20) * PIXEL);
        let (x, y) = (
            place(self.person.screen.width),
            place(self.person.screen.height),
        );
        let actions = [
            PointerAction::MOVED,
            PointerAction::DOWN,
            PointerAction::WHEEL,
        ];
        let action = r.of(&actions).unwrap();
        self.s.desk.point(Point {
            action,
            x,
            y,
            button: 0,
            wheel: 0,
            modifiers: Modifiers(0),
        });
        let was = self.person.place.replace((x, y));
        self.person.on(self.person.screen);
        // A click where the pointer is already moves nothing.
        if action == PointerAction::MOVED || self.person.place != was {
            self.person.last = Some(By::Pointer);
            self.saw("a movement");
        }
    }

    /// The attention key is a key as any other to the arrow.
    fn press(&mut self) {
        self.s.press();
        self.person.last = Some(By::Key);
    }

    fn type_a(&mut self) {
        let down = Key::new(0x7_0004, Action::Down, Modifiers(0), "a").unwrap();
        self.s.desk.key(&down);
        let action = self.r.of(&[Action::Repeat, Action::Up]).unwrap();
        let next = Key::new(0x7_0004, action, Modifiers(0), "a").unwrap();
        self.s.desk.key(&next);
        self.person.last = Some(By::Key);
    }

    /// The holder of a surface says where its text goes in: mostly in it.
    fn set_cursor(&mut self) {
        let all = self.all();
        let focus = self.s.desk.mode() == Mode::Open && self.r.one_in(2);
        let focus = focus.then(|| self.person.cursor.map(|(s, _)| s));
        let Some(s) = focus.flatten().or_else(|| self.r.of(&all)) else {
            return;
        };
        let r = &mut self.r;
        let mut place = || r.within(-10 * PIXEL, 80 * PIXEL);
        let (x, y) = (place(), place());
        let long = [0, 1, 2_047, 9 * 4096, 40 * 4096 + 7, 65 * 4096, u32::MAX];
        let (width, height) = (r.of(&long).unwrap(), r.of(&long).unwrap());
        let cursor = Cursor {
            x,
            y,
            width,
            height,
        };
        let cursor = (!r.one_in(8)).then_some(cursor);
        // So often it may be moved.
        self.s.now += SECOND;
        match self.s.desk.set_cursor(self.s.now, s, cursor) {
            Ok(()) | Err(Refusal::NoSuchSurface) => {}
            Err(e) => panic!("{e:?}"),
        }
    }

    /// Whether a person can see where text goes in.
    fn sees_cursor(&self) -> bool {
        self.person.cursor.is_some_and(|(s, _)| {
            Some(s) == self.root || (self.named.contains(&s) && self.may_show(s))
        })
    }

    /// The block that a drawing which begins now must have.
    fn block(&self) -> Option<Block> {
        let (s, c) = self.person.cursor?;
        if !self.sees_cursor() || !self.person.is_on() {
            return None;
        }
        let side = |from: i32, long: u32| {
            let nearest = |v: f64| (v / 4096.0 + 0.5).floor() as i32;
            let first = nearest(from.into());
            let end = nearest(f64::from(from) + f64::from(long));
            (first, end.max(first + 1).min(first + 64))
        };
        let ((x0, x1), (y0, y1)) = (side(c.x, c.width), side(c.y, c.height));
        Some(Block {
            surface: (Some(s) != self.root).then_some(s),
            at: PixelRect::new(x0, y0, x1, y1),
        })
    }

    /// Some time goes by, and the studio hears of it.
    fn time(&mut self, by: u64) {
        self.person.now += by;
        let sees = self.sees_cursor();
        let next = self.s.studio.time(self.person.now);
        assert_eq!(next, self.person.time(sees), "{:?}", self.person);
        assert!(next.is_none_or(|n| n > self.person.now));
        let block = self.s.easel.blocked.contains(&true);
        assert!(!block || self.s.studio.front_has_block());
        let arrow = self.person.moved.and(self.person.at);
        let is = self.s.studio.arrow();
        if self.s.studio.front_has_block() {
            assert_eq!(is, None, "never both");
            if arrow.is_some() {
                self.saw("an arrow that waits for the block to go");
            }
        } else {
            assert_eq!(is, arrow);
        }
    }

    // ---- The checks --------------------------------------------------------

    /// What the root document names now, after each change of it.
    fn name(&mut self) {
        let root = self.root;
        let there = |s: &u64| Some(*s) != root && self.s.studio.document(*s).is_some();
        let all = self.items.iter().filter_map(|i| i.surface);
        self.named = all.filter(there).collect();
    }

    /// Whether the batch of the root document that waited is in it.
    fn sync(&mut self) {
        let Some(document) = self.root.and_then(|r| self.s.studio.document(r)) else {
            return;
        };
        let batches = document.log.batches.len();
        if batches > self.root_batches {
            assert_eq!(batches, self.root_batches + 1);
            self.root_batches = batches;
            if let Some((_, items)) = self.next_items.take() {
                self.items = items;
            }
            self.name();
        }
    }

    fn talk(&mut self) {
        while self.s.desk.next_ended().is_some() {}
        let mut stirred = false;
        while let Some(m) = self.s.desk.next_message() {
            self.s.studio.take(m.clone(), &mut self.s.easel);
            match m {
                ToStudio::Create {
                    surface,
                    kind: Kind::Root,
                    ..
                } => {
                    self.root = Some(surface);
                    self.items.clear();
                    self.root_batches = 0;
                }
                ToStudio::Close { surface } => {
                    self.named.remove(&surface);
                    if Some(surface) == self.root {
                        self.root = None;
                        self.items.clear();
                        self.named.clear();
                        // The next root document may have its first already.
                        self.next_items.take_if(|(root, _)| *root == surface);
                    }
                }
                ToStudio::Resize { surface, .. } if Some(surface) == self.root => self.name(),
                ToStudio::Show { clients, epoch } => {
                    (self.open, self.epoch) = (clients, epoch);
                    self.person.cursor = None;
                }
                ToStudio::Cursor(cursor) => {
                    self.person.cursor = cursor;
                    self.person.cursor_is_new = true;
                }
                ToStudio::Stirred { by, pointer } => {
                    assert!(!std::mem::replace(&mut stirred, true), "one says it all");
                    assert_eq!(Some(by), self.person.last.take());
                    self.person.told = Some(by);
                    // Unless a new size comes behind it.
                    if self.person.screen == self.size {
                        assert_eq!(pointer, self.person.mouse);
                    }
                }
                // The arrow is held to the desk's pointer below.
                ToStudio::Screen { size, .. } => {
                    self.size = size;
                    self.glass = Paper::new(size);
                    self.busy = None;
                    // A frame of the old size is no use to anybody, but the
                    // program says that it is done.
                    self.in_frame.1.clear();
                    self.on_glass.1.clear();
                }
                _ => {}
            }
        }
        self.person.at = self.person.mouse;
        assert_eq!(self.person.last, None, "each is told at once");
        self.hear();
    }

    fn may_show(&self, surface: u64) -> bool {
        self.open || self.clients[&surface] == MANAGER
    }

    fn hear(&mut self) {
        while let Some(m) = self.s.studio.next_message() {
            match m {
                ToDesk::Changed {
                    surface,
                    number,
                    answer,
                } => {
                    self.saw(match answer {
                        Ok(()) => "a batch",
                        Err(Unchanged::Bad { .. }) => "a bad batch",
                        Err(Unchanged::Over { .. }) => "a batch past a limit",
                    });
                    let known = self.next_known.remove(&surface);
                    if answer.is_ok() {
                        let document = self.s.studio.document(surface).unwrap();
                        let batches = document.log.batches.len();
                        let numbers = self.numbers.get_mut(&surface).unwrap();
                        numbers.insert(number, batches);
                        if let Some(known) = known {
                            self.known.insert(surface, known);
                        }
                    }
                }
                // It is on the screen, and nobody hides it.
                ToDesk::Shown { surface, change } => {
                    assert!(self.may_show(surface));
                    let batches = self.numbers[&surface][&change];
                    let (there, size) = self.on_glass.1[&surface];
                    if there < batches {
                        // Then those that are missing change nothing.
                        let document = self.s.studio.document(surface).unwrap();
                        let of = |count: usize| wall::Log {
                            batches: document.log.batches[..count].to_vec(),
                            size: Some(size),
                        };
                        let (is, was) = (of(batches), of(there));
                        let mut fresh = |log| self.s.easel.fresh(&log, Some(&[]), size);
                        assert_eq!(fresh(is), fresh(was), "{surface}: {change}");
                        self.saw("a change of nothing");
                    }
                    self.saw("shown");
                }
                ToDesk::PadShown { surface, epoch } => {
                    assert_eq!((epoch, self.on_glass.0), (self.epoch, epoch));
                    assert!(self.pad_epochs.insert(epoch), "it is told once");
                    assert!(self.named.contains(&surface));
                    // Once the screen is open too, and the desk doesn't care.
                    if !self.open {
                        self.nobodys_but_the_managers();
                        self.saw("a pad");
                    }
                }
                _ => {}
            }
            self.s.desk.take(m);
        }
    }

    /// No client's pixel is on the screen.
    fn nobodys_but_the_managers(&self) {
        let own = self.clients.iter().filter(|(_, c)| **c == MANAGER);
        let mut hues: Vec<_> = own.map(|(s, _)| hue(*s)).collect();
        hues.push(GRAY);
        let wall = &self.s.easel;
        for (pixel, block) in wall.front.all.iter().zip(&wall.blocked) {
            assert!(
                *block || hues.iter().any(|h| is_of(*pixel, *h)),
                "{pixel:?}"
            );
        }
    }

    /// Each pixel of the frame is the topmost surface's.
    fn owners(&mut self) {
        let wall = &self.s.easel;
        let root = self.root.and_then(|r| self.s.studio.document(r));
        let size = root.map_or(PixelRect::default(), |d| {
            let size = d.log.size.unwrap();
            PixelRect::sized(0, 0, size.width, size.height)
        });
        let of = |i: &Item, x: i32, y: i32| {
            let at = PixelRect::new(x, y, x + 1, y + 1);
            if i.at.intersect(&at).is_empty() {
                return None;
            }
            let Some(s) = i.surface else {
                return Some(GRAY);
            };
            // What has no picture there leaves what is below.
            let seen = self.named.contains(&s) && self.may_show(s);
            let want = wall.want.get(&s).filter(|w| seen && w.whole)?;
            want.pixels.at(x - i.at.x0, y - i.at.y0).map(|_| hue(s))
        };
        let (mut colored, mut blocked) = (0, false);
        let mut blocks = wall.blocked.iter();
        for (y, row) in wall.rows() {
            for (x, pixel) in (0..).zip(row.as_chunks::<4>().0) {
                let inside = !size
                    .intersect(&PixelRect::new(x, y, x + 1, y + 1))
                    .is_empty();
                if *blocks.next().unwrap() {
                    assert!(inside && *pixel == [0, 0, 255, 0]);
                    blocked = true;
                    continue;
                }
                let mut items = self.items.iter().rev().filter(|_| inside);
                let whose = items.find_map(|i| of(i, x, y));
                let fine = match whose {
                    Some(hue) => is_of(*pixel, hue),
                    None => *pixel == [0; 4],
                };
                assert!(fine, "at {x}, {y}: {pixel:?} for {whose:?}");
                colored += u32::from(whose.is_some_and(|h| h != GRAY) && *pixel != [0; 4]);
            }
        }
        if blocked {
            let over = self.s.easel.block.unwrap().surface.is_some();
            self.saw(if over {
                "a block over a surface"
            } else {
                "a block over the root"
            });
        }
        if colored > 0 {
            self.saw("a frame with surfaces");
        }
        if !self.open {
            self.saw("a frame while clients are hidden");
        }
    }

    fn turn(&mut self) -> Turn {
        let begun = self.s.easel.begun;
        let turn = self.s.step();
        self.sync();
        if self.s.easel.begun != begun {
            // Nothing that says where it is can have come since.
            assert_eq!(self.s.easel.block, self.block(), "{:?}", self.person);
        }
        self.hear();
        if matches!(turn, Turn::Frame { .. }) {
            let block = self.s.easel.block.is_some();
            assert_eq!(self.s.studio.front_has_block(), block);
            self.owners();
            let wall = &self.s.easel;
            let whole = |(s, w): (&u64, &wall::Want)| Some((*s, (w.batches, w.drawn?)));
            let seen = |s: &u64| self.named.contains(s) && self.may_show(*s);
            let mut there: BTreeMap<_, _> = wall.want.iter().filter_map(whole).collect();
            there.retain(|s, _| seen(s));
            if let Some(root) = self.root {
                let log = &self.s.studio.document(root).unwrap().log;
                there.insert(root, (self.root_batches, log.size.unwrap()));
            }
            self.in_frame = (self.epoch, there);
        }
        turn
    }

    /// The program writes what the glass lacks, if the driver doesn't read it.
    /// A frame that is whole goes with it, or is let go of if it may not go any
    /// more.
    fn put(&mut self) -> bool {
        if !self.s.studio.may_put() {
            if !self.s.whole || self.busy == Some(true) {
                return false;
            }
            self.s.studio.drop_frame();
            self.s.whole = false;
            self.saw("a frame that is dropped");
            return true;
        }
        let arrow = self.s.studio.arrow();
        let drawn = self.layer.drawn(arrow);
        let wants = self.s.whole || self.s.easel.real.wants_put(drawn);
        if self.busy.is_some() || !(wants || self.layer.wants(arrow)) {
            return false;
        }
        let hides = self.layer.before(arrow);
        self.points(hides);
        self.s.easel.put(drawn, &mut self.glass);
        // Between the two the screen is as somebody may see it.
        let both = self.pointer.is_some() && self.s.easel.blocked.contains(&true);
        assert!(!both, "a pointer beside the block");
        let shows = self.layer.after(arrow);
        self.points(shows);
        self.layer.told(arrow);
        if self.has_layer {
            let on_it = self.pointer.map(|(x, y)| (x as i32, y as i32));
            assert_eq!(on_it, arrow, "the layer");
            assert_eq!(drawn, None);
        }
        if !self.open {
            self.nobodys_but_the_managers();
        }
        if arrow.is_some() {
            assert!(!self.s.easel.blocked.contains(&true), "never both");
            self.saw("an arrow on the glass");
        }
        self.busy = Some(self.s.whole);
        true
    }

    /// The driver hears of the pointer.
    fn points(&mut self, told: Option<Pointer>) {
        let Some(Pointer { x, y, shown }) = told else {
            return;
        };
        assert!(self.has_layer, "without a layer nothing is said");
        self.pointer = shown.then_some((x, y));
        self.saw(if shown {
            "a pointer"
        } else {
            "a pointer that goes"
        });
    }

    /// The driver has taken it.
    fn release(&mut self) -> bool {
        let Some(frame) = self.busy.take() else {
            return false;
        };
        if frame {
            self.on_glass = self.in_frame.clone();
            self.s.present();
            self.hear();
        }
        true
    }

    /// A movement is seen as soon as the glass can be written, whatever the
    /// documents do, unless the block has to go first.
    fn move_at_once(&mut self) {
        self.release();
        self.point();
        self.talk();
        self.time(0);
        let studio = &self.s.studio;
        if studio.front_has_block() || !studio.may_put() || self.person.moved.is_none() {
            return;
        }
        let rounds = self.s.studio.rounds();
        self.put();
        let real = self.s.easel.with_arrow(self.layer.drawn(self.person.at));
        assert!(self.glass.pixels == real, "it is there without a turn");
        if self.has_layer {
            let at = self.person.at.map(|(x, y)| (x as u32, y as u32));
            assert_eq!(self.pointer, at, "on the layer too");
        }
        assert_eq!(self.s.studio.rounds(), rounds);
        self.saw("a movement at once");
    }

    // ---- A run -------------------------------------------------------------

    fn step(&mut self) {
        match self.r.below(100) {
            0..12 => self.create(),
            12..16 => self.end(),
            16..22 => self.resize(),
            22..36 => self.arrange(),
            36..52 => self.draw(),
            52..66 => self.scroll(),
            66..72 => self.hostile(),
            72..86 => self.sane(),
            86..88 => {
                self.saw("a press");
                self.press();
            }
            88 => {
                let size = self.some_size();
                self.s.desk.set_screen(size);
                self.person.on(size);
            }
            89 | 90 => self.point(),
            91 => self.move_at_once(),
            92 => self.type_a(),
            93..98 => self.set_cursor(),
            _ => {}
        }
        if !self.r.one_in(3) {
            self.talk();
        }
        // A slow driver, or a quick one.
        let slow = 1 + self.r.below(6);
        for _ in 0..self.r.below(8) {
            if self.r.one_in(2) {
                let by = self.r.below(SECOND / 3);
                self.time(by);
            }
            self.turn();
            if self.r.one_in(2) {
                self.put();
            }
            if self.r.one_in(slow) {
                self.release();
            }
        }
    }

    /// In the end each surface that is shown shows its last change.
    fn rest(&mut self) {
        for i in 0.. {
            assert!(i < stage::PATIENCE, "it never comes to rest");
            self.talk();
            self.time(0);
            if self.turn() == Turn::Idle && !self.put() && !self.release() {
                break;
            }
        }
        // The front has what is to be there now.
        assert_eq!(self.s.easel.block, self.block());
        let arrow = self.person.moved.and(self.person.at);
        let drawn = self.layer.drawn(arrow);
        assert!(self.glass.pixels == self.s.easel.with_arrow(drawn));
        if self.has_layer {
            assert_eq!(self.pointer.is_some(), arrow.is_some());
        }
        let root = self.root;
        for s in self.all() {
            let d = self.s.desk.describe(s).unwrap();
            let seen = self.named.contains(&s) && self.may_show(s);
            if Some(s) != root && !seen {
                continue;
            }
            let last = self.numbers[&s].keys().next_back().copied();
            assert_eq!(d.shown, last.unwrap_or(0), "surface {s}");
            let document = self.s.studio.document(s).unwrap();
            assert!(!document.damaged());
            if Some(s) != root {
                let new = self.s.easel.fresh(&document.log, None, d.size);
                assert_eq!(new, self.s.easel.want[&s].pixels, "surface {s}");
            }
        }
    }
}

/// A pixel in this hue, however strong.
fn is_of(pixel: [u8; 4], hue: [bool; 3]) -> bool {
    let [b, g, r, rest] = pixel;
    let strong = r.max(g).max(b);
    let want = hue.map(|has| if has { strong } else { 0 });
    [r, g, b] == want && rest == 0
}

#[test]
fn every_pixel_is_whose_it_should_be() {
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
            let moves = run.s.easel.real.moves();
            *run.seen.entry("pixels that were moved").or_default() += moves;
            run.seen
        });
        let Ok(of_run) = told else {
            panic!("seed {seed}")
        };
        for (what, n) in of_run {
            *seen.entry(what).or_default() += n;
        }
    }
    println!("{seen:#?}");
    for what in [
        "a bad batch",
        "a batch",
        "a batch past a limit",
        "a frame that is dropped",
        "a frame while clients are hidden",
        "a frame with surfaces",
        "a move",
        "a block over a surface",
        "a block over the root",
        "a movement at once",
        "a pad",
        "a press",
        "a pointer",
        "a pointer that goes",
        "an arrow on the glass",
        "an arrow that waits for the block to go",
        "an end",
        "an entry",
        "pixels that were moved",
        "shown",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 50), "{what}: {seen:?}");
    }
}

/// A client's picture that is whole when the attention key goes down, and that
/// nobody has seen, never comes to the glass. Nor do those that were there, if the
/// display's driver was away and the whole screen is to be written again. The
/// next frame waits for neither.
#[test]
fn nothing_from_before_the_attention_key_is_put_after_it() {
    const PAPER: [u8; 4] = [0x77; 4];
    for was_seen in [false, true] {
        let mut s: Stage<Watched> = Stage::new(Wall::new(), SCREEN);
        s.open();
        let all = PixelRect::new(0, 0, 160, 120);
        let is_its = |p: &[u8; 4]| *p != [0; 4] && is_of(*p, hue(3));
        let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
        let client = s.make(1, Kind::Window, SCREEN).unwrap();
        s.change(root, &shows(1, client, all)).unwrap();
        s.rest();
        let ops = rect(1, all, color(hue(3), 200));
        assert_eq!(s.send(client, &octets(&ops)), Err(Refusal::Checking));
        for i in 0.. {
            assert!(i < stage::PATIENCE, "no frame has the client's picture");
            s.talk();
            s.step();
            if s.easel.front.all.iter().all(is_its) {
                break;
            }
            s.present();
        }
        assert!(s.whole && s.studio.may_put());
        let mut glass = Paper::new(SCREEN);
        if was_seen {
            s.easel.put(None, &mut glass);
            s.present();
            // The driver is another one, which knows nothing of it.
            s.easel.real.again();
            glass = Paper::new(SCREEN);
        }
        s.press();
        s.talk();
        for i in 0.. {
            assert!(i < stage::PATIENCE, "no frame comes");
            if s.studio.may_put() {
                break;
            }
            assert!(s.easel.real.wants_put(None), "the glass lacks all of it");
            if s.whole {
                s.studio.drop_frame();
                s.whole = false;
            }
            assert_ne!(s.step(), Turn::Idle, "it waits for nobody");
        }
        s.easel.put(None, &mut glass);
        let there = |p: &[u8; 4]| *p != PAPER && !is_its(p);
        assert!(glass.pixels.all.iter().all(there), "{was_seen}");
        // Dropped once it may be put, a frame stays.
        s.studio.drop_frame();
        assert!(s.present());
        assert_eq!(s.studio.placed().collect::<Vec<_>>(), [client]);
    }
}

/// The console's letters are all as wide. There are three sizes, and a font is
/// the nearest of them.
#[test]
fn a_text_is_measured_in_real_letters() {
    let wall = Wall::new();
    let empty = Watched::new(
        Size {
            width: 1,
            height: 1,
        },
        false,
    );
    let measure = |size, text: &str, at| {
        let font = Font {
            size,
            ..Font::INITIAL
        };
        empty.measure(font, text, at, &wall)
    };
    let wide = |size| measure(size, "a", None).width;
    let (small, middle, large) = (wide(16 * PIXEL), wide(24 * PIXEL), wide(32 * PIXEL));
    assert!(0 < small && small < middle && middle < large);
    for (size, one) in [
        (16 * PIXEL, small),
        (24 * PIXEL, middle),
        (32 * PIXEL, large),
        (Fixed::MIN, small),
        (0, small),
        (19 * PIXEL, small),
        (21 * PIXEL, middle),
        (Fixed::MAX, large),
    ] {
        assert_eq!(measure(size, "", None).width, 0);
        let line = measure(size, "seven letters", Some(6 * one + one / 4));
        assert_eq!((line.width, line.letter), (13 * one, Some(6)), "{size}");
    }
    for weight in [0, 1, 1000, u16::MAX] {
        for family in [FontFamily::Mono, FontFamily::Sans] {
            let size = 16 * PIXEL;
            let font = Font {
                family,
                size,
                weight,
            };
            assert_eq!(empty.measure(font, "a", None, &wall).width, small);
        }
    }
}
