// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both halves with real documents and pictures: a window
//! manager that places, moves, resizes and closes, types a passphrase and
//! opens the screen again, and clients that draw, send nonsense and end.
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
//! What reaches the screen is what the front lacks to it, copied as the program
//! does, and it must be the whole front.
//!
//! The runs say what they reached.

mod stage;
mod wall;

use std::collections::{BTreeMap, BTreeSet};

use aspis_display_svg::{
    Document, Kind, MANAGER, Mode, NotDone, Refusal, Size, ToDesk, ToStudio, Turn, Unchanged,
};
use aspis_raster::{Color, PixelRect};
use aspis_svg::{Attribute, Ink, Kind as Shape, List, Op, Segment, Step};
use stage::{DM, Random, Stage, create, insert, line, n, octets, rect, set, shows};
use wall::{Wall, Watched};

const STEPS: u32 = 150;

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
    next_items: Option<Vec<Item>>,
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
    /// What is on the screen.
    glass: Vec<[u8; 4]>,
    size: Size,
    /// How many batches of each surface are on it and in which size, and in the
    /// frame that waits, with the epoch.
    on_glass: (u64, BTreeMap<u64, (usize, Size)>),
    in_frame: (u64, BTreeMap<u64, (usize, Size)>),
    pad_epochs: BTreeSet<u64>,
    seen: BTreeMap<&'static str, u64>,
}

impl Run {
    fn new(seed: u64) -> Self {
        let mut s = Stage::new(Wall::new(), SCREEN);
        s.listens = true;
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
            glass: vec![],
            size: SCREEN,
            on_glass: (0, BTreeMap::new()),
            in_frame: (0, BTreeMap::new()),
            pad_epochs: BTreeSet::new(),
            seen: BTreeMap::new(),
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
        self.next_items = Some(items);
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
            Mode::Locked => return self.s.press(),
            Mode::Pressed => self.of_kind(Kind::Pad),
            Mode::Waiting { .. } => return self.arrange(),
            Mode::Entry { .. } => {
                self.saw("an entry");
                self.of_kind(Kind::Window)
            }
            Mode::Open => return,
        };
        if let Some(to) = self.r.of(&to) {
            self.s.desk.focus(DM, Some(to)).unwrap();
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
            if let Some(items) = self.next_items.take() {
                self.items = items;
            }
            self.name();
        }
    }

    fn talk(&mut self) {
        while self.s.desk.next_ended().is_some() {}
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
                        self.next_items = None;
                    }
                }
                ToStudio::Resize { surface, .. } if Some(surface) == self.root => self.name(),
                ToStudio::Show { clients, epoch } => {
                    (self.open, self.epoch) = (clients, epoch);
                }
                ToStudio::Screen { size } => {
                    self.size = size;
                    let pixels = size.width as usize * size.height as usize;
                    self.glass = vec![[0x77; 4]; pixels];
                    // A frame of the old size is no use to anybody, but the
                    // program says that it is done.
                    self.in_frame.1.clear();
                    self.on_glass.1.clear();
                }
                _ => {}
            }
        }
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
        for pixel in &self.glass {
            assert!(hues.iter().any(|h| is_of(*pixel, *h)), "{pixel:?}");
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
        let mut colored = 0;
        for (y, row) in wall.rows() {
            for (x, pixel) in (0..).zip(row.as_chunks::<4>().0) {
                let inside = !size
                    .intersect(&PixelRect::new(x, y, x + 1, y + 1))
                    .is_empty();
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
        if colored > 0 {
            self.saw("a frame with surfaces");
        }
        if !self.open {
            self.saw("a frame while clients are hidden");
        }
    }

    fn turn(&mut self) -> Turn {
        let turn = self.s.step();
        self.sync();
        self.hear();
        if matches!(turn, Turn::Frame { .. }) {
            self.owners();
            let wall = &self.s.easel;
            let whole = |(s, w): (&u64, &wall::Want)| {
                let size = Size {
                    width: w.pixels.width as u32,
                    height: w.pixels.height as u32,
                };
                w.whole.then_some((*s, (w.batches, size)))
            };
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

    /// The program copies what the screen lacks.
    fn present(&mut self) -> bool {
        if !self.s.whole {
            return false;
        }
        let real = &mut self.s.easel.real;
        let width = self.size.width as i32;
        for part in real.lacks().rects() {
            for y in part.y0..part.y1 {
                let at = |x: i32| (y * width + x) as usize;
                let row = real.front(y, part.x0, part.x1);
                self.glass[at(part.x0)..at(part.x1)].copy_from_slice(row.as_chunks().0);
            }
        }
        real.handed_over();
        assert!(real.lacks().is_empty());
        let screen: Vec<_> = self.s.easel.rows().flat_map(|(_, row)| row).collect();
        assert!(screen.into_iter().eq(self.glass.as_flattened()));
        self.on_glass = self.in_frame.clone();
        self.s.present();
        self.hear();
        true
    }

    // ---- A run -------------------------------------------------------------

    fn step(&mut self) {
        match self.r.below(100) {
            0..12 => self.create(),
            12..16 => self.end(),
            16..22 => self.resize(),
            22..36 => self.arrange(),
            36..66 => self.draw(),
            66..72 => self.hostile(),
            72..86 => self.sane(),
            86..88 => {
                self.saw("a press");
                self.s.press();
            }
            88 => {
                let size = self.some_size();
                self.s.desk.set_screen(size);
            }
            _ => {}
        }
        if !self.r.one_in(3) {
            self.talk();
        }
        for _ in 0..self.r.below(8) {
            self.turn();
            if self.r.one_in(3) {
                self.present();
            }
        }
    }

    /// In the end each surface that is shown shows its last change.
    fn rest(&mut self) {
        for i in 0.. {
            assert!(i < stage::PATIENCE, "it never comes to rest");
            self.talk();
            if self.turn() == Turn::Idle && !self.present() {
                break;
            }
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
        "a frame while clients are hidden",
        "a frame with surfaces",
        "a move",
        "a pad",
        "a press",
        "an end",
        "an entry",
        "shown",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 50), "{what}: {seen:?}");
    }
}

/// The console's letters are all as wide. There is one style so far, and every
/// number means it.
#[test]
fn a_text_is_measured_in_real_letters() {
    let wall = Wall::new();
    let measure = |style, text: &str, at| Watched::measure(style, text, at, &wall);
    let one = measure(0, "a", None).width;
    assert!(one > 0);
    for style in [0, 1, 77, u32::MAX] {
        assert_eq!(measure(style, "", None).width, 0);
        let line = measure(style, "seven letters", Some(6 * one + one / 4));
        assert_eq!((line.width, line.letter), (13 * one, Some(6)));
    }
}
