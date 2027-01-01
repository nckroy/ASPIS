// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of SVG documents, `svg-operations` (C44a; ADR 0010, rules 7, 10
//! and 11; ADR 0068, rules 1, 4 and 5): any batches of operations, with
//! drawings, resizes and searches between them, over `aspis-svg`.
//!
//! An input is a header of [`HEAD`] octets, the setting, the width and the
//! height, and then what is done, one thing after another ([`act`]). Octets
//! that are missing count as 0. A batch is its length in 2 octets, and its
//! octets in the wire encoding of `aspis.surface`'s operations.
//!
//! What is held:
//!
//! - **Nothing panics,** and nothing is refused that is fine: the document says
//!   what the simple model of `crates/svg/tests/common` says, which shares no
//!   code with it: the tree, the styles, the places, the boxes, or the same
//!   error at the same place.
//! - **A batch is done as a whole or not at all.** One that is refused or taken
//!   back leaves the tree, the damage, the octets and the work as they were.
//! - **A repaired picture is the one from nothing,** octet for octet, wherever
//!   the drawing stopped, whatever its budget, and whatever came in between.
//!   The model draws each element on the whole screen, one after another. Its
//!   small paths come from the drawing library's own slow model. No pixel
//!   changes outside of those that are said to be drawn. The same with the
//!   pixels that only moved taken from the picture before.
//! - **The work is what was said.** A call passes its budget by less than the
//!   largest piece, and a drawing takes at most two and a half times the
//!   document's work. Batches take no more steps than a bound from the number
//!   of operations and elements alone.
//! - **The topmost element** at a place is the model's.
//! - **The same while fonts come and go** ([`setting::FONTS`]): the picture is
//!   the one that it had if they had been there from the start. The model has no
//!   boxes for letters that are drawn from outlines, so the document is held to
//!   one that is made at once, and nothing is looked for at a place.
//!
//! Its judge takes any document behind [`Subject`], so `tests/oracles.rs` can
//! hand it wrong ones and show that each is seen.

use std::collections::BTreeSet;

use aspis_display_svg::batch::{self, Sent};
use aspis_raster::{
    Canvas, Color, Error, FillRule, Mask, Num, Opacity, Paint, Path, PixelRect, Point, Raster,
    Renderer, Transform,
};
use aspis_svg::{
    Ask, Attribute, Batch, Bound, Console, Display, Document, Face, Families, FontFamily, Generic,
    Glyph, Glyphs, Handle, Hit, Ink, Kind, Letter, Letters, Line, List, Making, Name, Op, Painted,
    Pen, Placed, Price, Problem, ROOT, Refused, Rule, SEARCH, Scroll, Segment, Size, Stand, Step,
    Surfaces, TextAnchor, Tools, ViewBox, Visibility, WhiteSpace, limits, work,
};
use common::{
    State,
    change::Change,
    draw::{Inked, Pads, Picture, draw},
    grown::Grown,
    letters::console,
    model::{Model, No},
    n, p,
    same::{compare, topmost},
    state,
};

use crate::raster_target::{blend, lines, model};

#[path = "../../../crates/svg/tests/common/mod.rs"]
mod common;

/// The longest input: a text that is an octet too long, and some more.
pub const SVG_MAX: usize = 5 * 1024;
/// The most heap at once, in MiB: three renderers of 1 MiB each, of which the
/// model has one for a letter's picture, the longest path's 400 KiB, five pictures
/// of 260 KB, and the documents.
pub const HEAP_MIB: u32 = 10;
/// The header's length.
pub const HEAD: usize = 3;
/// The most things that are done.
const ACTS: usize = 24;
/// The most work of all drawings of an input, in units. What is over that isn't
/// drawn, so that a run stays short.
const DEAR: u64 = 10_000;
/// The most lines times pixels that the slow model looks at.
const MODELED: usize = 100_000;

/// The header's first octet.
pub mod setting {
    /// The document may show surfaces.
    pub const SHOWS: u8 = 1;
    /// The console's letters, and not those that are each of another width.
    pub const CELLS: u8 = 2;
    /// Whoever draws moves the pixels that only moved, and draws the rest.
    pub const MOVES: u8 = 4;
    /// The letters of fonts that come and go, whatever is said of cells.
    pub const FONTS: u8 = 8;
}

/// What is done: an octet's lower four bits, modulo [`act::COUNT`].
pub mod act {
    /// A batch that is kept.
    pub const KEEP: u8 = 0;
    /// One that is prepared and taken back.
    pub const BACK: u8 = 1;
    /// A width and a height, an octet each.
    pub const RESIZE: u8 = 2;
    /// A rectangle that is to be drawn again: its corner and its size.
    pub const REDRAW: u8 = 3;
    /// A budget, an octet that is squared, and how many calls, 0 for all.
    pub const PAINT: u8 = 4;
    pub const DROP: u8 = 5;
    /// A place, two numbers of 2 octets in 1/256 of a pixel.
    pub const HIT: u8 = 6;
    /// What there is of fonts: an octet over 63 is another set of families, and
    /// any other one a block of letters in one of them.
    pub const FONTS: u8 = 7;
    pub const COUNT: u8 = 8;
    /// A batch has little room: 2 octets, in units of 16 octets, before it.
    pub const ROOM: u8 = 0x80;
}

/// What `svg-operations` reaches: why a batch is refused, and what became of
/// the document and its picture.
pub const SVG_KINDS: &[&str] = &[
    "malformed",
    "no-such-element",
    "element-exists",
    "not-allowed",
    "bad-value",
    "loop",
    "unsupported",
    "too-large",
    "over-levels",
    "over-work",
    "over-faces",
    "no-room",
    "kept",
    "taken-back",
    "resized",
    "asked",
    "painted",
    "stopped",
    "dropped",
    "overtaken",
    "other-letters",
    "a-part",
    "several-parts",
    "too-dear",
    "modeled",
    "moved",
    "surface",
    "hit",
    "hit-surface",
    "hit-nothing",
];

/// Why a batch is refused. An input is too short for some of the other limits,
/// and the interface lets no client say what is past the rest. A kind without a
/// name here is a finding.
fn kind(refused: &Refused) -> &'static str {
    match refused {
        Refused::Bad { problem, .. } => match problem {
            Problem::Malformed => "malformed",
            Problem::NoSuchElement => "no-such-element",
            Problem::ElementExists => "element-exists",
            Problem::NotAllowed => "not-allowed",
            Problem::BadValue => "bad-value",
            Problem::Loop => "loop",
            Problem::Unsupported => "unsupported",
            Problem::TooLarge => "too-large",
            other => panic!("no input should come to this: {other:?}"),
        },
        Refused::Over { bound, .. } => match bound {
            Bound::Levels => "over-levels",
            Bound::Work => "over-work",
            Bound::Faces => "over-faces",
            other => panic!("no input should come to this: {other:?}"),
        },
        Refused::Memory { .. } => "no-room",
        other => panic!("no input should come to this: {other:?}"),
    }
}

/// The letters of a run.
pub enum Font {
    Cells(Console<'static>),
    Inked(Inked),
    Grown(Box<Grown>),
}

impl Font {
    fn new(setting: u8) -> Self {
        if setting & setting::FONTS != 0 {
            Self::Grown(Box::default())
        } else if setting & setting::CELLS != 0 {
            Self::Cells(console())
        } else {
            Self::Inked(Inked::default())
        }
    }

    fn letters(&self) -> &dyn Letters {
        match self {
            Self::Cells(letters) => letters,
            Self::Inked(letters) => letters,
            Self::Grown(letters) => &**letters,
        }
    }

    fn change(&mut self, what: u8) {
        if let Self::Grown(letters) = self {
            match what {
                0..64 => letters.comes(u16::from(what % 6) + 2, u32::from(what / 6)),
                _ => letters.set_families(what.into()),
            }
        }
    }
}

impl Letters for Font {
    fn now(&self) -> Stand {
        self.letters().now()
    }

    fn face(&self, ask: &Ask<'_>) -> Face {
        self.letters().face(ask)
    }

    fn line(&self, face: Face) -> Line {
        self.letters().line(face)
    }

    fn letter(&self, face: Face, letter: char) -> Letter {
        self.letters().letter(face, letter)
    }

    fn making(&self, face: Face, block: u32) -> Making {
        self.letters().making(face, block)
    }
}

impl Glyphs for Font {
    fn glyph(&mut self, face: Face, letter: char, pen: &mut Pen<'_>) -> Option<Glyph<'_>> {
        match self {
            Self::Cells(letters) => letters.glyph(face, letter, pen),
            Self::Inked(letters) => letters.glyph(face, letter, pen),
            Self::Grown(letters) => letters.glyph(face, letter, pen),
        }
    }

    fn outline(&mut self, face: Face, letter: char, path: &mut Path) -> bool {
        match self {
            Self::Grown(letters) => letters.outline(face, letter, path),
            _ => false,
        }
    }
}

/// A document that is judged.
pub trait Subject {
    fn new(size: Size, shows: bool) -> Self;
    fn document(&self) -> &Document;
    /// Does a batch, and keeps it or takes it back.
    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        keep: bool,
        letters: &dyn Letters,
    ) -> Result<Price, Refused>;
    fn resize(&mut self, size: Size, letters: &dyn Letters);
    /// The letters are others. Answers whether it looks different.
    fn refresh(&mut self, letters: &dyn Letters) -> bool;
    fn redraw(&mut self, pixels: PixelRect);
    fn drop_paint(&mut self);
    /// Begins a drawing with pixels that are to be moved, if there are some.
    fn begin(&mut self) -> Option<Scroll>;
    fn paint(
        &mut self,
        tools: &mut Tools<Font>,
        surfaces: &mut dyn Surfaces,
        canvas: &mut Canvas<'_>,
        budget: u32,
    ) -> Painted;
    fn hit(&self, tools: &mut Tools<Font>, at: Point) -> Option<Hit>;
    /// The surfaces that are shown, from the lowest to the topmost.
    fn shown(&self) -> Vec<Placed>;
}

impl Subject for Document {
    fn new(size: Size, shows: bool) -> Self {
        Self::new(size, shows)
    }

    fn document(&self) -> &Document {
        self
    }

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        keep: bool,
        letters: &dyn Letters,
    ) -> Result<Price, Refused> {
        let prepared = self.prepare(&Sent(batch), room, letters)?;
        let price = prepared.price();
        if keep {
            prepared.keep();
        }
        Ok(price)
    }

    fn resize(&mut self, size: Size, letters: &dyn Letters) {
        self.resize(size, letters);
    }

    fn refresh(&mut self, letters: &dyn Letters) -> bool {
        self.refresh(letters)
    }

    fn redraw(&mut self, pixels: PixelRect) {
        self.redraw(pixels);
    }

    fn drop_paint(&mut self) {
        self.drop_paint();
    }

    fn begin(&mut self) -> Option<Scroll> {
        self.begin()
    }

    fn paint(
        &mut self,
        tools: &mut Tools<Font>,
        surfaces: &mut dyn Surfaces,
        canvas: &mut Canvas<'_>,
        budget: u32,
    ) -> Painted {
        self.paint(tools, surfaces, canvas, budget)
    }

    fn hit(&self, tools: &mut Tools<Font>, at: Point) -> Option<Hit> {
        self.hit(tools, at)
    }

    fn shown(&self) -> Vec<Placed> {
        let mut shown = Vec::new();
        self.placed(&mut |one| shown.push(one));
        shown
    }
}

/// The drawing library, but for paths that are small enough for its slow model:
/// those are worked out by that, each pixel by itself.
struct Slow {
    raster: Raster,
    modeled: bool,
}

impl Renderer for Slow {
    fn fill_path(
        &mut self,
        canvas: &mut Canvas<'_>,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        paint: &Paint,
    ) -> Result<(), Error> {
        let area = canvas.clip();
        if path.len() <= 16 && !path.is_empty() {
            let lines = lines::lines(path, transform);
            if lines.len() * area.area() as usize <= MODELED {
                self.modeled = true;
                let format = canvas.format();
                let parts = model::parts(&lines, rule, area);
                let width = area.width() as usize;
                for (row, y) in parts.chunks(width.max(1)).zip(area.y0..) {
                    let pixels = canvas.row(y, area.x0, area.x1);
                    for (pixel, &part) in pixels.iter_mut().zip(row) {
                        *pixel = blend(paint, format, *pixel, part as u64, model::FULL as u64);
                    }
                }
                return Ok(());
            }
        }
        self.raster.fill_path(canvas, path, transform, rule, paint)
    }

    fn cover_path(
        &mut self,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        area: PixelRect,
        cover: &mut [u8],
    ) -> Result<(), Error> {
        self.raster.cover_path(path, transform, rule, area, cover)
    }

    fn bounds(&self, path: &Path, transform: &Transform) -> PixelRect {
        self.raster.bounds(path, transform)
    }

    fn cost(&self, path: &Path, transform: &Transform, clip: PixelRect) -> u64 {
        self.raster.cost(path, transform, clip)
    }

    fn draw_mask(
        &mut self,
        canvas: &mut Canvas<'_>,
        mask: &Mask<'_>,
        x: i32,
        y: i32,
        paint: &Paint,
    ) {
        self.raster.draw_mask(canvas, mask, x, y, paint);
    }
}

/// The octets of an input, one after another. Past the end they are 0.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn octet(&mut self) -> u8 {
        self.some(1).first().copied().unwrap_or(0)
    }

    /// As many as there are.
    fn some(&mut self, count: usize) -> &'a [u8] {
        let (first, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        first
    }

    fn two(&mut self) -> u16 {
        u16::from_be_bytes([self.octet(), self.octet()])
    }

    fn size(&mut self) -> Size {
        Size {
            width: self.octet().into(),
            height: self.octet().into(),
        }
    }

    /// In 1/256 of a pixel.
    fn near(&mut self) -> Num {
        Num::from_raw(i32::from(self.two() as i16) * 16)
    }
}

/// Everything that a batch which isn't kept leaves alone.
fn all(document: &Document) -> (State, Vec<PixelRect>) {
    (state(document), document.damage().rects().to_vec())
}

/// The operations of a batch, up to the first that is malformed, each with its
/// place.
fn read(batch: &[u8]) -> (Vec<u32>, Vec<Change>, bool) {
    let (mut places, mut changes) = (Vec::new(), Vec::new());
    let done = Sent(batch).each(&mut |at, op| {
        places.push(at);
        changes.push(Change::of(&op));
        Ok(())
    });
    if let Err(refused) = &done {
        assert_eq!(kind(refused), "malformed");
        places.push(refused.at());
    }
    places.push(batch.len() as u32);
    (places, changes, done.is_err())
}

/// The most steps that a batch may take: those of `crates/svg/tests/hostile.rs`.
fn most_steps(changes: &[Change], octets: usize, elements: usize, rules: usize) -> u64 {
    let ops = changes.len() as u64;
    let elements = elements as u64 + ops;
    let is_move = |c: &&Change| matches!(c, Change::Insert(..));
    let moves = changes.iter().filter(is_move).count() as u64;
    let brought = changes.iter().map(|change| match change {
        Change::Sheet(rules) => rules.len(),
        _ => 0,
    });
    let rules = rules + brought.sum::<usize>();
    let moved = (moves * elements).min(limits::MOVED as u64);
    ops * 9 * 33 + elements * (8 + rules as u64) + moved + rules as u64 + octets as u64
}

/// A run: the document, the model of it, and their pictures.
struct Run<S> {
    subject: S,
    model: Model,
    fonts: bool,
    moves: bool,
    tools: Tools<Font>,
    /// The model's own letters and renderer.
    font: Font,
    slow: Slow,
    /// What is drawn on, what is shown, and what was drawn on when the drawing
    /// began.
    canvas: Picture,
    glass: Picture,
    before: Picture,
    /// Of the drawing in progress: its work and its calls. None without one.
    going: Option<(u64, u64)>,
    left: u64,
    kinds: BTreeSet<&'static str>,
}

impl<S: Subject> Run<S> {
    fn new(setting: u8, size: Size) -> Self {
        let shows = setting & setting::SHOWS != 0;
        Self {
            subject: S::new(size, shows),
            model: Model::new(size, shows),
            fonts: setting & setting::FONTS != 0,
            moves: setting & setting::MOVES != 0,
            tools: Tools::new(Font::new(setting)).expect("room for the tools"),
            font: Font::new(setting),
            slow: Slow {
                raster: Raster::new().expect("room for a renderer"),
                modeled: false,
            },
            canvas: Picture::new(size),
            glass: Picture::new(size),
            before: Picture::new(size),
            going: None,
            left: DEAR,
            kinds: BTreeSet::new(),
        }
    }

    /// The document isn't as it was, so a drawing in progress is over.
    fn changed(&mut self) {
        if self.going.take().is_some() {
            self.kinds.insert("overtaken");
        }
    }

    fn batch(&mut self, batch: &[u8], room: Option<usize>, keep: bool) {
        let (places, changes, malformed) = read(batch);
        let (was, steps) = (
            all(self.subject.document()),
            self.subject.document().steps(),
        );
        let had = self.subject.document().octets();
        let rules = self.model.sheet.len();
        let elements = self.model.elements.len();
        let done = (self.subject).change(
            batch,
            room.unwrap_or(usize::MAX),
            keep,
            self.tools.letters(),
        );
        let took = self.subject.document().steps() - steps;
        // Doing it, and at most as much again to take it back.
        let most = 2 * most_steps(&changes, batch.len(), elements, rules);
        // And to look for what only moved: walks through the tree, and comparisons
        // of texts.
        let walks = 8 * (elements + changes.len()) as u64 + 5 * SEARCH;
        let most = most + if keep { walks } else { 0 };
        assert!(took <= most, "{took} steps, and {most} is the most");
        let mut next = self.model.clone();
        let expected = next.batch(&changes);
        let place = |i: usize| places[i];
        match &done {
            Ok(price) => {
                assert!(
                    expected.is_ok() && !malformed,
                    "{expected:?} of {changes:?}"
                );
                // It may take more already, and then it asks for none.
                let most = room.map_or(usize::MAX, |room| room.max(had));
                assert!(price.octets <= most, "too much room");
                self.kinds.insert(if keep { "kept" } else { "taken-back" });
                if keep {
                    let document = self.subject.document();
                    assert_eq!(price.octets, document.octets());
                    assert_eq!(price.work, document.work());
                    self.model = next;
                    self.compare("a kept batch");
                    self.changed();
                    return;
                }
            }
            Err(refused) => {
                self.kinds.insert(kind(refused));
                match (refused, expected) {
                    (Refused::Memory { .. }, _) => assert!(room.is_some(), "there is room"),
                    // The model doesn't know what drawing costs.
                    (Refused::Over { bound, at, .. }, Ok(())) => {
                        let known = matches!(bound, Bound::Work | Bound::Faces);
                        assert!(known && !malformed, "{refused:?}");
                        assert_eq!(*at as usize, batch.len(), "too much work");
                    }
                    (Refused::Bad { problem, at, .. }, Ok(())) => {
                        assert!(*problem == Problem::Malformed, "{refused:?}");
                        assert!(malformed && *at == place(changes.len()), "{refused:?}");
                    }
                    // What is only seen at the end isn't met before what is
                    // malformed.
                    (Refused::Bad { problem, .. }, Err((at, _)))
                        if malformed && at == changes.len() =>
                    {
                        assert_eq!(*problem, Problem::Malformed);
                    }
                    (refused, Err((at, no))) => {
                        let is = match *refused {
                            Refused::Over { bound, maximum, .. } => {
                                No::Over(bound, maximum as usize)
                            }
                            Refused::Bad { problem, .. } => No::Bad(problem),
                            other => panic!("{other:?}"),
                        };
                        assert_eq!((refused.at(), is), (place(at), no), "{changes:?}");
                    }
                    (refused, Ok(())) => panic!("{refused:?}"),
                }
            }
        }
        assert_eq!(all(self.subject.document()), was, "a batch left something");
    }

    fn resize(&mut self, size: Size) {
        self.subject.resize(size, self.tools.letters());
        self.model.size = size;
        self.compare("another size");
        let document = self.subject.document();
        let all: Vec<_> = [PixelRect::sized(0, 0, size.width, size.height)]
            .into_iter()
            .filter(|all| !all.is_empty())
            .collect();
        assert_eq!(document.damage().rects(), all, "another size");
        self.canvas = Picture::new(size);
        self.glass = Picture::new(size);
        self.changed();
        self.kinds.insert("resized");
    }

    /// Begins a drawing with the pixels that only moved. The canvas has to be the
    /// last whole picture for that.
    fn moved(&mut self) {
        self.before = self.glass.clone();
        self.canvas = self.glass.clone();
        let Some(scroll) = self.subject.begin() else {
            return;
        };
        let (to, from, all) = (scroll.to, scroll.from(), self.canvas.all());
        assert!(!to.is_empty() && all.contains(&to), "{scroll:?}");
        assert!(all.contains(&from) && scroll.by != (0, 0), "{scroll:?}");
        for y in to.y0..to.y1 {
            let row = self.glass.row(from, y - scroll.by.1);
            let mut canvas = self.canvas.canvas();
            let pixels = canvas.row(y, to.x0, to.x1);
            pixels.as_flattened_mut().copy_from_slice(row);
        }
        self.kinds.insert("moved");
    }

    /// Draws with at most so many calls, and holds a picture that is whole to
    /// the model's.
    fn paint(&mut self, budget: u32, calls: usize) {
        let most = self.subject.document().work() * 5 / 2;
        if self.going.is_none() {
            if most > self.left || self.subject.document().work() > limits::WORK {
                self.kinds.insert("too-dear");
                return;
            }
            self.left -= most;
            self.before = self.canvas.clone();
            if self.moves {
                self.moved();
            }
        }
        let (mut spent, mut all) = self.going.take().unwrap_or((0, 0));
        for _ in 0..calls {
            let mut canvas = self.canvas.canvas();
            let painted = (self.subject).paint(&mut self.tools, &mut Pads, &mut canvas, budget);
            spent += u64::from(painted.work);
            all += 1;
            let largest = u64::from(budget.max(1)) + work::LARGEST;
            assert!(u64::from(painted.work) <= largest, "a piece is too large");
            // Each call's work is rounded up.
            assert!(spent <= most + all, "{spent} units, and {most} is the most");
            let damaged = self.subject.document().damaged();
            assert_eq!(damaged, !painted.done, "done or not");
            if painted.done {
                if all > 1 {
                    self.kinds.insert("stopped");
                }
                return self.done(&painted);
            }
            assert!(painted.drawn.is_empty(), "a part is said to be done");
            assert!(painted.work >= budget, "it stopped before its budget");
            // Each such call does a unit, so this ends.
            assert!(all <= most, "{all} calls, and it isn't done");
        }
        self.going = Some((spent, all));
    }

    fn done(&mut self, painted: &Painted) {
        let parts = painted.drawn.rects();
        assert!(parts.len() <= limits::DAMAGE);
        let mut drawn = self.before.clone();
        drawn.copy(&self.canvas, parts);
        assert_eq!(drawn.differs(&self.canvas), None, "outside of {parts:?}");
        self.glass.copy(&self.canvas, parts);
        let want = draw(&self.model, &mut self.font, &mut self.slow);
        assert_eq!(want.differs(&self.canvas), None, "not the picture");
        assert_eq!(want.differs(&self.glass), None, "not the picture shown");
        let area: u64 = parts.iter().map(PixelRect::area).sum();
        if area > 0 {
            self.kinds.insert("painted");
        }
        if area > 0 && area < self.canvas.all().area() {
            self.kinds.insert("a-part");
        }
        if parts.len() > 1 {
            self.kinds.insert("several-parts");
        }
    }

    /// There are other fonts, or more letters of them.
    fn other_letters(&mut self, what: u8) {
        self.tools.letters_mut().change(what);
        self.font.change(what);
        if self.subject.refresh(self.tools.letters()) {
            self.kinds.insert("other-letters");
            self.changed();
        }
        assert!(!self.subject.refresh(self.tools.letters()), "once more");
        self.compare("other letters");
    }

    /// The document tells what the model does.
    fn compare(&self, when: &str) {
        let (document, letters) = (self.subject.document(), self.tools.letters());
        if self.fonts {
            self.made_at_once();
        } else {
            compare(document, &self.model, letters, when);
        }
    }

    /// The same document made at once is the same.
    fn made_at_once(&self) {
        let document = self.subject.document();
        let letters = self.tools.letters();
        let mut fresh = S::new(self.model.size, self.model.shows);
        let batch = common::change::with_ops(&self.model.anew(), write);
        let made = fresh.change(&batch, usize::MAX, true, letters);
        if let Err(Refused::Over { bound, .. }) = made
            && matches!(bound, Bound::Work | Bound::Faces)
        {
            // Another size or other letters made it so dear.
            let dear = document.work() > limits::WORK || bound == Bound::Faces;
            assert!(dear, "made at once: {made:?}");
            return;
        }
        assert!(made.is_ok(), "made at once: {made:?}");
        let (fresh, is) = (state(fresh.document()), state(document));
        assert_eq!((fresh.tree, fresh.work), (is.tree, is.work), "made at once");
    }

    fn hit(&mut self, at: Point) {
        let is = self.subject.hit(&mut self.tools, at);
        if self.fonts {
            return;
        }
        let (x, y) = (at.x.raw() >> 12, at.y.raw() >> 12);
        let size = self.model.size;
        let inside = PixelRect::sized(0, 0, size.width, size.height).contains(&PixelRect::new(
            x,
            y,
            x + 1,
            y + 1,
        ));
        let want = inside
            .then(|| topmost(&self.model, self.tools.letters(), &mut self.slow, x, y))
            .flatten();
        let said = is.map(|hit| (hit.element, hit.shows.map(|inside| inside.surface)));
        assert_eq!(said, want, "at {x}, {y}");
        if let Some(inside) = is.and_then(|hit| hit.shows) {
            // From the corner of the box that the model has too.
            let element = want.map_or(ROOT, |(element, _)| element);
            let covers = self.model.seen(self.tools.letters())[&element].covers;
            let from = |v: Num, corner: i32| i64::from(v.raw()) - (i64::from(corner) << 12);
            let place = (from(at.x, covers.x0), from(at.y, covers.y0));
            let capped = |v: i64| v.min(i32::MAX.into()) as i32;
            let said = (inside.at.x.raw(), inside.at.y.raw());
            assert_eq!(said, (capped(place.0), capped(place.1)), "in a surface");
        }
        self.kinds.insert(match is {
            None => "hit-nothing",
            Some(Hit { shows: None, .. }) => "hit",
            Some(_) => "hit-surface",
        });
    }

    fn act(&mut self, input: &mut Input<'_>) {
        let which = input.octet();
        match (which & 0x0f) % act::COUNT {
            keep @ (act::KEEP | act::BACK) => {
                let room = (which & act::ROOM != 0).then(|| usize::from(input.two()) * 16);
                let len = input.two().into();
                self.batch(input.some(len), room, keep == act::KEEP);
            }
            act::RESIZE => {
                let size = input.size();
                self.resize(size);
            }
            act::REDRAW => {
                let mut corner = || i32::from(input.octet());
                let (x, y) = (corner() - 8, corner() - 8);
                let asked = PixelRect::new(x, y, x + corner(), y + corner());
                self.subject.redraw(asked);
                let rect = asked.intersect(&self.canvas.all());
                let damage = self.subject.document().damage().rects();
                let covers = damage.iter().any(|one| one.contains(&rect));
                assert!(covers || rect.is_empty(), "{rect:?} isn't drawn again");
                self.changed();
                self.kinds.insert("asked");
            }
            act::PAINT => {
                let budget = u32::from(input.octet()).pow(2);
                let calls = match input.octet() {
                    0 => usize::MAX,
                    calls => calls.into(),
                };
                self.paint(budget, calls);
            }
            act::DROP => {
                self.subject.drop_paint();
                if self.going.take().is_some() {
                    self.kinds.insert("dropped");
                }
            }
            act::FONTS => {
                let what = input.octet();
                self.other_letters(what);
            }
            _ => {
                let at = Point::new(input.near(), input.near());
                self.hit(at);
            }
        }
    }

    /// The surfaces in their order, a last drawing, and the same document made
    /// at once.
    fn end(mut self) -> Vec<&'static str> {
        let shown = self.subject.shown();
        let seen = self.model.seen(self.tools.letters());
        let want = self.model.order().into_iter().filter_map(|element| {
            let one = &self.model.elements[&element];
            let (is, covers) = (one.kind == Kind::Surface, seen.get(&element)?.covers);
            let surface = one.set.get(&Name::Surface);
            let surface = surface.map_or(0, common::draw::surface_of);
            (is && !covers.is_empty()).then_some(Placed {
                element,
                surface,
                covers,
            })
        });
        assert_eq!(shown, want.collect::<Vec<_>>(), "the surfaces");
        if !shown.is_empty() {
            self.kinds.insert("surface");
        }
        self.paint(1_000, usize::MAX);
        if self.slow.modeled {
            self.kinds.insert("modeled");
        }
        self.made_at_once();
        self.kinds.into_iter().collect()
    }
}

/// The `svg-operations` target's entry.
pub fn svg_operations(data: &[u8]) {
    svg_kinds(data);
}

/// The kinds an input reaches.
pub fn svg_kinds(data: &[u8]) -> Vec<&'static str> {
    judge::<Document>(data)
}

/// Holds a document to all of the above, and says which kinds the input
/// reaches.
pub fn judge<S: Subject>(data: &[u8]) -> Vec<&'static str> {
    let mut input = Input(data);
    let setting = input.octet();
    let size = input.size();
    let mut run = Run::<S>::new(setting, size);
    for _ in 0..ACTS {
        if input.0.is_empty() {
            break;
        }
        run.act(&mut input);
    }
    run.end()
}

/// An input in the making.
/// The octets of a batch that a client can say.
fn write(ops: &[Op<'_>]) -> Vec<u8> {
    batch::write(ops).expect("the interface has a form for it")
}

#[derive(Clone)]
pub struct Seed(Vec<u8>);

impl Seed {
    /// Of 80 x 60 pixels.
    fn new(setting: u8) -> Self {
        Self(vec![setting, 80, 60])
    }

    fn act(mut self, octets: &[u8]) -> Self {
        self.0.extend_from_slice(octets);
        self
    }

    fn octets(self, which: u8, batch: &[u8]) -> Self {
        let len = u16::try_from(batch.len()).expect("a short batch");
        self.act(&[which]).act(&len.to_be_bytes()).act(batch)
    }

    fn keep(self, ops: &[Op<'_>]) -> Self {
        self.octets(act::KEEP, &write(ops))
    }

    fn back(self, ops: &[Op<'_>]) -> Self {
        self.octets(act::BACK, &write(ops))
    }

    fn paint(self, budget: u8, calls: u8) -> Self {
        self.act(&[act::PAINT, budget, calls])
    }

    /// At a pixel.
    fn hit(self, x: i8, y: i8) -> Self {
        self.act(&[act::HIT, x as u8, 0x80, y as u8, 0x80])
    }
}

const fn ink(r: u8, g: u8, b: u8, a: u8) -> Attribute<'static> {
    Attribute::Fill(Ink::Color(Color::rgba(r, g, b, a)))
}

const GOLD: Attribute<'static> = ink(240, 200, 40, 255);
const GLASS: Attribute<'static> = ink(40, 90, 200, 120);

fn set(element: Handle, value: Attribute<'_>) -> Op<'_> {
    Op::Set { element, value }
}

fn made<'a>(element: Handle, kind: Kind, into: Handle, values: &[Attribute<'a>]) -> Vec<Op<'a>> {
    let mut ops = vec![Op::Create { element, kind }];
    ops.extend(values.iter().map(|&value| Op::Set { element, value }));
    ops.push(Op::Insert {
        element,
        into,
        before: None,
    });
    ops
}

fn boxed(x: f64, y: f64, width: f64, height: f64) -> [Attribute<'static>; 4] {
    [
        Attribute::X(n(x)),
        Attribute::Y(n(y)),
        Attribute::Width(n(width)),
        Attribute::Height(n(height)),
    ]
}

fn rect(element: Handle, at: [f64; 4], color: Attribute<'static>) -> Vec<Op<'static>> {
    let [x, y, w, h] = at;
    let values = [&boxed(x, y, w, h)[..], &[color]].concat();
    made(element, Kind::Rect, ROOT, &values)
}

fn line(element: Handle, x: f64, y: f64, text: &str) -> Vec<Op<'_>> {
    let values = [Attribute::X(n(x)), Attribute::Y(n(y)), GOLD];
    let mut ops = made(element, Kind::Text, ROOT, &values);
    ops.push(Op::Text { element, text });
    ops
}

const LEAF: [Segment; 5] = [
    Segment::Move(Point::new(Num::from_raw(20_000), Num::from_raw(30_000))),
    Segment::Quad(
        Point::new(Num::from_raw(90_000), Num::from_raw(-9_000)),
        Point::new(Num::from_raw(150_000), Num::from_raw(61_111)),
    ),
    Segment::Cubic(
        Point::new(Num::from_raw(99_000), Num::from_raw(140_000)),
        Point::new(Num::from_raw(10_000), Num::from_raw(70_000)),
        Point::new(Num::from_raw(50_000), Num::from_raw(150_000)),
    ),
    Segment::Line(Point::new(Num::from_raw(7_777), Num::from_raw(99_999))),
    Segment::Close,
];

/// The generated seeds.
pub fn svg_seeds() -> Vec<(String, Vec<u8>)> {
    let new = || Seed::new(setting::SHOWS);
    let cells = || Seed::new(setting::SHOWS | setting::CELLS);
    let mut out: Vec<(&str, Seed)> = vec![
        ("empty", new()),
        (
            "no-size",
            Seed(vec![0, 0, 0]).keep(&rect(1, [0.0, 0.0, 9.0, 9.0], GOLD)),
        ),
    ];

    // Two windows with a line of text each, and what a person does with them.
    let mut windows = rect(1, [4.0, 5.0, 50.0, 40.0], GOLD);
    windows.extend(line(2, 6.0, 20.0, "one line"));
    windows.extend(rect(3, [30.0, 20.0, 45.0, 30.0], ink(30, 155, 0, 255)));
    windows.extend(rect(4, [31.0, 21.0, 40.0, 9.0], GLASS));
    let word = |text| Op::Text { element: 2, text };
    let steps = [Step::Translate(n(-9.0), n(4.0))];
    let moved = set(3, Attribute::Transform(List::new(&steps)));
    for (name, seed) in [("windows", cells()), ("windows-uneven", new())] {
        let seed = seed
            .keep(&windows)
            .paint(3, 0)
            .keep(&[word("one lines")])
            .paint(1, 0)
            .keep(&[moved])
            .paint(0, 0)
            .keep(&[word("on lines"), Op::Remove { element: 4 }])
            .hit(8, 16)
            .hit(40, 40)
            .hit(3, 10)
            .paint(2, 0);
        out.push((name, seed));
    }
    // Text that scrolls, in a group and from element to element, in one drawing
    // and in pieces, with something over it, and back again.
    let ground = rect(1, [0.0, 0.0, 80.0, 60.0], ink(20, 20, 60, 255));
    let says = [
        "first",
        "a second",
        "",
        "and third",
        "fourth",
        "5 more",
        "no 7",
    ];
    let scrolls = || Seed::new(setting::MOVES | setting::CELLS);
    let row = |i: usize| (i as Handle + 10, says[i % says.len()]);
    let mut group = ground.clone();
    group.extend(made(2, Kind::Group, ROOT, &[]));
    for i in 0..7 {
        let (element, text) = row(i);
        group.extend(line(element, 1.0, 12.0 + 15.0 * i as f64, text));
        group.push(Op::Insert {
            element,
            into: 2,
            before: None,
        });
    }
    let up = [-15.0, -30.0, -45.0].map(|y| [Step::Translate(n(0.0), n(y))]);
    let up = |i: usize| set(2, Attribute::Transform(List::new(&up[i])));
    let mut texts = ground;
    for i in 0..4 {
        let (element, text) = row(i);
        texts.extend(line(element, 1.0, 12.0 + 15.0 * i as f64, text));
    }
    let on = |by: usize| {
        let text = move |i: usize| Op::Text {
            element: row(i).0,
            text: row(i + by).1,
        };
        (0..4).map(text).collect::<Vec<_>>()
    };
    let over = rect(3, [20.0, 12.0, 30.0, 9.0], GLASS);
    out.push((
        "scrolls-by-its-group",
        scrolls()
            .keep(&group)
            .paint(200, 0)
            .keep(&[up(0)])
            .paint(200, 0)
            .keep(&over)
            .keep(&[up(2)])
            .paint(1, 2)
            .act(&[act::DROP])
            .keep(&[up(1)])
            .paint(1, 0),
    ));
    out.push((
        "scrolls-by-its-texts",
        scrolls()
            .keep(&texts)
            .paint(200, 0)
            .keep(&on(1))
            .paint(200, 0)
            .keep(&on(2))
            .back(&on(3))
            .act(&[act::REDRAW, 20, 20, 9, 9])
            .keep(&on(3))
            .paint(1, 2)
            .keep(&on(2))
            .paint(1, 0),
    ));
    // Families that come and go, and letters that come after they are wanted.
    let names = [List::new(&["A", "Bold"][..]), List::new(&["C"][..])];
    let generic = [Generic::Mono, Generic::Sans];
    let lists = [0, 1].map(|i| Families {
        names: names[i],
        generic: generic[i],
    });
    let mut fonts = vec![Op::Families(List::new(&lists))];
    fonts.extend(line(1, 2.0, 20.0, "first"));
    fonts.extend(line(2, 2.0, 40.0, "and more"));
    fonts.push(set(1, Attribute::FontFamily(FontFamily::List(0))));
    fonts.push(set(2, Attribute::FontFamily(FontFamily::List(1))));
    let large = set(2, Attribute::FontSize(n(60.0)));
    let turned = [Step::Rotate(n(10.0))];
    let turned = set(1, Attribute::Transform(List::new(&turned)));
    out.push((
        "fonts",
        Seed::new(setting::MOVES | setting::FONTS)
            .keep(&fonts)
            .paint(3, 0)
            .act(&[act::FONTS, 0b0100_0101])
            .paint(1, 2)
            .act(&[act::FONTS, 18])
            .paint(1, 2)
            .act(&[act::FONTS, 20])
            .paint(3, 0)
            .keep(&[large])
            .paint(1, 0)
            .back(&[turned])
            .keep(&[turned])
            .paint(2, 0)
            .act(&[act::FONTS, 0b0100_0010])
            .paint(9, 0)
            .keep(&[Op::Families(List::EMPTY)]),
    ));
    let mut many = Vec::new();
    for i in 0..=limits::FACES as Handle {
        many.extend(line(i + 1, 1.0, 9.0, "x"));
        many.push(set(i + 1, Attribute::FontSize(n(f64::from(i)))));
    }
    out.push(("too-many-faces", new().keep(&many).back(&many[1..])));
    let glass = rect(5, [1.0, 1.0, 78.0, 57.0], GLASS);
    out.push((
        "overtaken",
        cells()
            .keep(&windows)
            .paint(0, 1)
            .keep(&glass)
            .paint(1, 1)
            .back(&[Op::Remove { element: 1 }])
            .paint(1, 1)
            .act(&[act::REDRAW, 20, 20, 30, 30])
            .paint(1, 1)
            .act(&[act::DROP])
            .paint(0, 0),
    ));
    out.push((
        "asked",
        cells()
            .keep(&windows)
            .paint(9, 0)
            .act(&[act::REDRAW, 20, 20, 30, 30])
            .paint(1, 0),
    ));
    out.push((
        "other-sizes",
        cells()
            .keep(&windows)
            .paint(0, 2)
            .act(&[act::RESIZE, 120, 33])
            .paint(9, 0)
            .act(&[act::RESIZE, 0, 33])
            .paint(9, 0)
            .act(&[act::RESIZE, 40, 200]),
    ));
    let few: Vec<_> = (0..24)
        .flat_map(|i: u32| {
            let (x, y) = (f64::from(i % 8 * 10), f64::from(i / 8 * 20));
            rect(i + 1, [x, y, 3.0, 4.0], GOLD)
        })
        .collect();
    out.push(("many-parts", new().paint(9, 0).keep(&few).paint(1, 0)));

    // Surfaces, below and over a frame.
    let shows = |element, at: [f64; 4], surface| {
        let [x, y, w, h] = at;
        let values = [&boxed(x, y, w, h)[..], &[Attribute::Surface(surface)]].concat();
        made(element, Kind::Surface, ROOT, &values)
    };
    let mut surfaces = shows(1, [5.0, 5.0, 40.0, 30.0], 17);
    surfaces.extend(rect(2, [20.0, 10.0, 30.0, 30.0], GLASS));
    surfaces.extend(shows(3, [30.25, 20.5, 60.0, 30.0], 1 << 40));
    surfaces.extend(shows(4, [0.0, 50.0, 60.0, 5.0], 9));
    out.push((
        "surfaces",
        new()
            .keep(&surfaces)
            .paint(0, 0)
            .hit(7, 6)
            .hit(25, 12)
            .hit(60, 45),
    ));
    out.push(("no-surface-in-a-pad", Seed::new(0).keep(&surfaces)));

    // Shapes.
    let leaf = [
        Attribute::Path(List::new(&LEAF)),
        Attribute::FillRule(FillRule::EvenOdd),
        GOLD,
    ];
    let mut shapes = made(1, Kind::Path, ROOT, &leaf);
    let points = [p(50.0, 5.0), p(75.5, 30.25), p(44.0, 40.0)];
    shapes.extend(made(
        2,
        Kind::Polygon,
        ROOT,
        &[Attribute::Points(List::new(&points)), GLASS],
    ));
    let round = [
        Attribute::Cx(n(30.0)),
        Attribute::Cy(n(40.5)),
        Attribute::R(n(13.75)),
        GLASS,
    ];
    shapes.extend(made(3, Kind::Circle, ROOT, &round));
    let frame = [
        &boxed(3.0, 3.0, 70.0, 50.0)[..],
        &[
            Attribute::Fill(Ink::None),
            Attribute::Stroke(Ink::CurrentColor),
            Attribute::Color(Color::rgb(200, 0, 90)),
            Attribute::StrokeWidth(n(3.0)),
        ],
    ]
    .concat();
    shapes.extend(made(4, Kind::Rect, ROOT, &frame));
    let bar = [
        Attribute::X1(n(2.0)),
        Attribute::X2(n(70.0)),
        Attribute::Y1(n(9.5)),
        Attribute::Y2(n(9.5)),
        Attribute::Stroke(Ink::Color(Color::rgb(1, 200, 90))),
        Attribute::StrokeWidth(n(1.5)),
        Attribute::StrokeOpacity(Opacity(40_000)),
    ];
    shapes.extend(made(5, Kind::Line, ROOT, &bar));
    let round = [Attribute::Rx(n(6.0)), Attribute::Ry(n(6.0))];
    let turn = [Step::RotateAbout(n(15.0), p(40.0, 30.0))];
    out.push((
        "shapes",
        new()
            .keep(&shapes)
            .paint(1, 0)
            .hit(3, 20)
            .hit(30, 40)
            .hit(60, 25)
            .keep(&[set(4, round[0]), set(4, round[1])])
            .paint(2, 0)
            .keep(&[set(4, Attribute::Transform(List::new(&turn)))]),
    ));

    // Styles, groups and what is inherited.
    let red = [ink(200, 0, 0, 255), Attribute::FontSize(n(24.0))];
    let hidden = [Attribute::Visibility(Visibility::Hidden)];
    let rules = [
        Rule {
            kind: Some(Kind::Text),
            id: None,
            classes: List::new(&[7]),
            sets: List::new(&red),
        },
        Rule {
            kind: None,
            id: Some(5),
            classes: List::EMPTY,
            sets: List::new(&hidden),
        },
    ];
    let mut styled = vec![Op::Sheet(List::new(&rules))];
    styled.extend(made(
        1,
        Kind::Group,
        ROOT,
        &[Attribute::TextAnchor(TextAnchor::Middle)],
    ));
    styled.extend(line(2, 40.0, 30.0, " some  words"));
    styled.push(Op::Insert {
        element: 2,
        into: 1,
        before: None,
    });
    styled.extend(made(3, Kind::Tspan, 2, &[GOLD, Attribute::Dy(n(5.0))]));
    styled.push(Op::Text {
        element: 3,
        text: "in \u{202e}it",
    });
    out.push((
        "styles",
        cells()
            .keep(&styled)
            .paint(0, 0)
            .keep(&[set(2, Attribute::Class(List::new(&[7, 8])))])
            .paint(3, 0)
            .keep(&[
                set(2, Attribute::WhiteSpace(WhiteSpace::Pre)),
                set(3, Attribute::Id(5)),
            ])
            .paint(3, 0)
            .keep(&[set(1, Attribute::Display(Display::None))])
            .paint(3, 0)
            .keep(&[
                Op::Sheet(List::EMPTY),
                Op::Unset {
                    element: 1,
                    name: Name::Display,
                },
            ]),
    ));
    let view = ViewBox {
        x: n(-3.0),
        y: n(2.5),
        width: n(100.0),
        height: n(31.0),
    };
    out.push((
        "view-box",
        new()
            .keep(&windows)
            .paint(9, 0)
            .keep(&[set(ROOT, Attribute::ViewBox(view))])
            .paint(2, 0)
            .act(&[act::RESIZE, 50, 70]),
    ));

    // What is refused.
    let wrong: [(&str, Vec<Op<'_>>); 9] = [
        ("no-such-element", vec![Op::Remove { element: 9 }]),
        ("element-exists", rect(1, [0.0; 4], GOLD)),
        ("not-allowed", vec![set(1, Attribute::R(n(1.0)))]),
        ("bad-value", vec![set(1, Attribute::Width(n(-1.0)))]),
        ("a-loop", {
            let mut ops = made(8, Kind::Group, ROOT, &[]);
            ops.extend(made(9, Kind::Group, 8, &[]));
            ops.push(Op::Insert {
                element: 8,
                into: 9,
                before: None,
            });
            ops
        }),
        ("a-stroke-that-is-not-there-yet", {
            let stroke = Attribute::Stroke(Ink::CurrentColor);
            made(9, Kind::Path, ROOT, &[leaf[0], stroke])
        }),
        (
            "past-the-numbers",
            vec![
                set(1, Attribute::X(Num::MAX)),
                set(1, Attribute::Width(Num::MAX)),
            ],
        ),
        ("too-deep", {
            let groups = 0..=limits::LEVELS as u32;
            groups
                .flat_map(|i| {
                    let into = if i == 0 { ROOT } else { 100 + i - 1 };
                    made(100 + i, Kind::Group, into, &[])
                })
                .collect()
        }),
        (
            "most-classes",
            vec![set(1, Attribute::Class(List::new(&[3; limits::CLASSES])))],
        ),
    ];
    for (name, ops) in wrong {
        out.push((
            name,
            cells().keep(&windows).paint(4, 0).keep(&ops).back(&ops),
        ));
    }
    let long = "a".repeat(limits::TEXT_OF_ONE);
    out.push(("longest-text", cells().keep(&line(1, 0.0, 20.0, &long))));
    // Letters up to the end of the numbers, and many more past it, on the
    // screen by a transform. And spaces that are read and not seen.
    let back = [Step::Translate(n(-524_200.0), n(0.0))];
    let many = "W".repeat(3_000);
    let mut past = line(1, 524_250.0, 30.0, &many);
    past.push(set(1, Attribute::Transform(List::new(&back))));
    let spaces = format!("x{}x", " ".repeat(3_000));
    for (name, ops) in [
        ("letters-past-the-numbers", past),
        ("many-spaces", line(1, 9.0, 30.0, &spaces)),
    ] {
        let part = [act::REDRAW, 12, 25, 30, 9];
        let seed = cells().keep(&ops).paint(9, 0).act(&part).paint(1, 0);
        out.push((name, seed));
    }
    let none = [Rule {
        kind: None,
        id: None,
        classes: List::EMPTY,
        sets: List::EMPTY,
    }; limits::RULES];
    out.push(("most-rules", new().keep(&[Op::Sheet(List::new(&none))])));
    let large = Attribute::FontSize(n(400.0));
    let mut dear = line(9, 0.0, 60.0, "large letters, on each other");
    let flat = [Step::Scale(common::k(0.0), common::k(1.0))];
    dear.extend([
        set(9, large),
        set(9, Attribute::Transform(List::new(&flat))),
    ]);
    out.push(("too-much-work", new().keep(&windows).keep(&dear)));
    let some = [
        &dear[..],
        &[Op::Text {
            element: 9,
            text: "abcde",
        }],
    ]
    .concat();
    let again = [act::REDRAW, 0, 0, 200, 200];
    out.push((
        "too-dear-to-draw",
        new().keep(&some).paint(9, 0).act(&again).paint(9, 0),
    ));
    // More work than the largest piece: panes over the whole screen.
    let all = [Attribute::Width(n(255.0)), Attribute::Height(n(255.0))];
    let mut panes = made(200, Kind::Group, ROOT, &[GLASS]);
    panes.extend((1..=90).flat_map(|i| made(i, Kind::Rect, 200, &all)));
    let whole = Seed(vec![0, 255, 255]);
    out.push(("panes", whole.keep(&panes).paint(9, 0)));
    let octets = write(&windows);
    out.push((
        "malformed",
        new()
            .octets(act::KEEP, &octets[..octets.len() - 3])
            .octets(act::KEEP, &[0, 9, 9]),
    ));
    let room = |seed: Seed, room: u16| {
        let seed = seed.act(&[act::KEEP | act::ROOM]).act(&room.to_be_bytes());
        let len = octets.len() as u16;
        seed.act(&len.to_be_bytes()).act(&octets)
    };
    out.push(("no-room", room(room(room(new(), 0), 1_100), u16::MAX)));
    out.into_iter()
        .map(|(name, seed)| (name.to_owned(), seed.0))
        .collect()
}
