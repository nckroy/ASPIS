// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Drawing what has changed, a little at a time.
//!
//! Each rectangle of the damage is drawn by itself and cut to it: from the last
//! element that hides all that lies below it, or from the ground, through the
//! tree in order. So a drawing that is stopped anywhere and begun again gives
//! the same picture.
//!
//! **The work is bounded.** One rectangle takes no more than the whole document
//! does ([`Document::work`]). Once some of them have taken half of that, the
//! rest is drawn as one. So a drawing takes two and a half times the
//! document's work at the most.

use aspis_raster::{Canvas, Color, Error, Num, Paint, Path, PixelRect, Point, Raster, Renderer};

use crate::{
    Document, Glyphs, Kind, Placed,
    damage::Damage,
    layer::{Form, Layer},
    table::{NONE, Node, Own, Slot},
    text::{Shown, near, pixel, some_letters},
    work::{self, Strips, UNIT},
};

/// What is seen where a document has nothing: Apollo's screen was black there.
pub const GROUND: Color = Color::rgb(0, 0, 0);

/// What a process draws all its documents with: one for all of them, since it
/// is large.
#[derive(Debug)]
pub struct Tools<L> {
    pub(crate) raster: Raster,
    /// The path at hand, whose memory stays.
    pub(crate) path: Path,
    letters: L,
}

impl<L> Tools<L> {
    /// The memory that it takes once and keeps, without the letters'. While a
    /// path is drawn, a few hundred octets more come and go.
    pub const OCTETS: usize = Raster::OCTETS + Path::MAX_OCTETS;

    /// Takes the memory that it will ever need, or refuses.
    pub fn new(letters: L) -> Result<Self, Error> {
        let mut path = Path::new();
        let at = Point::default();
        path.move_to(at)?;
        while path.len() < aspis_raster::MAX_PIECES {
            path.cubic_to(at, at, at)?;
        }
        path.clear();
        Ok(Self {
            raster: Raster::new()?,
            path,
            letters,
        })
    }

    /// Makes the path at hand that of an element's fill or stroke. False if
    /// there is none.
    pub(crate) fn build(&mut self, node: &Node, stroked: bool) -> bool {
        self.path.clear();
        let made = node.geometry().map(|geometry| {
            if stroked {
                geometry.stroke_into(node.style.stroke_width, &mut self.path)
            } else {
                geometry.fill_into(&mut self.path)
            }
        });
        // It could be made when the batch was kept, and there is memory.
        debug_assert_eq!(made, Some(Ok(())));
        made == Some(Ok(()))
    }

    pub const fn letters(&self) -> &L {
        &self.letters
    }

    /// What draws, for something that is in no document.
    pub const fn renderer(&mut self) -> &mut impl Renderer {
        &mut self.raster
    }

    /// The steps that the drawing library took so far.
    pub const fn steps(&self) -> u64 {
        self.raster.steps()
    }
}

/// Whoever has the pictures of the surfaces that a root document shows.
pub trait Surfaces {
    /// Draws a surface at its place in the order of drawing: what comes before
    /// it is on the canvas, and what comes after isn't yet. Only the pixels of
    /// the canvas's clip are wanted. For a number that is no surface's, or for
    /// a picture that isn't there yet, it can leave them as they are.
    fn draw(&mut self, shown: &Placed, canvas: &mut Canvas<'_>);
}

/// For documents without surfaces.
impl Surfaces for () {
    fn draw(&mut self, _: &Placed, _: &mut Canvas<'_>) {}
}

/// What a drawing that may stop and go on did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Painted {
    /// The work that it took, in units ([`work`](crate::work)).
    pub work: u32,
    /// The picture is whole. Otherwise there is more to do, **and what is on
    /// the canvas must not be shown.**
    pub done: bool,
    /// Once it is done, the pixels that were drawn: those to copy or to
    /// present. No others changed. Before that there are none.
    pub drawn: Damage,
}

/// A drawing in progress. It knows elements by their slots, and is dropped when
/// a batch is kept.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Repaint {
    rects: Damage,
    /// Which of them is drawn.
    now: usize,
    at: At,
    /// In parts of a unit.
    spent: u64,
}

/// How far the drawing of one rectangle has come.
#[derive(Clone, Copy, Debug)]
enum At {
    /// Looking for the last element that hides all below it, from the end of
    /// the drawing order. What lies in this one has been looked at, or not.
    Search(Slot, bool),
    /// The ground, from this row on.
    Ground(i32),
    Element(Slot),
    /// The fill (0) or the stroke (1) of a shape, from this row on.
    Layer(Slot, usize, i32),
    Surface(Slot, i32),
    Letters(Slot, Next),
    End,
}

/// The next letter of a text.
#[derive(Clone, Copy, Debug)]
struct Next {
    /// Its place in the text, in octets.
    octet: usize,
    x: i64,
    after_space: bool,
}

/// Before any row.
const TOP: i32 = i32::MIN;

impl Document {
    /// Whether anything is to be drawn. It is so until a drawing is done.
    pub const fn damaged(&self) -> bool {
        !self.damage().is_empty()
    }

    /// Whether a drawing has begun and isn't done.
    ///
    /// **Until it is done, whoever draws holds back the next batch, and what
    /// [`redraw`](Document::redraw) would say.** Any change begins the drawing
    /// again, so a document that changes for every frame might never be whole.
    /// A drawing takes at most two and a half times the document's work, so
    /// nothing waits for long.
    pub const fn drawing(&self) -> bool {
        self.repaint.is_some()
    }

    /// Begins to draw what has changed, or goes on. It stops when it is done or
    /// when it has taken `budget` units of work. It always does one piece, and
    /// the last one may take it past the budget, by less than
    /// [`work::LARGEST`](crate::work::LARGEST).
    ///
    /// The canvas is the caller's, holds all of the document from its first
    /// pixel on, and has the picture that was drawn last. **While the drawing
    /// isn't done nobody may see it,** so whoever shows a document has another
    /// picture to show, and copies what was drawn. Only the pixels of
    /// [`Document::damage`] change.
    ///
    /// The clip is the whole canvas afterward.
    pub fn paint<L: Glyphs>(
        &mut self,
        tools: &mut Tools<L>,
        surfaces: &mut dyn Surfaces,
        canvas: &mut Canvas<'_>,
        budget: u32,
    ) -> Painted {
        let budget = u64::from(budget.max(1)) * UNIT;
        let half = self.work().saturating_mul(UNIT) / 2;
        let begin = At::Search(self.root, false);
        let mut repaint = self.repaint.take().unwrap_or(Repaint {
            rects: *self.damage(),
            now: 0,
            at: begin,
            spent: 0,
        });
        let mut spent = 0;
        let mut painter = Painter {
            document: self,
            tools,
            surfaces,
            canvas,
            built: None,
        };
        let done = loop {
            let Some(rect) = repaint.rects.rects().get(repaint.now) else {
                break true;
            };
            if spent >= budget {
                break false;
            }
            let (at, took) = painter.go_on(repaint.at, rect);
            spent += took;
            repaint.spent += took;
            repaint.at = at;
            if matches!(at, At::End) {
                repaint.at = begin;
                repaint.now += 1;
                if repaint.spent >= half {
                    repaint.rects.join_from(repaint.now);
                }
            }
        };
        canvas.set_clip(canvas.area());
        let mut drawn = Damage::NONE;
        if done {
            drawn = repaint.rects;
            self.all_drawn();
        } else {
            self.repaint = Some(repaint);
        }
        Painted {
            work: u32::try_from(work::units(spent)).unwrap_or(u32::MAX),
            done,
            drawn,
        }
    }

    /// Drops a drawing in progress. What was to be drawn still is, and the
    /// next drawing begins with it.
    pub fn drop_paint(&mut self) {
        self.repaint = None;
    }

    /// What a shape draws, the lowest first.
    pub(crate) fn layers(&self, node: &Node) -> [Option<Layer>; 2] {
        let (Own::Shape(shape), Some(place)) = (&node.own, &node.place) else {
            return [None; 2];
        };
        let Some(geometry) = node.geometry() else {
            return [None; 2];
        };
        let stroke = node.style.has_stroke().then(|| {
            let stroke = geometry.stroke(shape, node.style.stroke_width);
            stroke.ok().flatten()
        });
        let stroke = stroke.flatten();
        Layer::both(&geometry, shape, stroke.as_ref(), &node.style, place)
    }

    /// The rows that a path is drawn in at a time, or None if it isn't drawn.
    /// It doesn't depend on which part of it is.
    pub(crate) fn strips(&self, shape: &crate::shape::Shape, node: &Node) -> Option<u32> {
        let place = node.place.as_ref()?;
        let seen = shape.covers(place).intersect(&self.size.pixels());
        let strips = Strips::of(shape, place, seen);
        (!strips.too_dear).then_some(strips.rows)
    }
}

/// What a drawing has at hand while it goes on.
struct Painter<'a, 'c, L> {
    document: &'a Document,
    tools: &'a mut Tools<L>,
    surfaces: &'a mut dyn Surfaces,
    canvas: &'a mut Canvas<'c>,
    /// Whose path the tools have.
    built: Option<(Slot, usize)>,
}

impl<L: Glyphs> Painter<'_, '_, L> {
    /// Does one piece of work within `rect`, and answers how far that comes and
    /// what it took.
    fn go_on(&mut self, at: At, rect: &PixelRect) -> (At, u64) {
        self.canvas.set_clip(*rect);
        match at {
            At::Search(slot, within) => self.search(slot, within, rect),
            At::Ground(y) => {
                let ground = work::PLAIN;
                let (part, next) = strip(rect, y, rows_of(rect, ground));
                self.canvas.fill_rect(part, &Paint::new(GROUND));
                let next = next.map_or_else(|| self.after(self.document.root, true), At::Ground);
                (next, work::rows(&part, ground))
            }
            At::Element(slot) => {
                let node = self.document.table.get(slot);
                let meets = |pixels: &PixelRect| !pixels.intersect(rect).is_empty();
                let next = if !meets(&node.covers) {
                    self.after(slot, meets(&node.covers_all))
                } else if node.kind == Kind::Surface {
                    At::Surface(slot, TOP)
                } else if let Own::Run(run) = &node.own {
                    let next = Next {
                        octet: 0,
                        x: run.x,
                        after_space: run.after_space,
                    };
                    At::Letters(slot, next)
                } else {
                    At::Layer(slot, 0, TOP)
                };
                (next, work::LOOK)
            }
            At::Layer(slot, number, y) => {
                let node = self.document.table.get(slot);
                let begin = if y == TOP { work::LAYER } else { 0 };
                let (y, took) = match self.document.layers(node).get(number) {
                    Some(Some(layer)) => self.layer((slot, number), node, layer, rect, y),
                    _ => (None, 0),
                };
                let next = match y {
                    Some(y) => At::Layer(slot, number, y),
                    None if number == 0 => At::Layer(slot, 1, TOP),
                    None => self.after(slot, true),
                };
                (next, begin + took)
            }
            At::Surface(slot, y) => {
                let node = self.document.table.get(slot);
                let seen = node.covers.intersect(rect);
                let (part, next) = strip(&seen, y, rows_of(&seen, work::COPIED));
                self.canvas.set_clip(part);
                self.surfaces.draw(&Placed::of(node), self.canvas);
                let next = next.map_or_else(|| self.after(slot, true), |y| At::Surface(slot, y));
                (next, work::rows(&part, work::COPIED))
            }
            At::Letters(slot, next) => self.letters(slot, next, rect),
            At::End => (At::End, 0),
        }
    }

    /// The next element, with what lies in this one or without.
    fn after(&self, slot: Slot, within: bool) -> At {
        match self.document.table.next(self.document.root, slot, within) {
            (NONE, _) => At::End,
            (next, _) => At::Element(next),
        }
    }

    fn search(&self, slot: Slot, within: bool, rect: &PixelRect) -> (At, u64) {
        let table = &self.document.table;
        let node = table.get(slot);
        // On the way back up it has been paid for.
        let took = if within { 0 } else { work::LOOK };
        if node.covers_all.contains(rect) {
            if !within && node.last != NONE {
                return (At::Search(node.last, false), took);
            }
            if node.kind == Kind::Rect && node.covers.contains(rect) {
                let [fill, _] = self.document.layers(node);
                if fill.is_some_and(|fill| fill.hides(rect)) {
                    return (At::Element(slot), took);
                }
            }
        }
        let next = match table.previous(self.document.root, slot) {
            Some((slot, within)) => At::Search(slot, within),
            None => At::Ground(TOP),
        };
        (next, took)
    }

    /// Draws some rows of a fill or a stroke from `y` on. Answers where to go
    /// on, or None when that was all.
    fn layer(
        &mut self,
        whose: (Slot, usize),
        node: &Node,
        layer: &Layer,
        rect: &PixelRect,
        y: i32,
    ) -> (Option<i32>, u64) {
        let seen = layer.covers.intersect(rect);
        if seen.is_empty() {
            return (None, 0);
        }
        let shape = match &layer.form {
            Form::Plain { hole } => {
                let (part, next) = beside(&seen, hole, y, rows_of(&seen, layer.each()));
                let mut took = 0;
                for part in part {
                    self.canvas.fill_rect(part, &layer.paint);
                    took += work::rows(&part, layer.each());
                }
                return (next, took);
            }
            Form::Path(shape) => shape,
        };
        let (Some(rows), Some(place)) = (self.document.strips(shape, node), &node.place) else {
            return (None, 0);
        };
        let (part, next) = strip(&seen, y, rows);
        self.canvas.set_clip(part);
        let mut took = 0;
        if self.built != Some(whose) {
            self.built = Some(whose);
            self.tools.build(node, whose.1 == 1);
            took += self.tools.path.len() as u64 * work::BUILD;
        }
        let raster = &mut self.tools.raster;
        let (steps, pixels) = (raster.steps(), raster.pixels());
        let filled = raster.fill_path(
            self.canvas,
            &self.tools.path,
            place,
            layer.rule,
            &layer.paint,
        );
        debug_assert_eq!(filled, Ok(()));
        let pixels = raster.pixels() - pixels;
        let edges = raster.steps() - steps - pixels;
        (next, took + edges * work::EDGE + pixels * work::PATH)
    }

    /// Draws letters until they took a unit, or a few of them that are read in
    /// one go. All that is read is paid for, whether it is seen or not.
    fn letters(&mut self, slot: Slot, next: Next, rect: &PixelRect) -> (At, u64) {
        let node = self.document.table.get(slot);
        let (Own::Run(run), Some(place), Some(stands), Some(color)) = (
            &node.own,
            &node.place,
            run_start(node),
            node.style.of(node.style.fill),
        ) else {
            return (self.after(slot, true), 0);
        };
        let paint = Paint::with_opacity(color, node.style.fill_opacity);
        let some = some_letters(&node.content, next.octet);
        if some.is_empty() {
            return (self.after(slot, true), 0);
        }
        let mut shown = Shown::new(some, node.style.white_space, next.after_space);
        let (mut x, mut took) = (next.x, 0);
        while took < UNIT {
            let before = shown.octets();
            let Some((_, letter)) = shown.read() else {
                break;
            };
            took += (shown.octets() - before) as u64 * work::READ;
            let Some(letter) = letter else {
                continue;
            };
            took += work::PASS;
            // One past the document's numbers isn't drawn, and those after it
            // are past them too. If they stood at the end, all of them would
            // lie on one pixel.
            let Ok(on_the_line) = i32::try_from(x) else {
                return (self.after(slot, true), took);
            };
            let at = place.apply(Point::new(Num::from_raw(on_the_line), stands.y));
            let (left, line) = (pixel(at.x), pixel(at.y));
            let letters = &mut self.tools.letters;
            x += i64::from(letters.advance(run.face, letter).raw());
            let cell = run.face.cell(left, line);
            if cell.intersect(rect).is_empty() {
                continue;
            }
            took += work::FIND;
            if let Some(glyph) = letters.glyph(run.face, letter) {
                let left = near(left - i64::from(glyph.left));
                let top = near(line - i64::from(glyph.above));
                let seen = glyph.mask.bounds(left, top).intersect(rect);
                took += seen.area() * work::LETTER;
                self.canvas.draw_mask(&glyph.mask, left, top, &paint);
            }
        }
        let next = Next {
            octet: next.octet + shown.octets(),
            x,
            after_space: shown.after_space(),
        };
        (At::Letters(slot, next), took)
    }
}

fn run_start(node: &Node) -> Option<Point> {
    match &node.own {
        Own::Run(run) => run.stands(),
        _ => None,
    }
}

/// As many rows as take a unit of work together, and one at least.
fn rows_of(pixels: &PixelRect, each: u64) -> u32 {
    let row = u64::from(pixels.width()) * each + work::ROW;
    // At most a unit, over a row of at least half a step.
    ((UNIT / row) as u32).max(1)
}

/// So many rows from `y` on, or from the first one, and the row after them if
/// there is one.
fn strip(pixels: &PixelRect, y: i32, rows: u32) -> (PixelRect, Option<i32>) {
    let y = y.max(pixels.y0);
    let end = y.saturating_add_unsigned(rows).min(pixels.y1);
    let part = PixelRect::new(pixels.x0, y, pixels.x1, end);
    (part, (end < pixels.y1).then_some(end))
}

/// The same around a hole: what lies to its left and to its right, or whole
/// rows.
fn beside(
    pixels: &PixelRect,
    hole: &PixelRect,
    y: i32,
    rows: u32,
) -> ([PixelRect; 2], Option<i32>) {
    let (part, next) = strip(pixels, y, rows);
    let hole = hole.intersect(pixels);
    if hole.is_empty() || part.y0 >= hole.y1 {
        return ([part, PixelRect::EMPTY], next);
    }
    // Up to where the hole begins or ends.
    let border = if part.y0 < hole.y0 { hole.y0 } else { hole.y1 };
    let end = part.y1.min(border);
    let next = (end < pixels.y1).then_some(end);
    let part = PixelRect { y1: end, ..part };
    if part.y0 < hole.y0 {
        return ([part, PixelRect::EMPTY], next);
    }
    let left = PixelRect {
        x1: hole.x0,
        ..part
    };
    let right = PixelRect {
        x0: hole.x1,
        ..part
    };
    ([left, right], next)
}
