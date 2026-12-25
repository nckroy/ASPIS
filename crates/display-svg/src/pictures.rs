// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pictures of all surfaces and of the screen, in the memory.
//!
//! **No memory goes from one surface to another with something in it.** Each
//! picture is taken from the heap anew and filled with the ground, also when a
//! surface gets another size, and what is left of the old one is dropped.
//!
//! **How much there may be is counted before,** by the desk
//! ([`PIXELS`](crate::limits::PIXELS)). If the heap has none all the same, a
//! picture has no pixels until it gets another size. Its document is drawn into
//! nothing then, and nobody sees the surface.

use alloc::vec::Vec;

use aspis_raster::{Canvas, Format, MAX_SIDE, PixelRect};
use aspis_svg::{Damage, GROUND, Glyphs, Placed, Size, Surfaces, Tools};

use crate::{
    arrow::{Arrow, Strip, field},
    document::{Block, Easel},
    limits::SURFACES,
    look::BLOCK,
};

/// The octets of a pixel.
const PIXEL_OCTETS: usize = 4;

/// So the memory that is all zero is the ground's.
const _: () = {
    let ground = Format::Bgrx8888.pixel(GROUND);
    assert!(ground[0] == 0 && ground[1] == 0 && ground[2] == 0 && ground[3] == 0);
};

/// One picture, row after row with nothing between them.
#[derive(Debug, Default)]
struct Picture {
    width: u32,
    height: u32,
    octets: Vec<u8>,
}

impl Picture {
    /// The ground everywhere. Without any pixels if there is no memory.
    fn new(size: Size) -> Self {
        let (width, height) = (size.width.min(MAX_SIDE), size.height.min(MAX_SIDE));
        let octets = width as usize * height as usize * PIXEL_OCTETS;
        let mut all = Vec::new();
        if all.try_reserve_exact(octets).is_err() {
            return Self::default();
        }
        all.resize(octets, 0);
        Self {
            width,
            height,
            octets: all,
        }
    }

    const fn area(&self) -> PixelRect {
        PixelRect::sized(0, 0, self.width, self.height)
    }

    fn canvas(&mut self, format: Format) -> Option<Canvas<'_>> {
        let stride = self.width as usize * PIXEL_OCTETS;
        let canvas = Canvas::new(&mut self.octets, self.width, self.height, stride, format);
        debug_assert!(canvas.is_ok(), "a picture has its shape");
        canvas.ok()
    }

    /// Where these pixels of a row are. They lie in the picture.
    fn place(&self, y: i32, x0: i32, x1: i32) -> core::ops::Range<usize> {
        let row = y as usize * self.width as usize;
        (row + x0 as usize) * PIXEL_OCTETS..(row + x1 as usize) * PIXEL_OCTETS
    }

    /// The pixels of a row, as far as there are any.
    fn row(&self, y: i32, x0: i32, x1: i32) -> &[u8] {
        let part = self.area().intersect(&PixelRect::new(x0, y, x1, y + 1));
        if part.is_empty() {
            return &[];
        }
        let place = self.place(y, part.x0, part.x1);
        self.octets.get(place).unwrap_or(&[])
    }

    /// Takes these pixels from another picture, as far as both have them.
    fn copy(&mut self, from: &Self, pixels: &PixelRect) {
        let part = pixels.intersect(&self.area()).intersect(&from.area());
        for y in part.y0..part.y1 {
            let place = self.place(y, part.x0, part.x1);
            if let Some(to) = self.octets.get_mut(place) {
                to.copy_from_slice(from.row(y, part.x0, part.x1));
            }
        }
    }
}

/// What a person looks at: the buffer that the program hands to the display's
/// driver. **It is written and never read,** so it may be memory that is slow to
/// read, and what is in it needn't be known.
pub trait Glass {
    /// Four octets for each pixel, from this place of the screen to the right.
    /// All of them are on it.
    fn row(&mut self, x: u32, y: u32, pixels: &[u8]);
}

/// A surface's.
#[derive(Debug)]
struct Pair {
    surface: u64,
    canvas: Picture,
    shown: Picture,
    /// It has been drawn once.
    whole: bool,
}

/// Every picture that there is, and the tools that draw them ([`Easel`]).
#[derive(Debug)]
pub struct Pictures<L> {
    tools: Tools<L>,
    format: Format,
    pairs: Vec<Pair>,
    back: Picture,
    front: Picture,
    /// All of the back is new.
    cleared: bool,
    /// The text cursor in the drawing of the back.
    block: Option<Block>,
    /// The arrow, and where it points on the glass.
    arrow: Option<Arrow>,
    points: Option<(i32, i32)>,
    /// What the front has and the glass doesn't yet.
    lacks: Damage,
}

impl<L> Pictures<L> {
    /// Without a surface, for a screen that has no size yet. The pictures have
    /// the screen's own `format`, so that nobody has to turn one into another.
    pub fn new(tools: Tools<L>, format: Format) -> Self {
        let mut tools = tools;
        // Drawing it fails only without memory for its corners.
        let arrow = Arrow::new(tools.renderer()).ok();
        Self {
            tools,
            format,
            pairs: Vec::with_capacity(SURFACES),
            back: Picture::default(),
            front: Picture::default(),
            cleared: false,
            block: None,
            arrow,
            points: None,
            lacks: Damage::NONE,
        }
    }

    pub const fn tools(&self) -> &Tools<L> {
        &self.tools
    }

    pub(crate) const fn tools_mut(&mut self) -> &mut Tools<L> {
        &mut self.tools
    }

    /// The size of the screen's pictures.
    pub const fn screen(&self) -> Size {
        Size {
            width: self.front.width,
            height: self.front.height,
        }
    }

    /// The last whole frame, from this pixel of this row up to that one, as far
    /// as it has them. Four octets for each.
    pub fn front(&self, y: i32, x0: i32, x1: i32) -> &[u8] {
        self.front.row(y, x0, x1)
    }

    /// Whether the glass is another picture than the front with the arrow there
    /// ([`Studio::arrow`](crate::Studio::arrow)).
    pub fn wants_put(&self, arrow: Option<(i32, i32)>) -> bool {
        !self.lacks.is_empty() || arrow != self.points
    }

    /// Writes all that the glass lacks: the front, and the arrow over it. The
    /// program calls it when the glass may be written, which is never while the
    /// display's driver still reads it. What changes until then is gathered.
    ///
    /// Returns what the driver has to take, in at most sixteen rectangles on
    /// the screen, whose areas together are no more than the screen's, as
    /// `aspis.display/1` wants it. Some of it may be as it was. The first is the
    /// whole screen.
    pub fn put(&mut self, arrow: Option<(i32, i32)>, glass: &mut impl Glass) -> Damage {
        let screen = self.front.area();
        let mut new = core::mem::replace(&mut self.lacks, Damage::NONE);
        if arrow != self.points {
            for points in [self.points, arrow].into_iter().flatten() {
                new.add(field(points).intersect(&screen));
            }
            self.points = arrow;
        }
        // Two of them may share pixels.
        let areas: u64 = new.rects().iter().map(PixelRect::area).sum();
        if areas > screen.area() {
            let all = new.rects().iter();
            new = Damage::of(all.fold(PixelRect::EMPTY, |all, part| all.union(part)));
        }
        let front = &self.front;
        let strip = arrow.zip(self.arrow).map(|(points, arrow)| {
            let below = |y, x0, x1| front.row(y, x0, x1);
            arrow.over(points, self.format, &screen, below)
        });
        for part in new.rects() {
            for y in part.y0..part.y1 {
                put_row(front, strip.as_ref(), y, part, glass);
            }
        }
        new
    }

    /// The glass is another one, or nobody knows what is on it: a buffer that
    /// was lost. The next [`Pictures::put`] writes the whole screen.
    pub fn again(&mut self) {
        self.points = None;
        self.lacks = Damage::of(self.front.area());
    }

    /// The octets of all pictures.
    pub fn octets(&self) -> usize {
        let of = |p: &Picture| p.octets.len();
        let pairs = self.pairs.iter().map(|p| of(&p.canvas) + of(&p.shown));
        pairs.sum::<usize>() + of(&self.back) + of(&self.front)
    }

    fn pair(&mut self, surface: u64) -> Option<&mut Pair> {
        self.pairs.iter_mut().find(|p| p.surface == surface)
    }
}

impl<L: Glyphs> Pictures<L> {
    /// Hands over all that draws a surface's canvas. None if it has none.
    pub(crate) fn for_surface(&mut self, surface: u64) -> Option<(&mut Tools<L>, Canvas<'_>)> {
        let format = self.format;
        let pair = self.pairs.iter_mut().find(|p| p.surface == surface)?;
        Some((&mut self.tools, pair.canvas.canvas(format)?))
    }

    /// All that draws the back: with the surfaces in `seen`.
    pub(crate) fn for_root<'a>(
        &'a mut self,
        seen: &'a [u64],
    ) -> Option<(&'a mut Tools<L>, impl Surfaces + 'a, Canvas<'a>)> {
        let shown = Shown {
            pairs: &self.pairs,
            seen,
            block: self.block,
            red: self.format.pixel(BLOCK),
        };
        Some((&mut self.tools, shown, self.back.canvas(self.format)?))
    }
}

/// The shown pictures of the surfaces that may be seen.
struct Shown<'a> {
    pairs: &'a [Pair],
    seen: &'a [u64],
    block: Option<Block>,
    red: [u8; 4],
}

/// Marks a pixel of a surface, in the octet that nobody sees, while the text
/// cursor is over the root document itself. Whatever that draws there takes the
/// mark away, since each painted pixel gets a 0.
const MARK: u8 = 1;

impl Surfaces for Shown<'_> {
    /// One that was never drawn or isn't to be seen leaves what is below.
    fn draw(&mut self, placed: &Placed, canvas: &mut Canvas<'_>) {
        let its = |p: &&Pair| p.surface == placed.surface && p.whole;
        let Some(pair) = self.pairs.iter().find(its) else {
            return;
        };
        if !self.seen.contains(&placed.surface) {
            return;
        }
        let picture = &pair.shown;
        let covers = placed.covers;
        let has = PixelRect::sized(covers.x0, covers.y0, picture.width, picture.height);
        let part = canvas.clip().intersect(&covers).intersect(&has);
        for y in part.y0..part.y1 {
            // It lies in `has`, so this is no less than 0.
            let at = |v: i32, corner: i32| v.saturating_sub(corner);
            let (x0, x1) = (at(part.x0, covers.x0), at(part.x1, covers.x0));
            let from = picture.row(at(y, covers.y0), x0, x1).as_chunks().0;
            let to = canvas.row(y, part.x0, part.x1);
            if to.len() == from.len() {
                to.copy_from_slice(from);
            }
        }
        match self.block {
            // It is over the picture, and what is drawn later hides it.
            Some(Block {
                surface: Some(surface),
                at,
            }) if surface == placed.surface => {
                let block = PixelRect::new(
                    at.x0.saturating_add(covers.x0),
                    at.y0.saturating_add(covers.y0),
                    at.x1.saturating_add(covers.x0),
                    at.y1.saturating_add(covers.y0),
                );
                let block = block.intersect(&part);
                for y in block.y0..block.y1 {
                    canvas.row(y, block.x0, block.x1).fill(self.red);
                }
            }
            Some(Block { surface: None, at }) => {
                let block = at.intersect(&part);
                for y in block.y0..block.y1 {
                    for pixel in canvas.row(y, block.x0, block.x1) {
                        pixel[3] = MARK;
                    }
                }
            }
            _ => {}
        }
    }
}

/// One row of what the glass gets: the front's, with the arrow's strip in it.
fn put_row(
    front: &Picture,
    strip: Option<&Strip>,
    y: i32,
    part: &PixelRect,
    glass: &mut impl Glass,
) {
    let mut put = |x0: i32, x1: i32, pixels: &[u8]| {
        // The part is on the screen, so both are no less than 0.
        if x0 < x1 && !pixels.is_empty() {
            glass.row(x0.unsigned_abs(), y.unsigned_abs(), pixels);
        }
    };
    let row = PixelRect::new(part.x0, y, part.x1, y.saturating_add(1));
    let over = strip.map_or(PixelRect::EMPTY, |s| s.field.intersect(&row));
    let Some(strip) = strip.filter(|_| !over.is_empty()) else {
        return put(row.x0, row.x1, front.row(y, row.x0, row.x1));
    };
    put(row.x0, over.x0, front.row(y, row.x0, over.x0));
    put(over.x0, over.x1, strip.row(y, over.x0, over.x1));
    put(over.x1, row.x1, front.row(y, over.x1, row.x1));
}

impl<L> Pictures<L> {
    /// The text cursor over the root document itself: red where the drawing of
    /// the back, with these pixels, left the document's own.
    fn block_over_root(&mut self, drawn: &Damage) {
        let Some(Block { surface: None, at }) = self.block else {
            return;
        };
        let red = self.format.pixel(BLOCK);
        let Some(mut canvas) = self.back.canvas(self.format) else {
            return;
        };
        // Two parts of the drawing may share pixels, so no mark goes before all
        // was looked at.
        for marked in [false, true] {
            for part in drawn.rects() {
                let part = part.intersect(&at).intersect(&canvas.area());
                for y in part.y0..part.y1 {
                    for pixel in canvas.row(y, part.x0, part.x1) {
                        match (marked, pixel[3] == MARK) {
                            (false, false) => *pixel = red,
                            (true, true) => pixel[3] = 0,
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

impl<L> Easel for Pictures<L> {
    fn set_block(&mut self, block: Option<Block>) {
        self.block = block;
    }

    fn set_screen(&mut self, size: Size) {
        // The old ones go first.
        (self.back, self.front) = (Picture::default(), Picture::default());
        (self.back, self.front) = (Picture::new(size), Picture::new(size));
        self.cleared = true;
        self.again();
    }

    fn make(&mut self, surface: u64, size: Size) {
        debug_assert!(self.pair(surface).is_none(), "it is new");
        self.pairs.push(Pair {
            surface,
            canvas: Picture::new(size),
            shown: Picture::new(size),
            whole: false,
        });
    }

    fn resize(&mut self, surface: u64, size: Size) {
        let Some(pair) = self.pair(surface) else {
            return;
        };
        // In this order there is never more than two of the larger size.
        pair.canvas = Picture::default();
        let mut shown = Picture::new(size);
        shown.copy(&pair.shown, &shown.area());
        pair.shown = shown;
        pair.canvas = Picture::new(size);
    }

    fn end(&mut self, surface: u64) {
        self.pairs.retain(|p| p.surface != surface);
    }

    fn show(&mut self, surface: u64, drawn: &Damage) {
        if let Some(pair) = self.pair(surface) {
            for part in drawn.rects() {
                pair.shown.copy(&pair.canvas, part);
            }
            pair.whole = true;
        }
    }

    fn clear(&mut self) {
        self.back.octets.fill(0);
        self.cleared = true;
    }

    fn frame(&mut self, drawn: &Damage) -> bool {
        self.block_over_root(drawn);
        let all = Damage::of(self.front.area());
        let new = if core::mem::take(&mut self.cleared) {
            &all
        } else {
            drawn
        };
        let mut any = false;
        for part in new.rects() {
            let part = part.intersect(&self.front.area());
            self.front.copy(&self.back, &part);
            self.lacks.add(part);
            any |= !part.is_empty();
        }
        any
    }
}
