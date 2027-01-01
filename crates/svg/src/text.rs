// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters, and where they lie.
//!
//! **[`Letters`] and [`Glyphs`] are the seam.** The document asks the first for
//! a face and for how large each letter is, and the second for a letter's
//! picture or its outline, and knows nothing of fonts. `aspis-text` has the
//! letters of fonts, and [`Console`] those of the kernel's console.
//!
//! **Fonts come and go while a document lives.** Whoever has the letters counts
//! that ([`Letters::now`]), and then [`Document::refresh`](crate::Document::refresh)
//! asks again for what it was told before.

use aspis_raster::{
    Error, Factor, FillRule, Mask, Num, Path, PixelRect, Point, Raster, Renderer, Transform,
};
use glyph_atlas::{Atlas, Header};

use crate::{
    Generic, Shape, WhiteSpace,
    faces::{BLOCK, Faces, Found, Used},
    work::{self, Strips},
};

/// Counts what changes in the letters. Both only go up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stand {
    /// The set of fonts: another one may be the right one for a text.
    pub fonts: u64,
    /// The letters of a font that weren't there yet and are now, or of which it
    /// is known now that they don't come.
    pub letters: u64,
}

/// Blocks of 32 letters that follow each other, by the last six bits of their
/// numbers: so it may say of a block that it is in here if it isn't, and never the
/// other way round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Came(u64);

impl Came {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(u64::MAX);

    #[must_use]
    pub const fn with(self, block: u32) -> Self {
        Self(self.0 | 1 << (block % u64::BITS))
    }

    pub(crate) const fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// With the block of U+FFFD, which stands for any letter that no font has.
    pub(crate) const fn or_replaced(self) -> Self {
        match self.0 {
            0 => self,
            _ => self.with(char::REPLACEMENT_CHARACTER as u32 / BLOCK),
        }
    }
}

/// What a text asks for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ask<'a> {
    /// The names of families, with the ends of lines between them.
    pub names: &'a str,
    /// What comes after all names.
    pub generic: Generic,
    /// 1 to 1,000.
    pub weight: u16,
    /// `font-size`: how long an em is, in the document's numbers.
    pub size: Num,
    /// How many pixels each of those has, if the letters stand upright and are
    /// scaled the same on both axes. None if not.
    pub scale: Option<Factor>,
}

impl<'a> Ask<'a> {
    /// The names of families, the one that is wanted most first.
    pub fn names(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.names.split('\n').filter(|name| !name.is_empty())
    }

    /// Without a name. A size below zero counts as zero.
    pub const fn generic(generic: Generic, size: Num, weight: u16) -> Self {
        Self {
            names: "",
            generic,
            weight,
            size,
            scale: Some(Factor::ONE),
        }
    }
}

/// Fonts in one size, as far as a document has to know them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Face {
    /// Which ones, for whoever has the letters. No number means others than it
    /// did as long as somebody has a face with it.
    pub number: [u16; 8],
    /// How long an em is in the document's numbers.
    pub size: Num,
    /// How long it is in pixels. Zero if the letters have no pictures, and are
    /// drawn from their outlines.
    pub pixels: Num,
}

/// How lines of a face lie, in the document's numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Line {
    /// All of its letters are as wide.
    pub monospaced: bool,
    /// How far it reaches above the line that the letters stand on, and below.
    pub ascent: Num,
    pub descent: Num,
}

/// What is known of a letter before it is drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Letter {
    /// How far it is from this letter to the next, in the document's numbers. It
    /// isn't below zero.
    pub advance: Num,
    pub looks: Looks,
    /// It isn't there yet. The next [`Stand`] may have it.
    pub waits: bool,
}

/// How a letter is drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Looks {
    /// Nothing is seen of it.
    #[default]
    Nothing,
    /// By a picture ([`Glyphs::glyph`]), in a face that has
    /// [`pixels`](Face::pixels).
    Mask {
        /// The pixels that it may touch, from the one that the letter stands at.
        reach: PixelRect,
        /// What it takes to make it, by [`work::making`].
        making: u64,
    },
    /// By its outline ([`Glyphs::outline`]), in a face without. These are its
    /// sums, from the letter's place on.
    Path(Shape),
}

/// What it takes to make the pictures of 32 letters that follow each other.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Making {
    pub work: u64,
    /// The octets of all of them.
    pub octets: u32,
}

/// Whoever has letters.
///
/// The answers for one face and one letter are always the same, but for those of
/// a letter that [`waits`](Letter::waits) once [`Letters::now`] is another.
pub trait Letters {
    fn now(&self) -> Stand {
        Stand::default()
    }

    /// Which blocks may have other letters than when the letters stood like this,
    /// with the same fonts. A document looks at nothing else again. The answer may
    /// have more blocks than that, and a letter that somebody has to ask for once
    /// more is in one of them.
    fn came(&self, since: Stand) -> Came {
        let _ = since;
        Came::ALL
    }

    /// The face that a text is drawn with.
    fn face(&self, ask: &Ask<'_>) -> Face;

    fn line(&self, face: Face) -> Line;

    fn letter(&self, face: Face, letter: char) -> Letter;

    /// The pictures of all letters from `32 * block` on, as far as they are
    /// there. Nothing for whoever has them all the time.
    fn making(&self, _face: Face, _block: u32) -> Making {
        Making::default()
    }
}

/// A letter's picture.
#[derive(Clone, Copy, Debug)]
pub struct Glyph<'a> {
    pub mask: Mask<'a>,
    /// How many pixels its left edge lies to the left of the letter's place,
    /// and its upper edge above the line that the letter stands on.
    pub left: i32,
    pub above: i32,
}

/// Whoever has letters and their pictures.
///
/// It may be changed by the question, so that it can keep what it has worked
/// out. The answer never depends on what it has kept.
pub trait Glyphs: Letters {
    /// The picture of a letter, which reaches no further than
    /// [`Letters::letter`] says. None for one of which nothing is seen. If it has
    /// to be made, the pen does that.
    fn glyph(&mut self, face: Face, letter: char, pen: &mut Pen<'_>) -> Option<Glyph<'_>>;

    /// Adds a letter's outline to a path that is empty, from the letter's place
    /// on in the document's numbers. False if there is none, for a face that has
    /// pictures too.
    fn outline(&mut self, _face: Face, _letter: char, _path: &mut Path) -> bool {
        false
    }
}

/// What makes a letter's picture, and counts what that takes.
#[derive(Debug)]
pub struct Pen<'a> {
    raster: &'a mut Raster,
    path: &'a mut Path,
    took: u64,
}

impl<'a> Pen<'a> {
    pub const fn new(raster: &'a mut Raster, path: &'a mut Path) -> Self {
        Self {
            raster,
            path,
            took: 0,
        }
    }

    /// The path at hand, without a piece.
    pub fn path(&mut self) -> &mut Path {
        self.path.clear();
        self.path
    }

    /// How much the path at hand covers of each pixel of `area`, as
    /// [`Renderer::cover_path`] has it.
    pub fn cover(
        &mut self,
        place: &Transform,
        area: PixelRect,
        cover: &mut [u8],
    ) -> Result<(), Error> {
        let (steps, pixels) = (self.raster.steps(), self.raster.pixels());
        let done = (self.raster).cover_path(self.path, place, FillRule::NonZero, area, cover);
        let pixels = self.raster.pixels() - pixels;
        let edges = self.raster.steps() - steps - pixels;
        self.took += work::made(self.path.len(), edges, pixels);
        done
    }

    /// Something else was done for so many pixels of a cover.
    pub const fn went_over(&mut self, pixels: u64) {
        self.took += pixels * work::PATH;
    }

    /// What all of it took so far, in the parts of [`work::making`].
    pub const fn took(&self) -> u64 {
        self.took
    }
}

/// The letters of the kernel's console.
///
/// They are for text that comes from there ([`Generic::Console`]), and for all
/// other as long as there is no font. `font-size` picks the cells whose height is
/// nearest to it, and of two that are as near the lower ones. The family and the
/// weight make no difference.
/// **A letter keeps its size and stands upright whatever the transform,**
/// which moves only the place that it stands on.
#[derive(Clone, Copy, Debug)]
pub struct Console<'a> {
    sizes: [Atlas<'a>; 3],
}

impl<'a> Console<'a> {
    /// The largest side of a cell.
    pub const SIDE: u16 = 256;

    /// None if a cell has a side over [`Console::SIDE`].
    pub fn new(sizes: [Atlas<'a>; 3]) -> Option<Self> {
        let fits = |atlas: &Atlas<'_>| {
            let cell = atlas.header();
            cell.cell_width <= Self::SIDE && cell.cell_height <= Self::SIDE
        };
        sizes.iter().all(fits).then_some(Self { sizes })
    }
}

impl Console<'_> {
    fn cell(&self, face: Face) -> Option<Header> {
        let [number, ..] = face.number;
        let atlas = self.sizes.get(usize::from(number));
        atlas.map(Atlas::header)
    }
}

impl Letters for Console<'_> {
    fn face(&self, ask: &Ask<'_>) -> Face {
        let off = |height: u16| {
            let height = i64::from(height) * i64::from(Num::ONE.raw());
            (height - i64::from(ask.size.raw())).abs()
        };
        let cells = self.sizes.iter().map(Atlas::header).zip(0..);
        let nearest = cells.min_by_key(|(c, _)| (off(c.cell_height), c.cell_height));
        nearest.map_or(Face::default(), |(cell, number)| Face {
            number: [number, 0, 0, 0, 0, 0, 0, 0],
            size: width(cell.cell_height),
            pixels: width(cell.cell_height),
        })
    }

    fn line(&self, face: Face) -> Line {
        self.cell(face).map_or(Line::default(), |cell| Line {
            monospaced: true,
            ascent: width(cell.baseline),
            descent: width(cell.cell_height - cell.baseline),
        })
    }

    /// Each fills its cell, spaces too.
    fn letter(&self, face: Face, _: char) -> Letter {
        self.cell(face).map_or(Letter::default(), |cell| Letter {
            advance: width(cell.cell_width),
            looks: Looks::Mask {
                reach: PixelRect::sized(
                    0,
                    -i32::from(cell.baseline),
                    cell.cell_width.into(),
                    cell.cell_height.into(),
                ),
                making: 0,
            },
            waits: false,
        })
    }
}

impl Glyphs for Console<'_> {
    fn glyph(&mut self, face: Face, letter: char, _: &mut Pen<'_>) -> Option<Glyph<'_>> {
        let [number, ..] = face.number;
        let atlas = self.sizes.get(usize::from(number))?;
        let cell = atlas.header();
        let cover = atlas.glyph_or_replacement(letter);
        let mask = Mask::new(cover, cell.cell_width.into(), cell.cell_height.into());
        Some(Glyph {
            mask: mask.ok()?,
            left: 0,
            above: cell.baseline.into(),
        })
    }
}

/// At most 2^8 pixels, by [`Console::new`].
fn width(pixels: u16) -> Num {
    Num::from_raw(i32::from(pixels) * Num::ONE.raw())
}

/// Whether a character switches the direction of what comes after it: Unicode's
/// bidirectional controls. Until text from right to left works, each is drawn
/// as U+FFFD, so that nobody can make a text look like another one with them.
const fn switches_direction(letter: char) -> bool {
    matches!(
        letter,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// The letters of a text that are drawn: spaces are put together as
/// `white-space` says, and a tab and the end of a line are spaces.
#[derive(Clone, Debug)]
pub(crate) struct Shown<'a> {
    letters: core::str::CharIndices<'a>,
    pre: bool,
    /// The last one was a space that swallows those after it.
    after_space: bool,
}

impl<'a> Shown<'a> {
    pub(crate) fn new(text: &'a str, white_space: WhiteSpace, after_space: bool) -> Self {
        Self {
            letters: text.char_indices(),
            pre: white_space == WhiteSpace::Pre,
            after_space,
        }
    }

    /// How far it has come, in octets.
    pub(crate) fn octets(&self) -> usize {
        self.letters.offset()
    }

    pub(crate) const fn after_space(&self) -> bool {
        self.after_space
    }

    /// Reads one letter: its place in the text in octets, and what is drawn
    /// for it. That is nothing for a space that another one swallows.
    pub(crate) fn read(&mut self) -> Option<(usize, Option<char>)> {
        let (at, letter) = self.letters.next()?;
        let space = matches!(letter, ' ' | '\t' | '\n' | '\r');
        if space && self.after_space && !self.pre {
            return Some((at, None));
        }
        self.after_space = space && !self.pre;
        let drawn = match letter {
            _ if space => ' ',
            _ if switches_direction(letter) => char::REPLACEMENT_CHARACTER,
            _ => letter,
        };
        Some((at, Some(drawn)))
    }
}

impl Iterator for Shown<'_> {
    /// The letter that is drawn, and its place in the text in octets.
    type Item = (usize, char);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let (at, Some(letter)) = self.read()? {
                return Some((at, letter));
            }
        }
    }
}

/// Most octets of a text that are looked at in one go while it is drawn.
const AT_ONCE: usize = 128;

/// The next letters of a text from an octet on, a few of them. So a long text
/// that is drawn in many pieces isn't checked as a whole for each. Empty only
/// at the end.
pub(crate) fn some_letters(text: &[u8], from: usize) -> &str {
    let rest = text.get(from..).unwrap_or(&[]);
    let mut len = rest.len().min(AT_ONCE);
    // Not into the midst of a letter, which has four octets at the most.
    while len > 0 && rest.get(len).is_some_and(|octet| octet & 0xc0 == 0x80) {
        len -= 1;
    }
    core::str::from_utf8(rest.get(..len).unwrap_or(&[])).unwrap_or("")
}

/// The pixel that a letter stands at: the nearest one, and from halfway the
/// next.
pub(crate) const fn pixel(on_the_screen: i64) -> i64 {
    (on_the_screen + 128) >> 8
}

/// A pixel's number, or the last one that there is.
pub(crate) fn near(pixel: i64) -> i32 {
    pixel.clamp(i32::MIN.into(), i32::MAX.into()) as i32
}

/// A place on a line, or the last one of the document's numbers for one past
/// them. None lies before their start, since the first letter doesn't.
fn up_to_the_end(x: i64) -> Num {
    Num::from_raw(i32::try_from(x).unwrap_or(i32::MAX))
}

/// What of a run can be seen: the same as of its letters, for all of them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Seen {
    Masks {
        /// The pixels that a letter may touch, from its place on.
        reach: PixelRect,
        /// The pixels of the largest picture.
        most: u64,
    },
    Paths(Option<Shape>),
}

/// The letters of one element, without those of the elements in it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Run {
    pub(crate) face: Face,
    /// Where the first one stands, in the document's numbers. If it is past
    /// them, none of the letters is drawn. Of the others those that are aren't.
    pub(crate) x: i64,
    pub(crate) y: i64,
    pub(crate) letters: u32,
    /// From the first one's place to that after the last.
    pub(crate) width: i64,
    /// The last one's own width, and that of the narrowest.
    pub(crate) last: Num,
    pub(crate) narrowest: Num,
    pub(crate) seen: Seen,
    /// What it takes to make a picture for each of them.
    pub(crate) making: u64,
    /// The face and the blocks of letters, if it is drawn.
    pub(crate) used: Used,
    /// Some aren't there yet.
    pub(crate) waits: bool,
    /// Whether a space came before that swallows the first ones here, and
    /// whether the last one here is such a space.
    pub(crate) after_space: bool,
    pub(crate) ends_in_space: bool,
    /// Where the first letter stood when the text was laid out before, and how
    /// far they reached to the left ([`Run::reaches_left`]).
    pub(crate) stood: Point,
    pub(crate) reached: i32,
}

impl Run {
    /// Counts the letters of a text. For one that is `drawn` it says what of the
    /// faces it uses.
    pub(crate) fn count(
        text: &str,
        white_space: WhiteSpace,
        after_space: bool,
        found: &Found,
        letters: &dyn Letters,
        faces: &mut Faces,
        drawn: bool,
    ) -> Self {
        let face = found.face;
        let mut run = Self {
            face,
            x: 0,
            y: 0,
            letters: 0,
            width: 0,
            last: Num::ZERO,
            narrowest: Num::MAX,
            seen: match face.pixels.raw() {
                0 => Seen::Paths(None),
                _ => Seen::Masks {
                    reach: PixelRect::EMPTY,
                    most: 0,
                },
            },
            making: 0,
            used: Used::default(),
            waits: false,
            after_space,
            ends_in_space: false,
            stood: Point::default(),
            reached: 0,
        };
        let mut shown = Shown::new(text, white_space, after_space);
        // Blocks of letters that were just looked for, by their numbers' ends.
        let mut known = [u32::MAX; 16];
        for (_, letter) in shown.by_ref() {
            let one = letters.letter(face, letter);
            run.last = one.advance;
            run.narrowest = run.narrowest.min(one.advance);
            run.width += i64::from(one.advance.raw());
            run.letters += 1;
            if one.waits {
                run.waits = true;
                faces.wait(u32::from(letter) / BLOCK);
            }
            match (&mut run.seen, one.looks) {
                (Seen::Masks { reach, most }, Looks::Mask { reach: its, making }) => {
                    *reach = reach.union(&its);
                    *most = its.area().max(*most);
                    run.making = run.making.saturating_add(making);
                    let block = u32::from(letter) / BLOCK;
                    if drawn
                        && making > 0
                        && let Some(known) = known.get_mut(block as usize % 16)
                        && *known != block
                    {
                        *known = block;
                        run.used = run.used.and(faces.uses(found, block, letters));
                    }
                }
                (Seen::Paths(all), Looks::Path(shape)) => {
                    *all = Some(all.map_or(shape, |all| all.with(&shape)));
                }
                _ => {}
            }
        }
        if drawn && run.letters > 0 {
            run.used = run.used.and(Faces::used(found));
        }
        run.ends_in_space = shown.after_space;
        run
    }

    /// Its width without a space at its end that isn't kept.
    pub(crate) fn trimmed(&self) -> i64 {
        if self.ends_in_space && self.letters > 0 {
            self.width - i64::from(self.last.raw())
        } else {
            self.width
        }
    }

    /// The pixels that its letters may touch. Those with pictures stand at whole
    /// pixels.
    pub(crate) fn covers(&self, place: &Transform) -> PixelRect {
        let Some((first, last)) = self.ends() else {
            return PixelRect::EMPTY;
        };
        match &self.seen {
            Seen::Masks { reach, .. } => {
                let (from, to) = (place.apply(first), place.apply(last));
                let both = |a: i64, b: i64| (pixel(a.min(b)), pixel(a.max(b)));
                around(both(from.x, to.x), both(from.y, to.y), reach)
            }
            Seen::Paths(None) => PixelRect::EMPTY,
            Seen::Paths(Some(shape)) => {
                let turned = Transform {
                    e: Num::ZERO,
                    f: Num::ZERO,
                    ..*place
                };
                let its = shape.covers(&turned);
                if its.is_empty() {
                    return its;
                }
                // Both the place and the outline are rounded to parts of a pixel.
                let its = PixelRect::new(
                    its.x0.saturating_sub(1),
                    its.y0.saturating_sub(1),
                    its.x1.saturating_add(2),
                    its.y1.saturating_add(2),
                );
                let (from, to) = (place.apply(first), place.apply(last));
                let both = |a: i64, b: i64| (a.min(b) >> 8, a.max(b) >> 8);
                around(both(from.x, to.x), both(from.y, to.y), &its)
            }
        }
    }

    /// The pixels that a letter may touch whose place is at this pixel.
    pub(crate) fn cell(&self, x: i64, y: i64) -> PixelRect {
        match &self.seen {
            Seen::Masks { reach, .. } => around((x, x), (y, y), reach),
            Seen::Paths(_) => PixelRect::EMPTY,
        }
    }

    /// How far its letters reach to the left of their places, as a number below
    /// zero if they do. None for those without pictures.
    pub(crate) const fn reaches_left(&self) -> Option<i32> {
        match &self.seen {
            Seen::Masks { reach, .. } => Some(reach.x0),
            Seen::Paths(_) => None,
        }
    }

    /// The first pixel column that letters from this place on may touch, which
    /// reach so far to the left, on a screen where letters go from left to right
    /// along the rows. None on others, and for a place past the numbers.
    pub(crate) fn left_edge(&self, place: &Transform, reach: i32) -> Option<i32> {
        if place.a.raw() < 0 || place.b.raw() != 0 {
            return None;
        }
        let left = pixel(place.apply(self.stands()?).x) + i64::from(reach);
        Some(near(left))
    }

    /// Where the first letter stands, or None for one past the numbers.
    pub(crate) fn stands(&self) -> Option<Point> {
        let near = |v: i64| i32::try_from(v).ok().map(Num::from_raw);
        Some(Point::new(near(self.x)?, near(self.y)?))
    }

    /// Where the first letter stands, and where the last one does, or the end
    /// of the document's numbers if it is past them.
    fn ends(&self) -> Option<(Point, Point)> {
        if self.letters == 0 {
            return None;
        }
        let first = self.stands()?;
        let last = up_to_the_end(self.x + self.width - i64::from(self.last.raw()));
        Some((first, Point::new(last, first.y)))
    }

    /// The most that it takes to draw the letters in `seen`, of a text of so
    /// many octets on such a `screen`. To make their pictures isn't in it.
    ///
    /// No two letters that are drawn stand nearer to each other than the
    /// narrowest one is wide. That holds since those past the document's
    /// numbers aren't drawn.
    pub(crate) fn work(
        &self,
        place: &Transform,
        seen: PixelRect,
        screen: &PixelRect,
        octets: usize,
    ) -> u64 {
        if seen.is_empty() {
            return 0;
        }
        let (width, height, each) = match &self.seen {
            Seen::Masks { reach, most } => (reach.width(), reach.height(), most * work::LETTER),
            Seen::Paths(None) => (0, 0, 0),
            Seen::Paths(Some(shape)) => {
                // Wherever it lies it touches one pixel more at the most on each
                // axis, and one for the rounding.
                let covers = shape.covers(place);
                let (width, height) = (covers.width() + 2, covers.height() + 2);
                let part =
                    PixelRect::sized(0, 0, width.min(screen.width()), height.min(screen.height()));
                let strips = Strips::of(shape, place, part);
                let times = u64::from(part.height().div_ceil(strips.rows));
                let begin = work::FIND + work::PASS + 4 * work::READ;
                (width, height, strips.work.saturating_add(times * begin))
            }
        };
        // How far apart two letters are at least on the screen, on the axis
        // where they are further apart.
        let step = |m: i32| {
            (u64::from(m.unsigned_abs()) * u64::from(self.narrowest.raw().unsigned_abs())) >> 20
        };
        let (across, down) = (step(place.a.raw()), step(place.b.raw()));
        let (apart, room) = if across >= down {
            (across, u64::from(seen.width()) + u64::from(width))
        } else {
            (down, u64::from(seen.height()) + u64::from(height))
        };
        let seen = match apart {
            0 => u64::MAX,
            apart => (room * 256) / apart + 2,
        };
        let letters = u64::from(self.letters);
        (letters.min(seen).saturating_mul(work::FIND + each))
            // The others are passed by, and all of the text is read.
            .saturating_add(letters * work::PASS + octets as u64 * work::READ)
    }
}

/// The pixels that something may touch which reaches so far from its place, and
/// lies at any from the first to the second on each axis.
fn around(x: (i64, i64), y: (i64, i64), reach: &PixelRect) -> PixelRect {
    if reach.is_empty() {
        return PixelRect::EMPTY;
    }
    PixelRect::new(
        near(x.0 + i64::from(reach.x0)),
        near(y.0 + i64::from(reach.y0)),
        near(x.1 + i64::from(reach.x1)),
        near(y.1 + i64::from(reach.y1)),
    )
}

/// How wide a text is, and how its lines lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Width {
    pub width: Num,
    /// The octets before the gap between two letters that is nearest to the
    /// place that was asked for.
    pub letter: Option<u32>,
    pub line: Line,
}

/// How wide a text is, and which gap between two letters is nearest to `at`, a
/// place on its line with the text's start at 0. Of two as near it is the left
/// one. Every space counts, as with `white-space: pre`.
///
/// A width past a document's numbers is the largest of them.
pub fn measure(letters: &dyn Letters, ask: &Ask<'_>, text: &str, at: Option<Num>) -> Width {
    let face = letters.face(ask);
    let at = at.map(|at| i64::from(at.raw()));
    let off = |x: i64| at.map_or(0, |at| (x - at).abs());
    let (mut x, mut nearest) = (0i64, (off(0), 0));
    for (start, letter) in Shown::new(text, WhiteSpace::Pre, false) {
        x += i64::from(letters.letter(face, letter).advance.raw());
        // As long as it is in the text, whatever is drawn for it.
        let after = text
            .get(start..)
            .and_then(|rest| rest.chars().next())
            .map_or(start, |one| start + one.len_utf8());
        if off(x) < nearest.0 {
            nearest = (off(x), after);
        }
    }
    Width {
        width: Num::from_raw(i32::try_from(x).unwrap_or(i32::MAX)),
        letter: at.map(|_| nearest.1.try_into().unwrap_or(u32::MAX)),
        line: letters.line(face),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    /// Letters that are 1 to 4 pixels wide, by the octets that they take.
    struct Few;

    impl Letters for Few {
        fn face(&self, _: &Ask<'_>) -> Face {
            Face {
                pixels: Num::ONE,
                ..Face::default()
            }
        }

        fn line(&self, _: Face) -> Line {
            Line::default()
        }

        fn letter(&self, _: Face, letter: char) -> Letter {
            Letter {
                advance: width(letter.len_utf8() as u16),
                looks: Looks::Mask {
                    reach: PixelRect::new(-1, -10, 5, 3),
                    making: 0,
                },
                waits: false,
            }
        }
    }

    const ASK: Ask<'static> = Ask::generic(Generic::Mono, Num::ONE, 400);

    fn shown(text: &str, white_space: WhiteSpace, after_space: bool) -> String {
        let shown = Shown::new(text, white_space, after_space);
        shown.map(|(_, letter)| letter).collect()
    }

    #[test]
    fn white_space_is_put_together_or_kept() {
        let text = " \ta \n\r b  ";
        assert_eq!(shown(text, WhiteSpace::Normal, true), "a b ");
        assert_eq!(shown(text, WhiteSpace::Normal, false), " a b ");
        assert_eq!(shown(text, WhiteSpace::Pre, true), "  a    b  ");
        // Nobody turns a text around.
        assert_eq!(
            shown("a\u{202e}b\u{2069}\u{61c}", WhiteSpace::Normal, true),
            "a\u{fffd}b\u{fffd}\u{fffd}"
        );
        // Another space than these four is a letter.
        assert_eq!(
            shown("\u{a0}\u{a0}", WhiteSpace::Normal, true),
            "\u{a0}\u{a0}"
        );
    }

    #[test]
    fn a_measure_finds_the_nearest_gap() {
        let text = "a\u{20ac}\u{e9}";
        // The gaps are at 0, 1, 4 and 6 pixels, before octets 0, 1, 4 and 6.
        let at = |x: f64| {
            let at = Num::from_raw((x * 4096.0) as i32);
            measure(&Few, &ASK, text, Some(at))
        };
        let width = Num::whole(6).unwrap_or_default();
        for (x, letter) in [
            (-5.0, 0),
            (0.0, 0),
            (0.5, 0),
            (0.75, 1),
            (2.5, 1),
            (2.75, 4),
            (5.0, 4),
            (5.25, 6),
            (90.0, 6),
        ] {
            let letter = Some(letter);
            let line = Line::default();
            let is = Width {
                width,
                letter,
                line,
            };
            assert_eq!(at(x), is, "{x}");
        }
        let none = measure(&Few, &ASK, text, None);
        assert_eq!((none.width, none.letter), (width, None));
        let empty = measure(&Few, &ASK, "", Some(Num::ONE));
        assert_eq!((empty.width, empty.letter), (Num::ZERO, Some(0)));
        // Each space counts.
        let spaces = measure(&Few, &ASK, "  \t", None);
        assert_eq!(spaces.width, width_of(3));
    }

    fn width_of(pixels: u16) -> Num {
        width(pixels)
    }

    fn count(text: &str) -> Run {
        let mut faces = Faces::new();
        let found = faces.look(&crate::Style::INITIAL, None, &Few);
        let normal = WhiteSpace::Normal;
        Run::count(text, normal, true, &found, &Few, &mut faces, false)
    }

    #[test]
    fn a_run_covers_its_letters_and_what_they_reach_out() {
        let run = Run {
            x: 10 << 12,
            y: 20 << 12,
            ..count("ab\u{20ac}")
        };
        assert_eq!((run.letters, run.width), (3, 5 << 12));
        // The last one stands at 12.
        let covers = run.covers(&Transform::IDENTITY);
        assert_eq!(covers, PixelRect::new(9, 10, 17, 23));
        // A place halfway between two pixels goes to the right one, and 1/256
        // less to the left one. A quarter of a turn puts the letters below
        // each other.
        let half = Transform::translate(Num::from_raw(2048), Num::from_raw(2032));
        assert_eq!(run.covers(&half), PixelRect::new(10, 10, 18, 23));
        let down = Transform::rotate(Num::from_raw(90 << 12)).unwrap_or_default();
        assert_eq!(run.covers(&down), PixelRect::new(-21, 0, -15, 15));
        assert!(count("").covers(&Transform::IDENTITY).is_empty());
        let past = Run { x: 1 << 31, ..run };
        assert!(past.covers(&Transform::IDENTITY).is_empty());
    }

    /// Only letters that can be seen are paid for in full.
    #[test]
    fn letters_out_of_sight_cost_little() {
        let long = count(&"a".repeat(4096));
        let all = PixelRect::new(0, 0, 5_000, 100);
        let each = work::FIND + 6 * 13 * work::LETTER;
        let pass = work::PASS + work::READ;
        let place = Transform::IDENTITY;
        assert_eq!(long.work(&place, all, &all, 4096), 4096 * (each + pass));
        let some = long.work(&place, PixelRect::new(0, 0, 50, 13), &all, 4096);
        assert!(some < 60 * each + 4096 * pass, "{some}");
        assert!(some >= 50 * each);
        assert_eq!(long.work(&place, PixelRect::EMPTY, &all, 4096), 0);
        // Where they lie on each other all of them are.
        let place = Transform::scale(aspis_raster::Factor::ZERO, aspis_raster::Factor::ONE);
        let some = long.work(&place, PixelRect::new(0, 0, 6, 13), &all, 4096);
        assert_eq!(some, 4096 * (each + pass));
    }

    /// Each part of a text ends between two letters, and together they are the
    /// text.
    #[test]
    fn a_text_is_read_a_few_letters_at_a_time() {
        for letter in ["a", "\u{e9}", "\u{20ac}", "\u{1f600}"] {
            for before in 0..4 {
                let text = "x".repeat(before) + &letter.repeat(150);
                let (mut at, mut parts) = (0, 0);
                while at < text.len() {
                    let part = some_letters(text.as_bytes(), at);
                    assert!(!part.is_empty() && part.len() <= AT_ONCE);
                    assert_eq!(text.get(at..at + part.len()), Some(part));
                    (at, parts) = (at + part.len(), parts + 1);
                }
                assert!(parts <= text.len() / (AT_ONCE - 3) + 1);
                assert_eq!(some_letters(text.as_bytes(), at), "");
            }
        }
    }
}
