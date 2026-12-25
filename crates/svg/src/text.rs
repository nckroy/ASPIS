// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters, and where they lie.
//!
//! **[`Letters`] and [`Glyphs`] are the seam.** The document asks the first for
//! a face and for how wide each letter is, and the second for a letter's
//! picture, and knows nothing of fonts. Until there are some (step S3 of
//! C44a), [`Console`] has the letters of the kernel's console: three sizes,
//! each letter in a cell of its own.

use aspis_raster::{Mask, Num, PixelRect, Point, Transform};
use glyph_atlas::Atlas;

use crate::{Style, WhiteSpace, work};

/// A face in one size, as far as a document has to know it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Face {
    /// Which one, for whoever has the letters.
    pub number: u16,
    /// How many pixels its letters reach at most above the line that they
    /// stand on, below it, to the left of their place, and to the right.
    pub above: u16,
    pub below: u16,
    pub left: u16,
    pub right: u16,
    /// The narrowest letter's width.
    pub narrowest: Num,
}

impl Face {
    /// The pixels that a letter may touch which stands at `x` and `y`.
    pub(crate) fn cell(&self, x: i64, y: i64) -> PixelRect {
        PixelRect::new(
            near(x - i64::from(self.left)),
            near(y - i64::from(self.above)),
            near(x + i64::from(self.right)),
            near(y + i64::from(self.below)),
        )
    }
}

/// Whoever has letters.
///
/// The answers for one style and one letter never change while a document
/// lives: the document keeps what it was told.
pub trait Letters {
    /// The face that a style is drawn with.
    fn face(&self, style: &Style) -> Face;

    /// How far it is from a letter to the next, in the document's numbers. It
    /// isn't below zero.
    fn advance(&self, face: Face, letter: char) -> Num;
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
/// out. The answer for one face and one letter never changes all the same.
pub trait Glyphs: Letters {
    /// The picture of a letter, which reaches no further than its [`Face`]
    /// says. None for one of which nothing is seen. For a letter that it
    /// doesn't have, it is that of U+FFFD.
    fn glyph(&mut self, face: Face, letter: char) -> Option<Glyph<'_>>;
}

/// The letters of the kernel's console.
///
/// `font-size` picks the cells whose height is nearest to it, and of two that
/// are as near the lower ones. The family and the weight make no difference.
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

impl Letters for Console<'_> {
    fn face(&self, style: &Style) -> Face {
        let off = |height: u16| {
            let height = i64::from(height) * i64::from(Num::ONE.raw());
            (height - i64::from(style.font_size.raw())).abs()
        };
        let cells = self.sizes.iter().map(Atlas::header).zip(0..);
        let nearest = cells.min_by_key(|(c, _)| (off(c.cell_height), c.cell_height));
        nearest.map_or(Face::default(), |(cell, number)| Face {
            number,
            above: cell.baseline,
            below: cell.cell_height - cell.baseline,
            left: 0,
            right: cell.cell_width,
            narrowest: width(cell.cell_width),
        })
    }

    fn advance(&self, face: Face, _: char) -> Num {
        width(face.right)
    }
}

impl Glyphs for Console<'_> {
    fn glyph(&mut self, face: Face, letter: char) -> Option<Glyph<'_>> {
        let atlas = self.sizes.get(usize::from(face.number))?;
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

/// The letters of one element, without those of the elements in it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Run {
    pub(crate) face: Face,
    /// Where the first one stands, in the document's numbers. If it is past
    /// them, none of the letters is drawn. Of the others those that are aren't.
    pub(crate) x: i64,
    pub(crate) y: i64,
    pub(crate) letters: u32,
    /// From the first one's place to that after the last.
    pub(crate) width: i64,
    /// The last one's own width.
    pub(crate) last: Num,
    /// Whether a space came before that swallows the first ones here, and
    /// whether the last one here is such a space.
    pub(crate) after_space: bool,
    pub(crate) ends_in_space: bool,
}

impl Run {
    pub(crate) fn count(
        text: &str,
        style: &Style,
        after_space: bool,
        letters: &dyn Letters,
    ) -> Self {
        let face = letters.face(style);
        let mut run = Self {
            face,
            after_space,
            ..Self::default()
        };
        let mut shown = Shown::new(text, style.white_space, after_space);
        for (_, letter) in shown.by_ref() {
            run.last = letters.advance(face, letter);
            run.width += i64::from(run.last.raw());
            run.letters += 1;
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

    /// The pixels that its letters may touch. They stand at whole pixels.
    pub(crate) fn covers(&self, place: &Transform) -> PixelRect {
        let Some((from, to)) = self.ends() else {
            return PixelRect::EMPTY;
        };
        let (from, to) = (place.apply(from), place.apply(to));
        let face = self.face;
        let covers = PixelRect::new(
            near(pixel(from.x.min(to.x)) - i64::from(face.left)),
            near(pixel(from.y.min(to.y)) - i64::from(face.above)),
            near(pixel(from.x.max(to.x)) + i64::from(face.right)),
            near(pixel(from.y.max(to.y)) + i64::from(face.below)),
        );
        // Letters may have no size.
        if covers.is_empty() {
            return PixelRect::EMPTY;
        }
        covers
    }

    /// The first pixel column that a letter at its place may touch, on a screen
    /// where letters go from left to right along the rows. None on others, and
    /// for a place past the numbers.
    pub(crate) fn left_edge(&self, place: &Transform) -> Option<i32> {
        if place.a.raw() < 0 || place.b.raw() != 0 {
            return None;
        }
        let left = pixel(place.apply(self.stands()?).x) - i64::from(self.face.left);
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
    /// many octets.
    ///
    /// No two letters that are drawn stand nearer to each other than the
    /// narrowest one is wide. That holds since those past the document's
    /// numbers aren't drawn.
    pub(crate) fn work(&self, place: &Transform, seen: PixelRect, octets: usize) -> u64 {
        if seen.is_empty() {
            return 0;
        }
        // How far apart two letters are at least on the screen, on the axis
        // where they are further apart.
        let step = |m: i32| {
            (u64::from(m.unsigned_abs()) * u64::from(self.face.narrowest.raw().unsigned_abs()))
                >> 20
        };
        let face = self.face;
        let sum = |a: u16, b: u16| u64::from(a) + u64::from(b);
        let (width, height) = (sum(face.left, face.right), sum(face.above, face.below));
        let (across, down) = (step(place.a.raw()), step(place.b.raw()));
        let (apart, room) = if across >= down {
            (across, u64::from(seen.width()) + width)
        } else {
            (down, u64::from(seen.height()) + height)
        };
        let seen = match apart {
            0 => u64::MAX,
            apart => (room * 256) / apart + 2,
        };
        let letters = u64::from(self.letters);
        letters.min(seen) * (work::FIND + width * height * work::LETTER)
            // The others are passed by, and all of the text is read.
            + letters * work::PASS
            + octets as u64 * work::READ
    }
}

/// How wide a text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Width {
    pub width: Num,
    /// The octets before the gap between two letters that is nearest to the
    /// place that was asked for.
    pub letter: Option<u32>,
}

/// How wide a text is in a style, and which gap between two letters is nearest
/// to `at`, a place on its line with the text's start at 0. Of two as near it
/// is the left one. Every space counts, as with `white-space: pre`.
///
/// A width past a document's numbers is the largest of them.
pub fn measure(letters: &dyn Letters, style: &Style, text: &str, at: Option<Num>) -> Width {
    let face = letters.face(style);
    let at = at.map(|at| i64::from(at.raw()));
    let off = |x: i64| at.map_or(0, |at| (x - at).abs());
    let (mut x, mut nearest) = (0i64, (off(0), 0));
    for (start, letter) in Shown::new(text, WhiteSpace::Pre, false) {
        x += i64::from(letters.advance(face, letter).raw());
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    /// Letters that are 1 to 4 pixels wide, by the octets that they take.
    struct Few;

    impl Letters for Few {
        fn face(&self, _: &Style) -> Face {
            Face {
                above: 10,
                below: 3,
                left: 1,
                right: 5,
                narrowest: Num::ONE,
                ..Face::default()
            }
        }

        fn advance(&self, _: Face, letter: char) -> Num {
            width(letter.len_utf8() as u16)
        }
    }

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
            measure(&Few, &Style::INITIAL, text, Some(at))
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
            assert_eq!(at(x), Width { width, letter }, "{x}");
        }
        let none = measure(&Few, &Style::INITIAL, text, None);
        assert_eq!(
            none,
            Width {
                width,
                letter: None
            }
        );
        let empty = measure(&Few, &Style::INITIAL, "", Some(Num::ONE));
        assert_eq!((empty.width, empty.letter), (Num::ZERO, Some(0)));
        // Each space counts.
        let spaces = measure(&Few, &Style::INITIAL, "  \t", None);
        assert_eq!(spaces.width, width_of(3));
    }

    fn width_of(pixels: u16) -> Num {
        width(pixels)
    }

    fn count(text: &str) -> Run {
        Run::count(text, &Style::INITIAL, true, &Few)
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
        assert_eq!(long.work(&place, all, 4096), 4096 * (each + pass));
        let some = long.work(&place, PixelRect::new(0, 0, 50, 13), 4096);
        assert!(some < 60 * each + 4096 * pass, "{some}");
        assert!(some >= 50 * each);
        assert_eq!(long.work(&place, PixelRect::EMPTY, 4096), 0);
        // Where they lie on each other all of them are.
        let place = Transform::scale(aspis_raster::Factor::ZERO, aspis_raster::Factor::ONE);
        let some = long.work(&place, PixelRect::new(0, 0, 6, 13), 4096);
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
