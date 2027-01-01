// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The numbers that this crate rests on. All are defaults.

/// How high a cell of a monospaced font is, as a part of the size: 19 pixels at
/// 15. The letters stand on a line that is the size below the cell's upper edge.
pub const CELL: (i64, i64) = (19, 15);
/// The width of the cells before there is a font, as a part of the size: that of
/// Noto Sans Mono.
pub const WIDTH: (i64, i64) = (3, 5);

/// Sizes in pixels that letters have pictures at. All others are drawn from
/// their outlines: smaller ones, whose cells would be too far from the font's
/// own when they are rounded, and larger ones, of which few fit on a screen and
/// whose pictures would take the room of many.
pub const PIXELS: core::ops::RangeInclusive<i32> = 4..=64;

/// How much more a picture covers than the letter does: 0 for exactly what it
/// covers. A cover `c` of 255 becomes `c + c (255 - c) HEAVIER / 255²`, so what
/// is empty stays so, and what is full too.
///
/// The pictures of `examples/look.rs` have others beside it.
pub const HEAVIER: u32 = 0;

/// Most octets of the outlines that are kept, with what is known of each letter.
/// All letters of the four shipped faces together take less. The places of blocks
/// that were refused come on top, each with 128 octets.
pub const OUTLINES: usize = 4 << 20;
/// Once a new list of fonts has brought so many octets of outlines with it, no
/// other block goes with it. Printable ASCII of both weights has 27,000.
pub const PRIMED: usize = 256 << 10;
/// Most blocks that are known, also those without a letter.
pub const BLOCKS: usize = 8_192;
/// Most blocks that are wished for at a time. What is past them is wished for
/// again once one of those came.
pub const WISHES: usize = 64;
/// Most blocks that everybody needs: four of each of two weights, which are
/// printable ASCII and U+FFFD. They have places of their own beside
/// [`WISHES`], and go before all others.
pub const FIRST: usize = 8;

/// Most octets of the pictures that are kept, in two halves. A document's
/// pictures are worth keeping up to `aspis_svg::limits::LETTERS_KEPT`, and with
/// the lists that they are in they fit in one half.
pub const PICTURES: usize = 4 << 20;

/// Pixels of a letter whose contours lie over each other are covered at 4 by 4
/// places each. One with more places than this is drawn as any other, and so is
/// one that would take too long, which makes its edges a little too heavy.
pub const FINE: usize = 128 << 10;
