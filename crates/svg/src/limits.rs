// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What one document may hold, in one place, each with its reason.
//!
//! All of it is counted before memory is taken. How much memory a batch may
//! take is the caller's to say ([`Document::prepare`](crate::Document::prepare)).

/// Most elements, without the root and with those that aren't in the tree. A
/// full pad has some 40 to 500.
pub const ELEMENTS: usize = 8_192;
/// How deep elements may lie in each other. One that lies in the root is at
/// level 1.
pub const LEVELS: usize = 32;
/// Most pieces of one path, as the drawing library has it. An arc counts as
/// the four curves that it may become. A list of points has one more than it
/// has points.
pub const PIECES_OF_ONE: usize = aspis_raster::MAX_PIECES;
/// Most pieces of all paths and lists of points together.
pub const PIECES: usize = 65_536;
/// Most octets of one element's text.
pub const TEXT_OF_ONE: usize = 4 * 1024;
/// Most octets of all texts together.
pub const TEXT: usize = 1024 * 1024;
/// Most rules of the style sheet.
pub const RULES: usize = 256;
/// Most elements times rules. Any batch may have every style worked out again,
/// one that only says another color for the root too, and then each element is
/// held against each rule, in one go. That takes some 2 ms on the development
/// machine and 23 in QEMU there, about as long as the largest piece of a
/// drawing. A full document may have 32 rules, and one with 256 rules 1,024
/// elements.
pub const STYLED: usize = 32 * ELEMENTS;
/// Most classes of one element, and of one rule.
pub const CLASSES: usize = 16;
/// Most elements that the moves of one batch may take along, all together.
/// Only a move to a deeper level counts, since then each element below has to
/// be looked at. It is 32 times a full document.
pub const MOVED: usize = 32 * ELEMENTS;
/// Most work to draw the document from nothing, in units
/// ([`work`](crate::work)). That is 2 million of the drawing library's steps,
/// some 4 to 9 ms on the development machine.
pub const WORK: u64 = 8_192;
/// Most rectangles that a document keeps of what is to be drawn again. It is
/// `aspis.display`'s most for one frame.
pub const DAMAGE: usize = 16;
/// Most lists of font families, most names in one, and most octets of a name.
pub const FAMILIES: usize = 16;
pub const NAMES: usize = 4;
pub const NAME: usize = 64;
/// How wide the letters that stand in for a font are, before there is one, as a
/// part of their size. **It is a guess for the time until a font was measured:** no
/// letter of a font is ever brought to it. It is that of most fonts for windows,
/// the one that comes with the system among them, so that nothing moves when that
/// one comes. Whoever lays text out before then, as dm does, takes this number too.
pub const STAND_IN: (i32, i32) = (3, 5);
/// Most faces: different families, sizes, weights and scales of text that is
/// drawn. Each has pictures of its letters, which are made once.
pub const FACES: usize = 16;
/// Most octets of the pictures of a document's letters for which each is made
/// only once in a drawing. With more, each letter is paid for as if it were made
/// every time that it is drawn. Whoever has the letters keeps at least so many.
pub const LETTERS_KEPT: u64 = 1024 * 1024;
