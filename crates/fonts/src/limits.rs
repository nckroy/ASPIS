// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a font file may have, in one place, each with its reason. How long a
//! name may be and how far a letter may reach is in
//! [`info::limits`](crate::info::limits), since whoever draws holds a font to
//! that too.

pub use aspis_font_info::limits::{POINTS, UNITS};

/// Most octets of a file. The largest one that ships has 0.6 MiB, and a font
/// with all of Chinese in one weight has some 8, which is over it.
pub const FILE: usize = 4 * 1024 * 1024;
/// Most tables in a file. OpenType knows some 50 kinds.
pub const TABLES: usize = 64;
/// Most parts that one letter is put together from, however deep they lie. A
/// Vietnamese letter has three.
pub const COMPONENTS: usize = 64;
/// How deep parts may lie in each other. The shipped faces have up to 2.
pub const LEVELS: usize = 6;
/// How deep a CFF font's subroutines may call each other (Technical Note 5177,
/// appendix B).
pub const CALLS: usize = 10;
/// Most steps for one letter: an octet of an outline that is read, or a place
/// that is worked out. So a letter is bounded even where none of the other
/// limits is reached.
pub const STEPS: u32 = 1 << 16;
/// Most steps to check all letters of one file. A file of 4 MiB that is a real
/// font has fewer than its octets times four.
pub const STEPS_OF_ALL: u64 = 1 << 26;
/// Most spans of a table that says which character is which letter.
pub const SPANS: usize = 1 << 16;
/// Most fonts that are loaded, beside those that ship.
pub const LOADED: usize = 16;
/// Most octets of those together.
pub const LOADED_OCTETS: usize = 16 * 1024 * 1024;
