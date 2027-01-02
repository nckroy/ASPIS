// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What ASPIS's programs tell each other of fonts (C44a, step S3).
//!
//! `aspis-fonts` reads font files, and `aspis-text` makes pictures of letters.
//! They run in two programs, and the second one reads no font. This is what
//! goes between them, and what both must do alike:
//!
//! - [`About`]: what a font says of itself, and how large its letters get.
//! - [`Fonts`]: the fonts that there are, and which of them a text gets
//!   ([`Fonts::chain`]), by CSS's rules.
//! - [`Block`]: the outlines of 32 letters that follow each other.
//!
//! **Whoever gets them trusts none of them.** [`About::is_sound`] and
//! [`Block::open`] hold them to the numbers in [`limits`]. No input makes
//! anything here panic.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod about;
mod block;
mod chain;
pub mod limits;
mod name;
mod outline;

pub use about::{About, Frame};
pub use block::{BLOCK, Block, Unsound, Writer, block_of};
pub use chain::{Chain, Font, Fonts, Generic, OF_WINDOWS, Want, is_for_windows};
pub use name::Name;
pub use outline::{Extent, Piece, Place, overlaps};
