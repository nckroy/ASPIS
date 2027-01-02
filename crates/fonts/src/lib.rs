// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font service's logic (C44a, step S3): it opens font files that nobody
//! has to trust, and answers what is in them.
//!
//! [`Font::open`] reads what a file says of itself, [`Check`] looks at every
//! letter once, and [`Catalog`] has the fonts that passed, with a generation
//! that tells of each change.
//!
//! **Every file is hostile,** the shipped ones too. All that is read is held to
//! the file's end first, all walks count their steps, and [`limits`] has the
//! numbers. No file makes anything here panic, and none takes longer than those
//! numbers say.
//!
//! **With the feature `service`** it has what the program `font-service` runs:
//! the server of `aspis.font/1` ([`service`]), how files are checked by a
//! program that may end in one of them ([`loading`]), and how people's own fonts
//! come from the font disk ([`disk`]) into the node's store, and back from there
//! when it starts ([`library`]).
//!
//! **What it reads:** one face in a `.ttf` or `.otf` file, with outlines as
//! TrueType or as CFF (Compact Font Format, version 1) has them. The outlines
//! are taken as they are in the font's own units: instructions for the grid of
//! a screen (hints) are passed over. A variable font is one at its default
//! place. The standards are OpenType 1.9.1, and Adobe's Technical Notes 5176
//! (CFF) and 5177 (its outlines).
//!
//! **Why no library reads them.** `skrifa` was looked at, and is good. With what
//! it needs it has some 115,000 lines and a dozen packages, and lets one letter
//! take a million steps. This is the part that ASPIS uses, without a dependency
//! and without unsafe code, and host tests hold each letter of the shipped faces
//! to another reader's.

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

mod catalog;
mod cff;
mod check;
pub mod disk;
mod font;
mod glyf;
#[cfg(feature = "service")]
pub mod library;
pub mod limits;
#[cfg(feature = "service")]
pub mod loading;
mod map;
mod names;
mod octets;
mod refused;
#[cfg(feature = "service")]
pub mod service;
pub mod shares;
pub mod shipped;

pub use aspis_font_info as info;
pub use catalog::{Catalog, Full};
pub use check::{Check, Checked};
pub use font::{Font, Glyph, Tables};
pub use refused::{Flaw, Part, Refused};
