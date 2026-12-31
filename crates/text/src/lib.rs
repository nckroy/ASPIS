// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The letters of fonts in SVG documents (C44a, step S3).
//!
//! [`Text`] is what a document of `aspis-svg` asks for letters. It is told which
//! fonts there are, and the outlines of their letters, in blocks of 32. It says
//! which blocks it lacks ([`Text::wish`]), and is handed them when they come
//! ([`Text::answer`]). **It never waits for one:** a letter that isn't there is
//! drawn as nothing, and documents hear of it when it comes.
//!
//! **No font is compiled in, and no font file is read here.** The outlines come
//! from another program, and none of them is trusted: they are held to the
//! limits of `aspis-font-info`, and a letter that would take too long is drawn
//! as an empty box.
//!
//! **As long as there is no font at all,** the letters are those of the kernel's
//! console, each in the middle of the cell that Noto Sans Mono's will have. So
//! nothing on the screen moves when the first font comes.
//!
//! **A monospaced font has cells of whole pixels:** the width is the font's
//! own, rounded, and the height [`CELL`] of the size. Every letter keeps to its
//! cell, also one that comes from another font.
//!
//! **With the feature `client`** it has the client of the font service too
//! ([`fetch`] and [`client`]), for a thread of its own.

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

mod blocks;
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
pub mod fetch;
mod fit;
pub mod limits;
mod pictures;
mod text;

pub use aspis_font_info as info;
pub use blocks::{Opened, Wish};
pub use limits::CELL;
pub use text::Text;
