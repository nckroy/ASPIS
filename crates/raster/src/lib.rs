// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's drawing library (C44a, step S1): it fills paths, whole-pixel
//! rectangles and masks into a buffer that the caller owns.
//!
//! **A picture has one right result.** Everything that decides a pixel is
//! done in whole numbers, so the same drawing gives the same octets on every
//! machine and at every level of optimization. The few functions that need a
//! sine or a root take them from `libm`, which is the same code everywhere,
//! and round to whole numbers at once.
//!
//! Nothing here reads SVG, knows a tree or a font, or calls the kernel. No
//! input makes it panic.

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

mod angle;
mod arc;
mod band;
mod canvas;
mod error;
mod flat;
mod num;
mod paint;
mod path;
mod raster;
mod rect;
mod render;
mod shapes;
mod transform;

pub use canvas::{Canvas, Format, MAX_SIDE, Mask};
pub use error::Error;
pub use num::{Factor, Num, Point, Spot};
pub use paint::{Color, Opacity, Paint};
pub use path::{MAX_PIECES, Path, Piece, Pieces};
pub use raster::Raster;
pub use rect::PixelRect;
pub use render::{FillRule, Renderer};
pub use transform::Transform;
