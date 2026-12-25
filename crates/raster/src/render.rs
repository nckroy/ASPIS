// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use crate::{Canvas, Error, Mask, Paint, Path, PixelRect, Transform};

/// Which parts of a path that crosses itself are inside: SVG's `fill-rule`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FillRule {
    /// Those that the path winds around.
    #[default]
    NonZero,
    /// Those that it winds around an odd number of times.
    EvenOdd,
}

/// What draws. Whoever has shapes to draw calls this, and nothing here says
/// how cover is found, so that another renderer than [`Raster`](crate::Raster)
/// can take its place.
///
/// What every renderer keeps:
///
/// - It changes no pixel outside the canvas's clip, and none outside
///   [`Renderer::bounds`].
/// - Shapes are drawn over what is there, in the order of the calls.
/// - A drawing into a strip or a clip is the same part of the whole.
///
/// That a picture has the same octets on every machine is
/// [`Raster`](crate::Raster)'s promise, not each renderer's.
pub trait Renderer {
    /// Fills a path. A subpath that is open is closed for it.
    fn fill_path(
        &mut self,
        canvas: &mut Canvas<'_>,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        paint: &Paint,
    ) -> Result<(), Error>;

    /// How much a path covers of each pixel in `area`, as a [`Mask`] takes it:
    /// `cover` has an octet for each. For what is drawn often, such as a
    /// glyph.
    fn cover_path(
        &mut self,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        area: PixelRect,
        cover: &mut [u8],
    ) -> Result<(), Error>;

    /// The pixels that a filled path can touch.
    fn bounds(&self, path: &Path, transform: &Transform) -> PixelRect;

    /// How much work it is to fill a path into `clip`, without doing it. The
    /// unit is the renderer's own, and about the work of one pixel. Any clip
    /// will do, also one without an end: at most the answer is [`u64::MAX`].
    fn cost(&self, path: &Path, transform: &Transform, clip: PixelRect) -> u64;

    /// Fills whole pixels.
    fn fill_rect(&mut self, canvas: &mut Canvas<'_>, rect: PixelRect, paint: &Paint) {
        canvas.fill_rect(rect, paint);
    }

    /// Draws a mask with its top left corner at `x` and `y` of the screen.
    fn draw_mask(
        &mut self,
        canvas: &mut Canvas<'_>,
        mask: &Mask<'_>,
        x: i32,
        y: i32,
        paint: &Paint,
    ) {
        canvas.draw_mask(mask, x, y, paint);
    }
}
