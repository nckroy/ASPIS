// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The framebuffer's shape, and where a pixel lies in it.

use crate::{MAX_BUFFER, PAGE, PIXEL, PixelFormat, Rect};

/// Most octets of a framebuffer: what the driver keeps addresses for.
pub const MAX_FRAMEBUFFER: u64 = 256 * 1024 * 1024;

/// The size and the place of a framebuffer that the driver can draw on:
/// every pixel is inside its memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    width: u32,
    height: u32,
    /// The pixels from a row to the next.
    stride: u32,
    format: PixelFormat,
    /// Where the first pixel lies in the framebuffer's memory, in octets.
    offset: u64,
}

impl Shape {
    /// A framebuffer of `width` by `height` pixels, a row every `stride`
    /// pixels, from octet `offset` of its memory on, which has `octets`
    /// octets from its start. None if the driver can't draw on it: it has no
    /// pixel, one lies outside the memory or isn't at a multiple of its
    /// size, the memory is larger than [`MAX_FRAMEBUFFER`], or `format` is
    /// one that no client can use.
    pub fn new(
        (width, height, stride): (u32, u32, u32),
        format: PixelFormat,
        offset: u64,
        octets: u64,
    ) -> Option<Shape> {
        let known = format == PixelFormat::BGRX8888 || format == PixelFormat::RGBX8888;
        let end = u64::from(stride)
            .checked_mul(u64::from(PIXEL))?
            .checked_mul(u64::from(height))?
            .checked_add(offset)?;
        let fits = end <= octets && octets <= MAX_FRAMEBUFFER;
        let aligned = offset.is_multiple_of(u64::from(PIXEL));
        (known && fits && aligned && width > 0 && height > 0 && stride >= width).then_some(Shape {
            width,
            height,
            stride,
            format,
            offset,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn format(&self) -> PixelFormat {
        self.format
    }

    /// Most octets of a buffer for this output: rows as long as the output's,
    /// each of which may begin a page of its own, and never more than
    /// [`MAX_BUFFER`]. A wider step from row to row has no use, but would
    /// spread the picture over more of the driver's addresses.
    pub fn most(&self) -> u64 {
        let row = u64::from(self.width) * u64::from(PIXEL);
        (row.next_multiple_of(PAGE) * u64::from(self.height)).min(MAX_BUFFER)
    }

    /// The pixels of a rectangle, if it is inside the output.
    pub(crate) fn area(&self, r: &Rect) -> Option<u64> {
        let inside =
            r.x.checked_add(r.width)? <= self.width && r.y.checked_add(r.height)? <= self.height;
        inside.then_some(u64::from(r.width) * u64::from(r.height))
    }

    /// The octets from a row of the framebuffer's memory to the next.
    pub(crate) fn stride(&self) -> u64 {
        u64::from(self.stride) * u64::from(PIXEL)
    }

    /// Where a pixel of the output lies in the framebuffer's memory.
    pub(crate) fn at(&self, x: u32, y: u32) -> u64 {
        // Below the memory's size, which `new` checked.
        let pixels = u64::from(y) * u64::from(self.stride) + u64::from(x);
        self.offset + pixels * u64::from(PIXEL)
    }
}
