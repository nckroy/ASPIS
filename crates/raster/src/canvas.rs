// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use crate::{Color, Error, Paint, PixelRect, paint::blend};

/// The longest side of a canvas or of a mask, in pixels.
pub const MAX_SIDE: u32 = 16_384;

/// The octets of a pixel.
const OCTETS: usize = 4;

/// How a pixel's four octets lie in memory, lowest address first. They are
/// `aspis.display`'s two formats. The fourth isn't shown, and every pixel that
/// is painted gets a 0 there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// Blue, green, red, and one that isn't shown.
    Bgrx8888,
    /// Red, green, blue, and one that isn't shown.
    Rgbx8888,
}

impl Format {
    /// The octets of a color.
    pub const fn pixel(self, c: Color) -> [u8; 4] {
        match self {
            Self::Bgrx8888 => [c.b, c.g, c.r, 0],
            Self::Rgbx8888 => [c.r, c.g, c.b, 0],
        }
    }
}

/// The caller's octets as a part of the screen.
///
/// What is there already is opaque. The canvas checks its shape once, when it
/// is made, and nothing after that can fail or reach past the slice.
///
/// **It may be a strip.** With [`Canvas::at`] its first pixel is any pixel of
/// the screen, and drawing takes the screen's coordinates as before. What is
/// drawn into strips, or cut to a clip, is octet for octet the same part of
/// the whole picture. So a screen that can't be had as one slice can be drawn
/// strip by strip in a small buffer and copied.
#[derive(Debug)]
pub struct Canvas<'a> {
    octets: &'a mut [u8],
    /// Octets from one row to the next.
    stride: usize,
    format: Format,
    /// Which pixels of the screen it holds.
    area: PixelRect,
    /// Which of them may change: always a part of `area`.
    clip: PixelRect,
}

impl<'a> Canvas<'a> {
    /// `stride` octets from one row to the next, at least four for each
    /// pixel. The last row may end with its last pixel. A side of 0 is
    /// allowed, and then nothing can be drawn.
    pub fn new(
        octets: &'a mut [u8],
        width: u32,
        height: u32,
        stride: usize,
        format: Format,
    ) -> Result<Self, Error> {
        let row = width as usize * OCTETS;
        let need = match height {
            0 => Some(0),
            _ => stride
                .checked_mul(height as usize - 1)
                .and_then(|n| n.checked_add(row)),
        };
        let fits = need.is_some_and(|n| n <= octets.len());
        if width > MAX_SIDE || height > MAX_SIDE || stride < row || !fits {
            return Err(Error::Shape);
        }
        let area = PixelRect::sized(0, 0, width, height);
        Ok(Self {
            octets,
            stride,
            format,
            area,
            clip: area,
        })
    }

    /// The same octets, with the first pixel at `x` and `y` of the screen. The
    /// clip is all of it again.
    pub fn at(mut self, x: i32, y: i32) -> Result<Self, Error> {
        let area = PixelRect::sized(x, y, self.area.width(), self.area.height());
        if (area.width(), area.height()) != (self.area.width(), self.area.height()) {
            return Err(Error::Overflow);
        }
        self.area = area;
        self.clip = area;
        Ok(self)
    }

    pub const fn format(&self) -> Format {
        self.format
    }

    /// Which pixels of the screen it holds.
    pub const fn area(&self) -> PixelRect {
        self.area
    }

    /// Which pixels may change.
    pub const fn clip(&self) -> PixelRect {
        self.clip
    }

    /// Lets only the pixels of `clip` change that the canvas has. It takes the
    /// place of the clip before it.
    pub fn set_clip(&mut self, clip: PixelRect) {
        self.clip = self.area.intersect(&clip);
    }

    /// The pixels of row `y` of the screen, from `x0` up to `x1`, as far as
    /// they lie in the clip.
    pub fn row(&mut self, y: i32, x0: i32, x1: i32) -> &mut [[u8; 4]] {
        let part = self
            .clip
            .intersect(&PixelRect::new(x0, y, x1, y.saturating_add(1)));
        if part.is_empty() {
            return &mut [];
        }
        let right = part.x0.abs_diff(self.area.x0) as usize;
        let down = part.y0.abs_diff(self.area.y0) as usize;
        let start = down * self.stride + right * OCTETS;
        self.octets
            .get_mut(start..start + part.width() as usize * OCTETS)
            .map_or(&mut [], |octets| octets.as_chunks_mut().0)
    }

    /// Paints whole pixels.
    pub fn fill_rect(&mut self, rect: PixelRect, paint: &Paint) {
        let part = self.clip.intersect(&rect);
        let (to, t) = (self.format.pixel(paint.color()), paint.t(255));
        for y in part.y0..part.y1 {
            blend(self.row(y, part.x0, part.x1), to, t);
        }
    }

    /// Paints through a mask, whose top left corner is at `x` and `y` of the
    /// screen.
    pub fn draw_mask(&mut self, mask: &Mask<'_>, x: i32, y: i32, paint: &Paint) {
        let whole = mask.bounds(x, y);
        let part = self.clip.intersect(&whole);
        let to = self.format.pixel(paint.color());
        let skip = part.x0.abs_diff(x) as usize;
        for row in part.y0..part.y1 {
            let covers = mask.row(row.abs_diff(y)).get(skip..).unwrap_or(&[]);
            let pixels = self.row(row, part.x0, part.x1);
            for (pixel, &cover) in pixels.iter_mut().zip(covers) {
                if cover != 0 {
                    blend(core::slice::from_mut(pixel), to, paint.t(cover));
                }
            }
        }
    }
}

/// How much of each pixel is covered, from 0 to 255: row by row from the top
/// left, with nothing between the rows. A glyph of a kernel atlas is one.
#[derive(Clone, Copy, Debug)]
pub struct Mask<'a> {
    cover: &'a [u8],
    width: u32,
    height: u32,
}

impl<'a> Mask<'a> {
    /// `cover` holds an octet for each pixel, and no more.
    pub fn new(cover: &'a [u8], width: u32, height: u32) -> Result<Self, Error> {
        if width > MAX_SIDE || height > MAX_SIDE || cover.len() != width as usize * height as usize
        {
            return Err(Error::Shape);
        }
        Ok(Self {
            cover,
            width,
            height,
        })
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The pixels that it can touch with its corner at `x` and `y`.
    pub const fn bounds(&self, x: i32, y: i32) -> PixelRect {
        PixelRect::sized(x, y, self.width, self.height)
    }

    /// The cover of one row, from left to right. Empty past the last one.
    pub fn row(&self, y: u32) -> &'a [u8] {
        let start = y as usize * self.width as usize;
        self.cover
            .get(start..start + self.width as usize)
            .unwrap_or(&[])
    }
}
