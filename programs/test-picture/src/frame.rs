// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's own picture of the screen, which nobody else sees: a drawing
//! that isn't done goes here, and what is done is copied into the driver's
//! buffer.

use alloc::vec;
use alloc::vec::Vec;

use aspis_raster::{Canvas, Format, PixelRect};
use aspis_svg::{Size, testing};

use crate::display::Rect;
use crate::screen;

pub struct Frame {
    size: Size,
    octets: Vec<u8>,
}

impl Frame {
    pub fn new(size: Size) -> Frame {
        let octets = vec![0; size.width as usize * size.height as usize * 4];
        Frame { size, octets }
    }

    pub fn octets(&self) -> usize {
        self.octets.len()
    }

    pub fn all(&self) -> PixelRect {
        PixelRect::sized(0, 0, self.size.width, self.size.height)
    }

    /// Fills it with what nobody drew.
    pub fn spoil(&mut self) {
        self.octets.fill(0x5a);
    }

    pub fn canvas(&mut self) -> Canvas<'_> {
        let Size { width, height } = self.size;
        let stride = width as usize * 4;
        match Canvas::new(&mut self.octets, width, height, stride, Format::Bgrx8888) {
            Ok(c) => c,
            Err(e) => panic!("no canvas: {e:?}"),
        }
    }

    pub fn checksum(&self) -> u64 {
        testing::checksum(self.octets.iter().copied())
    }

    /// Where a pixel's octets begin.
    fn at(&self, x: u32, y: u32) -> usize {
        (y as usize * self.size.width as usize + x as usize) * 4
    }

    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let at = self.at(x, y);
        let octets = self.octets.get(at..at + 4);
        octets.map_or([0; 4], |o| [o[0], o[1], o[2], o[3]])
    }

    /// Copies a part into the driver's buffer.
    pub fn copy(&self, part: &Rect, to: &screen::Canvas) {
        for y in part.y..part.y + part.height {
            let (from, end) = (self.at(part.x, y), self.at(part.x + part.width, y));
            to.write(part.x, y, &self.octets[from..end]);
        }
    }
}

/// A part of the picture as the driver takes it. All that a document draws is
/// on its canvas.
pub fn rect(pixels: &PixelRect) -> Rect {
    Rect {
        x: pixels.x0.unsigned_abs(),
        y: pixels.y0.unsigned_abs(),
        width: pixels.width(),
        height: pixels.height(),
    }
}
