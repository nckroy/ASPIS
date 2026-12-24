// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share. Each uses a part of it.
#![allow(dead_code)]

pub mod lines;
pub mod model;
pub mod paths;

use aspis_raster::{
    Canvas, Color, Factor, FillRule, Format, Num, Paint, Path, PixelRect, Point, Raster, Renderer,
    Transform,
};

/// A document's number, which has to be a whole part of 1/4096.
pub fn n(v: f64) -> Num {
    let raw = v * 4096.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no document number");
    Num::from_raw(raw as i32)
}

/// A factor, which has to be a whole part of 1/65536.
pub fn k(v: f64) -> Factor {
    let raw = v * 65536.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no factor");
    Factor::from_raw(raw as i32)
}

pub fn p(x: f64, y: f64) -> Point {
    Point::new(n(x), n(y))
}

/// Seeded numbers: SplitMix64.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// From `low` up to `high`, that one left out.
    pub fn within(&mut self, low: i64, high: i64) -> i64 {
        low + (self.next() >> 1) as i64 % (high - low)
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }
}

/// A picture of its own octets, black at first and with no gaps between rows.
pub struct Picture {
    pub octets: Vec<u8>,
    pub at: PixelRect,
}

impl Picture {
    pub fn new(at: PixelRect) -> Self {
        Self {
            octets: vec![0; at.area() as usize * 4],
            at,
        }
    }

    pub fn canvas(&mut self, format: Format) -> Canvas<'_> {
        let (w, h) = (self.at.width(), self.at.height());
        Canvas::new(&mut self.octets, w, h, w as usize * 4, format)
            .unwrap()
            .at(self.at.x0, self.at.y0)
            .unwrap()
    }
}

pub const WHITE: Paint = Paint::new(Color::rgb(255, 255, 255));

/// How much of each pixel of `area` a path covers, from 0 to 255: drawn in
/// white on black by `raster`, and held to its own mask of the same.
pub fn covers(
    raster: &mut Raster,
    path: &Path,
    transform: &Transform,
    rule: FillRule,
    area: PixelRect,
) -> Vec<u8> {
    let mut picture = Picture::new(area);
    let mut canvas = picture.canvas(Format::Rgbx8888);
    raster
        .fill_path(&mut canvas, path, transform, rule, &WHITE)
        .unwrap();
    let mut mask = vec![1; area.area() as usize];
    raster
        .cover_path(path, transform, rule, area, &mut mask)
        .unwrap();
    for (pixel, &cover) in picture.octets.chunks(4).zip(&mask) {
        assert_eq!(pixel, [cover, cover, cover, 0]);
    }
    mask
}
