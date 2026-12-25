// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The arrow over a picture of the screen.
//!
//! How much it covers of each pixel of its field is worked out once. Then it is
//! laid over what lies below it in a strip as large as the field, with
//! `aspis-raster`'s formula, so its edges are smooth on every ground.

use aspis_raster::{
    Canvas, Color, Error, FillRule, Format, Mask, Num, Paint, Path, PixelRect, Point, Renderer,
    Transform,
};

use crate::look::{
    ARROW, ARROW_COLOR, ARROW_HEIGHT, ARROW_OUTLINE, ARROW_OUTLINE_COLOR, ARROW_POINTS, ARROW_WIDTH,
};

const PIXELS: usize = (ARROW_WIDTH * ARROW_HEIGHT) as usize;

/// The pixels that the arrow is over when it points at this one. Some of them
/// may be off the screen.
pub(crate) const fn field((x, y): (i32, i32)) -> PixelRect {
    let (right, down) = ARROW_POINTS;
    let (x, y) = (x.saturating_sub(right), y.saturating_sub(down));
    PixelRect::sized(x, y, ARROW_WIDTH, ARROW_HEIGHT)
}

/// How much of each pixel of the field its two shapes cover.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrow {
    outline: [u8; PIXELS],
    arrow: [u8; PIXELS],
}

/// The pixels of its field, with the arrow over what was there.
pub(crate) struct Strip {
    pub(crate) field: PixelRect,
    octets: [u8; PIXELS * 4],
}

impl Arrow {
    pub(crate) fn new(renderer: &mut impl Renderer) -> Result<Self, Error> {
        let mut cover = |corners: &[(i32, i32)]| {
            let mut path = Path::new();
            // A tenth is no whole number of 1/4096, so the nearest one is taken.
            let place = |tenths: i32| Num::from_raw((tenths * Num::ONE.raw() + 5) / 10);
            for (i, (x, y)) in corners.iter().enumerate() {
                let corner = Point::new(place(*x), place(*y));
                if i == 0 {
                    path.move_to(corner)?;
                } else {
                    path.line_to(corner)?;
                }
            }
            path.close()?;
            let area = PixelRect::sized(0, 0, ARROW_WIDTH, ARROW_HEIGHT);
            let mut cover = [0; PIXELS];
            let (at, rule) = (Transform::IDENTITY, FillRule::NonZero);
            renderer.cover_path(&path, &at, rule, area, &mut cover)?;
            Ok(cover)
        };
        Ok(Self {
            outline: cover(&ARROW_OUTLINE)?,
            arrow: cover(&ARROW)?,
        })
    }

    /// The strip where it points at this pixel. `below(y, x0, x1)` has what lies
    /// there, four octets for each pixel, or nothing where that is off the
    /// screen.
    pub(crate) fn over<'a>(
        &self,
        points: (i32, i32),
        format: Format,
        screen: &PixelRect,
        below: impl Fn(i32, i32, i32) -> &'a [u8],
    ) -> Strip {
        let field = field(points);
        let mut strip = Strip {
            field,
            octets: [0; PIXELS * 4],
        };
        let seen = field.intersect(screen);
        let stride = ARROW_WIDTH as usize * 4;
        let canvas = Canvas::new(&mut strip.octets, ARROW_WIDTH, ARROW_HEIGHT, stride, format);
        let Ok(mut canvas) = canvas.and_then(|c| c.at(field.x0, field.y0)) else {
            return strip;
        };
        for y in seen.y0..seen.y1 {
            let from = below(y, seen.x0, seen.x1).as_chunks().0;
            let to = canvas.row(y, seen.x0, seen.x1);
            if to.len() == from.len() {
                to.copy_from_slice(from);
            }
        }
        let shapes: [(_, Color); 2] = [
            (&self.outline, ARROW_OUTLINE_COLOR),
            (&self.arrow, ARROW_COLOR),
        ];
        for (cover, color) in shapes {
            if let Ok(mask) = Mask::new(cover, ARROW_WIDTH, ARROW_HEIGHT) {
                canvas.draw_mask(&mask, field.x0, field.y0, &Paint::new(color));
            }
        }
        strip
    }
}

impl Strip {
    /// Its pixels of a row of the screen, from `x0` up to `x1`, which lie in it.
    pub(crate) fn row(&self, y: i32, x0: i32, x1: i32) -> &[u8] {
        let at = |x: i32| {
            let down = y.abs_diff(self.field.y0) * ARROW_WIDTH;
            (down + x.abs_diff(self.field.x0)) as usize * 4
        };
        self.octets.get(at(x0)..at(x1)).unwrap_or(&[])
    }
}
