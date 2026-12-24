// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! SVG's basic shapes as paths, and the few strokes that need no stroker.
//!
//! A shape with a width, a height or a radius of zero is an empty path, since
//! SVG doesn't draw it. One below zero is an error.

use crate::{Error, Num, Path, Point};

/// How far a control point lies from the end of a quarter of a circle with
/// radius 1, in 1/2^32: 4/3 (√2 - 1). The curve is off the circle by less
/// than 3 parts in 10,000 of the radius.
const KAPPA: i64 = 2_372_044_939;

fn toward(radius: Num) -> i32 {
    ((i64::from(radius.raw()) * KAPPA + (1 << 31)) >> 32) as i32
}

/// A box between four edges, with corners of `rx` and `ry`, none of them
/// negative and twice each no more than the box has.
struct Frame {
    left: Num,
    top: Num,
    right: Num,
    bottom: Num,
    rx: Num,
    ry: Num,
}

impl Frame {
    /// Along the top edge first: to the right and so clockwise, as SVG has it,
    /// or to the left.
    fn draw(&self, path: &mut Path, clockwise: bool) -> Result<(), Error> {
        let (rx, ry) = (self.rx.raw(), self.ry.raw());
        // Each corner: its place, and which way the box lies from it.
        let corner = |x: Num, y: Num, sx: i32, sy: i32| {
            let on = |dx: i32, dy: i32| {
                Point::new(
                    Num::from_raw(x.raw() + sx * dx),
                    Num::from_raw(y.raw() + sy * dy),
                )
            };
            let (kx, ky) = (rx - toward(self.rx), ry - toward(self.ry));
            // The end on the level edge and its control point, then those of
            // the upright one.
            [on(rx, 0), on(kx, 0), on(0, ky), on(0, ry)]
        };
        let [a, b, c, d] = [
            corner(self.left, self.top, 1, 1),
            corner(self.right, self.top, -1, 1),
            corner(self.right, self.bottom, -1, -1),
            corner(self.left, self.bottom, 1, -1),
        ];
        let turned = |[p, q, r, s]: [Point; 4]| [s, r, q, p];
        let corners = if clockwise {
            [b, turned(c), d, turned(a)]
        } else {
            [a, turned(d), c, turned(b)]
        };
        path.reserve(10, 1 + 4 * 4)?;
        path.move_to(if clockwise { a[0] } else { b[0] })?;
        for [from, first, second, to] in corners {
            if path.current() != Some(from) {
                path.line_to(from)?;
            }
            if from != to {
                path.cubic_to(first, second, to)?;
            }
        }
        path.close()
    }
}

impl Path {
    /// SVG's `rect`, from its top left corner clockwise.
    pub fn rect(x: Num, y: Num, width: Num, height: Num) -> Result<Self, Error> {
        Self::rounded_rect(x, y, width, height, Num::ZERO, Num::ZERO)
    }

    /// SVG's `rect` with `rx` and `ry`. A radius over half of its side is
    /// half of it, and with one of them zero the corners are sharp.
    pub fn rounded_rect(
        x: Num,
        y: Num,
        width: Num,
        height: Num,
        rx: Num,
        ry: Num,
    ) -> Result<Self, Error> {
        let mut path = Self::new();
        if let Some(frame) = Frame::of(x, y, width, height, rx, ry)? {
            frame.draw(&mut path, true)?;
        }
        Ok(path)
    }

    /// SVG's `ellipse`, and with two equal radii its `circle`.
    pub fn ellipse(center: Point, rx: Num, ry: Num) -> Result<Self, Error> {
        let mut path = Self::new();
        let (rx, ry) = (rx.length()?, ry.length()?);
        if rx == Num::ZERO || ry == Num::ZERO {
            return Ok(path);
        }
        let (x, y) = (center.x, center.y);
        let (left, right) = (x.minus(rx)?, x.plus(rx)?);
        let (top, bottom) = (y.minus(ry)?, y.plus(ry)?);
        let (kx, ky) = (toward(rx), toward(ry));
        let x_by = |by: i32| Num::from_raw(x.raw() + by);
        let y_by = |by: i32| Num::from_raw(y.raw() + by);
        path.reserve(6, 1 + 4 * 3)?;
        path.move_to(Point::new(right, y))?;
        path.cubic_to(
            Point::new(right, y_by(ky)),
            Point::new(x_by(kx), bottom),
            Point::new(x, bottom),
        )?;
        path.cubic_to(
            Point::new(x_by(-kx), bottom),
            Point::new(left, y_by(ky)),
            Point::new(left, y),
        )?;
        path.cubic_to(
            Point::new(left, y_by(-ky)),
            Point::new(x_by(-kx), top),
            Point::new(x, top),
        )?;
        path.cubic_to(
            Point::new(x_by(kx), top),
            Point::new(right, y_by(-ky)),
            Point::new(right, y),
        )?;
        path.close()?;
        Ok(path)
    }

    /// SVG's `polyline`: lines from point to point, left open.
    pub fn polyline(points: &[Point]) -> Result<Self, Error> {
        let mut path = Self::new();
        path.reserve(points.len(), points.len())?;
        if let Some((first, rest)) = points.split_first() {
            path.move_to(*first)?;
            for to in rest {
                path.line_to(*to)?;
            }
        }
        Ok(path)
    }

    /// SVG's `polygon`: the same, closed.
    pub fn polygon(points: &[Point]) -> Result<Self, Error> {
        if points.len() >= crate::MAX_PIECES {
            return Err(Error::TooManyPieces);
        }
        let mut path = Self::polyline(points)?;
        if !path.is_empty() {
            path.close()?;
        }
        Ok(path)
    }

    /// The stroke of a `rect`, as a path to fill with either rule. The
    /// corners are sharp, or round with `rx` equal to `ry`. A stroke is
    /// `stroke` wide, half of it on each side of the edge. When the radii
    /// differ (once each is cut to half of its side), the stroke's edge is no
    /// ellipse, and the answer is [`Error::Unsupported`].
    pub fn rect_stroke(
        x: Num,
        y: Num,
        width: Num,
        height: Num,
        rx: Num,
        ry: Num,
        stroke: Num,
    ) -> Result<Self, Error> {
        let half = half_stroke(stroke)?;
        let mut path = Self::new();
        let Some(f) = Frame::of(x, y, width, height, rx, ry)? else {
            return Ok(path);
        };
        if f.rx != f.ry {
            return Err(Error::Unsupported);
        }
        if half == Num::ZERO {
            return Ok(path);
        }
        let radius = if f.rx == Num::ZERO {
            Num::ZERO
        } else {
            f.rx.plus(half)?
        };
        Frame {
            left: f.left.minus(half)?,
            top: f.top.minus(half)?,
            right: f.right.plus(half)?,
            bottom: f.bottom.plus(half)?,
            rx: radius,
            ry: radius,
        }
        .draw(&mut path, true)?;
        // The hole goes the other way around, so both rules leave it empty.
        let radius = f.rx.minus(half)?.max(Num::ZERO);
        let hole = Frame {
            left: f.left.plus(half)?,
            top: f.top.plus(half)?,
            right: f.right.minus(half)?,
            bottom: f.bottom.minus(half)?,
            rx: radius,
            ry: radius,
        };
        if hole.left < hole.right && hole.top < hole.bottom {
            hole.draw(&mut path, false)?;
        }
        Ok(path)
    }

    /// The stroke of a line along one of the axes, with SVG's default ends,
    /// which stop where the line does. A line along neither is
    /// [`Error::Unsupported`], and one without length is not drawn.
    pub fn line_stroke(from: Point, to: Point, stroke: Num) -> Result<Self, Error> {
        let half = half_stroke(stroke)?;
        let (left, right) = (from.x.min(to.x), from.x.max(to.x));
        let (top, bottom) = (from.y.min(to.y), from.y.max(to.y));
        if left != right && top != bottom {
            return Err(Error::Unsupported);
        }
        let mut path = Self::new();
        if half == Num::ZERO || (left == right && top == bottom) {
            return Ok(path);
        }
        let mut bar = Frame {
            left,
            top,
            right,
            bottom,
            rx: Num::ZERO,
            ry: Num::ZERO,
        };
        if top == bottom {
            bar.top = top.minus(half)?;
            bar.bottom = bottom.plus(half)?;
        } else {
            bar.left = left.minus(half)?;
            bar.right = right.plus(half)?;
        }
        bar.draw(&mut path, true)?;
        Ok(path)
    }
}

impl Frame {
    /// None for a box without a side.
    fn of(
        x: Num,
        y: Num,
        width: Num,
        height: Num,
        rx: Num,
        ry: Num,
    ) -> Result<Option<Self>, Error> {
        let (width, height) = (width.length()?, height.length()?);
        let half = |v: Num| Num::from_raw(v.raw() / 2);
        let (rx, ry) = (
            rx.length()?.min(half(width)),
            ry.length()?.min(half(height)),
        );
        let (right, bottom) = (x.plus(width)?, y.plus(height)?);
        if width == Num::ZERO || height == Num::ZERO {
            return Ok(None);
        }
        let sharp = rx == Num::ZERO || ry == Num::ZERO;
        Ok(Some(Self {
            left: x,
            top: y,
            right,
            bottom,
            rx: if sharp { Num::ZERO } else { rx },
            ry: if sharp { Num::ZERO } else { ry },
        }))
    }
}

/// Half of a stroke, rounded up: with an odd number of parts of 4096 the
/// stroke is one part wider, and the same on both sides.
fn half_stroke(stroke: Num) -> Result<Num, Error> {
    let raw = stroke.length()?.raw();
    Ok(Num::from_raw(raw / 2 + raw % 2))
}
