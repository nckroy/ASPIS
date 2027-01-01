// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! From a font's units to the places of a picture or a document, in whole
//! numbers. All lengths that are no units are in 1/4096, as [`Num`]s are.

use aspis_font_info::{About, Extent, Frame, Piece, Place};
use aspis_raster::{Error, Num, Path, Point};
use aspis_svg::{Shape, limits::STAND_IN};

use crate::limits::CELL;

/// Of a pixel, or of a document's number.
pub(crate) const ONE: i64 = Num::ONE.raw() as i64;

/// `n / d`, to the nearest whole number. `d` is above 0.
const fn nearest(n: i64, d: i64) -> i64 {
    (n + d / 2).div_euclid(d)
}

/// The space that a letter of a monospaced font has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cell {
    pub(crate) width: i64,
    /// Above the line that the letters stand on, and below it.
    pub(crate) above: i64,
    pub(crate) below: i64,
}

impl Cell {
    /// For a font whose letters are `advance` of `units` wide, and an em of this
    /// length. `whole` makes all sides whole pixels.
    pub(crate) fn new(em: i64, advance: i64, units: i64, whole: bool) -> Self {
        let whole = |v: i64| match whole {
            true => (nearest(v, ONE) * ONE).max(ONE),
            false => v,
        };
        let height = whole(nearest(em * CELL.0, CELL.1));
        let above = whole(em).min(height);
        Self {
            width: whole(nearest(em * advance, units)),
            above,
            below: height - above,
        }
    }

    /// The cell of a font that is still to come.
    pub(crate) fn to_come(em: i64) -> Self {
        Self::new(em, STAND_IN.0.into(), STAND_IN.1.into(), true)
    }
}

/// One axis: a unit's place, held between two others and counted from the first,
/// times a factor of 2^-16, and moved.
#[derive(Clone, Copy, Debug)]
struct Axis {
    low: i16,
    high: i16,
    /// What is counted from.
    zero: i16,
    factor: i64,
    /// Where that lies.
    from: i64,
}

impl Axis {
    const fn scaled(factor: i64) -> Self {
        Self {
            low: i16::MIN,
            high: i16::MAX,
            zero: 0,
            factor,
            from: 0,
        }
    }

    /// From `low` to `high` it is exactly `length`.
    fn stretched(low: i16, high: i16, length: i64) -> Self {
        let units = (i64::from(high) - i64::from(low)).max(1);
        Self {
            low,
            high,
            zero: low,
            factor: (length << 16) / units,
            from: 0,
        }
    }

    /// It never falls while `v` grows.
    fn at(&self, v: i16) -> i64 {
        let v = i64::from(v.max(self.low).min(self.high)) - i64::from(self.zero);
        ((v * self.factor + (1 << 15)) >> 16) + self.from
    }
}

/// Where a letter's outline lies: `x` to the right, and `y` up.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fit {
    x: Axis,
    y: Axis,
    /// Places may be held back at the cell's edges, so that curves bend another
    /// way than in the font.
    holds: bool,
}

impl Fit {
    /// As the font has it.
    ///
    /// An em is at most 2^31, and a place at most 4 ems away, so no product
    /// here is over 2^49.
    pub(crate) fn plain(em: i64, units: u16) -> Self {
        let factor = (em << 16) / i64::from(units).max(1);
        Self {
            x: Axis::scaled(factor),
            y: Axis::scaled(factor),
            holds: false,
        }
    }

    /// Of a letter that is as wide as the cell is, but for the cell's rounding:
    /// that goes to both sides alike.
    pub(crate) fn centered(em: i64, units: u16, advance: u16, cell: &Cell) -> Self {
        let mut fit = Self::plain(em, units);
        let own = nearest(em * i64::from(advance), i64::from(units).max(1));
        fit.x.from = (cell.width - own) >> 1;
        fit
    }

    /// Of a letter for drawing boxes and tables: what the font made for its own
    /// cell reaches from edge to edge of this one.
    pub(crate) fn stretched(own: &Frame, cell: &Cell) -> Self {
        let mut y = Axis::stretched(own.bottom, own.top, cell.above + cell.below);
        y.from -= cell.below;
        Self {
            x: Axis::stretched(own.left, own.right, cell.width),
            y,
            holds: true,
        }
    }

    /// Of any other letter in a cell. It gets smaller if it is wider than the
    /// cell less a pixel, or higher than the cell, and never larger. It lies in
    /// the middle of the cell's width, and on the line, if it doesn't pass the
    /// cell's edges there.
    pub(crate) fn within(em: i64, units: u16, box_of: &Extent, cell: &Cell, whole: bool) -> Self {
        let mut factor = (em << 16) / i64::from(units).max(1);
        let spare = if whole { ONE } else { em / 16 };
        let room = (cell.width - spare).max(cell.width / 2);
        let wide = i64::from(box_of.right) - i64::from(box_of.left);
        let high = i64::from(box_of.top) - i64::from(box_of.bottom);
        for (has, room) in [(wide, room), (high, cell.above + cell.below)] {
            if (has * factor) >> 16 > room {
                factor = (room << 16) / has.max(1);
            }
        }
        let (mut x, mut y) = (Axis::scaled(factor), Axis::scaled(factor));
        x.from = (cell.width - x.at(box_of.left) - x.at(box_of.right)) >> 1;
        let (top, bottom) = (y.at(box_of.top), y.at(box_of.bottom));
        y.from = (cell.above - top).min(0).max(-cell.below - bottom);
        Self { x, y, holds: false }
    }

    fn point(&self, place: Place) -> Result<Point, Error> {
        point(self.x.at(place.x), -self.y.at(place.y))
    }

    /// Adds an outline to a path.
    pub(crate) fn draw(
        &self,
        pieces: impl Iterator<Item = Piece>,
        path: &mut Path,
    ) -> Result<(), Error> {
        for piece in pieces {
            match piece {
                Piece::Move(a) => path.move_to(self.point(a)?)?,
                Piece::Line(a) => path.line_to(self.point(a)?)?,
                Piece::Quad(a, b) => path.quad_to(self.point(a)?, self.point(b)?)?,
                Piece::Cubic(a, b, c) => {
                    path.cubic_to(self.point(a)?, self.point(b)?, self.point(c)?)?;
                }
            }
        }
        Ok(())
    }

    /// The sums of a path that [`Fit::draw`] makes, never less. None if it has
    /// none, or if some of it lies past the numbers.
    pub(crate) fn shape(&self, extent: &Extent) -> Option<Shape> {
        if extent.points == 0 {
            return None;
        }
        let ways = u64::from(extent.edges) + 2 * u64::from(extent.curves);
        // Each end of a way may be rounded by half a part.
        let far = |sum: u32, axis: &Axis| {
            let sum = (u128::from(sum) * u128::from(axis.factor.unsigned_abs())) >> 16;
            u64::try_from(sum)
                .unwrap_or(u64::MAX)
                .saturating_add(1 + ways)
        };
        let (across, down) = (far(extent.across, &self.x), far(extent.down, &self.y));
        let bends = match self.holds {
            true => Shape::most_bends(extent.curves.into(), across.saturating_add(down)),
            false => {
                // Both factors are the same.
                let root = u128::from(self.x.factor.unsigned_abs().isqrt() + 1);
                let bends = (u128::from(extent.bends) * root) >> 12;
                u32::try_from(bends).unwrap_or(u32::MAX).saturating_add(1)
            }
        };
        Some(Shape {
            low: point(self.x.at(extent.left), -self.y.at(extent.top)).ok()?,
            high: point(self.x.at(extent.right), -self.y.at(extent.bottom)).ok()?,
            edges: extent.edges.into(),
            curves: extent.curves.into(),
            across,
            down,
            bends,
        })
    }
}

fn point(x: i64, y: i64) -> Result<Point, Error> {
    let num = |v: i64| i32::try_from(v).map(Num::from_raw);
    match (num(x), num(y)) {
        (Ok(x), Ok(y)) => Ok(Point::new(x, y)),
        _ => Err(Error::Overflow),
    }
}

/// What stands for a letter that no font has, if none has U+FFFD either: an
/// empty box, as wide as a letter. It is in a font's units.
pub(crate) fn hollow(about: &About) -> [Piece; 8] {
    let units = i32::from(about.units);
    let wide = match about.advance {
        0 => units / 2,
        advance => i32::from(advance),
    };
    // No side is over 4 ems, and an em has at most 16,384 units.
    let at = |x: i32, y: i32| Place {
        x: x.clamp(0, 32_767) as i16,
        y: y.clamp(0, 32_767) as i16,
    };
    let (left, right, top, line) = (wide / 8, wide * 7 / 8, units * 7 / 10, units / 16);
    [
        Piece::Move(at(left, 0)),
        Piece::Line(at(right, 0)),
        Piece::Line(at(right, top)),
        Piece::Line(at(left, top)),
        // The inner one goes around the other way.
        Piece::Move(at(left + line, line)),
        Piece::Line(at(left + line, top - line)),
        Piece::Line(at(right - line, top - line)),
        Piece::Line(at(right - line, line)),
    ]
}
