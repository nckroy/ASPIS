// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What drawing costs, before anything is drawn.
//!
//! **A unit of work is 256 steps.** It is no measure of time, and the same on
//! every machine. A step stands for some 6.5 ns on the development machine,
//! which is what the drawing library's own steps take in the middle, so a unit
//! is some 1.7 µs there. Work is counted in 1/256 of a step inside this crate,
//! so that single pixels count, and rounded up to whole units at the end.
//!
//! The weights below say how much each thing takes against a step.
//! `tests/weights.rs` measures them. Nothing else depends on their values.

use aspis_raster::{PixelRect, Raster, Transform};

use crate::shape::Shape;

/// Steps in a unit.
pub const STEPS: u64 = 256;
/// Parts of a step.
const STEP: u64 = 256;
/// Parts of a unit.
pub(crate) const UNIT: u64 = STEPS * STEP;

/// To look at an element while the tree is walked.
pub(crate) const LOOK: u64 = 4 * STEP;
/// A pixel of a plain rectangle in an opaque color.
pub(crate) const PLAIN: u64 = 2;
/// A pixel of a plain rectangle that lets something through.
pub(crate) const MIXED: u64 = 28;
/// A line of a path, a row or a border between two columns that it crosses: a
/// step of the drawing library's that is no pixel.
const EDGE: u64 = 4 * STEP;
/// A pixel in a row that a path touches.
const PATH: u64 = 28;
/// A pixel of a letter.
pub(crate) const LETTER: u64 = 68;
/// To go past a letter that is not seen.
pub(crate) const PASS: u64 = STEP / 4;
/// To find a letter.
pub(crate) const FIND: u64 = 4 * STEP;

/// Rows that a path is drawn in at a time, so that one piece of work stays
/// small. The whole path is looked at for each.
pub const STRIP: u32 = 64;

/// Whole units, rounded up.
pub(crate) const fn units(parts: u64) -> u64 {
    parts.div_ceil(UNIT)
}

/// The most rows that the drawing library fills at one time, where so many
/// columns are seen.
fn rows_at_a_time(width: u64) -> u64 {
    // Its memory without the list of rows, in cells, one more to a row than
    // there are pixels.
    const CELLS: u64 = (Raster::OCTETS as u64 - 256 * 8) / 8;
    (CELLS / (width + 1)).clamp(1, 256)
}

/// The most that it takes to fill a path within `seen`, in strips of
/// [`STRIP`] rows.
pub(crate) fn path(shape: &Shape, place: &Transform, seen: PixelRect) -> u64 {
    if seen.is_empty() {
        return 0;
    }
    (edge_steps(shape, place, seen) * EDGE).saturating_add(seen.area() * PATH)
}

/// The most steps of the drawing library's for that, without those for pixels.
/// It looks at the shape's sums alone, never at its pieces.
fn edge_steps(shape: &Shape, place: &Transform, seen: PixelRect) -> u64 {
    let (width, height) = (u64::from(seen.width()), u64::from(seen.height()));
    let strips = height.div_ceil(STRIP.into());
    let bands = strips * height.min(STRIP.into()).div_ceil(rows_at_a_time(width));
    let (edges, curves) = (u64::from(shape.edges), u64::from(shape.curves));

    // How far the path goes on each axis of the screen, from control point to
    // control point, in 1/256 of a pixel. Each of an edge's up to three ways
    // may be one longer once its ends are rounded.
    let far = |m: i32, n: i32| {
        let x = u128::from(m.unsigned_abs()) * u128::from(shape.across);
        let y = u128::from(n.unsigned_abs()) * u128::from(shape.down);
        let rounded = u128::from(edges + 2 * curves);
        u64::try_from(((x + y) >> 20) + 1 + rounded).unwrap_or(u64::MAX)
    };
    let across = far(place.a.raw(), place.c.raw());
    let down = far(place.b.raw(), place.d.raw());

    // A curve that bends by `b` becomes at most sqrt(b) / 2 lines, or one, and
    // never over 256. It bends by at most three times its way, and the sum of
    // some roots is at most the root of the sum times their number.
    let bend = u128::from(curves) * 3 * (u128::from(across) + u128::from(down));
    let more = (bend.isqrt() / 2 + 1).min(256 * u128::from(curves)) as u64;
    let lines = edges + more;

    // As the drawing library counts it.
    let runs = edges + 2 * curves;
    let rows = (down / 256 + 2 * lines).min(runs * height + lines);
    let columns = (across / 256 + lines).min(runs * (width + 1));
    strips * (edges + 1) + bands * (edges + lines) + rows + columns
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test may panic")]
mod tests {
    use super::*;
    use aspis_raster::{
        Canvas, Color, Factor, FillRule, Format, Num, Paint, Path, Point, Renderer,
    };
    use std::{vec, vec::Vec};

    #[test]
    fn units_are_rounded_up() {
        assert_eq!([0, 1, UNIT, UNIT + 1].map(units), [0, 1, 1, 2]);
    }

    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    const SCREEN: PixelRect = PixelRect::new(0, 0, 640, 400);

    /// A path of up to 30 pieces, on the screen or far past it.
    fn some_path(s: &mut u64, bits: u32) -> Path {
        let mut at = || {
            let mut one = |side: i64| {
                let far = (next(s) as i64) >> (64 - bits);
                Num::from_raw((side * 2048 + far).clamp(-(1 << 31), (1 << 31) - 1) as i32)
            };
            Point::new(one(640), one(400))
        };
        let mut path = Path::new();
        path.move_to(at()).unwrap();
        let count = at().x.raw().unsigned_abs() % 30;
        for i in 0..count {
            let (a, b, c) = (at(), at(), at());
            match a.y.raw() % 5 + i32::from(i % 7 == 6) * 9 {
                0 => path.quad_to(a, b).unwrap(),
                1 | -1 => path.cubic_to(a, b, c).unwrap(),
                9.. => path.move_to(a).unwrap(),
                _ => path.line_to(a).unwrap(),
            }
        }
        path
    }

    /// The estimate against what the drawing library says before, and against
    /// what it does in strips. On the screen it isn't far off either.
    #[test]
    fn the_estimate_is_never_less_than_the_drawing() {
        let mut raster = Raster::new().unwrap();
        let mut octets = vec![0; SCREEN.area() as usize * 4];
        let mut s = 5;
        let mut over = Vec::new();
        for round in 0..3_000u32 {
            let bits = 19 + round % 13;
            let path = some_path(&mut s, bits);
            let shape = Shape::of(path.pieces().map(Ok)).unwrap().unwrap();
            let mut factor = || Factor::from_raw((next(&mut s) as i32) >> (12 + round % 6));
            let place = match round % 3 {
                0 => Transform::IDENTITY,
                _ => Transform {
                    a: factor(),
                    b: factor(),
                    c: factor(),
                    d: factor(),
                    e: Num::from_raw(320 << 12),
                    f: Num::from_raw(200 << 12),
                },
            };
            let seen = shape.covers(&place).intersect(&SCREEN);
            if seen.is_empty() {
                continue;
            }
            let most = edge_steps(&shape, &place, seen) + seen.area();
            let cost = raster.cost(&path, &place, SCREEN);
            assert!(most >= cost, "round {round}: {most} and {cost}");

            let before = raster.steps();
            let mut canvas = Canvas::new(&mut octets, 640, 400, 640 * 4, Format::Bgrx8888).unwrap();
            let paint = Paint::new(Color::rgb(1, 2, 3));
            for y in (seen.y0..seen.y1).step_by(STRIP as usize) {
                let strip = PixelRect::new(seen.x0, y, seen.x1, y + STRIP as i32);
                canvas.set_clip(strip.intersect(&seen));
                raster
                    .fill_path(&mut canvas, &path, &place, FillRule::NonZero, &paint)
                    .unwrap();
            }
            let took = raster.steps() - before;
            assert!(most >= took, "round {round}: {most} and {took}");
            // Without a turn both look at the same pixels.
            if bits < 21 && place == Transform::IDENTITY {
                over.push((most - seen.area()) * 100 / (cost - seen.area()));
            }
        }
        over.sort_unstable();
        // Some of it is real: in strips a path is looked at more often than in
        // the drawing library's own bands.
        let half = *over.get(over.len() / 2).unwrap();
        assert!((100..=250).contains(&half), "{half} of 100");
    }
}
