// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What drawing costs, before anything is drawn.
//!
//! **A unit of work is 256 steps.** It is no measure of time, and the same on
//! every machine. On the development machine a unit takes from 0.4 to 1.2 µs,
//! whatever a client draws (`tests/speed.rs`). In QEMU on the same machine it
//! takes from 4 to 12 µs (`programs/test-picture`). Work is counted in 1/256
//! of a step inside this crate, so that single pixels count, and rounded up to
//! whole units at the end.
//!
//! The weights below say how much each thing takes against a step.
//! `tests/speed.rs` measures them in whole drawings, and `tests/weights.rs`
//! those of the drawing library alone. Nothing else depends on their values.
//! **The two of plain and of copied pixels are larger than the development
//! machine asks for,** by four and by three, and that of an octet of text by
//! two. In QEMU, and wherever memory is
//! slow against the processor, such pixels take a larger part of the time, and
//! a unit of them would be five to nine times as long as one of anything else.

use aspis_raster::{PixelRect, Raster, Transform};

use crate::{Damage, shape::Shape};

/// Steps in a unit.
pub const STEPS: u64 = 256;
/// Parts of a step.
const STEP: u64 = 256;
/// Parts of a unit. What letters' pictures take is told in them.
pub const UNIT: u64 = STEPS * STEP;

/// To look at an element while the tree is walked.
pub(crate) const LOOK: u64 = 2 * STEP;
/// To begin with a fill or a stroke, whether there is one or not.
pub(crate) const LAYER: u64 = 4 * STEP;
/// What each element costs beside what it draws: a drawing goes past it once
/// on the way up, for where to begin, and once on the way down.
pub(crate) const ELEMENT: u64 = 2 * LOOK + 2 * LAYER;
/// A row of whole pixels, however short.
pub(crate) const ROW: u64 = STEP / 2;
/// A pixel of a plain rectangle in an opaque color.
pub(crate) const PLAIN: u64 = 8;
/// A pixel of a plain rectangle that lets something through.
pub(crate) const MIXED: u64 = 28;
/// A pixel of a surface, which somebody else copies.
pub(crate) const COPIED: u64 = 12;
/// A piece of a path that is put together for the drawing library.
pub(crate) const BUILD: u64 = 2 * STEP;
/// A line of a path, a row or a border between two columns that it crosses: a
/// step of the drawing library's that is no pixel.
pub(crate) const EDGE: u64 = 4 * STEP;
/// A pixel in a row that a path touches.
pub(crate) const PATH: u64 = 28;
/// A pixel of a letter.
pub(crate) const LETTER: u64 = 68;
/// To go past a letter that is not seen.
pub(crate) const PASS: u64 = STEP;
/// To read an octet of a text, though it be a space that nobody sees. The
/// development machine asks for half of it, and QEMU there for all.
pub(crate) const READ: u64 = STEP / 2;
/// To find a letter.
pub(crate) const FIND: u64 = 4 * STEP;

/// Rows that a path is drawn in at a time, so that one piece of work stays
/// small. The whole path is looked at for each. A path for which that is too
/// much gets half as many, down to one.
pub const STRIP: u32 = 64;

/// The most that one piece of work takes, in units: a drawing passes its
/// budget by less than that. It is some 2 ms on the development machine, and up
/// to 24 ms in QEMU there.
///
/// Only a row of a path can take as much, one with 10,000 pieces or more. **A
/// path of which a single row takes more isn't drawn,** and costs more than a
/// document may. So no batch brings one, and only a larger screen makes one of
/// a path that is there.
pub const LARGEST: u64 = 2_048;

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

/// What whole pixels take of which each weighs `each`.
pub(crate) fn rows(pixels: &PixelRect, each: u64) -> u64 {
    u64::from(pixels.height()) * ROW + pixels.area() * each
}

/// The units to copy these pixels from one picture to another, as whoever shows
/// what was drawn does. A pixel in two rectangles is copied twice.
pub fn copied(pixels: &Damage) -> u32 {
    let parts = pixels.rects().iter().map(|part| rows(part, COPIED));
    u32::try_from(units(parts.fold(0, u64::saturating_add))).unwrap_or(u32::MAX)
}

/// The most units that a text's element takes, whose letters all have a cell of
/// so many pixels. With [`plain`], whoever makes a document of such things alone
/// knows its work before the document does.
pub const fn text(letters: u64, octets: u64, cell: u64) -> u64 {
    let each = FIND + cell * LETTER + PASS;
    units(ELEMENT + letters * each + octets * READ)
}

/// The most units that a document of this size takes without an element, and as
/// many again that of a rectangle in an opaque color over all of it.
pub fn plain(pixels: &PixelRect) -> u64 {
    units(ELEMENT + rows(pixels, PLAIN))
}

/// How a path is drawn within some pixels: in strips of so many rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Strips {
    pub(crate) rows: u32,
    /// None of it is, since a row takes too much.
    pub(crate) too_dear: bool,
    /// The most that all of them take.
    pub(crate) work: u64,
}

impl Strips {
    pub(crate) fn of(shape: &Shape, place: &Transform, seen: PixelRect) -> Self {
        let mut strips = Self {
            rows: STRIP,
            too_dear: false,
            work: 0,
        };
        if seen.is_empty() {
            return strips;
        }
        let one = |rows: u32| {
            let last = seen.y0.saturating_add_unsigned(rows).min(seen.y1);
            let seen = PixelRect::new(seen.x0, seen.y0, seen.x1, last);
            path(shape, place, seen, rows)
        };
        while strips.rows > 1 && one(strips.rows) > LARGEST * UNIT {
            strips.rows /= 2;
        }
        strips.too_dear = one(strips.rows) > LARGEST * UNIT;
        strips.work = path(shape, place, seen, strips.rows);
        if strips.too_dear {
            strips.work = strips.work.max((crate::limits::WORK + 1) * UNIT);
        }
        strips
    }
}

/// What it took to make a cover of a path with so many pieces.
pub(crate) const fn made(pieces: usize, edges: u64, pixels: u64) -> u64 {
    pieces as u64 * BUILD + edges * EDGE + pixels * PATH
}

/// The most that it takes to make a cover of these pixels
/// ([`Pen::cover`](crate::Pen::cover)), in 1/65536 of a unit. It looks at the
/// shape's sums alone.
pub fn making(shape: &Shape, place: &Transform, pixels: &PixelRect) -> u64 {
    if pixels.is_empty() {
        return 0;
    }
    path(shape, place, *pixels, pixels.height())
}

/// The same for [`Pen::went_over`](crate::Pen::went_over).
pub const fn going_over(pixels: u64) -> u64 {
    pixels * PATH
}

/// The most that it takes to fill a path within `seen`, in strips of so many
/// rows.
fn path(shape: &Shape, place: &Transform, seen: PixelRect, rows: u32) -> u64 {
    let strips = u64::from(seen.height().div_ceil(rows));
    (edge_steps(shape, place, seen, rows).saturating_mul(EDGE))
        .saturating_add(strips * (u64::from(shape.edges) + 1) * BUILD)
        .saturating_add(seen.area() * PATH)
}

/// The most steps of the drawing library's for that, without those for pixels.
/// It looks at the shape's sums alone, never at its pieces.
fn edge_steps(shape: &Shape, place: &Transform, seen: PixelRect, at_a_time: u32) -> u64 {
    let (width, height) = (u64::from(seen.width()), u64::from(seen.height()));
    let at_a_time = u64::from(at_a_time);
    let strips = height.div_ceil(at_a_time);
    let bands = strips * height.min(at_a_time).div_ceil(rows_at_a_time(width));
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

    // A curve that bends by `b` on the screen becomes at most sqrt(b) / 2 lines,
    // or one, and never over 256. It bends there by no more than in the document
    // times the larger sum of a column, and by up to 13 more since its points are
    // rounded: that is a line at the most, which `edges` has, and for a cubic one
    // an eighth of another.
    let column = |m: i32, n: i32| u64::from(m.unsigned_abs()) + u64::from(n.unsigned_abs());
    let larger = column(place.a.raw(), place.b.raw()).max(column(place.c.raw(), place.d.raw()));
    let root = u128::from(larger.isqrt() + 1);
    let more = ((u128::from(shape.bends) * root) >> 11) as u64 + curves / 8 + 1;
    let more = more.min(256 * curves);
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
        assert_eq!(copied(&Damage::NONE), 0);
        assert_eq!(copied(&Damage::of(PixelRect::new(7, 7, 8, 8))), 1);
        // A screen of 1024 by 768.
        assert_eq!(copied(&Damage::of(PixelRect::new(0, 0, 1024, 768))), 146);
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
            let most = edge_steps(&shape, &place, seen, STRIP) + seen.area();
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
