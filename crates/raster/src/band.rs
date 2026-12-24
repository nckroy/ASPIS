// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much of each pixel a path covers, by area, in some rows of the screen
//! at a time.
//!
//! **The sums.** Each pixel has a cell, and each row one more at its end. A
//! line adds to the cells of a row so that the sum of a row's cells from its
//! first up to a pixel's own is the area of that pixel which lies to the right
//! of the line, times 2, positive for a line that goes down and negative for
//! one that goes up. Over all lines of closed subpaths that is the pixel's
//! area times its winding number, and [`FULL`](crate::paint::FULL) for a pixel
//! that is wound around once.
//!
//! **Only whole lines are rounded.** Where a line crosses from one row to the
//! next is worked out from the whole line, to the nearest 1/256 of a pixel, and
//! where it crosses from column to column from its part in that row. The clip
//! decides what is left out and never what comes out: a part to the right of
//! the last pixel adds nothing, and one to the left of the first only its
//! height.
//!
//! **No sum can overflow.** One line adds at most 2^17 to any of a row's sums,
//! and all of a path's lines are fewer than 2^23 (16,384 pieces of 256 lines,
//! and a line that closes each subpath). So each sum stays under 2^40.

use crate::{
    Spot,
    num::{PIXEL, SPOT_BITS},
};

/// Which cells of a row aren't 0: from the first up to the second.
pub(crate) type Touched = (u32, u32);

pub(crate) const UNTOUCHED: Touched = (u32::MAX, 0);

pub(crate) struct Band<'a> {
    /// `width + 1` for each row, all 0 at first.
    pub(crate) cells: &'a mut [i64],
    /// One for each row, untouched at first.
    pub(crate) touched: &'a mut [Touched],
    /// The first pixel's corner, in 1/256 of a pixel, and the last one's.
    pub(crate) left: i64,
    pub(crate) top: i64,
    pub(crate) right: i64,
    pub(crate) bottom: i64,
    pub(crate) width: usize,
    pub(crate) steps: &'a mut u64,
}

/// `dx * dy / height`, to the nearest whole number and up from halfway (or
/// from just under it, when `height` is odd), as a quotient and what is left
/// of the division.
fn cross(dx: i64, dy: i64, height: i64) -> (i64, i64) {
    if dx.unsigned_abs() < 1 << 31 && height < 1 << 31 {
        cross_quick(dx, dy, height)
    } else {
        cross_wide(dx, dy, height)
    }
}

/// `dy` is at most `height`, so the product is under 2^62.
fn cross_quick(dx: i64, dy: i64, height: i64) -> (i64, i64) {
    let v = dx * dy + height / 2;
    (v.div_euclid(height), v.rem_euclid(height))
}

/// Both are under 2^46, the product under 2^92, and the quotient again under
/// 2^46.
fn cross_wide(dx: i64, dy: i64, height: i64) -> (i64, i64) {
    let v = i128::from(dx) * i128::from(dy) + i128::from(height / 2);
    let height = i128::from(height);
    (v.div_euclid(height) as i64, v.rem_euclid(height) as i64)
}

impl Band<'_> {
    pub(crate) fn line(&mut self, from: Spot, to: Spot) {
        *self.steps += 1;
        // Always downward: a line that two shapes share, one of them the other
        // way around, crosses at the same places in both.
        let (sign, a, b) = if from.y <= to.y {
            (1, from, to)
        } else {
            (-1, to, from)
        };
        if a.y == b.y || b.y <= self.top || a.y >= self.bottom || a.x.min(b.x) >= self.right {
            return;
        }
        let row = (a.y - self.top) >> SPOT_BITS;
        if row >= 0 && row == (b.y - 1 - self.top) >> SPOT_BITS {
            // In one row, as most lines of small curves are.
            return self.part(row as usize, a.x, b.x, sign, b.y - a.y);
        }
        let (dx, height) = (b.x - a.x, b.y - a.y);
        let mut y = a.y.max(self.top);
        let end = b.y.min(self.bottom);
        let (x, mut rest) = cross(dx, y - a.y, height);
        let mut x = a.x + x;
        // A whole row further: `dx` is under 2^46, so this is under 2^54.
        let (row_x, row_rest) = (
            (dx * PIXEL).div_euclid(height),
            (dx * PIXEL).rem_euclid(height),
        );
        while y < end {
            let next = ((y >> SPOT_BITS) + 1) << SPOT_BITS;
            let next = next.min(end);
            let to = if next - y == PIXEL {
                rest += row_rest;
                x + row_x
            } else {
                let v = rest + dx * (next - y);
                rest = v.rem_euclid(height);
                x + v.div_euclid(height)
            };
            let over = i64::from(rest >= height);
            rest -= over * height;
            let to = to + over;
            self.part(
                ((y - self.top) >> SPOT_BITS) as usize,
                x,
                to,
                sign,
                next - y,
            );
            (x, y) = (to, next);
        }
    }

    /// A line's part in one row, from `x` to `to`, and `height` high.
    fn part(&mut self, row: usize, x: i64, to: i64, sign: i64, height: i64) {
        *self.steps += 1;
        let (a, b) = (x.min(to) - self.left, x.max(to) - self.left);
        let start = row * (self.width + 1);
        let Some(cells) = self.cells.get_mut(start..start + self.width + 1) else {
            return;
        };
        let Some(touched) = self.touched.get_mut(row) else {
            return;
        };
        let last = self.width as i64 - 1;
        // `share` of the height lies in `column`, where its two ends are
        // together `ends` from the column's left side.
        let mut add = |column: i64, share: i64, ends: i64| {
            let column = column as usize;
            touched.0 = touched.0.min(column as u32);
            touched.1 = touched.1.max(column as u32 + 2);
            if let Some([own, next]) = cells.get_mut(column..column + 2) {
                *own += sign * share * (2 * PIXEL - ends);
                *next += sign * share * ends;
            }
        };
        if b <= 0 {
            return add(0, height, 0);
        }
        let first = a >> SPOT_BITS;
        // The column of its right end, or the one before when it ends on the
        // border of two.
        let until = (b - 1) >> SPOT_BITS;
        if first > last {
            return;
        }
        if until <= first {
            return add(first, height, a + b - 2 * first * PIXEL);
        }
        // How much of its height lies to the left of a column's right side,
        // counted from the left end: `height` is at most 256, and `b - a`
        // under 2^47.
        let width = b - a;
        let mut column = first.max(0);
        let above = |border: i64| cross_quick(height, border - a, width);
        let (mut done, mut at) = (0, a);
        if first < 0 {
            (done, _) = above(0);
            at = 0;
            if done != 0 {
                add(0, done, 0);
            }
        }
        let (mut share, mut rest) = above((column + 1) * PIXEL);
        let (step, step_rest) = (height * PIXEL / width, height * PIXEL % width);
        while column < until && column <= last {
            *self.steps += 1;
            let border = (column + 1) * PIXEL;
            if share != done {
                add(column, share - done, at + border - 2 * column * PIXEL);
            }
            (done, at) = (share, border);
            column += 1;
            share += step;
            rest += step_rest;
            if rest >= width {
                rest -= width;
                share += 1;
            }
        }
        if column == until && column <= last && done != height {
            add(column, height - done, at + b - 2 * column * PIXEL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn quick_and_wide_crossings_agree() {
        let mut s = 3;
        for round in 0..200_000 {
            let r = next(&mut s);
            let height = 1 + (next(&mut s) >> 33 >> (r % 31)) as i64;
            let dx = (next(&mut s) >> 33 >> (r / 31 % 31)) as i64;
            let dx = if r >> 63 == 0 { dx } else { -dx };
            let dy = (next(&mut s) % (height as u64 + 1)) as i64;
            let quick = cross_quick(dx, dy, height);
            assert_eq!(
                quick,
                cross_wide(dx, dy, height),
                "round {round}: {dx} {dy} {height}"
            );
            // The nearest whole number.
            let off = (quick.0 * height - dx * dy).abs();
            assert!(2 * off <= height, "round {round}: {dx} {dy} {height}");
        }
    }
}
