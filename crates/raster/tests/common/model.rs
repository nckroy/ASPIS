// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much of a pixel some lines cover, worked out apart from the library,
//! after its written rules: each pixel by itself, in 128 bits, with a division
//! for each crossing.
#![allow(dead_code)]

use aspis_raster::{FillRule, PixelRect};

use super::lines::{At, nearest};

/// Twice the area of the pixel at `x` that lies to the right of a line's part
/// in the pixel's row: from (`from`, 0) to (`to`, `height`).
fn right_of(x: i128, from: i128, to: i128, height: i128) -> i128 {
    let (a, b) = (from.min(to), from.max(to));
    // How much of its height lies to the left of a border.
    let until = |border: i128| {
        if border <= a {
            // A part that stands upright on the border lies to its right.
            0
        } else if border >= b {
            height
        } else {
            nearest(height * (border - a), b - a)
        }
    };
    if a == b {
        return if a >= x + 256 {
            0
        } else {
            2 * height * (256 - (a - x).max(0))
        };
    }
    let (before, inside) = (until(x), until(x + 256) - until(x));
    let ends = (a.max(x) - x) + (b.min(x + 256) - x);
    2 * before * 256
        + if inside == 0 {
            0
        } else {
            inside * (512 - ends)
        }
}

/// A pixel's whole area, twice.
pub const FULL: i128 = 2 * 256 * 256;

/// How much of each pixel in `area` is covered, up to [`FULL`], by what these
/// lines go around.
pub fn parts(lines: &[(At, At)], rule: FillRule, area: PixelRect) -> Vec<i128> {
    let mut out = Vec::new();
    for y in area.y0..area.y1 {
        let top = i128::from(y) * 256;
        let mut parts = Vec::new();
        for &(from, to) in lines {
            let (sign, a, b) = if from.1 <= to.1 {
                (1, from, to)
            } else {
                (-1, to, from)
            };
            let (y0, y1) = (a.1.max(top), b.1.min(top + 256));
            if y0 >= y1 {
                continue;
            }
            let on = |y: i128| a.0 + nearest((b.0 - a.0) * (y - a.1), b.1 - a.1);
            parts.push((sign, on(y0), on(y1), y1 - y0));
        }
        for x in area.x0..area.x1 {
            let x = i128::from(x) * 256;
            let sum: i128 = parts
                .iter()
                .map(|&(sign, from, to, height)| sign * right_of(x, from, to, height))
                .sum();
            let mut cover = sum.abs();
            match rule {
                FillRule::NonZero => cover = cover.min(FULL),
                FillRule::EvenOdd => {
                    cover %= 2 * FULL;
                    if cover > FULL {
                        cover = 2 * FULL - cover;
                    }
                }
            }
            out.push(cover);
        }
    }
    out
}

/// A cover as a mask has it, from 0 to 255.
pub fn octet(cover: i128) -> u8 {
    nearest(cover * 255, FULL) as u8
}
