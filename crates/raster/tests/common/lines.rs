// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lines that a path becomes on the screen, worked out apart from the
//! library, after its written rules: in 128 bits and with divisions.
#![allow(dead_code)]

use aspis_raster::{Factor, Path, Piece, Point, Transform};

pub type At = (i128, i128);

/// `a / b` to the nearest whole number, and up from halfway.
pub fn nearest(a: i128, b: i128) -> i128 {
    (2 * a + b).div_euclid(2 * b)
}

fn on_screen(t: &Transform, p: Point) -> At {
    let f = |v: Factor| i128::from(v.raw());
    let (x, y) = (i128::from(p.x.raw()), i128::from(p.y.raw()));
    let (e, g) = (i128::from(t.e.raw()), i128::from(t.f.raw()));
    let on = |m: i128, n: i128, more: i128| nearest(m * x + n * y + more * 65536, 1 << 20);
    (on(f(t.a), f(t.c), e), on(f(t.b), f(t.d), g))
}

/// The lines of a curve with any number of control points: 1, 2, 4 ... 256 of
/// them, the fewest that are close enough.
fn curve(points: &[At], lines: &mut Vec<(At, At)>) {
    let degree = points.len() as i128 - 1;
    let mut bend = 0;
    for three in points.windows(3) {
        let on = |f: fn(&At) -> i128| (f(&three[0]) - 2 * f(&three[1]) + f(&three[2])).abs();
        let (x, y) = (on(|p| p.0), on(|p| p.1));
        bend = bend.max(x.max(y) + x.min(y) / 2);
    }
    // From its line a curve is up to n (n - 1) / 8 of its bend, and may be 4.
    let mut count = 1i128;
    while count < 256 && degree * (degree - 1) * bend > 4 * 8 * count * count {
        count *= 2;
    }
    let place = |i: i128| {
        let mut sum = (0, 0);
        let mut binomial = 1;
        for (n, p) in points.iter().enumerate() {
            let n = n as i128;
            let weight = binomial * i.pow(n as u32) * (count - i).pow((degree - n) as u32);
            sum.0 += p.0 * weight;
            sum.1 += p.1 * weight;
            binomial = binomial * (degree - n) / (n + 1);
        }
        let all = count.pow(degree as u32);
        (nearest(sum.0, all), nearest(sum.1, all))
    };
    for i in 0..count {
        lines.push((place(i), place(i + 1)));
    }
}

/// Each piece's lines in order, and those that close a subpath among them.
pub fn lines(path: &Path, t: &Transform) -> Vec<(At, At)> {
    let mut lines = Vec::new();
    let (mut start, mut at) = ((0, 0), (0, 0));
    for piece in path.pieces() {
        let on = |p| on_screen(t, p);
        match piece {
            Piece::Move(to) => {
                lines.push((at, start));
                start = on(to);
                at = start;
            }
            Piece::Line(to) => {
                lines.push((at, on(to)));
                at = on(to);
            }
            Piece::Quad(a, to) => {
                curve(&[at, on(a), on(to)], &mut lines);
                at = on(to);
            }
            Piece::Cubic(a, b, to) => {
                curve(&[at, on(a), on(b), on(to)], &mut lines);
                at = on(to);
            }
            Piece::Close => {
                lines.push((at, start));
                at = start;
            }
        }
    }
    lines.push((at, start));
    lines
}
