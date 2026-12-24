// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two judges of the cover, written apart from the library.
//!
//! The **model** follows the library's written rules, and nothing of how it
//! works: it looks at each pixel by itself, with every line of the path, in
//! 128 bits and with a division for each crossing. There are no sums along a
//! row, no steps from one crossing to the next, no bands and no quick ways. It
//! agrees octet for octet.
//!
//! The **geometry** knows none of the rules either. It cuts a shape without a
//! dent to each pixel and takes the area, in floating point, so it says how
//! far the rules are from the truth.

mod common;

use aspis_raster::{Factor, FillRule, Num, Path, Piece, PixelRect, Point, Raster, Transform};
use common::{Random, covers, k, paths};

type At = (i128, i128);

/// `a / b` to the nearest whole number, and up from halfway.
fn nearest(a: i128, b: i128) -> i128 {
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

fn lines(path: &Path, t: &Transform) -> Vec<(At, At)> {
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

fn model(path: &Path, t: &Transform, rule: FillRule, area: PixelRect) -> Vec<u8> {
    let lines = lines(path, t);
    let mut out = Vec::new();
    for y in area.y0..area.y1 {
        let top = i128::from(y) * 256;
        let mut parts = Vec::new();
        for &(from, to) in &lines {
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
            // A pixel's whole area, twice.
            let full = 2 * 256 * 256;
            let mut cover = sum.abs();
            match rule {
                FillRule::NonZero => cover = cover.min(full),
                FillRule::EvenOdd => {
                    cover %= 2 * full;
                    if cover > full {
                        cover = 2 * full - cover;
                    }
                }
            }
            out.push(nearest(cover * 255, full) as u8);
        }
    }
    out
}

#[test]
fn random_paths_are_what_the_model_says() {
    let mut r = Random(31);
    let mut raster = Raster::with_rows(5).unwrap();
    let area = PixelRect::new(3, 2, 27, 26);
    let (mut full, mut part) = (0, 0);
    for round in 0..3_000 {
        // Some reach as far as the numbers do.
        let reach = [20, 300, 5_000, 260_000][round % 4];
        let path = paths::path(&mut r, 30, reach);
        let t = paths::transform(&mut r, 30);
        for rule in [FillRule::NonZero, FillRule::EvenOdd] {
            let got = covers(&mut raster, &path, &t, rule, area);
            let want = model(&path, &t, rule, area);
            assert_eq!(got, want, "round {round}, {rule:?}: {path:?} {t:?}");
            full += got.iter().filter(|&&c| c == 255).count();
            part += got.iter().filter(|&&c| c != 0 && c != 255).count();
        }
    }
    // It isn't all empty or full.
    assert!(full > 100_000 && part > 100_000, "{full} {part}");
}

#[test]
fn the_wide_ways_are_what_the_model_says() {
    let mut r = Random(32);
    let mut raster = Raster::new().unwrap();
    let area = PixelRect::new(-6, -6, 6, 6);
    let mut some = 0;
    for round in 0..3_000 {
        // Corners anywhere, and factors up to the largest. Each line and each
        // curve passes close to the origin half way.
        let mut half = || (r.next() as i32) >> 1;
        let [a, b, d] = [(); 3].map(|()| (half(), half()));
        let at = |(x, y): (i32, i32)| Point::new(Num::from_raw(x), Num::from_raw(y));
        let not = |(x, y): (i32, i32)| (-x, -y);
        let mut path = Path::new();
        path.move_to(at(a)).unwrap();
        path.line_to(at(not(a))).unwrap();
        path.cubic_to(at(b), at(not(b)), at(a)).unwrap();
        let middle = (-(a.0 / 2 + d.0 / 2), -(a.1 / 2 + d.1 / 2));
        path.quad_to(at(middle), at(d)).unwrap();
        let mut factor = || Factor::from_raw((r.next() as i32) >> (r.next() % 20));
        let t = Transform {
            a: factor(),
            b: factor(),
            c: factor(),
            d: factor(),
            e: Num::from_raw(r.within(-8192, 8192) as i32),
            f: Num::from_raw(r.within(-8192, 8192) as i32),
        };
        let got = covers(&mut raster, &path, &t, FillRule::EvenOdd, area);
        assert_eq!(
            got,
            model(&path, &t, FillRule::EvenOdd, area),
            "round {round}: {t:?}"
        );
        some += usize::from(got.iter().any(|&c| c != got[0]));
    }
    assert!(some > 2_000, "{some}");
}

/// The part of a shape without dents on one side of a line along an axis.
fn cut(shape: &[(f64, f64)], keep: impl Fn((f64, f64)) -> f64) -> Vec<(f64, f64)> {
    let mut out = Vec::new();
    for (i, &a) in shape.iter().enumerate() {
        let b = shape[(i + 1) % shape.len()];
        let (da, db) = (keep(a), keep(b));
        if da >= 0.0 {
            out.push(a);
        }
        if (da > 0.0 && db < 0.0) || (da < 0.0 && db > 0.0) {
            let t = da / (da - db);
            out.push((a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t));
        }
    }
    out
}

fn area(shape: &[(f64, f64)]) -> f64 {
    let twice: f64 = (0..shape.len())
        .map(|i| {
            let (a, b) = (shape[i], shape[(i + 1) % shape.len()]);
            a.0 * b.1 - b.0 * a.1
        })
        .sum();
    (twice / 2.0).abs()
}

#[test]
fn triangles_have_the_area_that_geometry_gives() {
    let mut r = Random(33);
    let mut raster = Raster::new().unwrap();
    let all = PixelRect::new(0, 0, 16, 16);
    let (mut worst, mut sum, mut edges) = (0.0f64, 0.0, 0);
    for _ in 0..4_000 {
        // Corners in 1/256 of a pixel, which the library keeps as they are.
        let points = [(); 3].map(|()| (r.within(-512, 4608), r.within(-512, 4608)));
        let num = |v: i64| Num::from_raw(v as i32 * 16);
        let path = Path::polygon(&points.map(|(x, y)| Point::new(num(x), num(y)))).unwrap();
        let one = Transform::scale(k(1.0), k(1.0));
        let got = covers(&mut raster, &path, &one, FillRule::NonZero, all);
        let shape = points.map(|(x, y)| (x as f64 / 256.0, y as f64 / 256.0));
        for (i, &cover) in got.iter().enumerate() {
            let (x, y) = ((i % 16) as f64, (i / 16) as f64);
            let left = cut(&shape, |p| p.0 - x);
            let both = cut(&left, |p| x + 1.0 - p.0);
            let below = cut(&both, |p| p.1 - y);
            let pixel = cut(&below, |p| y + 1.0 - p.1);
            let off = f64::from(cover) - 255.0 * area(&pixel);
            worst = worst.max(off.abs());
            if cover != 0 && cover != 255 {
                sum += off;
                edges += 1;
            }
        }
    }
    let mean = sum / f64::from(edges);
    println!("worst {worst:.3} of 255, mean {mean:.4} over {edges} pixels on edges");
    // Half a part from the cover's own rounding, and for each of the three
    // sides up to one from its crossings with the pixel's borders.
    assert!(worst < 2.0, "{worst}");
    assert!(mean.abs() < 0.02, "{mean}");
}
