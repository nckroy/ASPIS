// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two judges of the cover, written apart from the library.
//!
//! The **model** follows the library's written rules, and nothing of how it
//! works: it looks at each pixel by itself, with every line of the path, in
//! 128 bits and with a division for each crossing. There are no sums along a
//! row, no steps from one crossing to the next, no bands and no quick ways. It
//! agrees octet for octet. It is in `common/model.rs`, since the fuzz target
//! `raster-path` asks it too.
//!
//! The **geometry** knows none of the rules either. It cuts a shape without a
//! dent to each pixel and takes the area, in floating point, so it says how
//! far the rules are from the truth.

mod common;

use aspis_raster::{Factor, FillRule, Num, Path, PixelRect, Point, Raster, Transform};
use common::{
    Random, covers, k,
    lines::lines,
    model::{octet, parts},
    paths,
};

fn model(path: &Path, t: &Transform, rule: FillRule, area: PixelRect) -> Vec<u8> {
    let covers = parts(&lines(path, t), rule, area);
    covers.into_iter().map(octet).collect()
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
