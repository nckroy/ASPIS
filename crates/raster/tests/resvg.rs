// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! resvg draws the same shapes from SVG's own text, and the two pictures have
//! to agree. So it judges the meaning of SVG's words too: the path commands,
//! the arc's flags, the radii of a `rect`, the order of a transform's numbers
//! and the fill rules.
//!
//! resvg draws 8 times as large on each axis, and the mean of each 64 pixels
//! is compared. At the same size it is off by up to 80 parts of 255 where an
//! edge lies along its rows, since it smooths with 4 rows in a pixel.

mod common;

use std::fmt::Write;

use aspis_raster::{Factor, FillRule, Num, Path, PixelRect, Point, Raster, Transform};
use common::{Random, covers, lines::lines};
use resvg::{tiny_skia, usvg};

const SIDE: i32 = 48;

/// How much finer resvg draws on each axis.
const FINER: i32 = 8;

/// A number as SVG has it. Every one here has a short decimal form.
fn text(v: Num) -> f64 {
    f64::from(v.raw()) / 4096.0
}

fn at(p: Point) -> String {
    format!("{} {}", text(p.x), text(p.y))
}

/// The same shape for each of the two.
struct Shape {
    ours: Path,
    svg: String,
}

fn num(r: &mut Random, low: i64, high: i64) -> Num {
    // In 1/64, so that resvg's 32-bit numbers hold it exactly.
    Num::from_raw(r.within(low * 64, high * 64) as i32 * 64)
}

fn point(r: &mut Random) -> Point {
    Point::new(num(r, -8, 56), num(r, -8, 56))
}

/// Nine pieces of any kind, which cross each other in any way.
fn tangle(r: &mut Random) -> Shape {
    let mut ours = Path::new();
    let mut d = String::new();
    for i in 0..9 {
        let (a, b, c) = (point(r), point(r), point(r));
        match if i == 0 { 0 } else { r.within(0, 11) } {
            0 => {
                write!(d, "M {} ", at(c)).unwrap();
                ours.move_to(c)
            }
            1 => {
                d += "Z ";
                ours.close()
            }
            2..5 => {
                write!(d, "L {} ", at(c)).unwrap();
                ours.line_to(c)
            }
            5..7 => {
                write!(d, "Q {} {} ", at(a), at(c)).unwrap();
                ours.quad_to(a, c)
            }
            7..9 => {
                write!(d, "C {} {} {} ", at(a), at(b), at(c)).unwrap();
                ours.cubic_to(a, b, c)
            }
            _ => {
                let (rx, ry, turn) = (num(r, 1, 40), num(r, 1, 40), num(r, -180, 180));
                let (large, sweep) = (r.one_in(2), r.one_in(2));
                let (x, y, z) = (text(rx), text(ry), text(turn));
                let (l, s) = (u8::from(large), u8::from(sweep));
                write!(d, "A {x} {y} {z} {l} {s} {} ", at(c)).unwrap();
                ours.arc_to(rx, ry, turn, large, sweep, c)
            }
        }
        .unwrap();
    }
    let svg = format!("<path d=\"{d}\"");
    Shape { ours, svg }
}

/// One of SVG's basic shapes.
fn basic(r: &mut Random) -> Shape {
    let (x, y) = (num(r, -4, 30), num(r, -4, 30));
    let (w, h) = (num(r, 1, 40), num(r, 1, 40));
    let (rx, ry) = (num(r, 1, 25), num(r, 1, 25));
    let [tx, ty, tw, th, trx, try_] = [x, y, w, h, rx, ry].map(text);
    let points = [(); 5].map(|()| point(r));
    let listed = points.map(at).join(" ");
    let (ours, svg) = match r.within(0, 5) {
        0 => (
            Path::rect(x, y, w, h),
            format!("<rect x=\"{tx}\" y=\"{ty}\" width=\"{tw}\" height=\"{th}\""),
        ),
        1 => (
            Path::rounded_rect(x, y, w, h, rx, ry),
            format!(
                "<rect x=\"{tx}\" y=\"{ty}\" width=\"{tw}\" height=\"{th}\" rx=\"{trx}\" ry=\"{try_}\""
            ),
        ),
        2 => (
            Path::ellipse(Point::new(x, y), rx, ry),
            format!("<ellipse cx=\"{tx}\" cy=\"{ty}\" rx=\"{trx}\" ry=\"{try_}\""),
        ),
        3 => (
            Path::polygon(&points),
            format!("<polygon points=\"{listed}\""),
        ),
        _ => (
            Path::polyline(&points),
            format!("<polyline points=\"{listed}\""),
        ),
    };
    Shape {
        ours: ours.unwrap(),
        svg,
    }
}

fn transform(r: &mut Random) -> Transform {
    if r.one_in(3) {
        return Transform::IDENTITY;
    }
    // In 1/1024, for the same reason as `num`.
    let mut factor = || Factor::from_raw(r.within(-1536, 1536) as i32 * 64);
    let [a, b, c, d] = [(); 4].map(|()| factor());
    Transform {
        a,
        b,
        c,
        d,
        e: num(r, 0, 48),
        f: num(r, 0, 48),
    }
}

fn theirs(shape: &Shape, t: &Transform, rule: FillRule) -> Vec<u8> {
    let f = |v: Factor| f64::from(v.raw()) / 65536.0;
    let rule = match rule {
        FillRule::NonZero => "nonzero",
        FillRule::EvenOdd => "evenodd",
    };
    let matrix = [f(t.a), f(t.b), f(t.c), f(t.d), text(t.e), text(t.f)];
    let matrix = matrix.map(|v| v.to_string()).join(" ");
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{SIDE}\" height=\"{SIDE}\">\
         {} fill=\"white\" fill-rule=\"{rule}\" transform=\"matrix({matrix})\"/></svg>",
        shape.svg
    );
    let tree = usvg::Tree::from_str(&svg, &usvg::Options::default()).unwrap();
    let side = (SIDE * FINER) as u32;
    let mut pixmap = tiny_skia::Pixmap::new(side, side).unwrap();
    pixmap.fill(tiny_skia::Color::BLACK);
    let finer = tiny_skia::Transform::from_scale(FINER as f32, FINER as f32);
    resvg::render(&tree, finer, &mut pixmap.as_mut());
    let mut sums = vec![0u32; (SIDE * SIDE) as usize];
    for (i, pixel) in pixmap.pixels().iter().enumerate() {
        let (x, y) = (i as i32 % (SIDE * FINER), i as i32 / (SIDE * FINER));
        sums[(y / FINER * SIDE + x / FINER) as usize] += u32::from(pixel.red());
    }
    let whole = (FINER * FINER) as u32;
    sums.iter()
        .map(|sum| ((sum + whole / 2) / whole) as u8)
        .collect()
}

/// Which pixels one strand of the path crosses at most: lines that follow each
/// other and all go the first one's way, more or less. Only there do all ways
/// of adding up the cover agree. Where strands meet in a pixel, the library
/// adds up area times winding number: parts that are wound the same way add up,
/// and those that are wound opposite ways cancel out.
fn plain(path: &Path, t: &Transform) -> Vec<bool> {
    let side = i128::from(SIDE);
    let lines = lines(path, t);
    // The first line that touched a pixel, and the last.
    let mut strands: Vec<Option<(usize, usize)>> = vec![None; (side * side) as usize];
    let mut plain = vec![true; strands.len()];
    for (i, &(from, to)) in lines.iter().enumerate() {
        if from == to {
            continue;
        }
        let along = (to.0 - from.0, to.1 - from.1);
        let follows = |(first, last): (usize, usize)| {
            let (a, b) = lines[first];
            let turned = along.0 * (b.0 - a.0) + along.1 * (b.1 - a.1);
            last + 1 == i && lines[last].1 == from && turned > 0
        };
        let (a, b) = if from.1 <= to.1 {
            (from, to)
        } else {
            (to, from)
        };
        for y in (a.1.div_euclid(256)).max(0)..=(b.1.div_euclid(256)).min(side - 1) {
            let on = |y: i128| match b.1 - a.1 {
                0 => a.0,
                height => a.0 + (b.0 - a.0) * (y.clamp(a.1, b.1) - a.1) / height,
            };
            let (x0, x1) = match b.1 - a.1 {
                0 => (a.0, b.0),
                _ => (on(y * 256), on(y * 256 + 256)),
            };
            // With a part of a pixel more on each side.
            let (low, high) = (x0.min(x1) - 2, x0.max(x1) + 2);
            for x in (low.div_euclid(256)).max(0)..=(high.div_euclid(256)).min(side - 1) {
                let here = (y * side + x) as usize;
                strands[here] = match strands[here] {
                    None => Some((i, i)),
                    Some(strand) => {
                        plain[here] &= follows(strand);
                        Some((strand.0, i))
                    }
                };
            }
        }
    }
    plain
}

/// The most that a pixel with one strand may differ by, in parts of 255.
///
/// Measured on 2026-12-24 over 184,318 such pixels: 11. resvg looks at 4 rows in
/// a pixel of its own, and at places a quarter apart, so an edge that lies
/// along them is off by up to a quarter of that pixel, and at 8 times the size
/// by an eighth of that: 8 parts. Its curves and its 32-bit numbers add to
/// that. The rest is room, and far under what a wrong rule or a missing edge
/// would do.
const WORST: i32 = 16;

/// The most that all pixels which either covers in part may differ by in the
/// mean: of the tangles, where many pixels hold a crossing, and of the basic
/// shapes. Measured: 2.59 and 0.73.
const MEANS: [f64; 2] = [3.5, 1.0];

/// How the pictures of 1,000 shapes differ.
#[derive(Default, Debug)]
struct Off {
    /// The most for a pixel with one strand, and how many there are.
    worst: i32,
    plain: u32,
    /// Added up over all pixels that either covers in part.
    sum: i64,
    signed: i64,
    edges: u32,
    /// How many of those with more strands are off by 32 or more.
    crossed: u32,
}

fn compare(seed: u64, of: fn(&mut Random) -> Shape) -> Off {
    let mut r = Random(seed);
    let mut raster = Raster::new().unwrap();
    let area = PixelRect::new(0, 0, SIDE, SIDE);
    let mut all = Off::default();
    for round in 0..1_000 {
        let shape = of(&mut r);
        let t = transform(&mut r);
        let rule = [FillRule::NonZero, FillRule::EvenOdd][round % 2];
        let ours = covers(&mut raster, &shape.ours, &t, rule, area);
        let theirs = theirs(&shape, &t, rule);
        let plain = plain(&shape.ours, &t);
        for (i, (&a, &b)) in ours.iter().zip(&theirs).enumerate() {
            let off = i32::from(a) - i32::from(b);
            let edge = !matches!((a, b), (0, 0) | (255, 255));
            if plain[i] {
                assert!(
                    off.abs() <= WORST,
                    "round {round}, pixel {} {}: {a}, and resvg has {b}: {} {t:?}",
                    i as i32 % SIDE,
                    i as i32 / SIDE,
                    shape.svg
                );
                all.worst = all.worst.max(off.abs());
                all.plain += u32::from(edge);
            } else {
                all.crossed += u32::from(off.abs() >= 32);
            }
            if edge {
                all.edges += 1;
                all.sum += i64::from(off.abs());
                all.signed += i64::from(off);
            }
        }
    }
    all
}

fn judge(seed: u64, of: fn(&mut Random) -> Shape, most: f64) {
    let all = compare(seed, of);
    let mean = all.sum as f64 / f64::from(all.edges);
    let signed = all.signed as f64 / f64::from(all.edges);
    println!("{all:?}: {mean:.3} in the mean, {signed:.3} with its sign");
    assert!(mean < most, "{mean}");
    // Neither draws more than the other.
    assert!(signed.abs() < 0.5, "{signed}");
    assert!(all.plain > 50_000, "{all:?}");
}

#[test]
fn a_thousand_random_paths_look_like_resvgs() {
    judge(71, tangle, MEANS[0]);
}

#[test]
fn a_thousand_basic_shapes_look_like_resvgs() {
    judge(72, basic, MEANS[1]);
}
