// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! SVG's elliptical arc: on which ellipse its curves lie, and SVG's rules for
//! radii that don't fit. `tests/resvg.rs` compares the pictures.

mod common;

use aspis_raster::{
    Error, Factor, FillRule, MAX_PIECES, Num, Path, Piece, PixelRect, Point, Raster, Transform,
};
use common::{Random, covers, n, p};

/// The path of one arc from `from`.
fn arc(from: Point, r: [f64; 3], large: bool, sweep: bool, to: Point) -> Path {
    let mut path = Path::new();
    path.move_to(from).unwrap();
    path.arc_to(n(r[0]), n(r[1]), n(r[2]), large, sweep, to)
        .unwrap();
    path
}

fn xy(p: Point) -> (f64, f64) {
    (p.x.raw() as f64 / 4096.0, p.y.raw() as f64 / 4096.0)
}

/// Places along the path's curves, 16 on each.
fn along(path: &Path) -> Vec<(f64, f64)> {
    let mut at = (0.0, 0.0);
    let mut out = Vec::new();
    for piece in path.pieces() {
        match piece {
            Piece::Move(to) => at = xy(to),
            Piece::Close => {}
            Piece::Cubic(a, b, c) => {
                let (a, b, c) = (xy(a), xy(b), xy(c));
                for i in 0..=16 {
                    let t = i as f64 / 16.0;
                    let s = 1.0 - t;
                    let mix = |p0: f64, p1: f64, p2: f64, p3: f64| {
                        s * s * s * p0
                            + 3.0 * s * s * t * p1
                            + 3.0 * s * t * t * p2
                            + t * t * t * p3
                    };
                    out.push((mix(at.0, a.0, b.0, c.0), mix(at.1, a.1, b.1, c.1)));
                }
                at = c;
            }
            other => panic!("{other:?}"),
        }
    }
    out
}

#[test]
fn the_flags_choose_one_of_four_arcs() {
    // From the right end to the lower end of a circle of 10 about (0, 0), or
    // about (10, 10), which goes through both points too.
    let (from, to) = (p(10.0, 0.0), p(0.0, 10.0));
    for (large, sweep, center, curves) in [
        (false, true, 0.0, 1),
        (true, false, 0.0, 3),
        (false, false, 10.0, 1),
        (true, true, 10.0, 3),
    ] {
        let path = arc(from, [10.0, 10.0, 0.0], large, sweep, to);
        assert_eq!(path.len(), 1 + curves, "{large} {sweep}");
        assert_eq!(path.current(), Some(to));
        for (x, y) in along(&path) {
            let r = (x - center) * (x - center) + (y - center) * (y - center);
            assert!((r - 100.0).abs() < 0.07, "{large} {sweep}: {x} {y}");
        }
    }
}

#[test]
fn every_arc_lies_on_an_ellipse_through_its_ends() {
    let mut r = Random(3);
    for round in 0..2_000 {
        let mut num = |low: i64, high: i64| r.within(low * 16, high * 16) as f64 / 16.0;
        let (rx, ry) = (num(1, 60), num(1, 60));
        let turn = num(-400, 400);
        let (from, to) = (p(num(-50, 50), num(-50, 50)), p(num(-50, 50), num(-50, 50)));
        let (large, sweep) = (r.one_in(2), r.one_in(2));
        if from == to {
            continue;
        }
        let path = arc(from, [rx, ry, turn], large, sweep, to);
        let (sin, cos) = turn.to_radians().sin_cos();
        // On the unit circle that the ellipse is stretched from.
        let unit: Vec<(f64, f64)> = along(&path)
            .iter()
            .map(|(x, y)| ((cos * x + sin * y) / rx, (cos * y - sin * x) / ry))
            .collect();
        // Three places far apart give the circle, and the others lie on it.
        let (a, b, c) = (unit[0], unit[unit.len() / 2], unit[unit.len() - 1]);
        let d = 2.0 * (a.0 * (b.1 - c.1) + b.0 * (c.1 - a.1) + c.0 * (a.1 - b.1));
        if d.abs() < 0.02 {
            // Nearly on one line: no use for this.
            continue;
        }
        let sq = |p: (f64, f64)| p.0 * p.0 + p.1 * p.1;
        let center = (
            (sq(a) * (b.1 - c.1) + sq(b) * (c.1 - a.1) + sq(c) * (a.1 - b.1)) / d,
            (sq(a) * (c.0 - b.0) + sq(b) * (a.0 - c.0) + sq(c) * (b.0 - a.0)) / d,
        );
        let radius = |p: (f64, f64)| sq((p.0 - center.0, p.1 - center.1)).sqrt();
        let first = radius(a);
        // It is as large as asked for, or larger when the ends lie too far
        // apart.
        assert!(first > 0.98, "round {round}: radius {first}");
        for at in &unit {
            assert!(
                (radius(*at) / first - 1.0).abs() < 0.02,
                "round {round}: {at:?}"
            );
        }
        // How far around it goes.
        let mut turned = 0.0;
        for pair in unit.windows(2) {
            let (p, q) = (pair[0], pair[1]);
            let (p, q) = (
                (p.0 - center.0, p.1 - center.1),
                (q.0 - center.0, q.1 - center.1),
            );
            turned += (p.0 * q.1 - p.1 * q.0).atan2(p.0 * q.0 + p.1 * q.1);
        }
        assert_eq!(turned > 0.0, sweep, "round {round}: {turned}");
        let half = std::f64::consts::PI;
        if (turned.abs() - half).abs() > 0.05 {
            assert_eq!(turned.abs() > half, large, "round {round}: {turned}");
        }
    }
}

#[test]
fn svgs_rules_for_radii_that_dont_fit() {
    let (from, to) = (p(0.0, 0.0), p(20.0, 0.0));
    // Too short: they grow until they reach.
    let grown = arc(from, [1.0, 1.0, 0.0], false, true, to);
    assert_eq!(grown, arc(from, [10.0, 10.0, 0.0], false, true, to));
    // Below zero: without the sign.
    let low = arc(from, [-15.0, 12.0, 0.0], true, true, to);
    assert_eq!(low, arc(from, [15.0, -12.0, 0.0], true, true, to));
    // Zero: a line.
    let line = arc(from, [0.0, 12.0, 0.0], true, true, to);
    assert_eq!(line.pieces().nth(1), Some(Piece::Line(to)));
    // To where it is already: nothing.
    assert_eq!(arc(from, [5.0, 5.0, 0.0], true, true, from).len(), 1);
}

#[test]
fn an_arc_is_drawn_whole_or_not_at_all() {
    let mut path = Path::new();
    let r = n(10.0);
    let to = p(10.0, 0.0);
    assert_eq!(path.arc_to(r, r, r, true, true, to), Err(Error::NoStart));
    path.move_to(p(0.0, 10.0)).unwrap();
    for _ in 0..MAX_PIECES - 3 {
        path.line_to(p(0.0, 10.0)).unwrap();
    }
    // Two places are left, and this one takes three.
    assert_eq!(
        path.arc_to(r, r, r, true, true, to),
        Err(Error::TooManyPieces)
    );
    assert_eq!(path.len(), MAX_PIECES - 2);
    assert_eq!(path.arc_to(r, r, r, false, true, to), Ok(()));

    // An arc that leaves the numbers on its way.
    let edge = |y: f64| Point::new(Num::MAX, n(y));
    let mut path = Path::new();
    path.move_to(edge(0.0)).unwrap();
    assert_eq!(
        path.arc_to(r, r, r, false, true, edge(5.0)),
        Err(Error::Overflow)
    );
    assert_eq!(path.len(), 1);
    // The longest there is.
    let (low, high) = (
        Point::new(Num::MIN, Num::MIN),
        Point::new(Num::MAX, Num::MAX),
    );
    let mut path = Path::new();
    path.move_to(low).unwrap();
    let one = Num::from_raw(1);
    assert_eq!(
        path.arc_to(one, Num::MAX, one, true, true, high),
        Err(Error::Overflow)
    );
    assert_eq!(
        path.arc_to(one, one, one, true, true, high),
        Err(Error::Overflow)
    );
}

/// The usual way to write an ellipse as path data. Its numbers are rounded to
/// 1/4096 before the arc sees them, so the ends can lie a hair closer together
/// than the diameter is long. A center worked out from that hair would lie
/// sideways, by up to 1/20 for a radius of 10.
#[test]
fn two_half_turns_are_an_ellipse() {
    let near = |v: f64| Num::from_raw((v * 4096.0).round() as i32);
    let mut r = Random(4);
    let mut short = 0;
    for round in 0..4_000 {
        // Decimal fractions, as people and programs write them.
        let mut num = |low: i64, high: i64| r.within(low * 100, high * 100) as f64 / 100.0;
        let (x, y) = (num(-40, 40), num(-40, 40));
        let most = [2, 30, 300][round % 3];
        let (rx, ry) = (num(1, most), num(1, most));
        let ry = if round % 2 == 0 { rx } else { ry };
        // Now and then a long one that is turned, where the angle's own
        // rounding counts.
        let long = round % 8 == 7;
        let (rx, ry) = if long {
            (num(200, 300), num(1, 2))
        } else {
            (rx, ry)
        };
        // From side to side, from top to bottom, or from anywhere through the
        // middle.
        let turn = if long { num(-90, 90) } else { 0.0 };
        let at = match round % 3 {
            0 => 0.0,
            1 => 0.25,
            _ => num(0, 1),
        } * std::f64::consts::TAU;
        let (sin, cos) = turn.to_radians().sin_cos();
        let (u, v) = (rx * at.cos(), ry * at.sin());
        let (u, v) = (cos * u - sin * v, sin * u + cos * v);
        let from = Point::new(near(x + u), near(y + v));
        let to = Point::new(near(x - u), near(y - v));
        let (large, sweep) = (r.one_in(2), r.one_in(2));
        let (rx_, ry_) = (near(rx), near(ry));

        let mut path = Path::new();
        path.move_to(from).unwrap();
        path.arc_to(rx_, ry_, near(turn), large, sweep, to).unwrap();
        // Two quarters, whatever `large` says of a half.
        assert_eq!(path.len(), 3, "round {round}");
        path.arc_to(rx_, ry_, near(turn), large, sweep, from)
            .unwrap();
        path.close().unwrap();
        short += usize::from(xy(from) != (x + u, y + v));
        for (px, py) in along(&path) {
            let (dx, dy) = (px - x, py - y);
            let (dx, dy) = ((cos * dx + sin * dy) / rx, (cos * dy - sin * dx) / ry);
            // A cubic curve is off by 3 parts in 10,000 of the radius, and the
            // rest is the numbers' rounding, and the angle's.
            let off = ((dx * dx + dy * dy).sqrt() - 1.0).abs();
            let (long, wide) = (rx.max(ry), rx.min(ry));
            let most = 0.0003 + 2.0 / 4096.0 / wide + 2.2e-6 * long / wide;
            assert!(
                off < most,
                "round {round}: {off} of {most} at {px} {py}, {rx} {ry} {turn}"
            );
        }
    }
    assert!(short > 1_000, "{short}");
}

#[test]
fn a_circle_of_two_half_turns_has_the_pixels_of_a_circle() {
    // At the scale that a document's numbers are made for.
    let area = PixelRect::new(0, 0, 960, 960);
    let t = Transform::scale(Factor::from_raw(40 << 16), Factor::from_raw(40 << 16));
    let mut raster = Raster::new().unwrap();
    let near = |v: f64| Num::from_raw((v * 4096.0).round() as i32);
    for radius in [10.1, 8.3, 3.7, 11.2] {
        let side = |x: f64| Point::new(near(12.1 + x), near(12.1));
        let r = near(radius);
        let mut path = Path::new();
        path.move_to(side(-radius)).unwrap();
        for to in [side(radius), side(-radius)] {
            path.arc_to(r, r, Num::ZERO, true, false, to).unwrap();
        }
        path.close().unwrap();
        let circle = Path::ellipse(side(0.0), r, r).unwrap();
        let [got, want] =
            [&path, &circle].map(|p| covers(&mut raster, p, &t, FillRule::NonZero, area));
        let off = got.iter().zip(&want).map(|(a, b)| a.abs_diff(*b)).max();
        // The numbers' rounding is 1/200 of a pixel here, and that of a place
        // on the screen 1/512.
        println!("{radius}: {off:?} of 255");
        assert!(off <= Some(8), "{radius}: {off:?}");
    }
}

#[test]
fn an_arc_near_a_half_turn_stays_what_it_is() {
    // 179 degrees of a circle of 100, and 181: the ends are 0.0076 short of
    // the diameter, which is 31 parts and no rounding.
    let end = |degrees: f64| {
        let (sin, cos) = degrees.to_radians().sin_cos();
        let near = |v: f64| Num::from_raw((v * 4096.0).round() as i32);
        Point::new(near(100.0 * cos), near(100.0 * sin))
    };
    for (degrees, large) in [(179.0, false), (181.0, true)] {
        let path = arc(end(0.0), [100.0, 100.0, 0.0], large, true, end(degrees));
        for (x, y) in along(&path) {
            let off = (x * x + y * y).sqrt() - 100.0;
            assert!(off.abs() < 0.1, "{degrees}: {off} at {x} {y}");
        }
        assert_eq!(path.len(), if large { 4 } else { 3 });
    }
}
