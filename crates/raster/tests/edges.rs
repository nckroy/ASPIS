// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two shapes that share an edge cover each of its pixels once.
//!
//! It is judged on the area, not on octets, which are rounded and would hide a
//! small gap. Both shapes go into one path 600 times. By the even-odd rule
//! 600 times the whole area is nothing at all, and a gap of a single part in
//! 131,072 would be 600 parts, more than one step of 255.

mod common;

use aspis_raster::{FillRule, MAX_PIECES, Num, Path, PixelRect, Point, Raster, Transform};
use common::{Random, covers, paths};

const TIMES: usize = 600;
const ALL: PixelRect = PixelRect::new(0, 0, 24, 24);

/// From one corner to the other, as the shapes' common edge: a line, or a
/// curve of either kind.
#[derive(Clone, Copy)]
enum Common {
    Line,
    Quad(Point),
    Cubic(Point, Point),
}

fn go(path: &mut Path, edge: Common, to: Point) {
    match edge {
        Common::Line => path.line_to(to),
        Common::Quad(a) => path.quad_to(a, to),
        Common::Cubic(a, b) => path.cubic_to(a, b, to),
    }
    .unwrap();
}

fn back(edge: Common) -> Common {
    match edge {
        Common::Cubic(a, b) => Common::Cubic(b, a),
        other => other,
    }
}

#[test]
fn shapes_that_share_an_edge_leave_no_gap_and_no_seam() {
    let mut r = Random(41);
    let mut raster = Raster::new().unwrap();
    let mut on_edge = 0;
    for round in 0..300 {
        let mut at = || {
            let mut one = || Num::from_raw(r.within(-20 * 4096, 44 * 4096) as i32);
            Point::new(one(), one())
        };
        let (from, to, a, b) = (at(), at(), at(), at());
        let edge = match round % 3 {
            0 => Common::Line,
            1 => Common::Quad(a),
            _ => Common::Cubic(a, b),
        };
        // The common edge, and then around the whole picture one way for the
        // first shape and the other way for the second. Together they are a
        // box around it.
        let far = |x: i32, y: i32| {
            Point::new(Num::whole(x * 1000).unwrap(), Num::whole(y * 1000).unwrap())
        };
        let first = |path: &mut Path| {
            path.move_to(from).unwrap();
            go(path, edge, to);
            path.line_to(far(1, -1)).unwrap();
            path.close().unwrap();
        };
        let second = |path: &mut Path| {
            path.move_to(to).unwrap();
            go(path, back(edge), from);
            for corner in [far(1, -1), far(1, 1), far(-1, 1), far(-1, -1), far(1, -1)] {
                path.line_to(corner).unwrap();
            }
            path.close().unwrap();
        };
        let t = paths::transform(&mut r, 24);
        let shown =
            |raster: &mut Raster, path: &Path| covers(raster, path, &t, FillRule::EvenOdd, ALL);

        let mut both = Path::new();
        let mut boxes = Path::new();
        for _ in 0..TIMES {
            first(&mut both);
            second(&mut both);
            boxes.move_to(far(1, -1)).unwrap();
            for corner in [far(1, 1), far(-1, 1), far(-1, -1)] {
                boxes.line_to(corner).unwrap();
            }
        }
        assert!(both.len() < MAX_PIECES);
        assert_eq!(
            shown(&mut raster, &both),
            shown(&mut raster, &boxes),
            "round {round}"
        );

        // The edge is there: one of the two alone shows it.
        let mut one = Path::new();
        first(&mut one);
        let one = shown(&mut raster, &one);
        on_edge += one.iter().filter(|&&c| c != 0 && c != 255).count();
    }
    assert!(on_edge > 2_000, "{on_edge}");
}

#[test]
fn pieces_of_a_picture_add_up_to_it() {
    // A fan of triangles around one point: each side but the outer ones is
    // shared by two of them.
    let mut r = Random(42);
    let mut raster = Raster::new().unwrap();
    for round in 0..200 {
        let center = Point::new(
            Num::from_raw(r.within(4 * 4096, 20 * 4096) as i32),
            Num::from_raw(r.within(4 * 4096, 20 * 4096) as i32),
        );
        // Around the picture, clockwise from its corner.
        let mut rim = Vec::new();
        for side in 0..4 {
            for i in 0..3 {
                let along = Num::from_raw((i * 8 * 4096 + r.within(0, 8 * 4096)) as i32);
                let other = Num::whole(24).unwrap().minus(along).unwrap();
                let (low, high) = (Num::ZERO, Num::whole(24).unwrap());
                rim.push(match side {
                    0 => Point::new(along, low),
                    1 => Point::new(high, along),
                    2 => Point::new(other, high),
                    _ => Point::new(low, other),
                });
            }
        }
        let mut fan = Path::new();
        for _ in 0..TIMES / 2 {
            for i in 0..rim.len() {
                fan.move_to(center).unwrap();
                fan.line_to(rim[i]).unwrap();
                fan.line_to(rim[(i + 1) % rim.len()]).unwrap();
            }
        }
        let mut whole = Path::new();
        for _ in 0..TIMES / 2 {
            whole.move_to(rim[0]).unwrap();
            for to in &rim[1..] {
                whole.line_to(*to).unwrap();
            }
        }
        let shown = |raster: &mut Raster, path: &Path| {
            covers(raster, path, &Transform::IDENTITY, FillRule::EvenOdd, ALL)
        };
        assert_eq!(
            shown(&mut raster, &fan),
            shown(&mut raster, &whole),
            "round {round}"
        );
    }
}
