// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded random paths, for the tests that compare two drawings of them.
#![allow(dead_code)]

use aspis_raster::{Factor, Num, Path, Point, Transform};

use super::Random;

/// Of every kind of piece, with places up to `reach` pixels from the middle of
/// a picture of `side` pixels, and most of them near it. Some lie on whole
/// pixels, and some pieces are doubled or have no length.
pub fn path(r: &mut Random, side: i64, reach: i64) -> Path {
    let mut path = Path::new();
    let mut last = Point::default();
    let whole = r.one_in(4);
    for piece in 0..r.within(1, 12) {
        let mut at = || {
            let to = if r.one_in(5) { reach } else { side / 2 + 2 };
            let mut one = || {
                let v = r.within(-to * 4096, to * 4096) + side * 2048;
                if whole || r.one_in(8) {
                    v >> 12 << 12
                } else {
                    v
                }
            };
            let to = Point::new(Num::from_raw(one() as i32), Num::from_raw(one() as i32));
            if r.one_in(12) { last } else { to }
        };
        let (a, b, c) = (at(), at(), at());
        last = c;
        if piece == 0 {
            path.move_to(c).unwrap();
            continue;
        }
        match r.within(0, 12) {
            0 => path.move_to(c),
            1 => path.close(),
            2..6 => path.line_to(c),
            6..8 => path.quad_to(a, c),
            8..10 => path.cubic_to(a, b, c),
            10 => {
                let radius = |p: Num| Num::from_raw((p.raw() % (side as i32 * 4096)).abs() + 1);
                let (large, sweep) = (r.one_in(2), r.one_in(2));
                // Thin ones between ends far apart grow past the numbers.
                path.arc_to(radius(a.x), radius(a.y), b.x, large, sweep, c)
                    .or_else(|_| path.line_to(c))
            }
            // The same way back.
            _ => path
                .line_to(c)
                .and_then(|()| path.line_to(a))
                .and_then(|()| path.line_to(c)),
        }
        .unwrap();
    }
    path
}

/// Mostly small turns and scales around the middle of a picture, and now and
/// then one far from all of that.
pub fn transform(r: &mut Random, side: i64) -> Transform {
    let mut factor = |most: i64| Factor::from_raw(r.within(-most * 65536, most * 65536) as i32);
    let mut t = match factor(1).raw().rem_euclid(4) {
        0 => return Transform::IDENTITY,
        1 => Transform {
            a: factor(300),
            b: factor(2),
            c: factor(300),
            d: factor(2),
            ..Transform::IDENTITY
        },
        _ => Transform {
            a: factor(2),
            b: factor(2),
            c: factor(2),
            d: factor(2),
            ..Transform::IDENTITY
        },
    };
    // The picture's middle stays in the middle.
    let middle = side * 2048;
    let stay = |m: Factor, n: Factor| {
        let to = ((i64::from(m.raw()) + i64::from(n.raw())) * middle) >> 16;
        Num::from_raw((middle - to) as i32)
    };
    t.e = stay(t.a, t.c);
    t.f = stay(t.b, t.d);
    t
}
