// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Numbers and transforms, against values worked out by hand.

mod common;

use aspis_raster::{Error, Factor, Num, Point, Spot, Transform};
use common::{Random, k, n, p};

fn spot(x: f64, y: f64) -> Spot {
    let raw = |v: f64| (v * 256.0) as i64;
    Spot {
        x: raw(x),
        y: raw(y),
    }
}

#[test]
fn a_number_past_its_range_is_an_error() {
    assert_eq!(Num::whole(524_287).map(Num::raw), Ok(524_287 * 4096));
    assert_eq!(Num::whole(-524_288), Ok(Num::MIN));
    assert_eq!(Num::whole(524_288), Err(Error::Overflow));
    assert_eq!(Num::MAX.plus(Num::from_raw(1)), Err(Error::Overflow));
    assert_eq!(Num::MIN.minus(Num::from_raw(1)), Err(Error::Overflow));
    assert_eq!(n(1.5).plus(n(2.25)), Ok(n(3.75)));
    assert_eq!(n(1.5).minus(n(2.25)), Ok(n(-0.75)));
}

#[test]
fn places_are_rounded_to_the_nearest_and_up_from_halfway() {
    // 1/256 of a pixel is 16 parts of a document's number.
    for (raw, want) in [(0, 0), (7, 0), (8, 1), (23, 1), (24, 2), (-8, 0), (-9, -1)] {
        let at = Transform::IDENTITY.apply(Point::new(Num::from_raw(raw), Num::ZERO));
        assert_eq!(at, Spot { x: want, y: 0 }, "{raw}");
    }
}

#[test]
fn the_six_numbers_are_svgs() {
    let t = Transform {
        a: k(2.0),
        b: k(0.5),
        c: k(-1.0),
        d: k(3.0),
        e: n(10.0),
        f: n(-20.0),
    };
    assert_eq!(
        t.apply(p(4.0, 5.0)),
        spot(2.0 * 4.0 - 5.0 + 10.0, 2.0 + 15.0 - 20.0)
    );
}

#[test]
fn quarter_turns_are_exact() {
    let at = p(3.0, 1.0);
    for (degrees, want) in [
        (0.0, spot(3.0, 1.0)),
        (90.0, spot(-1.0, 3.0)),
        (180.0, spot(-3.0, -1.0)),
        (-90.0, spot(1.0, -3.0)),
        (270.0, spot(1.0, -3.0)),
        (360.0 * 1000.0 + 90.0, spot(-1.0, 3.0)),
    ] {
        let t = Transform::rotate(n(degrees)).unwrap();
        assert_eq!(t.apply(at), want, "{degrees}");
        assert!([t.a, t.b].iter().all(|f| f.raw() % 65536 == 0));
    }
}

#[test]
fn known_angles_give_known_factors() {
    // The sine of 30 degrees is a half, its cosine half the root of 3:
    // 0.8660254 * 65536 = 56755.8.
    let t = Transform::rotate(n(30.0)).unwrap();
    assert_eq!(
        [t.a, t.b, t.c, t.d].map(Factor::raw),
        [56756, 32768, -32768, 56756]
    );
    // The tangent of 45 degrees is 1, that of 60 the root of 3:
    // 1.7320508 * 65536 = 113511.7.
    assert_eq!(Transform::skew_x(n(45.0)).unwrap().c, Factor::ONE);
    assert_eq!(Transform::skew_y(n(-60.0)).unwrap().b.raw(), -113_512);
}

#[test]
fn a_turn_about_a_point_leaves_it_in_place() {
    let mut r = Random(7);
    for _ in 0..10_000 {
        let mut num = |to: i64| r.within(-to, to) as i32;
        let degrees = Num::from_raw(num(1 << 31));
        // At whole parts of 256 of a pixel, so that the shift's own rounding
        // can't be seen.
        let mut at = || Num::from_raw(num(1 << 25) * 16);
        let center = Point::new(at(), at());
        let t = Transform::rotate_about(degrees, center).unwrap();
        assert_eq!(t.apply(center), Transform::IDENTITY.apply(center));
    }
    // It is SVG's three transforms, one after the other.
    let c = p(10.0, 4.0);
    let there = Transform::translate(n(-10.0), n(-4.0));
    let turned = there.then(&Transform::rotate(n(33.0)).unwrap()).unwrap();
    let whole = turned.then(&Transform::translate(c.x, c.y)).unwrap();
    assert_eq!(Transform::rotate_about(n(33.0), c), Ok(whole));
}

#[test]
fn too_much_is_an_error_and_never_wraps() {
    assert_eq!(Transform::skew_x(n(90.0)), Err(Error::Overflow));
    assert_eq!(Transform::skew_y(n(-90.0)), Err(Error::Overflow));
    let far = Point::new(Num::MIN, Num::MAX);
    assert_eq!(Transform::rotate_about(n(45.0), far), Err(Error::Overflow));

    let big = Transform::scale(k(1024.0), k(1024.0));
    assert_eq!(big.then(&big), Err(Error::Overflow));
    let half = Transform::scale(k(16.0), k(16.0));
    let whole = big.then(&half).unwrap();
    assert_eq!(whole.a, k(16384.0));
    assert_eq!(
        whole.then(&Transform::scale(k(2.0), k(1.0))),
        Err(Error::Overflow)
    );

    let away = Transform::translate(Num::MAX, Num::ZERO);
    assert_eq!(away.then(&away), Err(Error::Overflow));
    let low = Transform {
        a: Factor::from_raw(i32::MIN),
        b: Factor::from_raw(i32::MIN),
        c: Factor::from_raw(i32::MIN),
        d: Factor::from_raw(i32::MIN),
        e: Num::MIN,
        f: Num::MIN,
    };
    assert_eq!(low.then(&low), Err(Error::Overflow));
}

#[test]
fn joined_transforms_do_what_one_after_the_other_does() {
    let mut r = Random(11);
    for round in 0..20_000 {
        let mut t = || Transform {
            a: Factor::from_raw(r.within(-(1 << 18), 1 << 18) as i32),
            b: Factor::from_raw(r.within(-(1 << 18), 1 << 18) as i32),
            c: Factor::from_raw(r.within(-(1 << 18), 1 << 18) as i32),
            d: Factor::from_raw(r.within(-(1 << 18), 1 << 18) as i32),
            e: Num::from_raw(r.within(-(1 << 24), 1 << 24) as i32),
            f: Num::from_raw(r.within(-(1 << 24), 1 << 24) as i32),
        };
        let (inner, outer) = (t(), t());
        let joined = inner.then(&outer).unwrap();
        let at = Point::new(
            Num::from_raw(r.within(-(1 << 22), 1 << 22) as i32),
            Num::from_raw(r.within(-(1 << 22), 1 << 22) as i32),
        );
        // By hand, in 1/2^44 and without rounding.
        let exact = |m: Factor, q: Factor, more: Num| {
            let (x, y) = (i128::from(at.x.raw()), i128::from(at.y.raw()));
            let on = |t: &Transform| {
                let f = |v: Factor| i128::from(v.raw());
                (
                    f(t.a) * x + f(t.c) * y + (i128::from(t.e.raw()) << 16),
                    f(t.b) * x + f(t.d) * y + (i128::from(t.f.raw()) << 16),
                )
            };
            let (x, y) = on(&inner);
            i128::from(m.raw()) * x + i128::from(q.raw()) * y + (i128::from(more.raw()) << 32)
        };
        let got = joined.apply(at);
        // A joined factor is off by half a part in 65536 at most, on both
        // axes, at up to 1024 units: 4 parts in 1024 of a pixel, and the
        // roundings of the shift and of the place.
        for (got, exact) in [
            (got.x, exact(outer.a, outer.c, outer.e)),
            (got.y, exact(outer.b, outer.d, outer.f)),
        ] {
            let off = (i128::from(got) << 36) - exact;
            assert!(off.abs() <= 5 << 36, "round {round}: off by {off}");
        }
    }
}
