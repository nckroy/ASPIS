// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Shapes whose cover can be worked out by hand.

mod common;

use aspis_raster::{
    Color, Error, FillRule, Format, MAX_SIDE, Num, Opacity, Paint, Path, PixelRect, Point, Raster,
    Renderer, Transform,
};
use common::{Picture, covers, k, n, p};

const RULES: [FillRule; 2] = [FillRule::NonZero, FillRule::EvenOdd];

fn draw(path: &Path, rule: FillRule, side: i32) -> Vec<u8> {
    let area = PixelRect::new(0, 0, side, side);
    covers(
        &mut Raster::new().unwrap(),
        path,
        &Transform::IDENTITY,
        rule,
        area,
    )
}

#[test]
fn a_rectangle_covers_its_part_of_each_pixel() {
    let path = Path::rect(n(1.5), n(0.25), n(2.0), n(1.75)).unwrap();
    // A half and three quarters of the first and last columns and the first
    // row: 3/8 of 255 is 95.6, 3/4 are 191.25, and a half is 127.5.
    #[rustfmt::skip]
    let want = [
        0,  96, 191,  96, 0,
        0, 128, 255, 128, 0,
        0,   0,   0,   0, 0,
        0,   0,   0,   0, 0,
        0,   0,   0,   0, 0,
    ];
    for rule in RULES {
        assert_eq!(draw(&path, rule, 5), want);
    }
}

#[test]
fn a_triangle_covers_half_of_what_its_long_side_crosses() {
    // Its long side goes through the corners of the pixels on the diagonal.
    let path = Path::polygon(&[p(0.0, 0.0), p(4.0, 4.0), p(0.0, 4.0)]).unwrap();
    #[rustfmt::skip]
    let want = [
        128,   0,   0,   0,
        255, 128,   0,   0,
        255, 255, 128,   0,
        255, 255, 255, 128,
    ];
    assert_eq!(draw(&path, FillRule::NonZero, 4), want);

    // One that rises by one pixel over four: 1/8, 3/8, 5/8 and 7/8 of 255.
    let path = Path::polygon(&[p(0.0, 1.0), p(4.0, 0.0), p(4.0, 1.0)]).unwrap();
    let got = draw(&path, FillRule::NonZero, 4);
    assert_eq!(got[..4], [32, 96, 159, 223]);
    assert!(got[4..].iter().all(|&c| c == 0));

    // And one that falls by four pixels over one.
    let path = Path::polygon(&[p(0.0, 0.0), p(1.0, 4.0), p(0.0, 4.0)]).unwrap();
    let got = draw(&path, FillRule::NonZero, 4);
    let first: Vec<u8> = got.chunks(4).map(|row| row[0]).collect();
    assert_eq!(first, [32, 96, 159, 223]);
}

/// The area that a path covers, in pixels.
fn area(covers: &[u8]) -> f64 {
    covers.iter().map(|&c| c as f64).sum::<f64>() / 255.0
}

#[test]
fn a_circle_has_the_area_of_a_circle() {
    for (r, center) in [(2.5, 32.0), (9.0, 30.5), (20.0, 31.25), (31.0, 32.0)] {
        let path = Path::ellipse(p(center, center), n(r), n(r)).unwrap();
        let got = draw(&path, FillRule::NonZero, 64);
        let want = std::f64::consts::PI * r * r;
        // The lines lie up to 1/64 of a pixel inside the circle.
        let off = (area(&got) - want) / (2.0 * std::f64::consts::PI * r);
        assert!((-0.0157..0.005).contains(&off), "{r}: {off}");
        for (i, &cover) in got.iter().enumerate() {
            let near = |v: usize, side: f64| (v as f64 + 0.5 - center).abs() + side;
            let (x, y) = (i % 64, i / 64);
            // The pixel's corners nearest to the center and furthest from it.
            let far = near(x, 0.5) * near(x, 0.5) + near(y, 0.5) * near(y, 0.5);
            let (nx, ny) = (near(x, -0.5).max(0.0), near(y, -0.5).max(0.0));
            if far < (r - 0.02) * (r - 0.02) {
                assert_eq!(cover, 255, "{r}: inside at {x}, {y}");
            }
            if nx * nx + ny * ny > (r + 0.01) * (r + 0.01) {
                assert_eq!(cover, 0, "{r}: outside at {x}, {y}");
            }
        }
        // The same all around, since its center is at a pixel's corner or
        // middle. Half a part is rounded up, which is outward on two sides and
        // inward on the others, so a pixel may differ by 1.
        if center * 2.0 == (center * 2.0).trunc() {
            let last = (center * 2.0) as usize - 1;
            for y in 0..=last.min(63) {
                for x in 0..=last.min(63) {
                    let (mx, my) = (last - x, last - y);
                    if mx < 64 && my < 64 {
                        let here = got[y * 64 + x];
                        assert!(here.abs_diff(got[y * 64 + mx]) <= 1, "{r}: {x} {y}");
                        assert!(here.abs_diff(got[my * 64 + x]) <= 1, "{r}: {x} {y}");
                    }
                }
            }
        }
    }
}

/// Two boxes, the second inside the first, both ways around.
fn nested(same: bool) -> Path {
    let mut path = Path::polygon(&[p(0.0, 0.0), p(4.0, 0.0), p(4.0, 4.0), p(0.0, 4.0)]).unwrap();
    let mut inner = [p(1.0, 1.0), p(3.0, 1.0), p(3.0, 3.0), p(1.0, 3.0)];
    if !same {
        inner.reverse();
    }
    path.move_to(inner[0]).unwrap();
    for to in &inner[1..] {
        path.line_to(*to).unwrap();
    }
    path.close().unwrap();
    path
}

#[test]
fn the_rules_differ_where_a_path_winds_around_twice() {
    let hole = |i: usize| (1..3).contains(&(i % 4)) && (1..3).contains(&(i / 4));
    let whole = vec![255; 16];
    let with_hole: Vec<u8> = (0..16).map(|i| if hole(i) { 0 } else { 255 }).collect();
    assert_eq!(draw(&nested(true), FillRule::NonZero, 4), whole);
    assert_eq!(draw(&nested(true), FillRule::EvenOdd, 4), with_hole);
    assert_eq!(draw(&nested(false), FillRule::NonZero, 4), with_hole);
    assert_eq!(draw(&nested(false), FillRule::EvenOdd, 4), with_hole);
}

#[test]
fn a_path_wound_many_times_is_filled_by_its_rule() {
    // A quarter of a pixel, 1 to 9 times around.
    for times in 1..10 {
        let mut path = Path::new();
        for _ in 0..times {
            path.move_to(p(0.0, 0.0)).unwrap();
            path.line_to(p(0.5, 0.0)).unwrap();
            path.line_to(p(0.5, 0.5)).unwrap();
            path.line_to(p(0.0, 0.5)).unwrap();
        }
        // The rule sees the sum of the area, here times / 4 of the pixel.
        let sum = times * 64;
        let nonzero = sum.min(256);
        let evenodd = (sum % 512).min(512 - sum % 512);
        for (rule, want) in [(FillRule::NonZero, nonzero), (FillRule::EvenOdd, evenodd)] {
            let got = draw(&path, rule, 1);
            assert_eq!(got, [((want * 255 + 128) / 256) as u8], "{times} {rule:?}");
        }
    }
}

#[test]
fn an_open_subpath_is_closed_for_a_fill() {
    let open = Path::polyline(&[p(0.0, 0.0), p(4.0, 4.0), p(0.0, 4.0)]).unwrap();
    let closed = Path::polygon(&[p(0.0, 0.0), p(4.0, 4.0), p(0.0, 4.0)]).unwrap();
    assert_eq!(
        draw(&open, FillRule::NonZero, 4),
        draw(&closed, FillRule::NonZero, 4)
    );

    // Also when another begins, and after a close the next starts where the
    // one before began.
    let mut two = Path::new();
    two.move_to(p(0.0, 0.0)).unwrap();
    two.line_to(p(2.0, 0.0)).unwrap();
    two.line_to(p(2.0, 2.0)).unwrap();
    two.line_to(p(0.0, 2.0)).unwrap();
    two.move_to(p(2.0, 2.0)).unwrap();
    two.line_to(p(4.0, 2.0)).unwrap();
    two.line_to(p(4.0, 4.0)).unwrap();
    two.line_to(p(2.0, 4.0)).unwrap();
    two.close().unwrap();
    two.line_to(p(2.0, 0.0)).unwrap();
    two.line_to(p(4.0, 0.0)).unwrap();
    two.line_to(p(4.0, 2.0)).unwrap();
    #[rustfmt::skip]
    let want = [
        255, 255, 255, 255,
        255, 255, 255, 255,
          0,   0, 255, 255,
          0,   0, 255, 255,
    ];
    assert_eq!(draw(&two, FillRule::EvenOdd, 4), want);
}

#[test]
fn a_quadratic_curve_has_the_area_that_geometry_gives() {
    // The area between a parabola and its chord is two thirds of the
    // triangle of its control points.
    let mut path = Path::new();
    path.move_to(p(0.0, 0.0)).unwrap();
    path.quad_to(p(30.0, 0.0), p(30.0, 30.0)).unwrap();
    let got = area(&draw(&path, FillRule::NonZero, 32));
    assert!((got - 300.0).abs() < 0.7, "{got}");

    // Raised to a cubic one it is the same curve.
    let mut raised = Path::new();
    raised.move_to(p(0.0, 0.0)).unwrap();
    raised
        .cubic_to(p(20.0, 0.0), p(30.0, 10.0), p(30.0, 30.0))
        .unwrap();
    assert_eq!(
        draw(&raised, FillRule::NonZero, 32),
        draw(&path, FillRule::NonZero, 32)
    );
}

#[test]
fn a_frame_and_a_bar_are_their_edges() {
    let frame = Path::rect_stroke(n(1.0), n(1.0), n(4.0), n(4.0), n(0.0), n(0.0), n(1.0)).unwrap();
    #[rustfmt::skip]
    let want = [
         64, 128, 128, 128, 128,  64,
        128, 191, 128, 128, 191, 128,
        128, 128,   0,   0, 128, 128,
        128, 128,   0,   0, 128, 128,
        128, 191, 128, 128, 191, 128,
         64, 128, 128, 128, 128,  64,
    ];
    for rule in RULES {
        assert_eq!(draw(&frame, rule, 6), want);
    }
    let round =
        Path::rect_stroke(n(2.0), n(2.0), n(28.0), n(28.0), n(8.0), n(8.0), n(2.0)).unwrap();
    for rule in RULES {
        // Four sides of 12, two wide, and a ring of 9 around and 7 inside.
        let want = 4.0 * 12.0 * 2.0 + std::f64::consts::PI * (81.0 - 49.0);
        let got = area(&draw(&round, rule, 32));
        assert!((got - want).abs() < 0.5, "{got} {want}");
    }
    let bar = Path::line_stroke(p(1.0, 2.0), p(3.0, 2.0), n(1.0)).unwrap();
    let got = draw(&bar, FillRule::NonZero, 4);
    assert_eq!(got[4..12], [0, 128, 128, 0, 0, 128, 128, 0]);
}

#[test]
fn paint_is_mixed_with_what_is_there() {
    let path = Path::rect(n(0.0), n(0.0), n(1.5), n(1.0)).unwrap();
    let mut picture = Picture::new(PixelRect::new(0, 0, 3, 1));
    picture.octets.fill(100);
    let paint = Paint::with_opacity(Color::rgba(200, 50, 0, 128), Opacity(32768));
    let mut raster = Raster::new().unwrap();
    raster
        .fill_path(
            &mut picture.canvas(Format::Bgrx8888),
            &path,
            &Transform::IDENTITY,
            FillRule::NonZero,
            &paint,
        )
        .unwrap();
    // 128 of 255 and 32768 of 65535 are 64.001 of 255, and half of that for
    // the second pixel.
    let mix = |to: u32, t: u32| ((100 * (255 - t) + to * t) / 255) as u8;
    let pixel = |t: u32| [mix(0, t), mix(50, t), mix(200, t), 0];
    let want = [pixel(64), pixel(32), [100; 4]].concat();
    assert_eq!(picture.octets, want);
}

#[test]
fn the_largest_numbers_are_drawn_too() {
    let ends = Path::rect(Num::MIN, Num::MIN, Num::MAX, Num::MAX).unwrap();
    let low = Transform::scale(k(-32768.0), k(-32768.0));
    // From pixel 8, which is 1/4096 times 32768, to 2^34.
    assert_eq!(
        covers(
            &mut Raster::new().unwrap(),
            &ends,
            &low,
            FillRule::NonZero,
            PixelRect::new(7, 7, 9, 9),
        ),
        [0, 0, 0, 255]
    );
    // A triangle whose long side goes through all of the numbers' range: it
    // still halves the pixels of the diagonal.
    let far = Path::polygon(&[
        Point::new(Num::MIN, Num::MIN),
        Point::new(Num::MAX, Num::MAX),
        Point::new(Num::MIN, Num::MAX),
    ])
    .unwrap();
    for scale in [1.0, 100.0, 32767.0] {
        let t = Transform::scale(k(scale), k(scale));
        let got = covers(
            &mut Raster::new().unwrap(),
            &far,
            &t,
            FillRule::NonZero,
            PixelRect::new(100, 100, 102, 102),
        );
        assert_eq!(got, [128, 0, 255, 128], "{scale}");
    }
}

#[test]
fn a_cover_needs_a_place_for_each_pixel() {
    let mut raster = Raster::new().unwrap();
    let path = Path::rect(n(0.0), n(0.0), n(1.0), n(1.0)).unwrap();
    let mut cover = |octets: usize, w: u32, h: u32| {
        let area = PixelRect::sized(0, 0, w, h);
        let mut out = vec![9; octets];
        let done = raster.cover_path(
            &path,
            &Transform::IDENTITY,
            FillRule::NonZero,
            area,
            &mut out,
        );
        done.map(|()| out)
    };
    assert_eq!(cover(2, 2, 1), Ok(vec![255, 0]));
    assert_eq!(cover(0, 0, 0), Ok(vec![]));
    assert_eq!(cover(3, 2, 1), Err(Error::Shape));
    assert_eq!(cover(0, 1, 1), Err(Error::Shape));
    assert_eq!(
        cover(MAX_SIDE as usize + 1, MAX_SIDE + 1, 1),
        Err(Error::Shape)
    );
}

/// The library's known limit, written down: a pixel has the sum of area times
/// winding number, and the fill rule is put on that sum. Where more than one
/// strand of a path passes through a pixel, that isn't the area which is
/// inside. If this test fails because the pictures became better, the texts at
/// [`Raster`] and in `FillRule` are to change with it.
#[test]
fn strands_that_share_a_pixel_add_up_or_cancel() {
    let rect = |path: &mut Path, x0: f64, x1: f64, clockwise: bool| {
        let mut points = [p(x0, 0.5), p(x1, 0.5), p(x1, 3.5), p(x0, 3.5)];
        if !clockwise {
            points.reverse();
        }
        path.move_to(points[0]).unwrap();
        for to in &points[1..] {
            path.line_to(*to).unwrap();
        }
        path.close().unwrap();
    };
    let area = PixelRect::new(0, 0, 6, 4);
    let mut raster = Raster::new().unwrap();
    let mut two = |b: (f64, f64, bool), rule| {
        let mut path = Path::new();
        rect(&mut path, 1.5, 4.5, true);
        rect(&mut path, b.0, b.1, b.2);
        covers(&mut raster, &path, &Transform::IDENTITY, rule, area)
    };

    // The same rectangle twice, the same way around. Its sides should have 128
    // and its corners 64, but they are counted twice.
    assert_eq!(
        two((1.5, 4.5, true), FillRule::NonZero),
        [
            0, 128, 255, 255, 128, 0, //
            0, 255, 255, 255, 255, 0, //
            0, 255, 255, 255, 255, 0, //
            0, 128, 255, 255, 128, 0,
        ]
    );
    // Inside twice is outside by this rule, so nothing should be there. A
    // frame is.
    assert_eq!(
        two((1.5, 4.5, true), FillRule::EvenOdd),
        [
            0, 128, 255, 255, 128, 0, //
            0, 255, 0, 0, 255, 0, //
            0, 255, 0, 0, 255, 0, //
            0, 128, 255, 255, 128, 0,
        ]
    );
    // The other way around, it takes the first away by both rules, and that is
    // right.
    for rule in [FillRule::NonZero, FillRule::EvenOdd] {
        assert_eq!(two((1.5, 4.5, false), rule), [0; 24]);
    }
    // One beside the other, opposite ways around: 2.5 to 4.5 is wound around
    // not at all and the rest once. Where they meet nothing is lost.
    assert_eq!(
        two((2.5, 4.5, false), FillRule::NonZero)[6..12],
        [0, 128, 128, 0, 0, 0]
    );
    // Over one half of a pixel each, opposite ways around: all of the pixel at
    // 4 is inside once, and it should be full.
    assert_eq!(
        two((4.5, 5.5, false), FillRule::NonZero)[6..12],
        [0, 128, 255, 255, 0, 128]
    );
}
