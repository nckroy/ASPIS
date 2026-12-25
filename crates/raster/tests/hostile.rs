// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Paths made to hurt. None costs more than it was said to beforehand, in
//! steps, which are counted and not timed, so that a slow machine passes too.
//! None takes memory beyond the renderer's own.

mod common;

use aspis_raster::{
    Factor, FillRule, MAX_PIECES, MAX_SIDE, Num, Path, PixelRect, Point, Raster, Renderer,
    Transform,
};
use common::{Random, covers, k, n, p, paths};

/// Draws a path and gives back its cover, the steps that it took, and what it
/// was said to cost.
fn measured(path: &Path, t: &Transform, rule: FillRule, area: PixelRect) -> (Vec<u8>, u64, u64) {
    let mut raster = Raster::new().unwrap();
    let cost = raster.cost(path, t, area);
    let mut cover = vec![0; area.area() as usize];
    raster.cover_path(path, t, rule, area, &mut cover).unwrap();
    let steps = raster.steps();
    assert!(steps <= cost, "{steps} steps, and {cost} were said");
    (cover, steps, cost)
}

#[test]
fn no_random_path_costs_more_than_was_said() {
    let mut r = Random(51);
    let mut rasters = [1, 9, 256].map(|rows| Raster::with_rows(rows).unwrap());
    let (mut said, mut took) = (0, 0);
    for round in 0..6_000 {
        let side = [4, 40, 300][round % 3];
        let path = paths::path(&mut r, side, [300, 200_000][round / 3 % 2]);
        let t = paths::transform(&mut r, side);
        let area = PixelRect::sized(0, 0, side as u32, side as u32);
        let raster = &mut rasters[round / 6 % 3];
        let (before, cost) = (raster.steps(), raster.cost(&path, &t, area));
        let mut cover = vec![0; area.area() as usize];
        raster
            .cover_path(&path, &t, FillRule::NonZero, area, &mut cover)
            .unwrap();
        let steps = raster.steps() - before;
        assert!(
            steps <= cost,
            "round {round}: {steps} steps, and {cost} were said"
        );
        said += cost;
        took += steps;
    }
    // It is a bound, and not a wild one.
    println!("{took} steps, and {said} were said");
    assert!(said < 2 * took, "{said} for {took}");
}

/// Steps that are pixels are told apart from the others.
#[test]
fn pixels_are_counted_beside_the_other_steps() {
    let mut raster = Raster::new().unwrap();
    let area = PixelRect::new(0, 0, 40, 40);
    let mut cover = vec![0; 1_600];
    let path = Path::rect(n(3.0), n(5.0), n(20.0), n(10.0)).unwrap();
    let one = Transform::IDENTITY;
    let mut taken = Vec::new();
    for _ in 0..2 {
        raster
            .cover_path(&path, &one, FillRule::NonZero, area, &mut cover)
            .unwrap();
        taken.push((raster.pixels(), raster.steps() - raster.pixels()));
    }
    // The others are the path's pieces, its lines, and the rows of the one on
    // the left. The one on the right lies past every pixel.
    assert_eq!(taken, [(200, 22), (400, 44)]);
}

/// A path that winds `times` around the middle, with a loop of one cubic curve
/// for each: the most that a path of so many pieces can.
fn loops(times: usize) -> Path {
    let mut path = Path::new();
    let start = p(-10.0, 2.0);
    path.move_to(start).unwrap();
    for _ in 0..times {
        path.cubic_to(p(90.0, 202.0), p(90.0, -198.0), start)
            .unwrap();
    }
    path
}

#[test]
fn the_most_windings_keep_their_sum() {
    let area = PixelRect::new(0, 0, 4, 4);
    for times in [1, 2, 255, 256, 4_096, 8_192, 16_382, 16_383] {
        let path = loops(times);
        for (rule, want) in [
            (FillRule::NonZero, 255),
            (FillRule::EvenOdd, if times % 2 == 0 { 0 } else { 255 }),
        ] {
            let (cover, steps, cost) = measured(&path, &Transform::IDENTITY, rule, area);
            assert_eq!(cover, [want; 16], "{times} {rule:?}");
            println!("{times} loops: {steps} steps of {cost}");
        }
    }
    assert_eq!(loops(MAX_PIECES - 1).len(), MAX_PIECES);
}

#[test]
fn many_thin_strips_on_one_pixel_add_up() {
    // Each is 1/256 of the pixel, and all lie on each other. What is inside is
    // one strip, but strands that share a pixel add up: `Raster` says so, and
    // `tests/hand.rs` has a larger case.
    let one = PixelRect::new(0, 0, 1, 1);
    for times in [1usize, 128, 255, 256, 257, 512, 700, 4_095] {
        let mut path = Path::new();
        path.move_to(p(0.0, 0.0)).unwrap();
        for _ in 0..times {
            path.line_to(p(0.00390625, 0.0)).unwrap();
            path.line_to(p(0.00390625, 1.0)).unwrap();
            path.line_to(p(0.0, 1.0)).unwrap();
            path.line_to(p(0.0, 0.0)).unwrap();
        }
        let octet = |parts: usize| ((parts * 255 + 128) / 256) as u8;
        let folded = (times % 512).min(512 - times % 512);
        for (rule, parts) in [
            (FillRule::NonZero, times.min(256)),
            (FillRule::EvenOdd, folded),
        ] {
            let (cover, ..) = measured(&path, &Transform::IDENTITY, rule, one);
            assert_eq!(cover, [octet(parts)], "{times} {rule:?}");
        }
    }
}

#[test]
fn curves_of_the_most_lines_cost_what_was_said() {
    // Each crosses all of the numbers' range, four times on its way, and then
    // the largest scale is put on it.
    let mut path = Path::new();
    let far = |x: i32, y: i32| {
        let one = |v: i32| Num::from_raw(if v < 0 { i32::MIN } else { i32::MAX });
        Point::new(one(x), one(y))
    };
    path.move_to(far(-1, -1)).unwrap();
    while path.len() + 2 <= MAX_PIECES {
        path.cubic_to(far(1, 1), far(-1, 1), far(1, -1)).unwrap();
        path.cubic_to(far(-1, 1), far(1, 1), far(-1, -1)).unwrap();
    }
    let area = PixelRect::new(-8, -8, 8, 8);
    let huge = Factor::from_raw(i32::MIN);
    for t in [Transform::IDENTITY, Transform::scale(huge, huge)] {
        let (_, steps, cost) = measured(&path, &t, FillRule::NonZero, area);
        println!(
            "{} huge curves on 16 x 16: {steps} steps of {cost}",
            path.len()
        );
        // A look at each of its lines, and little more.
        assert!(cost < 3 * 256 * MAX_PIECES as u64, "{cost}");
    }

    // Some of them on a screen.
    let mut few = Path::new();
    few.move_to(p(0.0, 0.0)).unwrap();
    for _ in 0..32 {
        few.cubic_to(p(4000.0, 2400.0), p(-3000.0, 2400.0), p(1280.0, 0.0))
            .unwrap();
        few.cubic_to(p(-3000.0, 2400.0), p(4000.0, 2400.0), p(0.0, 0.0))
            .unwrap();
    }
    let screen = PixelRect::new(0, 0, 1280, 800);
    let (_, steps, cost) = measured(&few, &Transform::IDENTITY, FillRule::NonZero, screen);
    println!("64 curves over a screen: {steps} steps of {cost}");
    assert!(cost < 2_000_000, "{cost}");
}

#[test]
fn the_most_lines_across_a_screen_cost_what_was_said() {
    // From one corner to the other, and from edge to edge.
    for (a, b) in [
        (p(0.0, 0.0), p(1280.0, 800.0)),
        (p(0.0, 400.0), p(1280.0, 401.0)),
        (p(640.0, 0.0), p(641.0, 800.0)),
    ] {
        let mut path = Path::new();
        path.move_to(a).unwrap();
        while path.len() + 2 <= MAX_PIECES {
            path.line_to(b).unwrap();
            path.line_to(a).unwrap();
        }
        let screen = PixelRect::new(0, 0, 1280, 800);
        let (cover, steps, cost) = measured(&path, &Transform::IDENTITY, FillRule::NonZero, screen);
        // There and back covers nothing.
        assert!(cover.iter().all(|&c| c == 0));
        println!(
            "{} lines over a screen: {steps} steps of {cost}",
            path.len()
        );
        // A line of so many rows and columns takes a step for each, and
        // twice as much is the most that it is said to.
        let most = (2 * 1280 + 3 * 800) * path.len() as u64;
        assert!(cost < most, "{cost} of {most}");
    }
}

#[test]
fn what_has_no_area_costs_a_look_at_its_pieces() {
    let mut r = Random(52);
    let area = PixelRect::new(0, 0, 1280, 800);
    let none = Factor::ZERO;
    let flat = [
        Transform::scale(none, none),
        Transform::scale(none, k(1.0)),
        Transform::scale(k(1.0), none),
        Transform {
            e: n(100.0),
            f: n(100.0),
            ..Transform::scale(none, none)
        },
    ];
    for _ in 0..200 {
        let path = paths::path(&mut r, 800, 5_000);
        for t in &flat {
            let (cover, steps, cost) = measured(&path, t, FillRule::NonZero, area);
            assert!(cover.iter().all(|&c| c == 0));
            assert_eq!(
                (steps, cost),
                (path.len() as u64 + 1, path.len() as u64 + 1)
            );
        }
    }
    // All on one point, and nothing at all.
    let at = p(5.5, 5.5);
    let dot = Path::polygon(&vec![at; MAX_PIECES - 1]).unwrap();
    let (_, steps, _) = measured(&dot, &Transform::IDENTITY, FillRule::NonZero, area);
    assert_eq!(steps, MAX_PIECES as u64 + 1);
    let (_, steps, _) = measured(&Path::new(), &Transform::IDENTITY, FillRule::NonZero, area);
    assert_eq!(steps, 1);
    // A shape beside the clip costs no more either.
    let beside = Path::rect(n(2_000.0), n(0.0), n(500.0), n(500.0)).unwrap();
    let (_, steps, cost) = measured(&beside, &Transform::IDENTITY, FillRule::NonZero, area);
    assert_eq!(
        (steps, cost),
        (beside.len() as u64 + 1, beside.len() as u64 + 1)
    );
}

#[test]
fn the_widest_picture_fits_the_memory() {
    const { assert!(Raster::OCTETS <= 1 << 20) };
    let path = Path::rect(n(0.5), n(0.5), n(16_383.0), n(39.0)).unwrap();
    let area = PixelRect::sized(0, 0, MAX_SIDE, 40);
    let cover = covers(
        &mut Raster::new().unwrap(),
        &path,
        &Transform::IDENTITY,
        FillRule::NonZero,
        area,
    );
    for (i, &c) in cover.iter().enumerate() {
        let (x, y) = (i % MAX_SIDE as usize, i / MAX_SIDE as usize);
        let half = |at: usize, last: usize| at == 0 || at == last;
        let want = match (half(x, MAX_SIDE as usize - 1), half(y, 39)) {
            (true, true) => 64,
            (false, false) => 255,
            _ => 128,
        };
        assert_eq!(c, want, "{x} {y}");
    }
}

#[test]
fn a_cost_past_the_numbers_is_the_largest_number() {
    // `cost` takes any clip, also one that no canvas has. Drawn over all the
    // pixels that have a number, a path costs about 2^64 steps or more.
    let far = |raw: i32| Point::new(Num::from_raw(raw), Num::from_raw(raw));
    let all = PixelRect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX);
    let huge = Factor::from_raw(i32::MIN);
    let t = Transform::scale(huge, huge);
    let mut curve = Path::new();
    curve.move_to(far(i32::MIN)).unwrap();
    curve
        .cubic_to(far(i32::MAX), far(i32::MIN), far(i32::MAX))
        .unwrap();
    let corners = [
        far(i32::MIN),
        Point::new(Num::MAX, Num::MIN),
        far(i32::MAX),
        Point::new(Num::MIN, Num::MAX),
    ];
    let square = Path::polygon(&corners).unwrap();
    for rows in [1, 256] {
        let raster = Raster::with_rows(rows).unwrap();
        for path in [&curve, &square] {
            assert_eq!(raster.bounds(path, &t), all);
            assert_eq!(raster.cost(path, &t, all), u64::MAX);
            // A larger clip never costs less.
            let mut last = 0;
            for side in (0..31).map(|bits| 1i32 << bits) {
                let clip = PixelRect::new(-side, -side, side, side);
                let cost = raster.cost(path, &t, clip);
                assert!(cost >= last.max(clip.area()), "{side}: {cost} after {last}");
                last = cost;
            }
        }
    }
}
