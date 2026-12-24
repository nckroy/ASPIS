// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A part of a picture is that part of the whole: random paths drawn into
//! clips, strips and moved canvases, octet for octet. The display repairs its
//! screen in such parts.

mod common;

use aspis_raster::{
    Color, FillRule, Format, Num, Opacity, Paint, Path, PixelRect, Raster, Renderer, Transform,
};
use common::{Picture, Random, paths};

const SIDE: i32 = 40;
const ALL: PixelRect = PixelRect::new(0, 0, SIDE, SIDE);

struct Shape {
    path: Path,
    transform: Transform,
    rule: FillRule,
    paint: Paint,
}

fn shape(r: &mut Random) -> Shape {
    let color = Color::rgba(
        r.next() as u8,
        r.next() as u8,
        r.next() as u8,
        r.next() as u8 | 128,
    );
    Shape {
        path: paths::path(r, SIDE as i64, 3_000),
        transform: paths::transform(r, SIDE as i64),
        rule: if r.one_in(2) {
            FillRule::NonZero
        } else {
            FillRule::EvenOdd
        },
        paint: Paint::with_opacity(color, Opacity(r.next() as u16 | 0x8000)),
    }
}

/// Three shapes on top of each other, over `at`, cut to `clip`.
fn draw(raster: &mut Raster, shapes: &[Shape], at: PixelRect, clip: PixelRect) -> Picture {
    let mut picture = Picture::new(at);
    // Something is there before.
    for (i, octet) in picture.octets.iter_mut().enumerate() {
        let (i, width) = (i as i32, at.width() as i32);
        let (x, y) = (at.x0 + i / 4 % width, at.y0 + i / 4 / width);
        *octet = (x * 7 + y * 13 + i % 4) as u8;
    }
    let mut canvas = picture.canvas(Format::Bgrx8888);
    canvas.set_clip(clip);
    for s in shapes {
        raster
            .fill_path(&mut canvas, &s.path, &s.transform, s.rule, &s.paint)
            .unwrap();
    }
    picture
}

/// The pixels of `part` in `whole`.
fn cut(whole: &Picture, part: PixelRect) -> Vec<u8> {
    let mut out = Vec::new();
    for y in part.y0..part.y1 {
        let start = (y * SIDE + part.x0) as usize * 4;
        out.extend_from_slice(&whole.octets[start..start + part.width() as usize * 4]);
    }
    out
}

fn part(r: &mut Random) -> PixelRect {
    let mut two = || {
        let (a, b) = (
            r.within(0, SIDE as i64) as i32,
            r.within(0, SIDE as i64) as i32,
        );
        (a.min(b), a.max(b) + 1)
    };
    let ((x0, x1), (y0, y1)) = (two(), two());
    PixelRect::new(x0, y0, x1, y1)
}

#[test]
fn a_part_is_that_part_of_the_whole() {
    let mut r = Random(21);
    let mut whole = Raster::new().unwrap();
    // The same with bands of other sizes.
    let mut others = [1, 2, 3, 7, 16, 39].map(|rows| Raster::with_rows(rows).unwrap());
    let mut drawn = 0u64;
    for round in 0..4_000 {
        let shapes = [shape(&mut r), shape(&mut r), shape(&mut r)];
        let want = draw(&mut whole, &shapes, ALL, ALL);
        let nothing = draw(&mut whole, &[], ALL, ALL);
        drawn += u64::from(want.octets != nothing.octets);
        let other = &mut others[round % 6];

        // Other bands.
        assert!(
            draw(other, &shapes, ALL, ALL).octets == want.octets,
            "round {round}"
        );
        // A clip: the part is right, and around it nothing changed.
        let clip = part(&mut r);
        let mut clipped = draw(other, &shapes, ALL, clip);
        assert!(
            cut(&clipped, clip) == cut(&want, clip),
            "round {round}: clip {clip:?}"
        );
        for y in clip.y0..clip.y1 {
            let row = (y * SIDE + clip.x0) as usize * 4..(y * SIDE + clip.x1) as usize * 4;
            clipped.octets[row.clone()].copy_from_slice(&nothing.octets[row]);
        }
        assert!(
            clipped.octets == nothing.octets,
            "round {round}: outside {clip:?}"
        );
        // A canvas that holds a part alone.
        let at = part(&mut r);
        let strip = draw(other, &shapes, at, at);
        assert!(
            strip.octets == cut(&want, at),
            "round {round}: canvas {at:?}"
        );
        // And that repaired with a clip of its own.
        let both = at.intersect(&clip);
        let strip = draw(&mut whole, &shapes, at, both);
        let repaired = Picture {
            octets: strip.octets,
            at,
        };
        for y in both.y0..both.y1 {
            let start = ((y - at.y0) * at.width() as i32 + both.x0 - at.x0) as usize * 4;
            let row = &repaired.octets[start..start + both.width() as usize * 4];
            let line = PixelRect::new(both.x0, y, both.x1, y + 1);
            assert!(row == cut(&want, line), "round {round}: {clip:?} of {at:?}");
        }
    }
    // Most rounds draw something, or the test says nothing.
    assert!(drawn > 3_500, "{drawn}");
}

#[test]
fn nothing_outside_the_bounds_changes() {
    let mut r = Random(22);
    let mut raster = Raster::new().unwrap();
    let (mut smaller, mut empty) = (0, 0);
    for round in 0..8_000 {
        let s = shape(&mut r);
        let bounds = raster.bounds(&s.path, &s.transform);
        let cover = common::covers(&mut raster, &s.path, &s.transform, s.rule, ALL);
        for (i, &c) in cover.iter().enumerate() {
            let (x, y) = (i as i32 % SIDE, i as i32 / SIDE);
            let here = PixelRect::new(x, y, x + 1, y + 1);
            assert!(
                c == 0 || bounds.contains(&here),
                "round {round}: {x} {y} {bounds:?}"
            );
        }
        smaller += u32::from(!bounds.contains(&ALL));
        empty += u32::from(bounds.is_empty());
    }
    assert!(
        smaller > 1_000 && empty > 100 && empty < 4_000,
        "{smaller} {empty}"
    );
}

#[test]
fn bounds_are_the_smallest_for_shapes_with_known_ones() {
    use common::{n, p};
    let raster = Raster::new().unwrap();
    let of = |path: &Path| raster.bounds(path, &Transform::IDENTITY);
    let rect = Path::rect(n(1.5), n(-2.25), n(3.5), n(4.25)).unwrap();
    assert_eq!(of(&rect), PixelRect::new(1, -3, 5, 2));
    // Its control points lie further out than the curve.
    let mut curve = Path::new();
    curve.move_to(p(0.0, 0.0)).unwrap();
    curve.quad_to(p(5.0, 10.0), p(10.0, 0.0)).unwrap();
    assert_eq!(of(&curve), PixelRect::new(0, 0, 10, 5));
    let turned = Transform::rotate(n(90.0)).unwrap();
    assert_eq!(raster.bounds(&curve, &turned), PixelRect::new(-5, 0, 0, 10));
    // No area, no bounds.
    assert!(of(&Path::new()).is_empty());
    assert!(of(&Path::polygon(&[p(1.0, 1.0), p(9.0, 1.0)]).unwrap()).is_empty());
    let flat = Transform::scale(aspis_raster::Factor::ZERO, aspis_raster::Factor::ONE);
    assert!(raster.bounds(&rect, &flat).is_empty());
    // Past the pixels' numbers they are cut there.
    let far = Path::rect(Num::MIN, Num::MIN, Num::MAX, Num::MAX).unwrap();
    let big = Transform::scale(common::k(30_000.0), common::k(1.0));
    let bounds = raster.bounds(&far, &big);
    assert_eq!((bounds.x0, bounds.y0), (i32::MIN, -524_288));
    assert_eq!((bounds.x1, bounds.y1), (-7, 0));
}

#[test]
fn moved_by_whole_pixels_a_picture_is_the_same() {
    let mut r = Random(23);
    let mut raster = Raster::new().unwrap();
    for round in 0..3_000 {
        let s = shape(&mut r);
        let by = (r.within(-300, 300) as i32, r.within(-300, 300) as i32);
        let to = Transform::translate(Num::whole(by.0).unwrap(), Num::whole(by.1).unwrap());
        let moved = s.transform.then(&to).unwrap();
        let there = PixelRect::new(by.0, by.1, by.0 + SIDE, by.1 + SIDE);
        assert_eq!(
            common::covers(&mut raster, &s.path, &s.transform, s.rule, ALL),
            common::covers(&mut raster, &s.path, &moved, s.rule, there),
            "round {round}"
        );
    }
}

#[test]
fn a_mask_of_a_path_draws_like_the_path() {
    let mut r = Random(24);
    let mut raster = Raster::new().unwrap();
    for round in 0..2_000 {
        let mut s = shape(&mut r);
        // With an opaque color, cover is rounded once either way.
        let c = s.paint.color();
        s.paint = Paint::new(Color::rgb(c.r, c.g, c.b));
        let want = draw(&mut raster, std::slice::from_ref(&s), ALL, ALL);
        let area = raster.bounds(&s.path, &s.transform).intersect(&ALL);
        let mut cover = vec![0; area.area() as usize];
        raster
            .cover_path(&s.path, &s.transform, s.rule, area, &mut cover)
            .unwrap();
        let mask = aspis_raster::Mask::new(&cover, area.width(), area.height()).unwrap();
        let mut got = draw(&mut raster, &[], ALL, ALL);
        got.canvas(Format::Bgrx8888)
            .draw_mask(&mask, area.x0, area.y0, &s.paint);
        assert!(got.octets == want.octets, "round {round}");
    }
}
