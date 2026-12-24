// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Another renderer behind [`Renderer`]: whoever draws through that trait
//! needn't change for it. It has nothing in common with the library's own, and
//! uses no more than anybody outside the library can.

mod common;

use aspis_raster::{
    Canvas, Color, Error, FillRule, Format, Mask, Paint, Path, Piece, PixelRect, Raster, Renderer,
    Spot, Transform,
};
use common::{Picture, n, p};

/// Asks whether the middle of each pixel is inside, and paints all of the pixel
/// or nothing.
struct Middles;

impl Middles {
    /// A path's lines on the screen, 32 for each curve.
    fn lines(path: &Path, t: &Transform) -> Vec<(Spot, Spot)> {
        let mut lines = Vec::new();
        let (mut start, mut at) = (Spot::default(), Spot::default());
        for piece in path.pieces() {
            let mut curve = |points: &[Spot]| {
                let from = at;
                for i in 1..=32 {
                    // Halfway between halfway, down to one place.
                    let mut row = vec![(from.x as f64, from.y as f64)];
                    row.extend(points.iter().map(|p| (p.x as f64, p.y as f64)));
                    while row.len() > 1 {
                        let share = f64::from(i) / 32.0;
                        let mix = |a: f64, b: f64| a + (b - a) * share;
                        row = row
                            .windows(2)
                            .map(|w| (mix(w[0].0, w[1].0), mix(w[0].1, w[1].1)))
                            .collect();
                    }
                    let to = Spot {
                        x: row[0].0 as i64,
                        y: row[0].1 as i64,
                    };
                    lines.push((at, to));
                    at = to;
                }
            };
            match piece {
                Piece::Move(to) => {
                    lines.push((at, start));
                    start = t.apply(to);
                    at = start;
                }
                Piece::Line(to) => {
                    lines.push((at, t.apply(to)));
                    at = t.apply(to);
                }
                Piece::Quad(a, to) => curve(&[t.apply(a), t.apply(to)]),
                Piece::Cubic(a, b, to) => curve(&[t.apply(a), t.apply(b), t.apply(to)]),
                Piece::Close => {
                    lines.push((at, start));
                    at = start;
                }
            }
        }
        lines.push((at, start));
        lines
    }

    fn inside(lines: &[(Spot, Spot)], rule: FillRule, x: i32, y: i32) -> bool {
        let (x, y) = (i64::from(x) * 256 + 128, i64::from(y) * 256 + 128);
        let winding: i64 = lines
            .iter()
            .filter(|(a, b)| (a.y <= y) != (b.y <= y))
            .filter(|(a, b)| a.x + (b.x - a.x) * (y - a.y) / (b.y - a.y) <= x)
            .map(|(a, b)| (b.y - a.y).signum())
            .sum();
        match rule {
            FillRule::NonZero => winding != 0,
            FillRule::EvenOdd => winding % 2 != 0,
        }
    }
}

impl Renderer for Middles {
    fn fill_path(
        &mut self,
        canvas: &mut Canvas<'_>,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        paint: &Paint,
    ) -> Result<(), Error> {
        let lines = Self::lines(path, transform);
        let clip = canvas.clip();
        for y in clip.y0..clip.y1 {
            for x in clip.x0..clip.x1 {
                if Self::inside(&lines, rule, x, y) {
                    canvas.fill_rect(PixelRect::new(x, y, x + 1, y + 1), paint);
                }
            }
        }
        Ok(())
    }

    fn cover_path(
        &mut self,
        path: &Path,
        transform: &Transform,
        rule: FillRule,
        area: PixelRect,
        cover: &mut [u8],
    ) -> Result<(), Error> {
        let lines = Self::lines(path, transform);
        let places = (area.y0..area.y1).flat_map(|y| (area.x0..area.x1).map(move |x| (x, y)));
        for (octet, (x, y)) in cover.iter_mut().zip(places) {
            *octet = if Self::inside(&lines, rule, x, y) {
                255
            } else {
                0
            };
        }
        Ok(())
    }

    fn bounds(&self, path: &Path, transform: &Transform) -> PixelRect {
        let lines = Self::lines(path, transform);
        lines.iter().fold(PixelRect::EMPTY, |all, (a, b)| {
            let on = |v: i64| (v >> 8) as i32;
            all.union(&PixelRect::new(
                on(a.x.min(b.x)),
                on(a.y.min(b.y)),
                on(a.x.max(b.x)) + 1,
                on(a.y.max(b.y)) + 1,
            ))
        })
    }

    fn cost(&self, path: &Path, _: &Transform, clip: PixelRect) -> u64 {
        path.len() as u64 * 32 * clip.area()
    }
}

/// A window with a title, a knob, a letter and a hole, drawn by any renderer.
/// Every shape is opaque.
fn window(renderer: &mut dyn Renderer, clip: PixelRect) -> Vec<u8> {
    let mut picture = Picture::new(PixelRect::new(0, 0, 64, 48));
    let mut canvas = picture.canvas(Format::Bgrx8888);
    canvas.set_clip(clip);
    let one = Transform::IDENTITY;
    let opaque = |r, g, b| Paint::new(Color::rgb(r, g, b));

    renderer.fill_rect(
        &mut canvas,
        PixelRect::new(0, 0, 64, 48),
        &opaque(30, 30, 60),
    );
    let frame = Path::rounded_rect(n(4.0), n(4.0), n(56.0), n(40.0), n(6.0), n(6.0)).unwrap();
    let mut fill = |renderer: &mut dyn Renderer, path: &Path, t: &Transform, paint: &Paint| {
        // As the display does it: nothing for what can't be seen.
        if !renderer
            .bounds(path, t)
            .intersect(&canvas.clip())
            .is_empty()
        {
            assert!(renderer.cost(path, t, canvas.clip()) > 0);
            renderer
                .fill_path(&mut canvas, path, t, FillRule::EvenOdd, paint)
                .unwrap();
        }
    };
    fill(renderer, &frame, &one, &opaque(230, 230, 220));
    let knob = Path::ellipse(p(0.0, 0.0), n(1.0), n(1.0)).unwrap();
    let there = Transform {
        a: common::k(5.0),
        d: common::k(5.0),
        e: n(13.0),
        f: n(12.0),
        ..Transform::IDENTITY
    };
    fill(renderer, &knob, &there, &opaque(200, 40, 40));
    let mut ring = Path::rect(n(24.0), n(18.0), n(28.0), n(20.0)).unwrap();
    for (i, at) in [p(30.0, 22.0), p(46.0, 22.0), p(38.0, 35.0)]
        .into_iter()
        .enumerate()
    {
        if i == 0 {
            ring.move_to(at)
        } else {
            ring.line_to(at)
        }
        .unwrap();
    }
    fill(renderer, &ring, &one, &opaque(20, 120, 60));

    let letter: Vec<u8> = (0..8 * 8)
        .map(|i| if i % 8 == i / 8 { 255 } else { 0 })
        .collect();
    let mask = Mask::new(&letter, 8, 8).unwrap();
    renderer.draw_mask(&mut canvas, &mask, 40, 6, &opaque(0, 0, 0));
    picture.octets
}

#[test]
fn another_renderer_takes_the_librarys_place() {
    let all = PixelRect::new(0, 0, 64, 48);
    let mut raster = Raster::new().unwrap();
    let ours = window(&mut raster, all);
    let theirs = window(&mut Middles, all);
    let (mut same, mut near) = (0, 0);
    for (i, (a, b)) in ours.chunks(4).zip(theirs.chunks(4)).enumerate() {
        if a == b {
            same += 1;
            continue;
        }
        // They differ on edges alone, where theirs has no steps in between: so
        // each is a pixel beside one of another color.
        let (x, y) = (i % 64, i / 64);
        let around = [
            (x.wrapping_sub(1), y),
            (x + 1, y),
            (x, y.wrapping_sub(1)),
            (x, y + 1),
        ];
        assert!(
            around
                .iter()
                .any(|&(x, y)| { x < 64 && y < 48 && theirs[(y * 64 + x) * 4..][..4] != *b }),
            "{x} {y}"
        );
        near += 1;
    }
    assert!(same > 2_800 && near > 20, "{same} {near}");

    // Both keep to a clip, and draw the same part there.
    let clip = PixelRect::new(9, 7, 50, 30);
    for (whole, cut) in [
        (&ours, window(&mut raster, clip)),
        (&theirs, window(&mut Middles, clip)),
    ] {
        for (i, (a, b)) in whole.chunks(4).zip(cut.chunks(4)).enumerate() {
            let (x, y) = (i as i32 % 64, i as i32 / 64);
            let inside = clip.contains(&PixelRect::new(x, y, x + 1, y + 1));
            assert_eq!(b, if inside { a } else { &[0; 4] }, "{x} {y}");
        }
    }
}
