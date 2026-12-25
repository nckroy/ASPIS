// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A report, not a test: how long the drawing library takes for each thing
//! that has a weight in `src/work.rs`, against a step of a path. Run it with
//!
//! ```text
//! cargo --config profile.release.package.aspis-svg.opt-level=3 test \
//!     --profile user -p aspis-svg --test weights -- --ignored --nocapture
//! ```
//!
//! Without that setting the drawing library's loops are built for size, since
//! the linker puts them into this crate, and plain pixels take six times as
//! long.

use std::{hint::black_box, time::Instant};

use aspis_raster::{
    Canvas, Color, FillRule, Format, Mask, Num, Paint, Path, PixelRect, Point, Raster, Renderer,
    Transform,
};

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 800;

fn n(v: i32) -> Num {
    Num::whole(v).unwrap()
}

/// The middle one of 31 times, in nanoseconds.
fn time(mut what: impl FnMut()) -> f64 {
    let mut times: Vec<_> = (0..31)
        .map(|_| {
            let start = Instant::now();
            what();
            start.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    times[15] as f64
}

#[test]
#[ignore = "a report"]
fn what_each_thing_takes_against_a_step() {
    let mut octets = vec![0; (WIDTH * HEIGHT * 4) as usize];
    let mut canvas = Canvas::new(
        &mut octets,
        WIDTH,
        HEIGHT,
        WIDTH as usize * 4,
        Format::Bgrx8888,
    )
    .unwrap();
    let mut raster = Raster::new().unwrap();
    let plain = Paint::new(Color::rgb(1, 2, 3));
    let mixed = Paint::new(Color::rgba(1, 2, 3, 100));
    let all = PixelRect::new(0, 0, WIDTH as i32, HEIGHT as i32);
    let pixels = all.area() as f64;
    let id = Transform::IDENTITY;

    // Many small triangles, which are nearly all lines and rows.
    let mut triangles = Path::new();
    for i in 0..4_000 {
        let (x, y) = (i % 100 * 12, i / 100 * 18);
        triangles.move_to(Point::new(n(x), n(y))).unwrap();
        triangles.line_to(Point::new(n(x + 11), n(y + 3))).unwrap();
        triangles.line_to(Point::new(n(x + 4), n(y + 16))).unwrap();
    }
    let before = raster.steps();
    raster
        .fill_path(&mut canvas, &triangles, &id, FillRule::NonZero, &plain)
        .unwrap();
    // Without the pixels of its rows, which have a weight of their own.
    let touched = f64::from(WIDTH) * 736.0;
    let steps = (raster.steps() - before) as f64 - touched;

    let circle = Path::ellipse(Point::new(n(640), n(400)), n(600), n(390)).unwrap();
    let mut path = |path: &Path, canvas: &mut Canvas<'_>| {
        time(|| {
            raster
                .fill_path(canvas, path, &id, FillRule::NonZero, black_box(&plain))
                .unwrap();
        })
    };
    let in_path = path(&circle, &mut canvas) / (1200.0 * 780.0);
    let step = (path(&triangles, &mut canvas) - touched * in_path) / steps;
    println!("a step: {step:.2} ns");
    let say = |what: &str, ns: f64| {
        let weight = ns / step * 256.0;
        println!("{what}: {ns:.3} ns, a weight of {weight:.1} of 256");
    };
    say("a pixel in a row that a path touches", in_path);
    let took = time(|| canvas.fill_rect(all, black_box(&plain)));
    say("a plain pixel", took / pixels);
    let took = time(|| canvas.fill_rect(all, black_box(&mixed)));
    say("a mixed pixel", took / pixels);
    let cover: Vec<u8> = (0..171)
        .map(|i| if i % 9 < 4 { 0 } else { i as u8 })
        .collect();
    let mask = Mask::new(&cover, 9, 19).unwrap();
    let took = time(|| {
        for i in 0..5_000 {
            canvas.draw_mask(&mask, i % 140 * 9, i / 140 * 19, black_box(&plain));
        }
    });
    say("a pixel of a letter", took / 5_000.0 / 171.0);
}
