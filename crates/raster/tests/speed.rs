// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What drawing costs on a developer's machine. It is a report, not a gate:
//! run it by name, on a quiet machine, once in the profile that programs ship
//! with, where this crate is built for speed, and once with the crate built
//! for size like the rest of a program:
//!
//! ```text
//! for p in user raster-s; do
//!     cargo test --locked --profile $p -p aspis-raster --test speed -- --ignored --nocapture
//! done
//! ```
//!
//! On an Apple M5 Max, 2026-12-24, one thread, while other builds ran beside
//! it (so a quiet machine is somewhat faster). Middle times of 3 to 21 rounds:
//!
//! | | 1024 x 768, `user` | `raster-s` | 1280 x 800, `user` | `raster-s` |
//! |---|---|---|---|---|
//! | The screen filled | 0.035 ms | 0.29 ms | 0.048 ms | 0.41 ms |
//! | Filled with a half clear color | 0.45 ms | 1.1 ms | 0.71 ms | 1.4 ms |
//! | Filled, and a page of letters as paths | 9.0 ms | 16.2 ms | 13.3 ms | 25.7 ms |
//! | Filled, and a page of letters as masks | 0.85 ms | 2.3 ms | 1.3 ms | 3.3 ms |
//! | One letter in its cell, as a path | 2.5 µs | 4.5 µs | 3.0 µs | 4.5 µs |
//! | One letter in its cell, as a mask | 0.27 µs | 0.55 µs | 0.31 µs | 0.62 µs |
//! | A new line, with all above moved up | 0.08 ms | 0.13 ms | 0.12 ms | 0.15 ms |
//! | The worst path found: 16,383 cubic curves, three times across | 0.97 s | 1.24 s | 0.95 s | 1.70 s |
//! | To say beforehand what it costs | 0.50 ms | 0.87 ms | 0.50 ms | 0.88 ms |
//! | To say its bounds | 21 to 25 ms | not taken | 22 to 25 ms | not taken |
//!
//! - **A step takes 5 to 9 ns, whatever is drawn.** So `Renderer::cost` says
//!   how long a drawing takes, and a budget of steps bounds a frame. A full
//!   page as paths is 1.4 and 1.8 million steps; the worst path is 112 and 135
//!   million, some 75 pages.
//! - **`Renderer::bounds` walks every line of every curve,** up to 256 for each
//!   piece, and `cost` doesn't count that. So ask it once for a shape and
//!   keep the answer.
//! - **Bands of 16 rows are as quick as larger ones** for letters. For many
//!   curves as high as the screen they take 3 to 4 times as long as bands of
//!   some 100 rows, so the memory for those pays there alone.
//!
//! **Nothing was measured in QEMU or on a Raspberry Pi 4,** where all of this
//! is slower. Step S2 of C44a measures it in a boot.

mod common;

use std::{hint::black_box, time::Instant};

use aspis_raster::{
    Canvas, Color, Factor, FillRule, Format, MAX_PIECES, Mask, Num, Paint, Path, PixelRect, Point,
    Raster, Renderer, Transform,
};
use common::p;

const PAPER: Paint = Paint::new(Color::rgb(16, 20, 28));
const INK: Paint = Paint::new(Color::rgb(220, 224, 230));
/// A cell of a line of text at 15 pixels.
const CELL: (i32, i32) = (9, 20);
/// Where the letters stand in it, from its top.
const BASE: i32 = 15;

/// A closed line as fonts have it: in thousandths of the letter's size, `y`
/// upward, with the points that lie off the curve marked by a 0. Between two of
/// those lies one that is on it.
type Contour = &'static [(i32, i32, u8)];

/// Letters of 23 to 25 points, which were drawn for this file.
const LETTERS: [&[Contour]; 4] = [
    // o
    &[
        &[
            (300, 546, 1),
            (190, 546, 0),
            (60, 400, 0),
            (60, 268, 1),
            (60, 140, 0),
            (190, -10, 0),
            (300, -10, 1),
            (410, -10, 0),
            (540, 140, 0),
            (540, 268, 1),
            (540, 400, 0),
            (410, 546, 0),
        ],
        &[
            (300, 472, 1),
            (370, 472, 0),
            (450, 370, 0),
            (450, 268, 1),
            (450, 166, 0),
            (370, 64, 0),
            (300, 64, 1),
            (230, 64, 0),
            (150, 166, 0),
            (150, 268, 1),
            (150, 370, 0),
            (230, 472, 0),
        ],
    ],
    // h
    &[&[
        (90, 760, 1),
        (90, 0, 1),
        (178, 0, 1),
        (178, 280, 1),
        (178, 370, 0),
        (236, 472, 0),
        (330, 472, 1),
        (380, 472, 0),
        (424, 420, 0),
        (424, 350, 1),
        (424, 0, 1),
        (512, 0, 1),
        (512, 360, 1),
        (512, 440, 0),
        (470, 520, 0),
        (400, 546, 0),
        (345, 546, 1),
        (290, 546, 0),
        (205, 500, 0),
        (182, 460, 1),
        (178, 460, 1),
        (178, 550, 1),
        (178, 760, 1),
    ]],
    // e
    &[
        &[
            (310, -10, 1),
            (200, -10, 0),
            (62, 140, 0),
            (62, 264, 1),
            (62, 390, 0),
            (190, 546, 0),
            (302, 546, 1),
            (410, 546, 0),
            (534, 420, 0),
            (534, 310, 1),
            (534, 250, 1),
            (154, 250, 1),
            (156, 160, 0),
            (240, 66, 0),
            (316, 66, 1),
            (400, 66, 0),
            (500, 110, 1),
            (500, 30, 1),
            (410, -10, 0),
        ],
        &[
            (300, 474, 1),
            (240, 474, 0),
            (164, 400, 0),
            (156, 322, 1),
            (440, 322, 1),
        ],
    ],
    // s
    &[&[
        (510, 150, 1),
        (510, 76, 0),
        (390, -10, 0),
        (280, -10, 1),
        (170, -10, 0),
        (92, 30, 1),
        (92, 112, 1),
        (170, 64, 0),
        (280, 64, 1),
        (424, 64, 0),
        (424, 146, 1),
        (424, 200, 0),
        (270, 252, 1),
        (100, 316, 0),
        (100, 404, 1),
        (100, 480, 0),
        (210, 546, 0),
        (310, 546, 1),
        (410, 546, 0),
        (496, 510, 1),
        (464, 438, 1),
        (380, 474, 0),
        (306, 474, 1),
        (186, 474, 0),
    ]],
];

/// A letter's path, in thousandths of its size.
fn letter(contours: &[Contour]) -> Path {
    let points: usize = contours.iter().map(|c| c.len()).sum();
    assert!((23..=25).contains(&points), "{points}");
    let at = |(x, y): (i32, i32)| Point::new(Num::whole(x).unwrap(), Num::whole(y).unwrap());
    let mut path = Path::new();
    for contour in contours {
        path.move_to(at((contour[0].0, contour[0].1))).unwrap();
        for (i, &(x, y, on)) in contour.iter().enumerate().skip(1) {
            let (nx, ny, next_on) = contour[(i + 1) % contour.len()];
            if on == 1 {
                if contour[i - 1].2 == 1 {
                    path.line_to(at((x, y))).unwrap();
                }
            } else {
                let to = if next_on == 1 {
                    (nx, ny)
                } else {
                    ((x + nx) / 2, (y + ny) / 2)
                };
                path.quad_to(at((x, y)), at(to)).unwrap();
            }
        }
        path.close().unwrap();
    }
    path
}

/// A letter at 15 pixels in the cell with this corner.
fn in_cell(x: i32, y: i32) -> Transform {
    let k = 15 * 65_536 / 1_000;
    Transform {
        e: Num::whole(x).unwrap(),
        f: Num::whole(y + BASE).unwrap(),
        ..Transform::scale(Factor::from_raw(k), Factor::from_raw(-k))
    }
}

struct Screen {
    width: i32,
    height: i32,
    octets: Vec<u8>,
}

impl Screen {
    fn new(width: i32, height: i32) -> Self {
        Self {
            width,
            height,
            octets: vec![0; (width * height * 4) as usize],
        }
    }

    fn all(&self) -> PixelRect {
        PixelRect::new(0, 0, self.width, self.height)
    }

    fn canvas(&mut self) -> Canvas<'_> {
        let (width, height) = (self.width as u32, self.height as u32);
        let stride = width as usize * 4;
        Canvas::new(&mut self.octets, width, height, stride, Format::Bgrx8888).unwrap()
    }

    /// The corners of its whole cells, in rows, and how many a row has.
    fn cells(&self) -> (Vec<(i32, i32)>, usize) {
        let (across, down) = (self.width / CELL.0, self.height / CELL.1);
        let cell = |i: i32| (i % across * CELL.0, i / across * CELL.1);
        ((0..across * down).map(cell).collect(), across as usize)
    }
}

/// Runs `each` in so many rounds, and prints the middle one's time, the
/// fastest's and the slowest's.
fn time(what: &str, rounds: usize, runs: usize, mut each: impl FnMut()) -> f64 {
    each();
    let mut times: Vec<f64> = (0..rounds)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..runs {
                each();
            }
            start.elapsed().as_secs_f64() * 1e6 / runs as f64
        })
        .collect();
    times.sort_by(f64::total_cmp);
    let (low, middle, high) = (times[0], times[rounds / 2], times[rounds - 1]);
    println!("  {what:<44} {middle:10.2} µs ({low:.2} to {high:.2})");
    middle
}

/// The most pieces, all from one corner to another and back.
fn there_and_back(piece: impl Fn(&mut Path, bool)) -> Path {
    let mut path = Path::new();
    path.move_to(p(0.0, 0.0)).unwrap();
    while path.len() < MAX_PIECES {
        let back = path.len().is_multiple_of(2);
        piece(&mut path, back);
    }
    path
}

/// Paths made to hurt, on a screen of this size.
fn hostile(width: f64, height: f64) -> Vec<(&'static str, Path)> {
    let far = |back: bool| {
        if back { p(0.0, 0.0) } else { p(width, height) }
    };
    vec![
        (
            "16,383 lines from corner to corner",
            there_and_back(|path, back| path.line_to(far(back)).unwrap()),
        ),
        (
            "16,383 quadratic curves, up and down",
            there_and_back(|path, back| {
                let bend = p(width / 2.0, if back { 0.0 } else { 2.0 * height });
                path.quad_to(bend, far(back)).unwrap();
            }),
        ),
        (
            "16,383 cubic curves, three times across",
            there_and_back(|path, back| {
                let side = |k: f64| p(k * width, k * height);
                let (a, b) = if back { (-2.0, 3.0) } else { (3.0, -2.0) };
                path.cubic_to(side(a), side(b), far(back)).unwrap();
            }),
        ),
        (
            "16,383 cubic curves in one pixel",
            there_and_back(|path, back| {
                // As large as a curve of 256 lines, with all of it to the
                // left of the screen but its ends.
                let at = |x: f64| p(x, 0.5);
                path.cubic_to(at(-100_000.0), at(-100_000.0), p(1.0, f64::from(!back)))
                    .unwrap();
            }),
        ),
    ]
}

#[test]
#[ignore = "a report of times: run it by name, in its two profiles"]
fn three_events_and_the_worst_paths() {
    let exe = std::env::current_exe().expect("a path");
    let of = |name: &&str| exe.iter().any(|part| part == *name);
    let profile = ["user", "raster-s"].into_iter().find(of);
    let profile = profile.expect("the profile user or raster-s");

    let letters = LETTERS.map(letter);
    let area = PixelRect::new(0, 0, CELL.0, CELL.1);
    let nonzero = FillRule::NonZero;
    let mut raster = Raster::new().unwrap();
    let covers: Vec<Vec<u8>> = letters
        .iter()
        .map(|path| {
            let mut cover = vec![0; area.area() as usize];
            raster
                .cover_path(path, &in_cell(0, 0), nonzero, area, &mut cover)
                .unwrap();
            cover
        })
        .collect();
    let masks: Vec<Mask<'_>> = covers
        .iter()
        .map(|cover| Mask::new(cover, area.width(), area.height()).unwrap())
        .collect();

    for (width, height) in [(1024, 768), (1280, 800)] {
        let mut screen = Screen::new(width, height);
        let all = screen.all();
        let (cells, across) = screen.cells();
        println!(
            "{width} x {height}, {} cells of 9 x 20, {profile}:",
            cells.len()
        );

        // The whole screen, and a full page.
        time("the screen filled", 21, 4, || {
            raster.fill_rect(&mut screen.canvas(), black_box(all), &PAPER);
        });
        let glass = Paint::new(Color::rgba(90, 120, 200, 128));
        time("the screen filled with a half clear color", 21, 1, || {
            raster.fill_rect(&mut screen.canvas(), black_box(all), &glass);
        });
        let paths = |raster: &mut Raster, canvas: &mut Canvas<'_>| {
            raster.fill_rect(canvas, all, &PAPER);
            for (i, &(x, y)) in cells.iter().enumerate() {
                let (path, t) = (&letters[i % letters.len()], in_cell(x, y));
                raster.fill_path(canvas, path, &t, nonzero, &INK).unwrap();
            }
        };
        let page = time("the same and a page of letters, as paths", 21, 1, || {
            paths(&mut raster, &mut screen.canvas());
        });
        let before = raster.steps();
        paths(&mut raster, &mut screen.canvas());
        let steps = raster.steps() - before;
        println!(
            "    {steps} steps, {:.2} ns for each",
            page * 1e3 / steps as f64
        );
        let drawn = screen.octets.clone();
        time("the same and a page of letters, as masks", 21, 4, || {
            let canvas = &mut screen.canvas();
            raster.fill_rect(canvas, all, &PAPER);
            for (i, &(x, y)) in cells.iter().enumerate() {
                raster.draw_mask(canvas, &masks[i % masks.len()], x, y, &INK);
            }
        });
        assert!(screen.octets == drawn, "a mask isn't its path");
        for rows in [1, 4, 16, 64] {
            let mut other = Raster::with_rows(rows).unwrap();
            time(&format!("as paths, {rows} rows in a band"), 9, 1, || {
                paths(&mut other, &mut screen.canvas());
            });
        }

        // One letter in the middle.
        let (x, y) = cells[cells.len() / 2 + across / 2];
        let cell = PixelRect::sized(x, y, area.width(), area.height());
        time("one letter in its cell, as a path", 21, 2_000, || {
            let canvas = &mut screen.canvas();
            canvas.set_clip(black_box(cell));
            raster.fill_rect(canvas, cell, &PAPER);
            raster
                .fill_path(canvas, &letters[0], &in_cell(x, y), nonzero, &INK)
                .unwrap();
        });
        time("one letter in its cell, as a mask", 21, 2_000, || {
            let canvas = &mut screen.canvas();
            canvas.set_clip(black_box(cell));
            raster.fill_rect(canvas, cell, &PAPER);
            raster.draw_mask(canvas, &masks[0], x, y, &INK);
        });
        // A letter into its mask, as a cache of letters does it once.
        let mut cover = vec![0; area.area() as usize];
        time("one letter into a mask", 21, 2_000, || {
            raster
                .cover_path(&letters[0], &in_cell(0, 0), nonzero, area, &mut cover)
                .unwrap();
        });

        // A new line at the end of a pad as large as the screen. The move is
        // the caller's own.
        let row = (width * CELL.1 * 4) as usize;
        let last = height / CELL.1 * CELL.1 - CELL.1;
        let line = PixelRect::new(0, last, width, last + CELL.1);
        let until = (last + CELL.1) as usize * width as usize * 4;
        time("a new line, with all above moved up", 21, 4, || {
            screen.octets.copy_within(black_box(row)..until, 0);
            let canvas = &mut screen.canvas();
            raster.fill_rect(canvas, line, &PAPER);
            for (i, &(x, _)) in cells.iter().take(across).enumerate() {
                raster.draw_mask(canvas, &masks[i % masks.len()], x, last, &INK);
            }
        });

        // The worst.
        for (what, path) in hostile(f64::from(width), f64::from(height)) {
            let one = Transform::IDENTITY;
            let cost = raster.cost(&path, &one, all);
            let before = raster.steps();
            let spent = time(what, 3, 1, || {
                raster
                    .fill_path(&mut screen.canvas(), &path, &one, nonzero, &INK)
                    .unwrap();
            });
            let steps = (raster.steps() - before) / 4;
            println!(
                "    {steps} steps of the {cost} that were said, {:.2} ns for each",
                spent * 1e3 / steps as f64
            );
            let mut other = Raster::with_rows(16).unwrap();
            time("    with 16 rows in a band", 3, 1, || {
                other
                    .fill_path(&mut screen.canvas(), &path, &one, nonzero, &INK)
                    .unwrap();
            });
            time("    saying what it costs", 3, 1, || {
                black_box(raster.cost(&path, &one, all));
            });
            time("    saying its bounds", 3, 1, || {
                black_box(raster.bounds(&path, &one));
            });
        }
    }
}
