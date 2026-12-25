// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A report, not a test: how long a drawing takes, and how long a unit of work
//! is in drawings of each kind. The weights in `src/work.rs` are right when a
//! unit takes about as long whatever is drawn. Run it on a quiet machine with
//!
//! ```text
//! cargo xtask build
//! ASPIS_ATLAS_DIR=$PWD/build/atlas cargo test --locked --profile user \
//!     -p aspis-svg --test speed -- --ignored --nocapture
//! ```
//!
//! On an Apple M5 Max, 2026-12-24, one thread, at 1024 x 768, while other
//! builds ran beside it. Middle times of 41 drawings:
//!
//! | | Time | Units | One unit |
//! |---|---|---|---|
//! | The ground alone | 0.06 ms | 98 | 0.6 µs |
//! | 4 screens that let something through | 1.4 to 1.7 ms | 1,448 | 1.0 to 1.2 µs |
//! | 4 surfaces as large as the screen, copied | 0.32 ms | 680 | 0.5 µs |
//! | 3,000 rectangles of 1 to 90 pixels | 0.22 to 0.37 ms | 221 to 340 | 1.0 to 1.2 µs |
//! | 5,800 letters 16 high | 0.73 ms | 902 | 0.8 µs |
//! | 255 texts of 4,094 spaces, of which one is seen | 1.2 ms | 2,244 | 0.5 µs |
//! | 220 texts of 2,048 `é`, mostly out of sight | 6.5 ms | 7,825 | 0.8 µs |
//! | 8 of them 32 high, on each other | 5.1 ms | 8,098 | 0.6 µs |
//! | 500 pointers | 0.31 to 0.39 ms | 539 | 0.6 to 0.7 µs |
//! | 4 circles as high as the screen | 0.9 to 1.1 ms | 1,418 | 0.6 to 0.8 µs |
//! | A path of 3,000 short lines | 0.79 ms | 1,812 | 0.4 µs |
//! | **The test picture from nothing** | 0.26 ms | 302 | 0.9 µs |
//! | A typed letter in it | 0.6 µs | 1 | |
//! | A moved window | 0.16 ms | 173 | 0.9 µs |
//! | A scrolled line | 0.10 ms | 97 | 1.0 µs |
//!
//! And batches of a single operation, done in one go (the middle one of 41). To
//! take one back takes as long again:
//!
//! | | Time | Steps |
//! |---|---|---|
//! | Another color for 1,024 elements, held to 256 rules | 1.5 to 1.9 ms | 264,452 |
//! | The same for 8,190 elements and 32 rules | 1.7 to 2.1 ms | 278,496 |
//! | Without rules | 0.2 ms | 16,384 |
//! | Another size for 1 MiB of letters | 1.9 to 2.1 ms | 66,049 |
//!
//! Built at level `s` the ground alone took 0.22 ms and most of the others two
//! to five times as long. So `Cargo.toml` has this crate at level 3.
//!
//! In QEMU on the same machine, whose processor is made of software, a unit
//! took 6 to 12 µs, and the test picture from nothing 3.0 to 3.7 ms: the boot
//! test's program `programs/test-picture` logs it. **Nothing was measured on a
//! Raspberry Pi 4.**

mod common;

use std::{hint::black_box, time::Instant};

use aspis_raster::{Canvas, Color, Num, Point};
use aspis_svg::{
    Attribute, Console, Document, Ink, Kind, List, Op, Placed, ROOT, Rule, Segment, Size, Step,
    Surfaces, Tools, WhiteSpace, limits, testing,
};
use common::{ANY, RED, create, draw::Picture, insert, letters::real, n, set, text, try_keep};

const SCREEN: Size = Size {
    width: 1024,
    height: 768,
};

/// Copies a picture that is there, as whoever shows surfaces does.
struct Copied(Vec<[u8; 4]>);

impl Surfaces for Copied {
    fn draw(&mut self, shown: &Placed, canvas: &mut Canvas<'_>) {
        let part = canvas.clip().intersect(&shown.covers);
        for y in part.y0..part.y1 {
            let row = canvas.row(y, part.x0, part.x1);
            let start = y as usize * 1024;
            row.copy_from_slice(&self.0[start..start + row.len()]);
        }
    }
}

/// What is done before each drawing, which comes for the so many-th time.
type Change<'a> = Option<&'a dyn Fn(&mut Document, u32)>;

struct Bench {
    tools: Tools<Console<'static>>,
    surfaces: Copied,
    picture: Picture,
}

impl Bench {
    /// The middle one of 41 drawings of all of a document, or of what a batch
    /// changes, in microseconds, and its work.
    fn time(&mut self, document: &mut Document, change: Change<'_>) -> (f64, u32) {
        let mut work = 0;
        let mut times: Vec<_> = (0..41)
            .map(|i| {
                match change {
                    Some(change) => change(document, i),
                    None => document.redraw(self.picture.all()),
                }
                let start = Instant::now();
                let painted = document.paint(
                    &mut self.tools,
                    &mut self.surfaces,
                    &mut self.picture.canvas(),
                    u32::MAX,
                );
                black_box(&self.picture.octets);
                work = painted.work;
                start.elapsed().as_nanos()
            })
            .collect();
        times.sort_unstable();
        (times[20] as f64 / 1000.0, work)
    }

    fn say(&mut self, what: &str, document: &mut Document) {
        let (time, work) = self.time(document, None);
        let unit = time / f64::from(work);
        println!("{what}: {time:.1} us, {work} units, {unit:.2} us each");
    }
}

fn number(v: usize) -> Num {
    n(v as f64)
}

/// A document of `count` elements like the one that `each` makes.
fn many(count: usize, each: impl Fn(usize, &mut dyn FnMut(Op<'_>))) -> Document {
    let mut document = Document::new(SCREEN, true);
    for i in 0..count {
        let mut element = |op: Op<'_>| {
            try_keep(&mut document, &[op][..], ANY, &real()).unwrap();
        };
        each(i, &mut element);
    }
    document
}

/// The place and the size of a rectangle or a surface.
fn boxed(i: u32, (x, y, w, h): (usize, usize, usize, usize), to: &mut dyn FnMut(Op<'_>)) {
    to(set(i, Attribute::X(number(x))));
    to(set(i, Attribute::Y(number(y))));
    to(set(i, Attribute::Width(number(w))));
    to(set(i, Attribute::Height(number(h))));
    to(insert(i, ROOT));
}

#[test]
#[ignore = "a report"]
fn how_long_a_drawing_and_a_unit_take() {
    let mut bench = Bench {
        tools: Tools::new(real()).unwrap(),
        surfaces: Copied(vec![[1, 2, 3, 4]; 1024 * 1024]),
        picture: Picture::new(SCREEN),
    };
    bench.say("nothing but the ground", &mut Document::new(SCREEN, true));
    let half = Ink::Color(Color::rgba(200, 100, 0, 100));
    let whole = (0, 0, 1024, 768);
    let mut document = many(4, |i, to| {
        to(create(i as u32 + 1, Kind::Rect));
        to(set(i as u32 + 1, Attribute::Fill(half)));
        boxed(i as u32 + 1, whole, to);
    });
    bench.say("large rectangles that let something through", &mut document);
    let mut document = many(4, |i, to| {
        to(create(i as u32 + 1, Kind::Surface));
        boxed(i as u32 + 1, whole, to);
    });
    bench.say("large surfaces", &mut document);
    for (w, h) in [(1, 1), (1, 20), (8, 8), (30, 3)] {
        let mut document = many(3000, |i, to| {
            to(create(i as u32 + 1, Kind::Rect));
            to(set(i as u32 + 1, Attribute::Fill(RED)));
            boxed(i as u32 + 1, (i % 60 * 16, i / 60 * 14, w, h), to);
        });
        bench.say(&format!("3,000 rectangles of {w} by {h}"), &mut document);
    }
    let mut document = many(3000, |i, to| {
        to(create(i as u32 + 1, Kind::Rect));
        boxed(i as u32 + 1, (2000, 0, 10, 10), to);
    });
    bench.say("3,000 out of sight", &mut document);
    let words = "The letters are the console's, and so is this line of them. ".repeat(5);
    for (what, letters, size, x) in [
        ("40 lines of 146 letters", 146, 16.0, 0.0),
        ("40 lines of 93 letters, 24 high", 93, 24.0, 0.0),
        (
            "lines of 300 letters, half out of sight",
            300,
            16.0,
            -1000.0,
        ),
        (
            "lines of 300 letters, all but one out of sight",
            300,
            16.0,
            -2093.0,
        ),
    ] {
        let mut document = many(40, |i, to| {
            let line = i as u32 + 1;
            to(create(line, Kind::Text));
            to(set(line, Attribute::WhiteSpace(WhiteSpace::Pre)));
            to(set(line, Attribute::FontSize(n(size))));
            to(set(line, Attribute::X(n(x))));
            to(set(line, Attribute::Y(number(i * 18 + 24))));
            to(text(line, &words[..letters]));
            to(insert(line, ROOT));
        });
        bench.say(what, &mut document);
    }
    // Paths: pointers, circles, and one of many pieces.
    let mut document = many(500, |i, to| {
        let path = [(9, 1), (9, 12), (7, 10), (3, 17), (1, 17), (5, 9), (1, 9)];
        let points: Vec<_> = path.map(|(x, y)| Point::new(number(x), number(y))).to_vec();
        let at = [Step::Translate(number(i % 50 * 20), number(i / 50 * 20))];
        to(create(i as u32 + 1, Kind::Polygon));
        to(set(i as u32 + 1, Attribute::Points(List::new(&points))));
        to(set(i as u32 + 1, Attribute::Transform(List::new(&at))));
        to(insert(i as u32 + 1, ROOT));
    });
    bench.say("500 pointers", &mut document);
    let mut document = many(4, |i, to| {
        to(create(i as u32 + 1, Kind::Circle));
        to(set(i as u32 + 1, Attribute::Cx(n(512.0))));
        to(set(i as u32 + 1, Attribute::Cy(n(384.0))));
        to(set(i as u32 + 1, Attribute::R(n(380.0))));
        to(insert(i as u32 + 1, ROOT));
    });
    bench.say("4 large circles", &mut document);
    for (pieces, side) in [(1_000usize, 30i64), (3_000, 30), (60, 700)] {
        let mut r = common::Random(1);
        let mut at = |i: usize| {
            let (x, y) = (i % 90 * 10, i / 90 * 7);
            let from = |v: usize, by: i64| n((v as i64 + by) as f64);
            let mut by = || r.within(0, side);
            let (a, b) = (by(), by());
            Point::new(from(x % 1000, a), from(y % 60, b))
        };
        let mut path = vec![Segment::Move(at(0))];
        path.extend((1..pieces).map(|i| Segment::Line(at(i))));
        let mut document = many(1, |_, to| {
            to(create(1, Kind::Path));
            to(set(1, Attribute::Path(List::new(&path))));
            to(insert(1, ROOT));
        });
        let what = format!("a path of {pieces} lines, up to {side} long");
        bench.say(&what, &mut document);
    }

    // The dearest texts to read: spaces that nobody sees, and letters of
    // several octets.
    println!();
    let texts = |count: usize, size: f64, by: &[Step], words: &str| {
        many(count, |i, to| {
            let line = i as u32 + 1;
            to(create(line, Kind::Text));
            to(set(line, Attribute::FontSize(n(size))));
            to(set(line, Attribute::X(n(9.0))));
            to(set(line, Attribute::Y(n(200.0))));
            to(set(line, Attribute::Transform(List::new(by))));
            to(text(line, words));
            to(insert(line, ROOT));
        })
    };
    let spaces = format!("x{}x", " ".repeat(4_094));
    let mut document = texts(255, 16.0, &[], &spaces);
    bench.say("255 texts of 4,094 spaces", &mut document);
    let small = |document: &mut Document, _| {
        for i in 0..16 {
            let (x, y) = (9 + i % 4 * 3, 190 + i / 4 * 3);
            document.redraw(aspis_raster::PixelRect::new(x, y, x + 1, y + 1));
        }
    };
    let (time, work) = bench.time(&mut document, Some(&small));
    println!("sixteen pixels of them: {time:.1} us, {work} units");
    let long = "\u{e9}".repeat(2_048);
    let mut document = texts(220, 16.0, &[], &long);
    bench.say("220 texts of 2,048 letters of two octets", &mut document);
    let flat = [Step::Scale(common::k(0.0), common::k(1.0))];
    let mut document = texts(8, 32.0, &flat, &long);
    bench.say("8 of them 32 high, on each other", &mut document);
    let mut document = texts(220, 16.0, &[], &"\u{4e2d}".repeat(1_365));
    bench.say("220 texts of 1,365 letters of three octets", &mut document);

    // The test picture.
    println!();
    let mut document = Document::new(SCREEN, true);
    let keep = |document: &mut Document, scene| {
        let size = SCREEN;
        try_keep(document, &testing::Picture { size, scene }, ANY, &real()).unwrap();
    };
    keep(&mut document, testing::Scene::All);
    bench.say("the test picture from nothing", &mut document);
    type Next = fn(u32) -> testing::Scene;
    let changes: [(&str, Next); 3] = [
        ("a typed letter", |i| {
            testing::Scene::Typed(i as usize % 2 + 3)
        }),
        ("a moved window", |i| {
            testing::Scene::Moved(i as i32 % 9 * 8, 0)
        }),
        ("a scrolled line", |i| testing::Scene::Scrolled(i + 1)),
    ];
    for (what, change) in changes {
        let made = |document: &mut Document, i| keep(document, change(i));
        let (time, work) = bench.time(&mut document, Some(&made));
        println!("{what}: {time:.1} us, {work} units");
    }
}

/// Batches of a single operation that have much to work out, and are done in
/// one go. Each is done and taken back.
#[test]
#[ignore = "a report"]
fn how_long_the_dearest_small_batches_take() {
    let classes: Vec<u32> = (0..16).collect();
    let sets = [Attribute::StrokeWidth(n(2.0))];
    let rule = Rule {
        kind: None,
        id: None,
        classes: List::new(&classes),
        sets: List::new(&sets),
    };
    let letters = real();
    let say = |what: &str, document: &mut Document, op: Op<'_>| {
        let mut steps = 0;
        let mut times: Vec<_> = (0..41)
            .map(|_| {
                let start = Instant::now();
                let batch = [op];
                let prepared = document.prepare(&batch[..], ANY, &letters).unwrap();
                steps = prepared.price().steps;
                let done = start.elapsed().as_nanos();
                drop(prepared);
                (done, start.elapsed().as_nanos())
            })
            .collect();
        times.sort_unstable();
        let (done, both) = times[20];
        let (done, both) = (done as f64 / 1e6, both as f64 / 1e6);
        println!("{what}: {done:.2} ms, {both:.2} with the way back, {steps} steps");
    };
    for (elements, rules) in [
        (limits::STYLED / limits::RULES, limits::RULES),
        (8_190, 32),
        (8_190, 0),
    ] {
        let rules = vec![rule; rules];
        let mut document = many(elements, |i, to| {
            let one = i as u32 + 1;
            to(create(one, Kind::Rect));
            to(set(one, Attribute::Class(List::new(&classes))));
            to(insert(one, ROOT));
        });
        let sheet = [Op::Sheet(List::new(&rules))];
        try_keep(&mut document, &sheet[..], ANY, &real()).unwrap();
        // Another color goes down to all of them.
        let color = set(ROOT, Attribute::Color(Color::rgb(1, 2, 3)));
        let what = format!("{elements} elements and {} rules", rules.len());
        say(&what, &mut document, color);
    }
    let words = "a word \u{e9}".repeat(4_096 / 9);
    let mut document = many(255, |i, to| {
        let line = i as u32 + 1;
        to(create(line, Kind::Text));
        // Out of sight.
        to(set(line, Attribute::Y(n(-900.0))));
        to(text(line, &words));
        to(insert(line, ROOT));
    });
    let size = set(ROOT, Attribute::FontSize(n(24.0)));
    say("1 MiB of text in another size", &mut document, size);
}
