// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long a pad takes, and how much memory. It is a report and holds
//! nothing, so nothing runs it by itself. In the profile that ships:
//!
//! ```text
//! cargo test --locked --profile user -p aspis-pad --test speed -- --ignored --nocapture
//! ```
//!
//! The host's cores are several times faster than those that ASPIS runs on.

use std::{hint::black_box, time::Instant};

use aspis_pad::{
    copied::Copied,
    limits,
    pad::Pad,
    picture::{Area, Form, Picture},
    search::{Direction, Sought},
    shown::Shown,
    taste::Action,
    transcript::Span,
    view::{Size, Wraps},
};

/// The large window of dm's plan on a screen of 1280 × 800, and the largest
/// that there can be.
const SIZES: [Size; 2] = [
    Size {
        columns: 80,
        rows: 35,
    },
    Size {
        columns: limits::MOST_COLUMNS,
        rows: limits::MOST_ROWS,
    },
];

/// The best of a few runs, in microseconds.
fn best(mut run: impl FnMut()) -> f64 {
    let times = (0..15).map(|_| {
        let start = Instant::now();
        run();
        start.elapsed().as_secs_f64() * 1e6
    });
    times.fold(f64::INFINITY, f64::min)
}

/// What a drawer does with these rows: it looks at every letter.
fn draw(picture: &Picture<'_>, rows: impl Iterator<Item = usize>) {
    for piece in rows.filter_map(|n| picture.row(n)).flat_map(|r| r.pieces()) {
        match piece.form {
            Form::Run(letters) => {
                black_box(letters.count());
            }
            Form::One(text) => {
                black_box(text);
            }
        }
    }
}

fn pad(size: Size) -> Pad {
    let (transcript, input) = (limits::Transcript::PAD, limits::Input::PAD);
    Pad::new(transcript, Some(input), size, Wraps::PAD).unwrap()
}

#[test]
#[ignore = "a report of times and memory: run it by name, in the profile `user`"]
fn report() {
    let line = "The quick brown fox jumps over the lazy dog, and 0123456789 more letters follow.";
    assert_eq!(line.len(), 80);
    let lines = (1 << 20) / line.len();
    for size in SIZES {
        println!("{} columns, {} rows", size.columns, size.rows);
        let mut full = pad(size);
        let append = best(|| {
            for _ in 0..lines {
                full.write(&[Span::plain(line.as_bytes())]);
            }
        });
        println!("  1 MiB in {lines} lines of 80: {append:.0} us");

        full.write(&[Span::plain(b"a needle")]);
        let find = |text: &str, full: &mut Pad| {
            full.search(text, Direction::Forward, false).unwrap();
            let mut steps = 1;
            while full.search_on() == Sought::More {
                steps += 1;
            }
            full.act(Action::Back, &mut Copied::new()).unwrap();
            steps
        };
        let mut steps = 0;
        let time = best(|| steps = find("needle", &mut full));
        println!("  A word at the end of 10,000 lines: {time:.0} us in {steps} steps");

        let mut shown = Shown::new();
        let all = best(|| {
            let picture = full.picture().unwrap();
            shown = Shown::new();
            shown.tell(&picture).unwrap();
            draw(&picture, picture.rows());
        });
        println!("  The whole window: {all:.1} us");
        let one = best(|| {
            full.write(&[Span::plain(line.as_bytes())]);
            let picture = full.picture().unwrap();
            let change = shown.tell(&picture).unwrap();
            assert_eq!(change.rows(), 1);
            draw(&picture, change.new_below);
        });
        println!("  What is different after one line: {one:.1} us");
        let picture = full.picture().unwrap();
        println!(
            "  Memory: pad {} octets, picture {}, what was shown {}",
            full.memory(),
            picture.memory(),
            shown.memory()
        );
    }
    // The input line's worst: full, in the narrowest window, without an end of
    // a character or with nothing but flags. `view.rs` has a test that counts.
    for (name, piece) in [
        ("letters", "a"),
        ("marks", "\u{301}"),
        ("flags", "🇦"),
        ("joined emoji", "👩\u{200d}"),
    ] {
        let mut full = pad(Size {
            columns: 2,
            rows: 512,
        });
        full.type_text(&piece.repeat((64 << 10) / piece.len()))
            .unwrap();
        let click = best(|| {
            full.point(Area::Input, 300, 1);
        });
        let picture = best(|| {
            let picture = full.picture().unwrap();
            for nth in 0..picture.input_height() {
                picture.input_row(nth).unwrap().pieces().for_each(drop);
            }
        });
        println!("64 KiB of {name} typed: a click {click:.0} us, a picture {picture:.0} us");
    }
}
