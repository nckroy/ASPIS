// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check finds each state of the pad on both sizes of a screen, takes what is
//! typed and said there, and finds a pad that is anywhere else, or that has one
//! wrong pixel. The letters are those of the font, or the console's, which are made
//! by hand.

#[path = "../../../crates/svg/tests/common/letters.rs"]
#[allow(dead_code, reason = "not every test uses all of it")]
mod letters;

use aspis_dm::{
    look::{LETTERS, RELIEF, Sizes},
    root::entry_area,
    windows::Area,
};
use aspis_login::picture::Picture;
use aspis_svg::Console;
use glyph_atlas::Atlas;
use pad_check::{Boxes, Font, Found, Judge, Rgb, Shown, draw};

const SCREENS: [(usize, usize); 2] = [(1024, 768), (1280, 1024)];
const DESK: Rgb = [0x3c, 0x3c, 0xc8];

fn area((wide, high): (usize, usize)) -> Area {
    entry_area(&Sizes::default(), (wide as i32, high as i32))
}

fn font() -> Font {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../assets/fonts/NotoSansMono-Regular.ttf"
    );
    pad_check::font(std::fs::read(file).unwrap(), None).unwrap()
}

fn judge(size: (usize, usize)) -> Judge {
    Judge::new(size, console(), &font()).unwrap()
}

/// A screen with a pad so far away from its place.
fn screen(size: (usize, usize), picture: &Picture, by: (i32, i32)) -> Shown {
    with(Some(&font()), size, picture, by)
}

fn with(
    font: Option<&Font>,
    size: (usize, usize),
    picture: &Picture,
    (right, down): (i32, i32),
) -> Shown {
    let at = area(size);
    let pad = draw(picture, console(), font, (at.wide, at.high)).unwrap();
    let mut pixels = vec![DESK; size.0 * size.1];
    for (y, row) in pad.pixels.chunks(pad.wide).enumerate() {
        let from = ((at.y + down) as usize + y) * size.0 + (at.x + right) as usize;
        pixels[from..from + pad.wide].copy_from_slice(row);
    }
    Shown {
        wide: size.0,
        high: size.1,
        pixels,
    }
}

/// As large as the console's own.
fn console() -> Console<'static> {
    let sizes = [(7, 16, 12), (11, 24, 18), (14, 32, 24)];
    let atlas = |(w, h, base)| Atlas::parse(letters::atlas(w, h, base)).unwrap();
    Console::new(sizes.map(atlas)).unwrap()
}

/// What is typed, said and chosen makes no difference.
fn full(boxes: Boxes) -> Picture {
    let mut picture = boxes.picture();
    for field in &mut picture.fields {
        field.shown.push_str("alice");
    }
    picture.lines(&[
        "The first time, type your one-time code as",
        "",
        "the passphrase.",
    ]);
    if boxes == Boxes::None {
        picture.choice("Go back", false);
        picture.choice("Lock the screen", true);
        picture.choice("Log out", false);
    }
    picture.keys = "Enter goes on.";
    picture
}

#[test]
fn every_state_is_found_on_both_screens() {
    for size in SCREENS {
        let judge = judge(size);
        for boxes in Boxes::ALL {
            for picture in [boxes.picture(), full(boxes)] {
                for font in [Some(font()), None] {
                    let shown = with(font.as_ref(), size, &picture, (0, 0));
                    assert_eq!(judge.look(&shown), Ok(Found::Pad(boxes)), "{size:?}");
                }
            }
        }
        let empty = Shown {
            wide: size.0,
            high: size.1,
            pixels: vec![DESK; size.0 * size.1],
        };
        assert_eq!(judge.look(&empty), Ok(Found::NoPad));
    }
}

/// One wrong pixel at an edge, in the logo, in the rule, at a box or in a label, and
/// one below the boxes that no letter has.
#[test]
fn one_wrong_pixel_is_found() {
    let size = SCREENS[0];
    let judge = judge(size);
    let boxes = Boxes::LogIn(Some(0));
    let at = area(size);
    let row = 252 + 22 - LETTERS.stand;
    let places = [
        (0, 0),
        (639, 469),
        (300, 100),
        (320, 222),
        (217, 252),
        (575, 337),
        (66, row + 6),
        (64, 400),
    ];
    for (x, y) in places {
        let mut shown = screen(size, &full(boxes), (0, 0));
        let pixel = (at.y + y) as usize * size.0 + (at.x + x) as usize;
        shown.pixels[pixel] = [1, 200, 3];
        let why = judge.look(&shown).unwrap_err();
        assert!(why.starts_with("1 of its pixels are wrong"), "{why}");
        assert!(why.contains(&format!("at {x},{y} of the pad")), "{why}");
    }
}

/// A pad that is a pixel too far to the right or too low has edges where none may be.
#[test]
fn a_pad_elsewhere_is_wrong() {
    for size in SCREENS {
        let judge = judge(size);
        for by in [(1, 0), (0, 1), (-1, 0), (0, -1)] {
            let shown = screen(size, &full(Boxes::LogIn(Some(1))), by);
            assert!(judge.look(&shown).is_err(), "{by:?}");
        }
    }
}

/// The names of the states are different ones, and only the state without a box has
/// none in its words.
#[test]
fn each_state_has_its_words() {
    let mut all = Boxes::ALL.map(Boxes::says).to_vec();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), Boxes::ALL.len());
    assert_eq!(
        Boxes::LogIn(Some(0)).says(),
        "log in, the keys go to Username:"
    );
}

/// A file as QEMU writes it, and one that is cut off.
#[test]
fn a_file_is_read_whole_or_not() {
    let mut file = b"P6\n2 1\n255\n".to_vec();
    file.extend([1, 2, 3, 4, 5, 6]);
    let shown = Shown::parse(&file).unwrap();
    assert_eq!((shown.wide, shown.high), (2, 1));
    assert_eq!(shown.pixels, [[1, 2, 3], [4, 5, 6]]);
    file.pop();
    assert!(Shown::parse(&file).is_err());
    assert!(Shown::parse(b"P6\n2 1\n").is_err());
    assert_ne!(RELIEF.ground, RELIEF.well);
}
