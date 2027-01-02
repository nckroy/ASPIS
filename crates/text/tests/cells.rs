// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How letters stand in the cells of a monospaced font.

mod common;

use aspis_raster::{Factor, Num, Path, PixelRect};
use aspis_svg::{Ask, Face, Generic, Glyphs, Letters, Line, Looks, Shape};
use common::{Maker, bring, console, mono, n, serve, shipped, told};

/// The size, and the cell's width, its height and how far it reaches below the
/// line.
const CELLS: [(f64, i32, i32, i32); 6] = [
    (10.0, 6, 13, 3),
    (13.0, 8, 16, 3),
    (15.0, 9, 19, 4),
    (20.0, 12, 25, 5),
    (25.0, 15, 32, 7),
    (30.0, 18, 38, 8),
];

fn line(above: i32, below: i32) -> Line {
    Line {
        monospaced: true,
        ascent: n(above.into()),
        descent: n(below.into()),
    }
}

/// Cells are whole pixels, and the same before there is a font. A text's
/// measures so never change when it comes.
#[test]
fn a_cell_is_the_same_with_and_without_a_font() {
    let (before, files) = (aspis_text::Text::new(console()), shipped());
    let mut after = told(&files);
    for (size, width, height, below) in CELLS {
        for weight in [100, 400, 700, 1_000] {
            let ask = Ask {
                weight,
                ..mono(size)
            };
            for text in [&before, &after] {
                let face = text.face(&ask);
                assert_eq!(text.line(face), line(height - below, below));
                for letter in ['i', 'W', ' ', '\u{301}', '\u{4e00}', '\u{2502}', '\u{211d}'] {
                    let is = text.letter(face, letter);
                    assert_eq!(is.advance, n(width.into()), "{letter:?} at {size}");
                }
            }
        }
        serve(&mut after, &files);
    }
    // One that asks for no width of its own gets what is there.
    let sans = Ask::generic(Generic::Sans, n(15.0), 400);
    assert_eq!(after.face(&sans), after.face(&mono(15.0)));
}

/// The kernel's letters are in the middle of the cells to come: at 15 they are 7
/// by 16 in 9 by 19.
#[test]
fn before_the_first_font_come_the_consoles_letters() {
    let mut text = aspis_text::Text::new(console());
    let mut maker = Maker::new();
    let mut reach = |size, scale: Option<f64>| {
        let scale = scale.map(|k| Factor::from_raw((k * 65_536.0) as i32));
        let ask = Ask {
            scale,
            ..mono(size)
        };
        let face = text.face(&ask);
        let Looks::Mask { reach, .. } = text.letter(face, 'x').looks else {
            panic!("no picture at {size}");
        };
        if size > 0.0 {
            assert!(maker.picture(&mut text, face, 'x').is_some());
        }
        [reach.x0, reach.y0, reach.x1, reach.y1]
    };
    // The cell is from 15 above the line to 4 below it.
    assert_eq!(reach(15.0, Some(1.0)), [1, -14, 8, 2]);
    assert_eq!(reach(30.0, Some(1.0)), [2, -27, 16, 5]);
    // The size is that of the screen.
    assert_eq!(reach(15.0, Some(2.0)), [2, -27, 16, 5]);
    // None is small enough, and none large.
    assert_eq!(reach(8.0, Some(1.0)), [-1, -11, 6, 5]);
    assert_eq!(reach(100.0, Some(1.0)), [23, -53, 37, -21]);
    // They stand upright whatever is turned.
    assert_eq!(reach(15.0, None), [1, -14, 8, 2]);
    // Nothing is seen at no size.
    let face = text.face(&mono(0.0));
    assert_eq!(text.letter(face, 'x').looks, Looks::Nothing);
    assert!(maker.picture(&mut text, face, 'x').is_none());
}

/// Text that came from the console keeps its look, whatever fonts there are.
#[test]
fn text_of_the_console_stays_as_it_was() {
    let files = shipped();
    let (with, without) = (told(&files), console());
    for size in [1.0, 15.0, 16.0, 20.0, 24.0, 90.0] {
        let ask = Ask::generic(Generic::Console, n(size), 700);
        let (is, was) = (with.face(&ask), without.face(&ask));
        assert_eq!(with.line(is), without.line(was));
        for letter in ['a', '\u{2502}', '\u{4e00}'] {
            assert_eq!(with.letter(is, letter), without.letter(was, letter));
        }
    }
}

/// U+2500 to U+259F reach their cell's edges, so that lines meet from row to
/// row and from column to column, and never leave it.
#[test]
fn lines_meet_from_cell_to_cell() {
    let files = shipped();
    let mut text = told(&files);
    let mut maker = Maker::new();
    for (size, width, height, below) in CELLS {
        for weight in [400, 700] {
            let face = text.face(&Ask {
                weight,
                ..mono(size)
            });
            let cell = PixelRect::new(0, below - height, width, below);
            for letter in '\u{2500}'..='\u{259f}' {
                bring(&mut text, &files, face, letter);
                let glyph = maker.picture(&mut text, face, letter).unwrap();
                let reach = glyph.mask.bounds(-glyph.left, -glyph.above);
                assert!(cell.contains(&reach), "{letter:?} at {size}: {reach:?}");
            }
            // The cover of a column or a row at both ends of the cell.
            let mut covers = |letter: char| {
                let glyph = maker.picture(&mut text, face, letter).unwrap();
                let (w, h) = (glyph.mask.width() as usize, glyph.mask.height());
                let row = |y: u32| glyph.mask.row(y).to_vec();
                let column = |x: usize| (0..h).map(|y| glyph.mask.row(y)[x]).collect::<Vec<_>>();
                (row(0), row(h - 1), column(0), column(w - 1))
            };
            let (top, bottom, ..) = covers('\u{2502}');
            assert_eq!(top, bottom);
            assert!(top.iter().map(|c| u32::from(*c)).sum::<u32>() > 100);
            let (.., left, right) = covers('\u{2500}');
            assert_eq!(left, right);
            let (top, bottom, left, right) = covers('\u{2588}');
            for side in [top, bottom, left, right] {
                assert!(side.iter().all(|c| *c == 255), "{side:?} at {size}");
            }
        }
    }
}

/// A letter of another font is in the middle of the cell, smaller if need be.
#[test]
fn letters_of_other_fonts_keep_to_the_cell() {
    let files = shipped();
    let mut text = told(&files);
    let mut maker = Maker::new();
    let mut seen = 0;
    for (size, width, height, below) in CELLS {
        let face = text.face(&mono(size));
        // Mathematical signs, and some of Noto Sans Symbols' alone.
        for letter in ('\u{27c0}'..='\u{27ef}').chain('\u{1f700}'..='\u{1f773}') {
            bring(&mut text, &files, face, letter);
            let Some(glyph) = maker.picture(&mut text, face, letter) else {
                continue;
            };
            let reach = glyph.mask.bounds(-glyph.left, -glyph.above);
            // Its edges may lie in a part of a pixel.
            assert!(
                reach.y0 >= below - height && reach.y1 <= below,
                "{letter:?}"
            );
            let (left, right) = (reach.x0, width - reach.x1);
            assert!(
                left >= 0 && right >= 0 && left.abs_diff(right) <= 1,
                "{letter:?}: {reach:?}"
            );
            seen += 1;
        }
    }
    assert!(seen > 900, "{seen}");
}

/// Letters that are too large, too small or turned are drawn from their
/// outlines, at the document's own numbers, and nothing is rounded.
#[test]
fn outlines_are_exact() {
    let files = shipped();
    let mut text = told(&files);
    let half = Factor::from_raw(1 << 15);
    for (size, scale, pictures) in [
        (15.0, Some(Factor::ONE), true),
        (64.0, Some(Factor::ONE), true),
        (65.0, Some(Factor::ONE), false),
        (100.0, Some(half), true),
        (4.0, Some(Factor::ONE), true),
        (7.0, Some(half), false),
        (15.0, None, false),
        (0.0, Some(Factor::ONE), false),
    ] {
        let ask = Ask {
            scale,
            ..mono(size)
        };
        let face = text.face(&ask);
        assert_eq!(face.pixels != Num::ZERO, pictures, "{size}");
        bring(&mut text, &files, face, 'g');
        let looks = text.letter(face, 'g').looks;
        let mut path = Path::new();
        let there = text.outline(face, 'g', &mut path);
        assert_eq!(there, !pictures, "{size}");
        if pictures {
            assert!(matches!(looks, Looks::Mask { .. }));
            continue;
        }
        let Looks::Path(said) = looks else {
            panic!("{looks:?}");
        };
        // The sums are never less than those of the path.
        let is = Shape::of(path.pieces().map(Ok)).unwrap().unwrap();
        assert_eq!((said.low, said.high), (is.low, is.high));
        assert_eq!((said.edges, said.curves), (is.edges, is.curves));
        assert!(said.across >= is.across && said.down >= is.down);
        assert!(said.across <= is.across + 200 && said.down <= is.down + 200);
        assert_eq!(text.letter(face, 'g').advance, n(size * 0.6));
    }
}

/// On a screen with two pixels for each number, a cell has twice as many, and
/// the text is as long as before.
#[test]
fn at_twice_the_size_nothing_moves() {
    let files = shipped();
    let text = told(&files);
    for (size, width, ..) in CELLS {
        let twice = Some(Factor::from_raw(2 << 16));
        let face = text.face(&Ask {
            scale: twice,
            ..mono(size)
        });
        assert_eq!(face.pixels, n(2.0 * size));
        assert_eq!(text.letter(face, 'n').advance, n(width.into()), "{size}");
    }
    // A size past the numbers is nowhere.
    let ask = Ask {
        size: Num::MAX,
        scale: None,
        ..mono(1.0)
    };
    let mut text = text;
    let face: Face = text.face(&ask);
    bring(&mut text, &files, face, 'W');
    let looks = text.letter(face, 'W').looks;
    assert!(matches!(looks, Looks::Nothing | Looks::Path(_)));
}
