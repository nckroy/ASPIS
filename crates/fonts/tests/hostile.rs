// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Files that are broken by chance: none makes anything panic, and none takes
//! longer than the limits say. What passes answers every question.

mod common;

use std::path::Path;

use aspis_fonts::{
    Check, Font, Refused, Tables,
    info::{Block, Piece},
    limits::{STEPS, STEPS_OF_ALL},
};
use common::{Made, Random, Shape, part, program, square};

/// Runs of each test: more at night (`KSCHED_RUNS_SCALE`).
fn runs(plain: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    plain * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// Opens and checks a file, a few steps at a time, and asks all that can be
/// asked of it.
fn all_of(file: &[u8], go: u32) -> Result<(), Refused> {
    let tables = Tables::open(file)?;
    let mut check = Check::new(&tables);
    let checked = loop {
        let before = check.steps();
        let done = check.go(file, &tables, go);
        // It stops soon after the steps that it was given.
        let most = u64::from(go) + 0x11_0000 + 100 * u64::from(STEPS);
        assert!(check.steps() - before <= most);
        assert!(check.steps() <= STEPS_OF_ALL + 0x11_0000);
        if let Some(checked) = done? {
            break checked;
        }
    };
    let about = checked.about;
    assert!(about.is_sound(), "{about:?}");
    let font = checked.font(file).unwrap();
    assert!(Font::new(&file[1..], &checked.tables).is_none());
    let mut catalog = aspis_fonts::Catalog::new(about.family, about.family, vec![]);
    let serial = catalog.add(file, checked.clone(), false).unwrap();
    let mut pieces: Vec<Piece> = Vec::new();
    for block in [1, 2, 3, 7, 0x2588 / 32] {
        let octets = catalog.block(serial, block).unwrap();
        let block = Block::open(octets, &about).unwrap();
        assert!((0..32).all(|i| block.letter(i).is_none_or(|l| l.pieces().count() < 1 << 13)));
    }
    // A letter that no character has may still be wrong, and says so.
    for character in ['a', '\u{ffff}', char::MAX] {
        if let Some(glyph) = font.glyph(character) {
            assert!(font.outline(glyph, &mut pieces).is_ok());
        }
    }
    Ok(())
}

fn shipped(name: &str) -> Vec<u8> {
    let fonts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/fonts");
    std::fs::read(fonts.join(name)).unwrap()
}

/// Small fonts, so that a change nearly always hits something that is read.
fn small() -> Vec<Vec<u8>> {
    let mut plain = Made::plain("Plain");
    plain.letters.truncate(21);
    let parts = Made::with(
        "Parts",
        vec![
            ('a', Shape::Dots(vec![square(0, 0, 100), square(9, 9, 50)])),
            (
                'b',
                Shape::Parts([part(1, 3, 4, true), part(1, 30, 4, false)].concat()),
            ),
            ('c', Shape::Parts(part(2, 100, 100, false))),
        ],
    );
    let mut drawn = Made::with(
        "Drawn",
        vec![
            (
                'a',
                Shape::Program(program(&[
                    (&[1, 2, 3, 4], &[18]),
                    (&[1, 2], &[20, 0xaa]),
                    (&[10], &[4]),
                    (&[1, 2, 3, 4, 5, 6, 7, 8], &[31]),
                    (&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11], &[12, 37]),
                    (&[1, 2, 3, 4, 5, 6, 7], &[12, 34]),
                    (&[-107], &[29]),
                    (&[], &[14]),
                ])),
            ),
            (
                'b',
                Shape::Program(program(&[(&[5], &[22]), (&[-106], &[29]), (&[], &[14])])),
            ),
        ],
    );
    drawn.shared = vec![
        program(&[(&[1, 2, 3, 4], &[5, 11])]),
        program(&[(&[-107], &[29, 11])]),
    ];
    vec![plain.file(), parts.file(), drawn.file()]
}

/// One of the ways to break a file.
fn broken(r: &mut Random, file: &[u8]) -> Vec<u8> {
    let mut file = file.to_vec();
    for _ in 0..1 + r.below(4) {
        let at = r.below(file.len());
        let odd = [0, 1, 0x7f, 0x80, 0xff, r.next() as u8][r.below(6)];
        match r.below(6) {
            0 => file.truncate(at.max(1)),
            1 => file[at] = odd,
            2 => file[at] ^= 1 << r.below(8),
            3 => {
                let end = (at + 1 + r.below(8)).min(file.len());
                file[at..end].fill(odd);
            }
            4 => {
                let (from, len) = (r.below(file.len()), r.below(32));
                let end = (from + len).min(file.len()).min(from + file.len() - at);
                file.copy_within(from..end, at);
            }
            // The list of tables, on which all else rests.
            _ => {
                let at = r.below(file.len().min(200));
                file[at] = odd;
            }
        }
    }
    file
}

#[test]
fn small_fonts_that_are_broken_by_chance() {
    let fonts = small();
    let (mut taken, mut refused) = (0, 0);
    for seed in 0..runs(60_000) {
        let mut r = Random(seed);
        let font = r.below(fonts.len());
        let file = broken(&mut r, &fonts[font]);
        let go = [1, 50, u32::MAX][r.below(3)];
        match all_of(&file, go) {
            Ok(()) => taken += 1,
            Err(_) => refused += 1,
        }
    }
    println!("{taken} taken, {refused} refused");
    assert!(taken > 5_000 && refused > 5_000);
}

#[test]
fn shipped_faces_that_are_broken_by_chance() {
    let names = ["NotoSansMono-Bold.ttf", "NotoSansSymbols-Regular.ttf"];
    let fonts = names.map(shipped);
    for seed in 0..runs(60) {
        let mut r = Random(seed);
        let font = r.below(2);
        let _ = all_of(&broken(&mut r, &fonts[font]), u32::MAX);
    }
}

#[test]
fn a_file_that_ends_anywhere() {
    for file in small() {
        for end in 0..file.len() {
            // What is cut off may be what nobody reads: the filling at the end.
            let cut = all_of(&file[..end], u32::MAX);
            assert!(cut.is_err() || file.len() - end < 4, "{end}");
        }
        all_of(&file, 3).unwrap();
    }
}
