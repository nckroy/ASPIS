// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Outlines that a test makes and works out by hand, for what the shipped faces
//! don't have, and each reason for which a file isn't taken.

mod common;

use aspis_fonts::{
    Checked, Flaw, Part, Refused,
    info::{Extent, Piece, Place, overlaps},
};
use common::{Dot, Letter, Made, Shape, number, part, program, square};

fn at(x: i16, y: i16) -> Place {
    Place { x, y }
}

fn outline(made: &Made, character: char) -> Result<Vec<Piece>, Refused> {
    let file = made.file();
    let checked = Checked::new(&file)?;
    let font = checked.font(&file).unwrap();
    let mut pieces = Vec::new();
    let glyph = font.glyph(character).unwrap();
    font.outline(glyph, &mut pieces).unwrap();
    Ok(pieces)
}

/// The outline of a letter with these contours.
fn of(contours: &[&[Dot]]) -> Vec<Piece> {
    let contours = contours.iter().map(|c| c.to_vec()).collect();
    outline(&Made::with("A", vec![('a', Shape::Dots(contours))]), 'a').unwrap()
}

#[test]
fn control_points_that_follow_each_other_have_a_place_between_them() {
    use Piece::{Line, Move, Quad};
    let a = &[
        (0, 0, true),
        (10, 20, false),
        (30, 20, false),
        (40, 0, true),
    ];
    let round = [
        Move(at(0, 0)),
        Quad(at(10, 20), at(20, 20)),
        Quad(at(30, 20), at(40, 0)),
    ];
    assert_eq!(of(&[a]), round);
    // It begins with a control point: with the last one, if that is no other.
    let b = &[(10, 20, false), (40, 0, true), (0, 0, true)];
    let begins = [Move(at(0, 0)), Quad(at(10, 20), at(40, 0))];
    assert_eq!(of(&[b]), begins);
    // Nothing but control points. A half goes up.
    let c = &[(0, 0, false), (0, 11, false), (20, 10, false)];
    let around = [
        Move(at(10, 5)),
        Quad(at(0, 0), at(0, 6)),
        Quad(at(0, 11), at(10, 11)),
        Quad(at(20, 10), at(10, 5)),
    ];
    assert_eq!(of(&[c]), around);
    // Two contours, one after the other.
    let two = of(&[&square(0, 0, 10), &square(20, 0, 5)]);
    assert_eq!(two.len(), 8);
    assert_eq!((two[0], two[4]), (Move(at(0, 0)), Move(at(20, 0))));
    assert_eq!(two[7], Line(at(25, 0)));
}

#[test]
fn a_letter_of_parts_has_each_where_it_belongs() {
    let made = |parts: Vec<u8>| {
        Made::with(
            "A",
            vec![
                ('a', Shape::Dots(vec![square(10, 0, 100)])),
                ('b', Shape::Parts(parts)),
            ],
        )
    };
    let starts = |parts: Vec<u8>| {
        let pieces = outline(&made(parts), 'b')?;
        let starts = pieces.iter().filter(|p| matches!(p, Piece::Move(_)));
        Ok::<_, Refused>(starts.map(Piece::end).collect::<Vec<_>>())
    };
    let two = [part(1, 0, 0, true), part(1, 200, -7, false)].concat();
    assert_eq!(starts(two).unwrap(), [at(10, 0), at(210, -7)]);
    // Half as wide, and turned over: the way isn't scaled with it.
    let half: Vec<u8> = [0x43u16, 1, 5, 6, 0x2000, 0xc000]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect();
    let pieces = outline(&made(half), 'b').unwrap();
    let places: Vec<_> = pieces.iter().map(Piece::end).collect();
    assert_eq!(places, [at(10, 6), at(10, -94), at(60, -94), at(60, 6)]);
    // A part that says which of its places lies on which of the others: its
    // first on the third, at the other corner.
    let onto = [part(1, 0, 0, true), vec![0, 0, 0, 1, 2, 0]].concat();
    assert_eq!(starts(onto).unwrap(), [at(10, 0), at(110, 100)]);
    let nowhere = [part(1, 0, 0, true), vec![0, 0, 0, 1, 4, 0]].concat();
    let no = |flaw| Err(Refused::Letter(2, flaw));
    assert_eq!(starts(nowhere), no(Flaw::Parts));
    // It is a part of itself, and one that isn't there.
    assert_eq!(starts(part(2, 0, 0, false)), no(Flaw::TooLarge));
    assert_eq!(starts(part(3, 0, 0, false)), no(Flaw::Parts));
    assert_eq!(starts(part(1, 4_100, 0, false)), no(Flaw::TooFar));
    assert_eq!(starts(part(1, 0, 0, true)), no(Flaw::Broken));
}

#[test]
fn parts_of_parts_are_counted_all_together() {
    // Each has 40 of the one before: 40 to the power of five squares.
    let many = |glyph| {
        let parts = (0..40).map(|i| part(glyph, i, 0, i < 39));
        Shape::Parts(parts.collect::<Vec<_>>().concat())
    };
    let mut letters = vec![('a', Shape::Dots(vec![square(0, 0, 10)]))];
    letters.extend(('b'..='f').zip(1..).map(|(c, glyph)| (c, many(glyph))));
    let file = Made::with("A", letters).file();
    assert_eq!(
        Checked::new(&file).err(),
        Some(Refused::Letter(3, Flaw::TooLarge))
    );
    // Six deep is fine, and seven isn't.
    for (deep, fine) in [(6, true), (7, false)] {
        let mut letters = vec![('a', Shape::Dots(vec![square(0, 0, 10)]))];
        for (c, glyph) in ('b'..'z').zip(1..=deep) {
            letters.push((c, Shape::Parts(part(glyph, 1, 1, false))));
        }
        let checked = Checked::new(&Made::with("A", letters).file());
        assert_eq!(checked.is_ok(), fine, "{deep}: {checked:?}");
    }
    // Too many places in one.
    let dots = |count: i16| {
        let dots = (0..count).map(|i| (i % 90, i / 90, true)).collect();
        Made::with("A", vec![('a', Shape::Dots(vec![dots]))]).file()
    };
    assert!(Checked::new(&dots(4_096)).is_ok());
    assert_eq!(
        Checked::new(&dots(4_097)).err(),
        Some(Refused::Letter(1, Flaw::TooLarge))
    );
}

fn cff(program: Vec<u8>, shared: Vec<Vec<u8>>) -> Result<Vec<Piece>, Refused> {
    let mut made = Made::with("A", vec![('a', Shape::Program(program))]);
    made.shared = shared;
    outline(&made, 'a')
}

#[test]
fn a_postscript_letter_is_drawn_by_its_program() {
    use Piece::{Cubic, Line, Move};
    const END: (&[i16], &[u8]) = (&[], &[14]);
    // The width, a move, lines to the side and up in turn, and hints passed by.
    let plain = program(&[
        (&[33, 0, 10, 20, 5], &[1]),
        (&[1, 2], &[19, 0xe0]),
        (&[10, 20], &[21]),
        (&[100, 50, -100], &[6]),
        (&[7, 8], &[5]),
        END,
    ]);
    let drawn = [
        Move(at(10, 20)),
        Line(at(110, 20)),
        Line(at(110, 70)),
        Line(at(10, 70)),
        Line(at(17, 78)),
    ];
    assert_eq!(cff(plain, vec![]).unwrap(), drawn);
    // Each form of a curve that has its ends level or upright.
    let curves = program(&[
        (&[0], &[22]),
        (&[5, 10, 20, 30, 40], &[27]),
        (&[5, 10, 20, 30, 40], &[26]),
        (&[10, 20, 30, 40, 5], &[31]),
        (&[10, 20, 30, 40], &[30]),
        END,
    ]);
    let ways: [[[i16; 2]; 3]; 4] = [
        [[10, 5], [20, 30], [40, 0]],
        [[5, 10], [20, 30], [0, 40]],
        [[10, 0], [20, 30], [5, 40]],
        [[0, 10], [20, 30], [40, 0]],
    ];
    let (mut drawn, mut now) = (vec![Move(at(0, 0))], [0, 0]);
    for way in ways {
        let places = way.map(|[x, y]| {
            now = [now[0] + x, now[1] + y];
            at(now[0], now[1])
        });
        drawn.push(Cubic(places[0], places[1], places[2]));
    }
    assert_eq!(cff(curves, vec![]).unwrap(), drawn);
    // One that calls another, whose number is counted from 107 down.
    let line = program(&[(&[10, 0], &[5]), (&[], &[11])]);
    let calls = program(&[(&[0], &[22]), (&[-107], &[29]), (&[-107], &[29]), END]);
    let drawn = [Move(at(0, 0)), Line(at(10, 0)), Line(at(20, 0))];
    assert_eq!(cff(calls, vec![line]).unwrap(), drawn);
}

#[test]
fn a_postscript_letter_ends_whatever_its_program_does() {
    let no = |flaw| Some(Refused::Letter(1, flaw));
    let itself = program(&[(&[-107], &[29])]);
    let calls = program(&[(&[0], &[22]), (&[-107], &[29]), (&[], &[14])]);
    assert_eq!(cff(calls.clone(), vec![itself]).err(), no(Flaw::TooLarge));
    // Nine levels, each of which calls the next one 40 times.
    let levels = (0..9).map(|level: i16| {
        let call = [number(level - 106), vec![29]].concat();
        let mut octets = if level == 8 { vec![] } else { call.repeat(40) };
        octets.push(11);
        octets
    });
    assert_eq!(cff(calls, levels.collect()).err(), no(Flaw::TooLarge));
    for (octets, flaw) in [
        (vec![], Flaw::Broken),
        (number(1), Flaw::Broken),
        (vec![11], Flaw::Broken),
        // A line before a move.
        (program(&[(&[1, 1], &[5])]), Flaw::Broken),
        (vec![0], Flaw::Broken),
        (number(0).repeat(49), Flaw::Broken),
        (program(&[(&[1, 2, 65, 66], &[14])]), Flaw::Unsupported),
        (program(&[(&[1], &[12, 9])]), Flaw::Unsupported),
        (program(&[(&[4_001], &[22]), (&[], &[14])]), Flaw::TooFar),
        (program(&[(&[5], &[29])]), Flaw::Parts),
    ] {
        assert_eq!(cff(octets.clone(), vec![]).err(), no(flaw), "{octets:?}");
    }
}

#[test]
fn a_file_that_is_not_taken_has_a_reason() {
    let made = Made::plain("Plain");
    let good = made.file();
    let checked = Checked::new(&good).unwrap();
    assert!(checked.about.monospaced);
    assert_eq!((checked.about.advance, checked.about.weight), (500, 400));
    let why = |file: &[u8]| Checked::new(file).unwrap_err();
    let begins = |with: &[u8]| {
        let mut file = good.clone();
        file[..with.len()].copy_from_slice(with);
        why(&file)
    };
    assert_eq!(begins(b"ttcf"), Refused::Collection);
    assert_eq!(begins(b"wOF2"), Refused::Compressed);
    assert_eq!(begins(b"wOFF"), Refused::Compressed);
    assert_eq!(begins(b"%!PS"), Refused::Type1);
    assert_eq!(begins(b"GIF8"), Refused::NotAFont);
    assert_eq!(begins(b"OTTO"), Refused::NoOutlines);
    assert_eq!(why(&[]), Refused::NotAFont);
    assert_eq!(why(&vec![0; 4 << 20 | 1]), Refused::TooLong);
    assert_eq!(begins(&[0, 1, 0, 0, 0, 65]), Refused::TooManyTables);
    // The first table's place is past the end.
    let mut far = good.clone();
    far[20..24].fill(0xff);
    assert_eq!(why(&far), Refused::Broken(Part::Directory));

    let changed = |table: &'static [u8; 4], change: fn(&mut Vec<u8>)| {
        why(&made.file_with(&|name, octets| {
            if name == table {
                change(octets);
            }
        }))
    };
    assert_eq!(changed(b"head", |t| t[12] = 0), Refused::Broken(Part::Head));
    assert_eq!(
        changed(b"head", |t| t[18] = 0x7f),
        Refused::Broken(Part::Head)
    );
    assert_eq!(
        changed(b"maxp", |t| t.truncate(4)),
        Refused::Broken(Part::Maxp)
    );
    assert_eq!(
        changed(b"hhea", |t| t[35] = 200),
        Refused::Broken(Part::Hhea)
    );
    assert_eq!(
        changed(b"hmtx", |t| t.truncate(9)),
        Refused::Broken(Part::Hmtx)
    );
    assert_eq!(
        changed(b"loca", |t| t.truncate(9)),
        Refused::Broken(Part::Loca)
    );
    assert_eq!(changed(b"name", |t| t.truncate(20)), Refused::NoName);
    // A symbol font, whose characters are its own.
    assert_eq!(changed(b"cmap", |t| t[7] = 0), Refused::NoCharacters);
    // Spans that aren't in order.
    let order = |t: &mut Vec<u8>| t.copy_within(28..40, 40);
    assert_eq!(changed(b"cmap", order), Refused::Broken(Part::Cmap));
    let cut = |t: &mut Vec<u8>| t.truncate(t.len() - 5);
    assert!(matches!(
        changed(b"glyf", cut),
        Refused::Letter(_, Flaw::Broken)
    ));
    for name in ["", " ", "a\nb", "Mono\u{202e}onoM", &"x".repeat(65)] {
        let name: &'static str = String::from(name).leak();
        assert_eq!(why(&Made::plain(name).file()), Refused::NoName, "{name:?}");
    }
    // Each says it in a sentence.
    for refused in [
        Refused::Collection,
        Refused::Without(Part::Os2),
        Refused::Letter(7, Flaw::TooFar),
    ] {
        let text = refused.to_string();
        assert!(text.starts_with("The ") && text.ends_with('.'), "{text}");
    }
}

#[test]
fn a_character_that_has_many_letters_takes_bounded_time() {
    // Each span has all characters after the one before, or all of them.
    let mut made = Made::with("A", vec![('a', Shape::Empty)]);
    made.letters.push(Letter {
        character: 'b',
        advance: 1,
        shape: Shape::Dots(vec![square(0, 0, 9)]),
    });
    let file = made.file_with(&|name, octets| {
        if name == b"cmap" {
            octets.truncate(28);
            octets[20 - 4..20].copy_from_slice(&40u32.to_be_bytes());
            octets[24..28].copy_from_slice(&2u32.to_be_bytes());
            for v in [0, 0x7fff_ffff, 1, 0x8000_0000, 0xffff_ffff, 0u32] {
                octets.extend(v.to_be_bytes());
            }
        }
    });
    let checked = Checked::new(&file).unwrap();
    let font = checked.font(&file).unwrap();
    assert_eq!(font.glyph('\0').map(|glyph| glyph.number()), Some(1));
    assert_eq!(font.glyph('b'), None);
}

#[test]
fn contours_that_go_the_same_way_and_meet_overlap() {
    let is = |contours: &[&[Dot]]| overlaps(of(contours).into_iter());
    let turned = |mut dots: Vec<Dot>| {
        dots.reverse();
        dots
    };
    assert!(!is(&[&square(0, 0, 100)]));
    assert!(is(&[&square(0, 0, 100), &square(50, 50, 100)]));
    assert!(!is(&[&square(0, 0, 100), &square(100, 0, 100)]));
    // A hole goes around the other way.
    assert!(!is(&[&square(0, 0, 100), &turned(square(10, 10, 50))]));
    let many: Vec<Vec<Dot>> = (0..65).map(|i| square(i * 20, 0, 5)).collect();
    let many: Vec<&[Dot]> = many.iter().map(Vec::as_slice).collect();
    assert!(!is(&many[..64]) && is(&many));
    let extent = Extent::of(of(&[&square(-5, 0, 100)]).into_iter());
    let sums = (extent.points, extent.edges, extent.curves);
    assert_eq!(sums, (4, 5, 0));
    assert_eq!((extent.left, extent.right, extent.top), (-5, 95, 100));
    assert_eq!((extent.across, extent.down), (200, 200));
}
