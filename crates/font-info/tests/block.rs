// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Blocks of letters from somebody who may say anything.

use aspis_font_info::{
    About, Block, Name, Piece, Place, Unsound, Writer, block_of,
    limits::{BLOCK_OCTETS, POINTS},
};

fn about() -> About {
    About {
        family: Name::new("A").unwrap(),
        weight: 400,
        italic: false,
        monospaced: false,
        units: 1000,
        ascent: 800,
        descent: 200,
        advance: 500,
        cell: None,
    }
}

fn at(x: i16, y: i16) -> Place {
    Place { x, y }
}

fn letter() -> Vec<Piece> {
    vec![
        Piece::Move(at(0, 0)),
        Piece::Quad(at(5, 6), at(-7, 8)),
        Piece::Cubic(at(1, 2), at(3, 4), at(5, -6)),
        Piece::Line(at(9, 9)),
    ]
}

/// A block with this letter in its middle, and nothing else.
fn with(advance: u16, pieces: &[Piece]) -> Box<[u8]> {
    let mut writer = Writer::default();
    (0..15).for_each(|_| writer.missing());
    writer.letter(advance, pieces);
    (0..16).for_each(|_| writer.missing());
    writer.done().unwrap()
}

#[test]
fn a_block_comes_back_as_it_was_written() {
    let block = Block::open(with(600, &letter()), &about()).unwrap();
    for i in 0..32 {
        let is = block
            .letter(i)
            .map(|l| (l.advance, l.pieces().collect::<Vec<_>>()));
        assert_eq!(is, (i == 15).then(|| (600, letter())));
    }
    assert!(block.letter(32).is_none());
    assert_eq!(block.octets(), 31 + 5 + 4 + 28);
    assert_eq!(block_of('A'), (2, 1));
    let mut short = Writer::default();
    short.missing();
    assert_eq!(short.done(), None);
}

#[test]
fn what_no_font_has_is_not_taken() {
    let open = |octets: Box<[u8]>| Block::open(octets, &about()).err();
    let far = |place| [Piece::Move(place)];
    assert_eq!(open(with(4_000, &far(at(-4_000, 4_000)))), None);
    assert_eq!(open(with(4_001, &[])), Some(Unsound::Far));
    assert_eq!(open(with(1, &far(at(4_001, 0)))), Some(Unsound::Far));
    assert_eq!(open(with(1, &far(at(0, -4_001)))), Some(Unsound::Far));
    let begins = [Piece::Line(at(1, 1))];
    assert_eq!(open(with(1, &begins)), Some(Unsound::Pieces));
    let many = vec![Piece::Move(at(1, 1)); POINTS + 1];
    assert_eq!(open(with(1, &many)), Some(Unsound::Pieces));
    assert_eq!(open(with(1, &many[1..])), None);
    assert_eq!(open(vec![0; BLOCK_OCTETS + 1].into()), Some(Unsound::Form));
    assert_eq!(open(vec![0; 33].into()), Some(Unsound::Form));
    // It ends anywhere, or has any octet anywhere.
    let good = with(600, &letter());
    for end in 0..good.len() {
        assert_eq!(open(good[..end].into()), Some(Unsound::Form), "{end}");
    }
    for i in 0..good.len() {
        for octet in 0..=255 {
            let mut other = good.clone();
            other[i] = octet;
            if let Ok(block) = Block::open(other, &about()) {
                assert!(
                    (0..32)
                        .filter_map(|i| block.letter(i))
                        .all(|l| l.pieces().count() < 9)
                );
            }
        }
    }
}

#[test]
fn a_font_that_says_what_cannot_be_is_not_sound() {
    assert!(about().is_sound());
    let no = [
        About {
            units: 15,
            ..about()
        },
        About {
            units: 16_385,
            ..about()
        },
        About {
            weight: 0,
            ..about()
        },
        About {
            weight: 1_001,
            ..about()
        },
        About {
            advance: 4_001,
            ..about()
        },
        About {
            ascent: 4_001,
            ..about()
        },
        About {
            monospaced: true,
            advance: 0,
            ..about()
        },
    ];
    for no in no {
        assert!(!no.is_sound(), "{no:?}");
    }
}
