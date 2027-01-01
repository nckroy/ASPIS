// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fonts and letters that come late, not at all, or from somebody who lies.

mod common;

use aspis_fonts::info::{
    BLOCK, Piece, Place, Writer,
    limits::{BLOCK_OCTETS, POINTS},
};
use aspis_raster::Color;
use aspis_svg::{
    Attribute, Batch, Document, Face, FontFamily, Ink, Kind, Letters, List, Looks, Op, ROOT, Size,
    Tools, work,
};
use aspis_text::{Opened, Text, Wish, fetch::News, info::Name, limits};
use common::{
    Files, Maker, add, block, bring, console, empty, file, mono, n, serve, shipped, told,
};

const SCREEN: Size = Size {
    width: 320,
    height: 120,
};

/// A document of three texts in three families, on a pale ground.
fn page(letters: &dyn Letters) -> Document {
    let mut document = Document::new(SCREEN, false);
    let mut ops = Vec::new();
    let texts = [
        (
            FontFamily::Mono,
            "First, \u{211d} \u{2502}\u{2500} \u{e9}",
            400,
        ),
        (FontFamily::Sans, "and bold \u{1f728}\u{3042}", 700),
        (FontFamily::List(0), "\u{2200}x \u{27fa} y", 400),
    ];
    let names = ["Nobody's", "Noto Sans Math"];
    let families = [aspis_svg::Families {
        names: List::new(&names),
        generic: aspis_svg::Generic::Mono,
    }];
    ops.push(Op::Families(List::new(&families)));
    for (element, (family, text, weight)) in (1..).zip(texts) {
        ops.push(Op::Create {
            element,
            kind: Kind::Text,
        });
        for value in [
            Attribute::X(n(4.0)),
            Attribute::Y(n(f64::from(element) * 30.0)),
            Attribute::FontSize(n(20.0)),
            Attribute::Fill(Ink::Color(Color::rgb(255, 255, 255))),
            Attribute::FontWeight(weight),
            Attribute::FontFamily(family),
        ] {
            ops.push(Op::Set { element, value });
        }
        ops.push(Op::Text { element, text });
        ops.push(Op::Insert {
            element,
            into: ROOT,
            before: None,
        });
    }
    keep(&mut document, &ops[..], letters);
    document
}

fn keep<B: Batch + ?Sized>(document: &mut Document, batch: &B, letters: &dyn Letters) {
    document.prepare(batch, usize::MAX, letters).unwrap().keep();
}

/// Draws what is to be drawn, over what is there.
fn draw(document: &mut Document, tools: &mut Tools<Text<'static>>, picture: &mut [u8]) {
    use aspis_raster::{Canvas, Format};
    let (w, h) = (SCREEN.width, SCREEN.height);
    let mut canvas = Canvas::new(picture, w, h, w as usize * 4, Format::Bgrx8888).unwrap();
    let most = document.work() * 5 / 2 + 1_000;
    let painted = document.paint(tools, &mut (), &mut canvas, u32::MAX);
    assert!(painted.done && u64::from(painted.work) <= most);
}

fn blank() -> Vec<u8> {
    vec![0; (SCREEN.width * SCREEN.height * 4) as usize]
}

/// The picture with everything there from the start.
fn whole(files: &Files) -> Vec<u8> {
    let mut tools = Tools::new(told(files)).unwrap();
    for _ in 0..20 {
        page(tools.letters());
        serve(tools.letters_mut(), files);
    }
    let mut picture = blank();
    draw(&mut page(tools.letters()), &mut tools, &mut picture);
    picture
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut v = self.0;
        v = (v ^ v >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        v = (v ^ v >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        v ^ v >> 31
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }
}

/// Fonts come and go, answers come in any order, late, twice or not at all, and
/// room is made at any time. As soon as all is there, the picture is the one
/// that it would be if it had been there from the start.
#[test]
fn it_never_matters_when_a_letter_came() {
    // All four, none, and some without the regular face or the fallbacks.
    let sets: Vec<Files> = [&[0, 1, 2, 3][..], &[1, 0], &[0, 2], &[2, 3, 1]]
        .iter()
        .map(|set| {
            let mut files = empty();
            for &i in *set {
                add(&mut files, file(common::SHIPPED[i]));
            }
            files
        })
        .collect();
    let wholes: Vec<_> = sets.iter().map(whole).collect();
    assert!(
        wholes
            .iter()
            .enumerate()
            .all(|(i, a)| !wholes[..i].contains(a))
    );
    let runs = std::env::var("KSCHED_RUNS_SCALE").map_or(1, |s| s.parse().unwrap()) * 12;
    let (mut seen, mut refused) = (0, 0);
    for seed in 0..runs {
        let mut r = Random(seed);
        let mut tools = Tools::new(Text::new(console())).unwrap();
        let mut document = page(tools.letters());
        let mut picture = blank();
        draw(&mut document, &mut tools, &mut picture);
        // Each set's fonts have numbers of their own.
        let mut now: Option<usize> = None;
        let mut asked: Vec<Wish> = Vec::new();
        for _ in 0..60 {
            let text = tools.letters_mut();
            match r.below(12) {
                0 => {
                    let set = r.below(sets.len());
                    let mut fonts = sets[set].fonts();
                    for font in &mut fonts.list {
                        font.serial += 100 * set as u32;
                    }
                    assert!(text.set_fonts(fonts));
                    now = Some(set);
                }
                1 => text.ask_again(),
                2 => {
                    refused += usize::from(text.give_up());
                }
                3 => {
                    text.try_again();
                }
                4 => {
                    let mut used = Vec::new();
                    document.letters_used(&mut |face, block| used.push((face, block)));
                    text.make_room(&used);
                }
                5..9 => asked.extend(text.wish()),
                _ if asked.is_empty() => {}
                _ => {
                    let wish = asked.swap_remove(r.below(asked.len()));
                    let files = &sets[wish.font as usize / 100];
                    let is = files.block(wish.font % 100, wish.block);
                    text.answer(wish, is.filter(|_| r.below(8) > 0));
                }
            }
            document.refresh(tools.letters());
            if r.below(3) == 0 {
                draw(&mut document, &mut tools, &mut picture);
            }
        }
        let Some(set) = now else {
            continue;
        };
        // Now all of it comes.
        for _ in 0..20 {
            let text = tools.letters_mut();
            text.try_again();
            text.ask_again();
            while let Some(wish) = text.wish() {
                text.answer(wish, sets[set].block(wish.font % 100, wish.block));
            }
            document.refresh(tools.letters());
        }
        draw(&mut document, &mut tools, &mut picture);
        assert!(picture == wholes[set], "seed {seed}, set {set}");
        seen |= 1 << set;
    }
    assert!(seen == 15 && refused > 0, "{seen:b}, {refused}");
}

/// What is wished for: nothing twice, and no letter by its name.
#[test]
fn letters_are_wished_for_in_blocks_and_once() {
    let files = shipped();
    let mut text = told(&files);
    // Printable ASCII and U+FFFD of both weights, before anybody asks.
    let mut first = Vec::new();
    while let Some(wish) = text.wish() {
        first.push(wish);
    }
    let blocks = [1, 2, 3, block('\u{fffd}')];
    let want = [1, 2].map(|font| blocks.map(|block| Wish { font, block }));
    assert_eq!(first, want.concat());
    let face = text.face(&mono(15.0));
    for _ in 0..3 {
        let is = text.letter(face, 'a');
        assert!(is.waits && is.looks == Looks::Nothing);
    }
    assert_eq!(text.wish(), None);
    text.ask_again();
    assert_eq!(text.wish(), Some(first[0]));
    let stand = text.now();
    assert!(text.answer(first[2], files.block(1, 3)));
    assert_eq!(text.now().letters, stand.letters + 1);
    assert!(!text.letter(face, 'a').waits);
    // An answer that nobody asked for, or twice, changes nothing.
    assert!(!text.answer(first[2], files.block(1, 3)));
    let other = Wish { font: 9, block: 3 };
    assert!(!text.answer(other, files.block(1, 3)));
    assert_eq!(text.now().letters, stand.letters + 1);
    // Prices are asked without a wish.
    text.ask_again();
    while text.wish().is_some() {}
    text.making(face, 77);
    assert_eq!(text.wish(), None);
    // The same fonts again are no change, and others are.
    let stand = text.now();
    assert!(text.set_fonts(files.fonts()));
    assert_eq!(text.now(), stand);
    let mut fonts = files.fonts();
    fonts.list.truncate(1);
    assert!(text.set_fonts(fonts.clone()));
    assert_eq!(text.now().fonts, stand.fonts + 1);
    fonts.list[0].about.units = 1;
    assert!(!text.set_fonts(fonts));
}

fn place(x: i16, y: i16) -> Place {
    Place { x, y }
}

/// 32 letters, of which each is one of these.
fn made(letters: &[&[Piece]]) -> Box<[u8]> {
    let mut writer = Writer::default();
    for i in 0..BLOCK as usize {
        writer.letter(600, letters[i % letters.len()]);
    }
    writer.done().unwrap()
}

fn rows(text: &mut Text<'_>, face: Face, letter: char) -> Vec<Vec<u8>> {
    let mut maker = Maker::new();
    let glyph = maker.picture(text, face, letter).unwrap();
    let rows = 0..glyph.mask.height();
    rows.map(|y| glyph.mask.row(y).to_vec()).collect()
}

/// Whether a letter is the box that stands for one if nothing else does.
fn hollow(text: &mut Text<'_>, face: Face, letter: char) -> bool {
    let rows = rows(text, face, letter);
    let middle = &rows[rows.len() / 2];
    let (left, right) = (middle[..3].iter().max(), middle.iter().rev().take(3).max());
    middle[middle.len() / 2] == 0 && left == right && rows[0] == rows[rows.len() - 1]
}

/// Blocks that aren't sound, and those with letters that would take all of
/// somebody else's time.
#[test]
fn a_letter_from_somebody_who_lies_is_a_box_at_worst() {
    let files = shipped();
    let good = files.block(1, 3).unwrap();
    let wild: Vec<Piece> = (0..POINTS as i16)
        .map(|i| match i {
            0 => Piece::Move(place(0, 0)),
            _ if i % 2 == 0 => Piece::Line(place(-4_000, -4_000)),
            _ => Piece::Line(place(4_000 - i % 9, 4_000)),
        })
        .collect();
    let answers: [(&str, Box<[u8]>); 6] = [
        ("nothing", Box::new([])),
        ("cut off", good[..good.len() - 1].into()),
        ("one more", [&good[..], &[0]].concat().into()),
        ("too long", vec![0; BLOCK_OCTETS + 1].into()),
        ("noise", (0..999).map(|i| (i * 57) as u8).collect()),
        ("too dear", made(&[&wild])),
    ];
    for (what, octets) in answers {
        let mut text = told(&files);
        while let Some(wish) = text.wish() {
            let ours = wish.block == 3 || wish.block == block('\u{fffd}');
            let is = if ours {
                Some(octets.clone())
            } else {
                files.block(wish.font, wish.block)
            };
            assert!(text.answer(wish, is));
        }
        let face = text.face(&mono(20.0));
        let is = text.letter(face, 'a');
        assert_eq!(is.advance, n(12.0), "{what}");
        assert!(hollow(&mut text, face, 'a'), "{what}");
        assert!(!hollow(&mut text, face, 'A'), "{what}");
        // Its answer stays: nobody asks for it again.
        assert!(!text.try_again() && text.wish().is_none(), "{what}");
    }
    // Nobody answers. Then somebody does.
    let mut text = told(&files);
    let face = text.face(&mono(20.0));
    assert!(text.give_up() && !text.give_up());
    assert!(hollow(&mut text, face, 'a'));
    assert!(text.try_again());
    let face = text.face(&mono(20.0));
    bring(&mut text, &files, face, 'a');
    assert!(!hollow(&mut text, face, 'a'));
    // A letter that no font has is U+FFFD.
    bring(&mut text, &files, face, '\u{3042}');
    let is = rows(&mut text, face, '\u{3042}');
    assert_eq!(is, rows(&mut text, face, '\u{fffd}'));
}

/// Any outlines within the limits, at any size: no price is below what the
/// picture takes, none is dearer than a piece of work, and nothing panics.
#[test]
fn no_price_is_too_low_for_any_letter() {
    let files = shipped();
    let mut r = Random(7);
    let mut maker = Maker::new();
    let runs = std::env::var("KSCHED_RUNS_SCALE").map_or(1, |s| s.parse().unwrap()) * 60;
    let mut boxes = 0;
    for _ in 0..runs {
        let far = [30, 300, 1_000, 4_000][r.below(4)];
        let count = [2, 10, 60, 1_300][r.below(4)];
        let mut any = || {
            let mut v = || (r.below(2 * far + 1) as i64 - far as i64) as i16;
            place(v(), v())
        };
        let letters: Vec<Vec<Piece>> = (0..8)
            .map(|_| {
                let piece = |i: usize| match (i, any(), any(), any()) {
                    (0, a, ..) => Piece::Move(a),
                    (_, a, b, c) => match a.x.rem_euclid(5) {
                        0 => Piece::Quad(a, b),
                        1 => Piece::Cubic(a, b, c),
                        2 if b.y.rem_euclid(3) == 0 => Piece::Move(a),
                        _ => Piece::Line(a),
                    },
                };
                (0..count).map(piece).collect()
            })
            .collect();
        let letters: Vec<&[Piece]> = letters.iter().map(Vec::as_slice).collect();
        let octets = made(&letters);
        let mut text = told(&files);
        while let Some(wish) = text.wish() {
            assert!(text.answer(wish, Some(octets.clone())));
        }
        let size = 4.0 + r.below(61 * 16) as f64 / 16.0;
        let mut ask = mono(size);
        // Not a monospaced one too, whose letters lie where they want to.
        ask.names = ["", "Noto Sans Math"][r.below(2)];
        let face = text.face(&ask);
        while let Some(wish) = text.wish() {
            text.answer(wish, Some(octets.clone()));
        }
        bring_with(&mut text, face, &octets);
        for letter in '@'..'H' {
            let Looks::Mask { making, .. } = text.letter(face, letter).looks else {
                continue;
            };
            assert!(making < work::LARGEST * work::UNIT);
            maker.picture(&mut text, face, letter);
            // Boxes are all alike, and nothing else is.
            let next = char::from_u32(letter as u32 + 1).unwrap();
            boxes += usize::from(text.letter(face, next).looks == text.letter(face, letter).looks);
        }
    }
    println!("at most {}% of the price", maker.most);
    assert!(boxes > 0, "{boxes}");
}

fn bring_with(text: &mut Text<'_>, face: Face, octets: &[u8]) {
    for _ in 0..9 {
        for letter in '@'..'H' {
            text.letter(face, letter);
        }
        while let Some(wish) = text.wish() {
            text.answer(wish, Some(octets.into()));
        }
    }
}

/// Neither the outlines nor the pictures pass their limits, and a picture that
/// went is made again as it was.
#[test]
fn the_memory_has_a_limit() {
    let files = shipped();
    let mut text = told(&files);
    let mut maker = Maker::new();
    let face = text.face(&mono(30.0));
    bring(&mut text, &files, face, 'g');
    let rows = |text: &mut Text<'_>, maker: &mut Maker| {
        let glyph = maker.picture(text, face, 'g').unwrap();
        (0..glyph.mask.height())
            .map(|y| glyph.mask.row(y).to_vec())
            .collect::<Vec<_>>()
    };
    let first = rows(&mut text, &mut maker);
    let mut made = text.made();
    for size in 5..60 {
        let face = text.face(&mono(f64::from(size)));
        for letter in '\u{21}'..'\u{600}' {
            bring(&mut text, &files, face, letter);
            maker.picture(&mut text, face, letter);
            assert!(text.octets().1 <= limits::PICTURES);
        }
    }
    assert_eq!(rows(&mut text, &mut maker), first);
    made = text.made() - made;
    assert!(made > 10_000, "{made}");

    // All shipped letters fit. So many of a large font don't.
    let mut math = mono(20.0);
    math.names = "Noto Sans Math";
    math.weight = 700;
    for face in [face, text.face(&math)] {
        for letter in ('\0'..=char::MAX).step_by(16) {
            text.letter(face, letter);
            serve(&mut text, &files);
            if text.is_full() {
                break;
            }
        }
    }
    println!("{} octets of outlines", text.octets().0);
    assert!(text.octets().0 <= limits::OUTLINES);
}

/// The fonts with one more, of the letters of the first, that windows use from now
/// on, and its printable ASCII as the fetcher hands it over.
fn chosen(files: &Files) -> News {
    let mut fonts = files.fonts();
    let mut font = fonts.list[0];
    font.serial = 99;
    font.about.family = Name::new("Other Mono").unwrap();
    fonts.mono = font.about.family;
    fonts.list.push(font);
    let blocks = [1, 2, 3, block('\u{fffd}')].into_iter();
    let letters = blocks.map(|block| {
        let octets = files.block(1, block).unwrap();
        (Wish { font: 99, block }, Opened::new(octets, &font.about))
    });
    News::Fonts(fonts, letters.collect())
}

/// Whatever others have wished for: once windows have another font, all of its
/// printable ASCII is there at once.
#[test]
fn ascii_is_there_with_its_font() {
    let files = shipped();
    for others in [0, 60, limits::WISHES as u32, 1_500] {
        let mut text = told(&files);
        serve(&mut text, &files);
        let face = text.face(&mono(15.0));
        for block in 0..others {
            let letter = char::from_u32(0x2_0000 + 32 * block).unwrap();
            assert!(text.letter(face, letter).waits);
        }
        assert!(text.hear(chosen(&files)).letters);
        for weight in [400, 700] {
            let face = text.face(&aspis_svg::Ask {
                weight,
                ..mono(15.0)
            });
            for letter in ' '..='~' {
                assert!(!text.letter(face, letter).waits, "{letter} with {others}");
            }
            assert!(!hollow(&mut text, face, 'A'));
        }
        // And if it couldn't come with it, it is asked for first.
        let mut text = told(&files);
        serve(&mut text, &files);
        for block in 0..others {
            text.letter(face, char::from_u32(0x2_0000 + 32 * block).unwrap());
        }
        let News::Fonts(fonts, _) = chosen(&files) else {
            unreachable!()
        };
        text.hear(News::Fonts(fonts, Vec::new()));
        for _ in 0..4 {
            assert_eq!(text.wish().unwrap().font, 99, "{others}");
        }
    }
}

/// No room is left for outlines, or no place for blocks, and windows get another
/// font: its letters are seen, and everything else is asked for again.
#[test]
fn a_new_font_has_room_in_a_full_cache() {
    let files = shipped();
    let long: Vec<Piece> = (0..1_000)
        .map(|i| match i {
            0 => Piece::Move(place(0, 0)),
            _ => Piece::Line(place(i % 7 * 50, i % 11 * 40)),
        })
        .collect();
    let mut writer = Writer::default();
    (0..BLOCK).for_each(|_| writer.missing());
    for octets in [made(&[&long]), writer.done().unwrap()] {
        let mut text = told(&files);
        serve(&mut text, &files);
        let face = text.face(&mono(20.0));
        for block in 200.. {
            if text.is_full() {
                break;
            }
            text.letter(face, char::from_u32(32 * block).unwrap_or('\u{4e00}'));
            while let Some(wish) = text.wish() {
                text.answer(wish, Some(octets.clone()));
            }
        }
        text.hear(chosen(&files));
        let face = text.face(&mono(20.0));
        for letter in '!'..='~' {
            assert!(!text.letter(face, letter).waits, "{letter}");
        }
        assert!(!hollow(&mut text, face, 'A'));
        let looks = |letter| text.letter(face, letter).looks;
        assert_ne!(looks('A'), looks('B'));
        assert!(!text.is_full() && text.letter(face, '\u{2200}').waits);
    }
}

/// More letters than there may be wishes, in documents that only look again when
/// what came may be theirs: all of them come. No two documents have blocks that
/// could be taken for each other's.
#[test]
fn no_wish_is_lost_for_good() {
    let files = shipped();
    let mut text = told(&files);
    serve(&mut text, &files);
    let letter = |nth: u32, n: u32| char::from_u32(0x2_0000 + 32 * (64 * n + nth)).unwrap();
    let mut documents: Vec<Document> = (0..3)
        .map(|nth| {
            let content: String = (0..100).map(|n| letter(nth, n)).collect();
            let mut document = Document::new(SCREEN, false);
            let ops = [
                Op::Create {
                    element: 1,
                    kind: Kind::Text,
                },
                Op::Text {
                    element: 1,
                    text: &content,
                },
                Op::Insert {
                    element: 1,
                    into: ROOT,
                    before: None,
                },
            ];
            keep(&mut document, &ops[..], &text);
            document
        })
        .collect();
    let (mut answers, mut looked) = (0, 0);
    while let Some(wish) = text.wish() {
        text.answer(wish, files.block(wish.font, wish.block));
        answers += 1;
        for document in &mut documents {
            looked += usize::from(document.refresh(&text));
        }
    }
    assert!(answers >= 900, "{answers}");
    println!("{answers} answers, and {looked} looks");
    let face = text.face(&mono(16.0));
    for (nth, n) in (0..3).flat_map(|nth| (0..100).map(move |n| (nth, n))) {
        assert!(!text.letter(face, letter(nth, n)).waits, "{nth}, {n}");
    }
}

/// With as many outlines as there may be, more are refused, and those that
/// nobody uses go when room is made.
#[test]
fn outlines_that_nobody_uses_make_room() {
    let files = shipped();
    let mut text = told(&files);
    serve(&mut text, &files);
    let long: Vec<Piece> = (0..1_000)
        .map(|i| match i {
            0 => Piece::Move(place(0, 0)),
            _ => Piece::Line(place(i % 7 * 50, i % 11 * 40)),
        })
        .collect();
    let octets = made(&[&long]);
    let face = text.face(&mono(12.0));
    let mut letter = 0x4e00;
    while !text.is_full() {
        text.letter(face, char::from_u32(letter).unwrap());
        while let Some(wish) = text.wish() {
            text.answer(wish, Some(octets.clone()));
        }
        assert!(text.octets().0 <= limits::OUTLINES);
        letter += BLOCK;
    }
    let last = char::from_u32(letter - BLOCK).unwrap();
    assert!(hollow(&mut text, face, last) || !text.letter(face, last).waits);
    let used = block('\u{4e00}');
    let stand = text.now();
    assert!(text.make_room(&[(face, used)]));
    assert!(!text.is_full() && text.now().fonts > stand.fonts);
    // Whoever has the face has to ask for it again.
    assert_ne!(text.face(&mono(12.0)), face);
    let face = text.face(&mono(12.0));
    assert!(text.octets().0 < limits::OUTLINES / 4);
    // What is used stays, and so does ASCII.
    assert!(!text.letter(face, '\u{4e00}').waits && !text.letter(face, 'a').waits);
    assert!(text.letter(face, last).waits);
    assert!(!text.make_room(&[(face, used)]));
}
