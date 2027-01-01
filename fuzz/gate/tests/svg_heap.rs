// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap an SVG document takes with each limit reached (C44a), against
//! what it says that it takes: whoever has a limit for a client's documents
//! only has the document's word. And that a batch takes no more than the room
//! it is given at any moment, and drawing next to nothing. It is here since
//! counting needs an allocator, which needs `unsafe`, and `fuzz-alloc` is one.
//!
//! A block counts as what it takes in ASPIS's programs (`aspis_rt::heap`), with
//! what is rounded up.

use aspis_raster::{Num, PixelRect, Point};
use aspis_svg::{
    Attribute, Document, Families, FontFamily, Generic, Glyphs, Handle, Kind, List, Op, Placed,
    ROOT, Refused, Rule, Segment, Step, Surfaces, Tools,
    limits::{
        CLASSES, ELEMENTS, FACES, FAMILIES, NAME, NAMES, PIECES, PIECES_OF_ONE, RULES, TEXT,
        TEXT_OF_ONE,
    },
};
use fuzz_alloc::{
    Bounded,
    mine::{held, peak_held, reset_peak},
};

#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/svg/tests/common/mod.rs"]
mod common;

use common::{
    ANY, SCREEN, create,
    draw::Picture,
    letters::{Uneven, console},
    made, n, p, rect, remove, set, text,
};

#[global_allocator]
static ALLOC: Bounded = Bounded::as_in(aspis_rt::heap::takes);

/// What a document may count too much, in percent of what it takes.
const TOO_MUCH: usize = 15;

/// What drawing and searching may take beside the tools, in octets.
const PAINT: usize = 512;

/// A document, and what was held before it.
struct Full {
    document: Document,
    base: usize,
    takes: usize,
    says: usize,
}

/// A document with this in it. Each batch is tried first
/// with less room than it needs.
fn filled(what: &str, batches: &[Vec<Op<'_>>]) -> Full {
    let base = held();
    let mut document = Document::new(SCREEN, true);
    let empty = held() - base;
    assert!(empty <= document.octets() && document.octets() < 32 * 1024);
    for batch in batches {
        let mut room = document.octets();
        loop {
            reset_peak();
            let kept = match document.prepare(&batch[..], room, &Uneven) {
                Ok(prepared) => {
                    prepared.keep();
                    true
                }
                Err(Refused::Memory { .. }) => false,
                Err(refused) => panic!("{what}: {refused:?}"),
            };
            let peak = peak_held() - base;
            assert!(peak <= room, "{what}: {peak} octets in room for {room}");
            assert!(held() - base <= document.octets(), "{what}: kept is {kept}");
            if kept {
                break;
            }
            room += room / 8;
        }
    }
    let (takes, says) = (held() - base, document.octets());
    let most = takes * (100 + TOO_MUCH) / 100;
    assert!(says <= most, "{what}: it counts {says} for {takes}");
    Full {
        document,
        base,
        takes,
        says,
    }
}

/// All of it goes again. What it took is only printed then, since a test's
/// output is on the heap too.
fn emptied(what: &str, full: Full, handles: &[Handle]) {
    let (mut document, base) = (full.document, full.base);
    let batch: Vec<_> = handles.iter().map(|&h| remove(h)).collect();
    document.prepare(&batch[..], ANY, &Uneven).unwrap().keep();
    drop(batch);
    assert_eq!(document.elements(), 0);
    assert!(held() - base <= document.octets());
    drop(document);
    assert_eq!(held(), base);
    let (takes, says) = (full.takes, full.says);
    println!("{what}: {takes} octets of the heap, and it counts {says}");
}

struct Nothing;

impl Surfaces for Nothing {
    fn draw(&mut self, _: &Placed, _: &mut aspis_raster::Canvas<'_>) {}
}

/// Draws all of it, a little at a time.
fn drawn(document: &mut Document, tools: &mut Tools<impl Glyphs>, picture: &mut Picture) {
    document.redraw(PixelRect::sized(0, 0, SCREEN.width, SCREEN.height));
    let before = held();
    reset_peak();
    let mut calls = document.work() * 5 / 2;
    while !(document.paint(tools, &mut Nothing, &mut picture.canvas(), 50)).done {
        calls = calls.checked_sub(1).expect("it never ends");
    }
    document.hit(tools, p(20.0, 20.0));
    assert_eq!(held(), before, "drawing keeps memory");
    let most = peak_held() - before;
    assert!(most <= PAINT, "drawing takes {most} octets");
}

fn a_path(pieces: usize) -> Vec<Segment> {
    let at = |i: usize| p((i % 91) as f64, (i % 83) as f64);
    let mut path: Vec<_> = (0..pieces)
        .map(|i| Segment::Cubic(at(i), at(i * 7), at(i * 3)))
        .collect();
    path[0] = Segment::Move(at(1));
    path
}

#[test]
fn a_document_takes_no_more_than_it_says() {
    // The three atlases are the test's.
    let letters = console();
    let base = held();
    let mut tools = Tools::new(letters).unwrap();
    let octets = Tools::<()>::OCTETS;
    let takes = held() - base;
    println!("the tools: {takes} octets of the heap, and {octets} is said");
    // Beside it there are some blocks of the heap to round up.
    assert!(takes <= octets + 256 && octets <= takes);
    let mut picture = Picture::new(SCREEN);

    // Elements, each with the attributes that a window's parts have.
    let all: Vec<Handle> = (1..=ELEMENTS as Handle).collect();
    let steps = [Step::Translate(n(1.0), n(2.0)), Step::Rotate(n(3.0))];
    let batches: Vec<Vec<_>> = all
        .chunks(1_000)
        .map(|some| {
            some.iter()
                .flat_map(|&h| {
                    let at = f64::from(h % 90);
                    let mut one = rect(h, ROOT, at, at / 2.0, 1.5, 1.0).to_vec();
                    one.push(set(h, Attribute::Id(h)));
                    one.push(set(h, Attribute::Transform(List::new(&steps))));
                    one
                })
                .collect()
        })
        .collect();
    let mut full = filled("elements", &batches);
    drawn(&mut full.document, &mut tools, &mut picture);
    emptied("elements", full, &all);
    // And with nothing at all.
    let bare: Vec<_> = all
        .iter()
        .flat_map(|&h| made(h, Kind::Group, ROOT))
        .collect();
    emptied("bare elements", filled("bare elements", &[bare]), &all);

    // Blocks of 20 octets, of which each takes 64.
    let five = [1, 2, 3, 4, 5];
    let odd: Vec<_> = (all.iter())
        .flat_map(|&h| {
            let mut one = vec![create(h, Kind::Rect), set(h, Attribute::Id(h))];
            one.push(set(h, Attribute::Class(List::new(&five))));
            let sides = [Attribute::X, Attribute::Y, Attribute::Rx, Attribute::Ry];
            one.extend(sides.map(|side| set(h, side(n(1.0)))));
            one
        })
        .collect();
    emptied("odd blocks", filled("odd blocks", &[odd]), &all);

    let letters = "ab \u{e9}".repeat(TEXT_OF_ONE / 5);
    let count = (TEXT / letters.len()) as Handle;
    let texts: Vec<Handle> = (1..=count).collect();
    // Few are on the screen, since that would be too much work.
    let batches: Vec<Vec<_>> = texts
        .iter()
        .map(|&h| {
            let mut one = made(h, Kind::Text, ROOT).to_vec();
            one.push(set(h, Attribute::Y(n(f64::from(h) * 90.0))));
            one.push(text(h, &letters));
            one
        })
        .collect();
    let mut full = filled("text", &batches);
    drawn(&mut full.document, &mut tools, &mut picture);
    emptied("text", full, &texts);

    let path = a_path(PIECES_OF_ONE);
    let paths: Vec<Handle> = (1..=(PIECES / PIECES_OF_ONE) as Handle).collect();
    let batches: Vec<Vec<_>> = paths
        .iter()
        .map(|&h| {
            vec![
                create(h, Kind::Path),
                set(h, Attribute::Path(List::new(&path))),
            ]
        })
        .collect();
    emptied("pieces", filled("pieces", &batches), &paths);
    let few = a_path(30);
    let batch = [
        &made(1, Kind::Path, ROOT)[..],
        &[set(1, Attribute::Path(List::new(&few)))],
    ]
    .concat();
    let batches = [batch];
    let mut full = filled("a path", &batches);
    drawn(&mut full.document, &mut tools, &mut picture);
    emptied("a path", full, &[1]);
    let points = vec![Point::new(Num::MAX, Num::MIN); PIECES_OF_ONE - 1];
    let batch = vec![
        create(1, Kind::Polygon),
        set(1, Attribute::Points(List::new(&points))),
    ];
    emptied("points", filled("points", &[batch]), &[1]);

    let classes: Vec<u32> = (0..CLASSES as u32).collect();
    let sets = [
        Attribute::Fill(common::RED),
        Attribute::FontSize(n(20.0)),
        Attribute::StrokeWidth(n(1.0)),
    ];
    let rule = Rule {
        kind: None,
        id: Some(1),
        classes: List::new(&classes),
        sets: List::new(&sets),
    };
    let rules = [rule; RULES];
    let mut batch = vec![Op::Sheet(List::new(&rules))];
    let some: Vec<Handle> = (1..=500).collect();
    batch.extend(some.iter().flat_map(|&h| {
        let mut one = made(h, Kind::Rect, ROOT).to_vec();
        one.push(set(h, Attribute::Class(List::new(&classes))));
        one
    }));
    emptied(
        "rules and classes",
        filled("rules and classes", &[batch]),
        &some,
    );

    // Every list of families with its longest names, as many faces as there may
    // be, and letters all over the numbers in each.
    let names: Vec<String> = (0..NAMES).map(|i| i.to_string().repeat(NAME)).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let lists = [Families {
        names: List::new(&names),
        generic: Generic::Sans,
    }; FAMILIES];
    let words: String = (0..200)
        .filter_map(|i| char::from_u32(0x40 + i * 67))
        .collect();
    let texts: Vec<Handle> = (1..=FACES as Handle).collect();
    let mut batch = vec![Op::Families(List::new(&lists))];
    for &h in &texts {
        batch.extend(made(h, Kind::Text, ROOT));
        batch.push(set(h, Attribute::Y(n(f64::from(h) * 9.0))));
        batch.push(set(h, Attribute::FontSize(n(f64::from(h) / 4.0))));
        let family = FontFamily::List((h - 1) as u8 % FAMILIES as u8);
        batch.push(set(h, Attribute::FontFamily(family)));
        batch.push(text(h, &words));
    }
    let batches = [batch];
    let mut full = filled("families and faces", &batches);
    drawn(&mut full.document, &mut tools, &mut picture);
    emptied("families and faces", full, &texts);
    drop(picture);
    drop(tools);
}
