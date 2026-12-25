// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A batch that is refused leaves nothing behind, wherever it stops.

mod common;

use aspis_raster::{Factor, Point};
use aspis_svg::{
    Attribute, Document, Ink, Kind, List, Name, Op, Problem, ROOT, Refused, Rule, Segment, Step,
};
use common::{
    ANY, RED, SCREEN, before, create, insert, keep, letters::Uneven, made, n, p, rect, refuse,
    remove, set, state, text, try_keep,
};

const CLASSES: [u32; 17] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];

fn full() -> Document {
    let mut document = Document::new(SCREEN, true);
    keep(&mut document, &rect(1, ROOT, 10.0, 10.0, 100.0, 50.0));
    keep(&mut document, &made(2, Kind::Group, ROOT));
    keep(&mut document, &rect(3, 2, 0.0, 0.5, 20.0, 20.0));
    keep(&mut document, &made(4, Kind::Text, 2));
    keep(&mut document, &made(5, Kind::Tspan, 4));
    keep(&mut document, &[text(4, "one "), text(5, "two")]);
    keep(&mut document, &made(6, Kind::Path, ROOT));
    let path = [Segment::Move(p(0.0, 0.0)), Segment::Line(p(9.0, 9.0))];
    keep(&mut document, &[set(6, Attribute::Path(List::new(&path)))]);
    document
}

/// A batch that does something of everything to [`full`].
fn with_batch(then: impl FnOnce(&[Op<'_>])) {
    let sets = [Attribute::Fill(RED), Attribute::FontSize(n(20.0))];
    let rule = |kind| Rule {
        kind: Some(kind),
        id: None,
        classes: List::new(&CLASSES[..2]),
        sets: List::new(&sets),
    };
    let sheet = [rule(Kind::Text), rule(Kind::Rect)];
    let points = [p(0.0, 0.0), p(30.0, 0.0), p(0.0, 30.0)];
    let steps = [Step::Translate(n(5.0), n(6.0)), Step::Rotate(n(30.0))];
    let arc = [
        Segment::Move(p(0.0, 0.0)),
        Segment::Arc {
            rx: n(10.0),
            ry: n(20.0),
            turn: n(5.0),
            large: true,
            sweep: false,
            end: p(40.0, 40.0),
        },
    ];
    let mut batch = vec![
        create(10, Kind::Polygon),
        set(10, Attribute::Points(List::new(&points))),
        before(10, 2, 3),
        set(1, Attribute::X(n(50.0))),
        set(1, Attribute::Class(List::new(&CLASSES[..3]))),
        Op::Sheet(List::new(&sheet)),
        set(2, Attribute::Transform(List::new(&steps))),
        text(5, "another text"),
        set(6, Attribute::Path(List::new(&arc))),
        insert(4, ROOT),
        insert(1, 2),
        remove(3),
        create(3, Kind::Title),
        insert(3, 1),
        text(3, "a title"),
        Op::Unset {
            element: 1,
            name: Name::Y,
        },
        set(1, Attribute::Id(77)),
        set(1, Attribute::Id(78)),
        remove(5),
        remove(10),
    ];
    batch.extend(made(20, Kind::Group, 2));
    batch.extend([insert(6, 20), remove(2), Op::Sheet(List::EMPTY)]);
    then(&batch);
}

/// Operations that are wrong wherever they stand in the batch, with why.
fn with_bad(then: impl FnOnce(&[(Op<'_>, Problem)])) {
    let huge = [Step::Scale(Factor::from_raw(i32::MAX), Factor::ONE); 2];
    let line = [Segment::Line(p(1.0, 1.0))];
    let late = [Attribute::Fill(RED), Attribute::X(n(1.0))];
    let rules = [
        Rule {
            kind: None,
            id: None,
            classes: List::EMPTY,
            sets: List::new(&late[..1]),
        },
        Rule {
            kind: None,
            id: None,
            classes: List::EMPTY,
            sets: List::new(&late),
        },
    ];
    then(&[
        (remove(999), Problem::NoSuchElement),
        (create(ROOT, Kind::Rect), Problem::ElementExists),
        (remove(ROOT), Problem::NotAllowed),
        (set(ROOT, Attribute::X(n(1.0))), Problem::NotAllowed),
        (set(ROOT, Attribute::Width(n(-1.0))), Problem::BadValue),
        (set(6, Attribute::Path(List::new(&line))), Problem::BadValue),
        (
            set(4, Attribute::Transform(List::new(&huge))),
            Problem::TooLarge,
        ),
        (Op::Sheet(List::new(&rules)), Problem::NotAllowed),
    ]);
}

#[test]
fn a_bad_operation_at_any_place_takes_all_back() {
    let mut document = full();
    let was = state(&document);
    with_batch(|good| {
        with_bad(|all_bad| {
            for at in 0..=good.len() {
                for (bad, problem) in all_bad {
                    let mut batch = good.to_vec();
                    batch.insert(at, *bad);
                    // The path that is wrong is 6's, which leaves at the end.
                    let gone = at >= good.len() - 1 && matches!(bad, Op::Set { element: 6, .. });
                    let expected = if gone {
                        Problem::NoSuchElement
                    } else {
                        *problem
                    };
                    let refused = refuse(&mut document, &batch);
                    let Refused::Bad {
                        problem, at: is, ..
                    } = refused
                    else {
                        panic!("{refused:?}");
                    };
                    assert_eq!((problem, is as usize), (expected, at), "{bad:?}");
                }
            }
        });
        assert_eq!(state(&document), was);
        // After all of that it takes the batch as a fresh one does.
        let price = keep(&mut document, good);
        let mut fresh = full();
        let same = keep(&mut fresh, good);
        assert_eq!((price.octets, price.work), (same.octets, same.work));
        assert_eq!(state(&document), state(&fresh));
    });
}

/// What only shows once all operations are done has the batch's end as its
/// place, and names the element.
#[test]
fn what_cannot_be_drawn_is_refused_at_the_end() {
    let mut document = full();
    let was = state(&document);
    let at_end = |document: &mut Document, batch: &[Op<'_>], problem, element| {
        let expected = Refused::Bad {
            problem,
            at: batch.len() as u32,
            element: Some(element),
        };
        assert_eq!(refuse(document, batch), expected, "{batch:?}");
    };
    let stroke = |element, ink| set(element, Attribute::Stroke(ink));
    // SVG has a stroke for these, and ASPIS doesn't yet.
    at_end(&mut document, &[stroke(6, RED)], Problem::Unsupported, 6);
    at_end(&mut document, &[stroke(4, RED)], Problem::Unsupported, 4);
    // From above, or by a rule.
    let nested = [stroke(2, Ink::CurrentColor), stroke(3, Ink::None)];
    at_end(&mut document, &nested, Problem::Unsupported, 4);
    let sets = [Attribute::Stroke(RED)];
    let rules = [Rule {
        kind: Some(Kind::Path),
        id: None,
        classes: List::EMPTY,
        sets: List::new(&sets),
    }];
    let sheet = [Op::Sheet(List::new(&rules))];
    at_end(&mut document, &sheet, Problem::Unsupported, 6);
    // A shape past the numbers.
    let far = [
        set(1, Attribute::X(aspis_raster::Num::MAX)),
        set(1, Attribute::Id(1)),
    ];
    at_end(&mut document, &far, Problem::TooLarge, 1);
    // Whether it is seen makes no difference.
    let hidden = set(6, Attribute::Display(aspis_svg::Display::None));
    let batch = [hidden, stroke(6, RED)];
    at_end(&mut document, &batch, Problem::Unsupported, 6);
    assert_eq!(state(&document), was);
    // Put right before the end, or without a width, or out of the root, it
    // is fine.
    keep(&mut document, &[stroke(6, RED), stroke(6, Ink::None)]);
    let thin = set(6, Attribute::StrokeWidth(n(0.0)));
    keep(&mut document, &[stroke(6, RED), thin]);
    keep(&mut document, &[create(30, Kind::Circle), stroke(30, RED)]);
    let radius = set(30, Attribute::R(n(5.0)));
    keep(&mut document, &[radius]);
    at_end(&mut document, &[insert(30, ROOT)], Problem::Unsupported, 30);
}

/// An element that lies nowhere may have a shape that can't be drawn. Each try
/// to bring it into the root is refused, not the first one alone.
#[test]
fn what_cannot_be_drawn_is_refused_again_and_again() {
    let mut document = full();
    keep(
        &mut document,
        &[create(30, Kind::Group), create(31, Kind::Group)],
    );
    keep(&mut document, &[insert(31, 30), insert(3, 31)]);
    let x = |v| set(3, Attribute::X(v));
    keep(&mut document, &[x(aspis_raster::Num::MAX)]);
    let refused = Refused::Bad {
        problem: Problem::TooLarge,
        at: 1,
        element: Some(3),
    };
    for _ in 0..3 {
        assert_eq!(refuse(&mut document, &[insert(30, ROOT)]), refused);
        assert_eq!(refuse(&mut document, &[insert(31, 2)]), refused);
    }
    keep(&mut document, &[insert(30, ROOT), x(n(1.0))]);
    let drawn = document.look(3).unwrap().drawn.unwrap();
    assert_eq!(drawn.covers, common::r(1, 0, 21, 21));
}

#[test]
fn what_is_dropped_was_never_there() {
    let mut document = full();
    let was = state(&document);
    with_batch(|batch| {
        let prepared = document.prepare(batch, ANY, &Uneven).unwrap();
        let price = prepared.price();
        drop(prepared);
        assert_eq!(state(&document), was);
        let kept = keep(&mut document, batch);
        assert_eq!(
            (kept.octets, kept.work),
            (price.octets, price.work),
            "another price the second time"
        );
        assert_eq!(kept.octets, document.octets());
    });
}

/// With every room from none at all: it is refused at some place that never
/// goes back as the room grows, and leaves nothing, or it is done.
#[test]
fn too_little_room_is_told_at_the_operation_that_needs_more() {
    let mut document = full();
    let was = state(&document);
    let mut places = Vec::new();
    with_batch(|batch| {
        let mut room = 0;
        loop {
            match document.prepare(batch, room, &Uneven) {
                Ok(prepared) => {
                    assert!(prepared.price().octets <= room);
                    break;
                }
                Err(Refused::Memory { room: is, at }) => {
                    assert_eq!(is, room);
                    places.push(at);
                }
                Err(other) => panic!("{other:?}"),
            }
            assert_eq!(state(&document), was, "with room for {room}");
            room += 8;
        }
        assert!(places.is_sorted());
        places.dedup();
        assert!(places.len() >= 8, "{places:?}");
        // With just as much as it holds, what takes nothing more still goes.
        let room = document.octets();
        let refused = try_keep(&mut document, &[remove(1)][..], room, &Uneven);
        assert_eq!(refused, Err(Refused::Memory { room, at: 0 }));
        assert!(try_keep(&mut document, &[][..], 0, &Uneven).is_ok());
    });
}

/// A document takes back all that it had for elements that are gone.
#[test]
fn an_empty_document_is_small_and_becomes_so_again() {
    let mut document = Document::new(SCREEN, true);
    let empty = document.octets();
    // The display server's limit for one that is empty.
    assert!(empty < 32 * 1024, "{empty}");
    let mut most = 0;
    for round in 0..3 {
        let mut batch = Vec::new();
        for i in 1..=2_000 {
            batch.extend(rect(i, ROOT, f64::from(i % 100), 0.0, 5.0, 5.0));
        }
        let points = [Point::default(); 1000];
        batch.extend(made(5_000, Kind::Polyline, ROOT));
        batch.push(set(5_000, Attribute::Points(List::new(&points))));
        let full = keep(&mut document, &batch).octets;
        assert!(full > empty + 2_000 * 100, "{full}");
        assert!(round == 0 || full == most, "{full} and {most}");
        most = full;
        let batch: Vec<_> = (1..=2_000).chain([5_000]).map(remove).collect();
        assert_eq!(keep(&mut document, &batch).octets, empty);
    }
}
