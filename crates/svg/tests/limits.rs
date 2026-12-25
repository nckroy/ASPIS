// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each limit of a document, at its edge and one past it.

mod common;

use aspis_raster::{Color, Point};
use aspis_svg::{
    Attribute, Bound, Document, Handle, Ink, Kind, List, Op, ROOT, Refused, Rule, Segment, Size,
    limits::{
        CLASSES, ELEMENTS, MOVED, PIECES, PIECES_OF_ONE, RULES, STYLED, TEXT, TEXT_OF_ONE, WORK,
    },
};
use common::{
    RED, SCREEN, create, insert, keep, letters::Uneven, made, n, p, rect, refuse, remove, set, text,
};

fn over(bound: Bound, maximum: usize, at: usize) -> Refused {
    Refused::Over {
        bound,
        maximum: maximum as u64,
        at: at as u32,
    }
}

#[test]
fn elements() {
    let mut document = Document::new(SCREEN, true);
    let all = |first: Handle, count: usize| -> Vec<Op<'static>> {
        let handles = (first..).take(count);
        let mut batch = made(first, Kind::Group, ROOT).to_vec();
        batch.extend(handles.skip(1).flat_map(|h| made(h, Kind::Rect, first)));
        batch
    };
    let refused = refuse(&mut document, &all(1, ELEMENTS + 1));
    assert_eq!(refused, over(Bound::Elements, ELEMENTS, 2 * ELEMENTS));
    let price = keep(&mut document, &all(1, ELEMENTS));
    assert_eq!(document.elements(), ELEMENTS);
    // Those that lie nowhere count too.
    keep(&mut document, &[remove(2), create(2, Kind::Rect)]);
    let refused = refuse(&mut document, &[create(9_000, Kind::Rect)]);
    assert_eq!(refused, over(Bound::Elements, ELEMENTS, 0));
    // All of them for as many others in one batch, but not twice. A few more
    // fit, since the table has a page for the root.
    let other = [vec![remove(1), remove(2)], all(10_001, ELEMENTS)].concat();
    let twice = [other.clone(), vec![remove(10_001)], all(1, 64)].concat();
    let refused = refuse(&mut document, &twice);
    assert_eq!(
        refused,
        over(Bound::Elements, ELEMENTS, other.len() + 1 + 2 * 63)
    );
    // It may have one more page, when they don't lie as closely as before.
    let more = keep(&mut document, &other).octets - price.octets;
    assert!(more < price.octets / 100, "{more}");
    assert_eq!(document.elements(), ELEMENTS);
}

fn a_path(pieces: usize) -> Vec<Segment> {
    let mut path = vec![Segment::Line(p(3.0, 4.0)); pieces];
    path[0] = Segment::Move(p(1.0, 2.0));
    path
}

/// The elements here lie nowhere, so that nothing is ever drawn.
#[test]
fn pieces_of_a_path() {
    let mut document = Document::new(SCREEN, true);
    let of_one = over(Bound::Pieces, PIECES_OF_ONE, 1);
    let one = |document: &mut Document, path: &[Segment], fits| {
        let batch = [
            create(1, Kind::Path),
            set(1, Attribute::Path(List::new(path))),
        ];
        if fits {
            keep(document, &batch);
            keep(document, &[remove(1)]);
        } else {
            assert_eq!(refuse(document, &batch), of_one);
        }
    };
    one(&mut document, &a_path(PIECES_OF_ONE), true);
    one(&mut document, &a_path(PIECES_OF_ONE + 1), false);
    // An arc is as much as four curves.
    let mut arcs = a_path(PIECES_OF_ONE - 3);
    arcs[7] = Segment::Arc {
        rx: n(1.0),
        ry: n(1.0),
        turn: n(0.0),
        large: false,
        sweep: false,
        end: p(0.0, 0.0),
    };
    one(&mut document, &arcs, true);
    arcs.push(Segment::Close);
    one(&mut document, &arcs, false);
    // Points have the line that closes them.
    let points = vec![Point::default(); PIECES_OF_ONE];
    let of = |count: usize| {
        [
            create(1, Kind::Polygon),
            set(1, Attribute::Points(List::new(&points[..count]))),
        ]
    };
    keep(&mut document, &of(PIECES_OF_ONE - 1));
    keep(&mut document, &[remove(1)]);
    assert_eq!(refuse(&mut document, &of(PIECES_OF_ONE)), of_one);

    // Of all together, and again once some are gone.
    let largest = a_path(PIECES_OF_ONE);
    let path = |element: Handle, path| set(element, Attribute::Path(List::new(path)));
    let count = (PIECES / PIECES_OF_ONE) as Handle;
    for handle in 1..=count {
        let batch = [create(handle, Kind::Path), path(handle, &largest)];
        keep(&mut document, &batch);
    }
    let small = a_path(1);
    let more = [create(9, Kind::Path), path(9, &small)];
    assert_eq!(refuse(&mut document, &more), over(Bound::Pieces, PIECES, 1));
    keep(&mut document, &[path(2, &largest)]);
    keep(&mut document, &[path(2, &small)]);
    keep(&mut document, &more);
    let refused = refuse(&mut document, &[path(2, &largest)]);
    assert_eq!(refused, over(Bound::Pieces, PIECES, 0));
    keep(&mut document, &[remove(3), path(2, &largest)]);
}

#[test]
fn octets_of_text() {
    let mut document = Document::new(SCREEN, true);
    let long = "\u{e9}".repeat(TEXT_OF_ONE / 2);
    let longer = format!("{long}a");
    let count = (TEXT / TEXT_OF_ONE) as Handle;
    for handle in 1..=count {
        let batch = [create(handle, Kind::Desc), text(handle, &long)];
        keep(&mut document, &batch);
    }
    let refused = refuse(&mut document, &[text(1, &longer)]);
    assert_eq!(refused, over(Bound::Text, TEXT_OF_ONE, 0));
    keep(&mut document, &[create(0xffff, Kind::Text)]);
    let refused = refuse(&mut document, &[text(0xffff, "a")]);
    assert_eq!(refused, over(Bound::Text, TEXT, 0));
    keep(&mut document, &[remove(1), text(0xffff, &long)]);
    assert_eq!(document.look(0xffff).unwrap().text, long);
}

#[test]
fn rules_and_classes() {
    let mut document = Document::new(SCREEN, true);
    let classes: Vec<u32> = (0..CLASSES as u32 + 1).collect();
    let sets = [Attribute::Fill(RED)];
    let rule = |count| Rule {
        kind: None,
        id: None,
        classes: List::new(&classes[..count]),
        sets: List::new(&sets),
    };
    let mut rules = vec![rule(1); RULES];
    rules[9] = rule(CLASSES);
    keep(&mut document, &[Op::Sheet(List::new(&rules))]);
    rules.push(rule(1));
    let refused = refuse(&mut document, &[Op::Sheet(List::new(&rules))]);
    assert_eq!(refused, over(Bound::Rules, RULES, 0));
    let rules = [rule(CLASSES + 1)];
    let refused = refuse(&mut document, &[Op::Sheet(List::new(&rules))]);
    assert_eq!(refused, over(Bound::Classes, CLASSES, 0));

    keep(&mut document, &made(1, Kind::Rect, ROOT));
    let of = |count| set(1, Attribute::Class(List::new(&classes[..count])));
    let refused = refuse(&mut document, &[of(CLASSES + 1)]);
    assert_eq!(refused, over(Bound::Classes, CLASSES, 0));
    keep(&mut document, &[of(CLASSES)]);
    assert_eq!(document.look(1).unwrap().drawn.unwrap().style.fill, RED);
}

/// Elements times rules: what a tiny batch can ask for, since a change above
/// all of them works out every style again.
#[test]
fn elements_times_rules() {
    let rule = Rule {
        kind: Some(Kind::Rect),
        id: None,
        classes: List::EMPTY,
        sets: List::EMPTY,
    };
    let rules = [rule; RULES];
    let sheet = |count: usize| Op::Sheet(List::new(&rules[..count]));
    let some = |from: Handle, count: usize| -> Vec<Op<'static>> {
        let handles = (from..).take(count);
        handles.flat_map(|h| made(h, Kind::Rect, ROOT)).collect()
    };
    let past = |at| over(Bound::Styled, STYLED, at);
    let most = STYLED / RULES;
    assert!(most < ELEMENTS);
    let mut document = Document::new(SCREEN, true);
    keep(&mut document, &some(1, most));
    keep(&mut document, &[sheet(RULES)]);
    // An element more. It counts where it lies nowhere too.
    assert_eq!(refuse(&mut document, &[create(9_000, Kind::Rect)]), past(1));
    // It is looked at when all operations are done, so their order doesn't
    // matter.
    let both = [create(9_000, Kind::Rect), remove(1)];
    keep(&mut document, &both);
    keep(&mut document, &[create(1, Kind::Rect), sheet(RULES - 1)]);
    assert_eq!(refuse(&mut document, &[sheet(RULES)]), past(1));
    // A full document has fewer rules.
    let mut document = Document::new(SCREEN, true);
    let mut batch = some(1, ELEMENTS);
    batch.push(sheet(STYLED / ELEMENTS));
    keep(&mut document, &batch);
    let refused = refuse(&mut document, &[sheet(STYLED / ELEMENTS + 1)]);
    assert_eq!(refused, past(1));
}

/// A large group that goes to and fro between two levels.
#[test]
fn elements_that_moves_take_along() {
    let mut document = Document::new(SCREEN, true);
    let below = ELEMENTS / 2;
    let mut batch = made(1, Kind::Group, ROOT).to_vec();
    batch.extend(made(2, Kind::Group, ROOT));
    batch.extend((3..).take(below).flat_map(|h| made(h, Kind::Rect, 2)));
    keep(&mut document, &batch);
    let mut batch = [insert(2, 1), insert(2, ROOT)].repeat(MOVED / below);
    keep(&mut document, &batch);
    batch.push(insert(2, 1));
    let refused = refuse(&mut document, &batch);
    assert_eq!(refused, over(Bound::Moved, MOVED, batch.len() - 1));
    // Each batch has all of it again.
    batch.pop();
    keep(&mut document, &batch);
}

#[test]
fn work() {
    let mut document = Document::new(SCREEN, true);
    let mixed = Ink::Color(Color::rgba(1, 2, 3, 4));
    let one = |handle: Handle| {
        let mut batch = rect(handle, ROOT, 0.0, 0.0, 1000.0, 600.0).to_vec();
        batch.push(set(handle, Attribute::Fill(mixed)));
        batch
    };
    let mut last = 0;
    let mut count = 0;
    let refused = loop {
        count += 1;
        let batch = one(count);
        if last + (last / u64::from(count)) + 2 > WORK {
            break refuse(&mut document, &batch);
        }
        last = keep(&mut document, &batch).work;
        assert_eq!(document.work(), last);
    };
    assert_eq!(refused, over(Bound::Work, WORK as usize, 7));
    assert!(last <= WORK && last * 101 / 100 + 100 > WORK, "{last}");
    // A wider screen shows more of each and takes it past the limit. Then it
    // may stay as it is or get cheaper, though it is still past it.
    let wide = Size {
        width: 1000,
        height: 600,
    };
    document.resize(wide, &Uneven);
    let past = document.work();
    assert!(past > WORK * 6 / 5, "{past}");
    assert_eq!(keep(&mut document, &[set(1, Attribute::Id(1))]).work, past);
    let height = |v| set(1, Attribute::Height(n(v)));
    let less = keep(&mut document, &[height(1.0)]).work;
    assert!(WORK < less && less < past, "{less}");
    let refused = refuse(&mut document, &[height(300.0)]);
    assert_eq!(refused, over(Bound::Work, WORK as usize, 1));
}

/// A shape pays for its pixels on the screen, however far it goes.
#[test]
fn what_is_out_of_sight_costs_a_look() {
    let mut document = Document::new(SCREEN, true);
    let empty = document.work();
    keep(&mut document, &rect(1, ROOT, 0.0, 0.0, 800.0, 600.0));
    let full = document.work();
    keep(
        &mut document,
        &rect(2, ROOT, 900.0, 0.5, 400_000.0, 400_000.0),
    );
    assert!(document.work() <= full + 1);
    keep(
        &mut document,
        &[
            set(1, Attribute::X(n(-400_000.0))),
            set(1, Attribute::Y(n(-400_000.0))),
            set(1, Attribute::Width(n(500_000.0))),
            set(1, Attribute::Height(n(500_000.0))),
        ],
    );
    assert!(document.work() <= full + 1);
    assert!(full > empty);
}

#[test]
fn a_side_of_the_document() {
    let size = |width, height| Size { width, height };
    let mut document = Document::new(size(u32::MAX, 5), true);
    assert_eq!(document.size(), size(16_384, 5));
    document.resize(size(16_384, 16_385), &Uneven);
    assert_eq!(document.size(), size(16_384, 16_384));
    document.resize(size(0, 0), &Uneven);
    assert_eq!((document.size(), document.work()), (size(0, 0), 1));
}
