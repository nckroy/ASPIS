// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree: which numbers are there, what may lie in what, and in which
//! order.

mod common;

use aspis_svg::{
    Attribute, Bound, Document, Handle, Kind, Name, Op, Problem, ROOT, Refused, limits::LEVELS,
};
use common::{
    SCREEN, before, create, insert, keep, made, model, n, rect, refuse, remove, set, text,
};

fn bad(problem: Problem, at: u32, element: Handle) -> Refused {
    Refused::Bad {
        problem,
        at,
        element: Some(element),
    }
}

fn children(document: &Document, handle: Handle) -> Vec<Handle> {
    document.children(handle).collect()
}

/// Every operation that names `element`, where it is of the kind `Group`.
fn all_on(element: Handle, other: Handle) -> Vec<Op<'static>> {
    vec![
        set(element, Attribute::Id(1)),
        Op::Unset {
            element,
            name: Name::Fill,
        },
        text(element, "a"),
        insert(element, ROOT),
        insert(other, element),
        before(other, ROOT, element),
        remove(element),
    ]
}

#[test]
fn a_number_that_is_missing_removed_or_there_twice() {
    let mut document = Document::new(SCREEN, true);
    keep(&mut document, &rect(1, ROOT, 0.0, 0.0, 9.0, 9.0));
    let missing = |document: &mut Document, whom: Handle, first: &[Op<'_>]| {
        for op in all_on(whom, 1) {
            let mut batch = first.to_vec();
            batch.push(op);
            let refused = refuse(document, &batch);
            let at = first.len() as u32;
            assert_eq!(
                (
                    refused.at(),
                    matches!(
                        refused,
                        Refused::Bad {
                            problem: Problem::NoSuchElement,
                            ..
                        }
                    )
                ),
                (at, true),
                "{op:?}: {refused:?}"
            );
        }
    };
    missing(&mut document, 7, &[]);
    // Removed before, by itself or with what it lay in, in the same batch.
    keep(&mut document, &made(7, Kind::Group, ROOT));
    keep(&mut document, &made(8, Kind::Group, 7));
    missing(&mut document, 7, &[remove(7)]);
    missing(&mut document, 8, &[remove(7)]);
    // And in one before.
    keep(&mut document, &[remove(7)]);
    missing(&mut document, 7, &[]);
    missing(&mut document, 8, &[]);

    // There already: from before, from this batch, and the root.
    let twice = |at, whom| bad(Problem::ElementExists, at, whom);
    assert_eq!(refuse(&mut document, &[create(1, Kind::Rect)]), twice(0, 1));
    let batch = [create(7, Kind::Rect), create(7, Kind::Group)];
    assert_eq!(refuse(&mut document, &batch), twice(1, 7));
    let root = [create(ROOT, Kind::Group)];
    assert_eq!(refuse(&mut document, &root), twice(0, ROOT));

    // A number is free as soon as its element is gone.
    let batch = [remove(1), create(1, Kind::Circle), insert(1, ROOT)];
    keep(&mut document, &batch);
    assert_eq!(document.look(1).unwrap().kind, Kind::Circle);
    assert_eq!(
        (document.elements(), children(&document, ROOT)),
        (1, vec![1])
    );
}

#[test]
fn an_element_never_lies_in_itself() {
    let mut document = Document::new(SCREEN, true);
    for handle in 1..=4 {
        keep(&mut document, &made(handle, Kind::Group, handle - 1));
    }
    let lp = |at, whom| bad(Problem::Loop, at, whom);
    assert_eq!(refuse(&mut document, &[insert(1, 1)]), lp(0, 1));
    assert_eq!(refuse(&mut document, &[insert(1, 4)]), lp(0, 1));
    assert_eq!(refuse(&mut document, &[insert(3, 4)]), lp(0, 3));
    // Two that lie nowhere, one in the other, and then the other way.
    let batch = [
        create(8, Kind::Group),
        create(9, Kind::Group),
        insert(8, 9),
        insert(9, 8),
    ];
    assert_eq!(refuse(&mut document, &batch), lp(3, 9));
    // First out of the way, and then it is none: 4 goes above 1.
    keep(&mut document, &[insert(4, ROOT), insert(1, 4)]);
    assert_eq!(document.look(1).unwrap().parent, Some(4));
    assert_eq!(children(&document, 3), []);
}

/// A chain of groups, each in the one before, the first in `into`.
fn chain(first: Handle, count: usize, into: Handle) -> Vec<Op<'static>> {
    (0..count as Handle)
        .flat_map(|i| {
            let above = if i == 0 { into } else { first + i - 1 };
            made(first + i, Kind::Group, above)
        })
        .collect()
}

#[test]
fn no_element_lies_too_deep_not_even_for_a_moment() {
    let over = |at| Refused::Over {
        bound: Bound::Levels,
        maximum: LEVELS as u64,
        at,
    };
    let mut document = Document::new(SCREEN, true);
    let batch = chain(100, LEVELS + 1, ROOT);
    assert_eq!(refuse(&mut document, &batch), over(2 * LEVELS as u32 + 1));
    keep(&mut document, &batch[..2 * LEVELS]);
    // One that lies nowhere has the same number of levels.
    let batch = [&[create(200, Kind::Group)][..], &chain(201, LEVELS, 200)].concat();
    assert_eq!(refuse(&mut document, &batch), over(2 * LEVELS as u32));
    let top = [
        &[create(200, Kind::Group)][..],
        &chain(201, LEVELS - 1, 200),
    ]
    .concat();
    keep(&mut document, &top);
    keep(&mut document, &[insert(200, ROOT)]);
    // What lies in an element counts when it moves: 4 levels fit below the
    // 28th, and 5 don't.
    keep(&mut document, &chain(300, 5, ROOT));
    assert_eq!(refuse(&mut document, &[insert(300, 127)]), over(0));
    keep(&mut document, &[insert(301, 127)]);
    assert_eq!(document.look(301).unwrap().parent, Some(127));
    // Too deep on the way is too deep, though it is put right afterward.
    let batch = [insert(301, 128), insert(301, ROOT)];
    assert_eq!(refuse(&mut document, &batch), over(0));
    // Up, and to another place at the same level, always fits.
    keep(&mut document, &[insert(131, ROOT), insert(131, 130)]);
}

#[test]
fn children_are_in_the_order_that_was_asked_for() {
    let mut document = Document::new(SCREEN, true);
    for handle in 1..=4 {
        keep(&mut document, &made(handle, Kind::Rect, ROOT));
    }
    keep(&mut document, &made(9, Kind::Group, ROOT));
    let not_allowed = |at, whom| bad(Problem::NotAllowed, at, whom);
    assert_eq!(children(&document, ROOT), [1, 2, 3, 4, 9]);
    keep(&mut document, &[before(4, ROOT, 1)]);
    assert_eq!(children(&document, ROOT), [4, 1, 2, 3, 9]);
    // Before the one that is after it already, and to the end.
    keep(&mut document, &[before(4, ROOT, 1), insert(2, ROOT)]);
    assert_eq!(children(&document, ROOT), [4, 1, 3, 9, 2]);
    keep(&mut document, &[insert(1, 9), before(3, 9, 1)]);
    assert_eq!(children(&document, ROOT), [4, 9, 2]);
    assert_eq!(children(&document, 9), [3, 1]);
    // Before itself, or before one that lies elsewhere.
    let batch = [before(4, ROOT, 4)];
    assert_eq!(refuse(&mut document, &batch), not_allowed(0, 4));
    let batch = [before(4, ROOT, 3)];
    assert_eq!(refuse(&mut document, &batch), not_allowed(0, 4));
    keep(&mut document, &[remove(9)]);
    assert_eq!(
        (children(&document, ROOT), document.elements()),
        (vec![4, 2], 2)
    );
}

#[test]
fn the_root_is_nobodys_to_make_move_or_remove() {
    let mut document = Document::new(SCREEN, true);
    keep(&mut document, &made(1, Kind::Group, ROOT));
    let not_allowed = |whom| bad(Problem::NotAllowed, 0, whom);
    for op in [insert(ROOT, 1), remove(ROOT), create(2, Kind::Svg)] {
        let refused = refuse(&mut document, &[op]);
        assert!([not_allowed(ROOT), not_allowed(2)].contains(&refused));
    }
}

#[test]
fn what_may_lie_in_what_and_which_attributes_a_kind_has() {
    let mut document = Document::new(SCREEN, true);
    let kinds = Kind::ALL.iter().filter(|k| **k != Kind::Svg);
    for (i, kind) in kinds.clone().enumerate() {
        keep(&mut document, &[create(i as u32 + 1, *kind)]);
    }
    let handle = |kind: Kind| u32::from(kind.number());
    for parent in Kind::ALL {
        for child in kinds.clone() {
            // Another one of its kind, since none may lie in itself.
            let batch = [create(99, *child), insert(99, handle(*parent))];
            if model::may_lie(*child, *parent) {
                drop(
                    document
                        .prepare(&batch[..], common::ANY, &common::letters::Uneven)
                        .unwrap(),
                );
            } else {
                let refused = refuse(&mut document, &batch);
                assert_eq!(
                    refused,
                    bad(Problem::NotAllowed, 1, 99),
                    "{child:?} in {parent:?}"
                );
            }
        }
        for name in Name::ALL {
            let batch = [Op::Unset {
                element: handle(*parent),
                name: *name,
            }];
            let is = document
                .prepare(&batch[..], common::ANY, &common::letters::Uneven)
                .is_ok();
            let has = name.is_style()
                || matches!(name, Name::Id | Name::Class)
                || model::names_of(*parent).contains(name);
            assert_eq!(is, has, "{name:?} of {parent:?}");
        }
        let words = matches!(parent, Kind::Text | Kind::Tspan | Kind::Title | Kind::Desc);
        let batch = [text(handle(*parent), "a")];
        let is = document
            .prepare(&batch[..], common::ANY, &common::letters::Uneven)
            .is_ok();
        assert_eq!(is, words, "text of {parent:?}");
    }
}

/// Only a screen's root document shows surfaces, and it tells of those that
/// can be seen, the lowest first.
#[test]
fn surfaces_are_shown_by_the_root_document_alone() {
    let mut document = Document::new(SCREEN, false);
    let refused = refuse(&mut document, &[create(1, Kind::Surface)]);
    assert_eq!(refused, bad(Problem::NotAllowed, 0, 1));

    let mut document = Document::new(SCREEN, true);
    let surface = |element: Handle, into: Handle, x: f64, number: u64| {
        let at = [
            set(element, Attribute::X(n(x))),
            set(element, Attribute::Width(n(100.0))),
            set(element, Attribute::Height(n(50.5))),
            set(element, Attribute::Surface(number)),
        ];
        [&made(element, Kind::Surface, into)[..], &at].concat()
    };
    keep(&mut document, &made(1, Kind::Group, ROOT));
    keep(&mut document, &surface(2, ROOT, 10.0, 1 << 40));
    keep(&mut document, &surface(3, 1, 0.0, 7));
    keep(&mut document, &surface(4, 1, 5.0, 7));
    // Those that aren't seen: one that lies nowhere, and one without a width.
    let mut nowhere = surface(5, ROOT, 0.0, 8);
    nowhere.remove(1);
    keep(&mut document, &nowhere);
    keep(&mut document, &surface(6, ROOT, 0.0, 9));
    keep(&mut document, &[set(6, Attribute::Width(n(0.0)))]);
    let placed = |document: &Document| {
        let mut all = Vec::new();
        document.placed(&mut |p| all.push((p.element, p.surface, p.covers)));
        all
    };
    let there = [
        (3, 7, common::r(0, 0, 100, 51)),
        (4, 7, common::r(5, 0, 105, 51)),
        (2, 1 << 40, common::r(10, 0, 110, 51)),
    ];
    assert_eq!(placed(&document), there);
    let hidden = Attribute::Visibility(aspis_svg::Visibility::Hidden);
    keep(&mut document, &[set(3, hidden)]);
    assert_eq!(placed(&document), there[1..]);
    let none = Attribute::Display(aspis_svg::Display::None);
    keep(&mut document, &[set(1, none)]);
    assert_eq!(placed(&document), there[2..]);
}
