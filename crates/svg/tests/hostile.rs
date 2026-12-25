// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worst that a client can ask for, in counted steps and never in time.
//!
//! The bound is a sum: so much for each operation, for each element, and for
//! each pair of an element and a rule when all styles are worked out again. No
//! batch costs the product of operations and elements.

mod common;

use aspis_svg::{
    Attribute, Batch, Document, Handle, Kind, List, Op, ROOT, Rule, Step, TextAnchor,
    batch::{Written, write},
    limits::{ELEMENTS, LEVELS, MOVED, RULES, STYLED, WORK},
};
use common::{ANY, RED, SCREEN, create, insert, keep, letters::Uneven, made, n, remove, set, text};

/// The most octets of one batch (`aspis.surface`).
const BATCH: usize = 64 * 1024;

/// Steps for an operation: three look-ups of at most 33, three ways up of at
/// most 33, and two that tell those above.
const EACH_OP: u64 = 9 * 33;
/// Steps for an element: once each for a walk down, for its text's three
/// walks, for its shape or its letters, and on the way back.
const EACH_ELEMENT: u64 = 8;

/// As many operations as fit in a batch.
fn fill<'a>(mut op: impl FnMut(usize) -> Op<'a>) -> Vec<Op<'a>> {
    // The first two may be of two kinds.
    let each = write(&[op(0), op(1)]).len();
    let ops: Vec<_> = (0..2 * (BATCH / each)).map(&mut op).collect();
    assert!(write(&ops).len() <= BATCH);
    ops
}

/// Does a batch, takes it back, does it again and keeps it, each within the
/// bound, which has `more` steps for what the batch brings itself.
fn within(document: &mut Document, batch: &[Op<'_>], rules: usize, more: u64) -> u64 {
    let elements = document.elements() as u64 + batch.len() as u64;
    let bound = batch.len() as u64 * EACH_OP + elements * (EACH_ELEMENT + rules as u64) + more;
    let octets = write(batch);
    let mut most = 0;
    for kept in [false, true] {
        let before = document.steps();
        let prepared = document.prepare(&Written(&octets), ANY, &Uneven).unwrap();
        let price = prepared.price();
        if kept {
            prepared.keep();
        } else {
            drop(prepared);
        }
        let all = document.steps() - before;
        assert!(price.steps <= all);
        assert!(price.steps <= bound, "{} of {bound}", price.steps);
        // To keep it or to take it back is no dearer than doing it.
        assert!(all <= 2 * bound, "{all} of twice {bound}");
        most = most.max(all);
    }
    most
}

/// A full tree: groups in groups as deep as they go, with the rest in them.
fn full(number: impl Fn(u32) -> Handle, kind: Kind) -> Document {
    tree(ELEMENTS, number, kind)
}

/// The same with so many elements.
fn tree(count: usize, number: impl Fn(u32) -> Handle, kind: Kind) -> Document {
    let mut document = Document::new(SCREEN, true);
    let mut batch = Vec::new();
    let deep = LEVELS as u32 - 1;
    for i in 0..count as u32 {
        let (kind, into) = match i {
            0 => (Kind::Group, ROOT),
            _ if i < deep => (Kind::Group, number(i - 1)),
            _ => (kind, number(i % deep)),
        };
        batch.extend(made(number(i), kind, into));
    }
    keep(&mut document, &batch);
    assert_eq!(document.elements(), count);
    document
}

#[test]
fn a_batch_of_transforms_on_a_full_tree() {
    let mut document = full(|i| i + 1, Kind::Rect);
    let steps = [Step::Rotate(n(1.0))];
    // All on the element that everything lies in, and one on each.
    let whom: [fn(usize) -> Handle; 2] = [|_| 1, |i| i as Handle + 1];
    for whom in whom {
        let batch = fill(|i| set(whom(i), Attribute::Transform(List::new(&steps))));
        assert!(batch.len() > 3_000);
        within(&mut document, &batch, 0, 0);
    }
}

#[test]
fn as_many_rules_as_there_can_be_for_as_many_elements() {
    let classes: Vec<u32> = (0..16).collect();
    let sets = [Attribute::Fill(RED)];
    let rule = Rule {
        kind: Some(Kind::Rect),
        id: None,
        classes: List::new(&classes[..5]),
        sets: List::new(&sets),
    };
    // As many elements as there can be, and as many rules.
    for count in [STYLED / ELEMENTS, RULES] {
        let elements = STYLED / count;
        let mut document = tree(elements, |i| i + 1, Kind::Rect);
        let rules = vec![rule; count];
        // Only the last sheet of a batch is worked out.
        let sheet = Op::Sheet(List::new(&rules));
        let times = BATCH / write(&[sheet]).len();
        assert!(times >= 4);
        let batch = vec![sheet; times];
        let took = within(&mut document, &batch, count, (times * count) as u64);
        assert!(took > STYLED as u64);
        // And styles that are handed on to all.
        let batch = fill(|_| set(1, Attribute::Class(List::new(&classes))));
        within(&mut document, &batch, count, 0);
        // The least that a client can say for it. It is that limit, and the
        // elements, and not the product of the two limits.
        let batch = [set(ROOT, Attribute::Fill(RED))];
        let took = within(&mut document, &batch, count, 0);
        assert!(took <= 2 * (STYLED + 9 * ELEMENTS) as u64, "{took}");
    }
}

/// Numbers that lie on one way of the index, whichever bits it looks at.
#[test]
fn numbers_that_are_chosen_to_collide() {
    let numbers: [fn(u32) -> Handle; 3] = [
        |i| (i + 1) << 18,
        |i| (i + 1).reverse_bits(),
        |i| if i < 31 { 2 << i } else { 2 * i + 1 },
    ];
    for number in numbers {
        let mut document = full(number, Kind::Rect);
        let last = number(ELEMENTS as u32 - 1);
        let batch = fill(|_| set(last, Attribute::Id(1)));
        assert!(batch.len() > 6_000);
        within(&mut document, &batch, 0, 0);
        // Away and back again.
        let batch = fill(|i| {
            let handle = number((ELEMENTS - 1 - i / 2) as u32);
            if i % 2 == 0 {
                remove(handle)
            } else {
                create(handle, Kind::Rect)
            }
        });
        within(&mut document, &batch, 0, 0);
    }
}

#[test]
fn moves_that_take_much_along() {
    let mut document = full(|i| i + 1, Kind::Rect);
    // The largest group that still fits a level deeper, up and down.
    let mut batch = vec![remove(LEVELS as Handle - 1), create(1 << 20, Kind::Group)];
    batch.push(insert(1 << 20, ROOT));
    keep(&mut document, &batch);
    let below = document.elements();
    let batch = [insert(1, 1 << 20), insert(1, ROOT)].repeat(MOVED / below);
    within(&mut document, &batch, 0, MOVED as u64);
    // To another place at the same level takes nothing along.
    let batch = fill(|_| insert(1, ROOT));
    within(&mut document, &batch, 0, 0);
}

/// A single text with a full table of `tspan`s, each a part of its own.
#[test]
fn a_text_is_laid_out_once() {
    let mut document = Document::new(SCREEN, true);
    let mut batch = made(1, Kind::Text, ROOT).to_vec();
    batch.push(set(1, Attribute::TextAnchor(TextAnchor::End)));
    for i in 2..=ELEMENTS as Handle {
        batch.extend(made(i, Kind::Tspan, 1));
        // Out of sight, so that it is no matter of what drawing costs.
        batch.push(set(i, Attribute::X(n(-9_000.0))));
        batch.push(text(i, "a"));
    }
    keep(&mut document, &batch);
    let batch = fill(|i| text(i as Handle % ELEMENTS as Handle + 1, "a word"));
    assert!(batch.len() > 4_000);
    within(&mut document, &batch, 0, 0);
    let batch = fill(|i| set(1, Attribute::X(n(-90_000.0 - i as f64))));
    within(&mut document, &batch, 0, 0);
    let long = "a ".repeat(2_048);
    let batch = vec![text(1, &long); BATCH / write(&[text(1, &long)]).len()];
    within(&mut document, &batch, 0, BATCH as u64);
}

/// Twice the operations on twice the elements take twice the steps, not four
/// times.
#[test]
fn steps_grow_with_the_sum() {
    let steps = |size: usize| {
        let mut document = Document::new(SCREEN, true);
        let mut batch = made(1, Kind::Group, ROOT).to_vec();
        batch.extend((2..=size as Handle).flat_map(|h| made(h, Kind::Rect, 1)));
        keep(&mut document, &batch);
        let batch: Vec<_> = (1..=size as Handle)
            .map(|h| set(h, Attribute::Id(1)))
            .collect();
        within(&mut document, &batch, 0, 0) as f64
    };
    let (half, full) = (steps(ELEMENTS / 2), steps(ELEMENTS));
    assert!(full / half < 2.3, "{half} and {full}");
}

/// A refused batch costs no more than one that is done and taken back.
#[test]
fn a_batch_that_fails_at_its_end() {
    let mut document = full(|i| i + 1, Kind::Rect);
    let mut batch = fill(|i| remove((ELEMENTS - i / 2) as Handle + i as Handle % 2 * 9_000_000));
    batch.retain(|op| !matches!(op, Op::Remove { element } if *element > 9_000));
    batch.push(remove(1 << 30));
    let before = document.steps();
    let refused = document.prepare(&batch[..], ANY, &Uneven).err().unwrap();
    assert_eq!(refused.at(), Batch::end(&batch[..]) - 1);
    let took = document.steps() - before;
    let bound = 2 * (batch.len() as u64 * EACH_OP + ELEMENTS as u64 * EACH_ELEMENT);
    assert!(took <= bound, "{took} of {bound}");
    assert_eq!(document.elements(), ELEMENTS);
    assert!(document.work() <= WORK);
}
