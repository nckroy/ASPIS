// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The box that a document keeps for a shape holds every pixel that the
//! drawing library can touch for it.

mod common;

use aspis_raster::{Num, PixelRect, Raster, Renderer};
use aspis_svg::{Attribute, Document, Ink, Kind, Name, ROOT, Size};
use common::{
    ANY, RED, Random,
    change::{Change, Value, with_ops},
    letters::Uneven,
    model::{Model, names_of},
    n, random, runs, try_keep,
};

fn holds(outer: PixelRect, inner: PixelRect) -> bool {
    inner.is_empty() || outer.union(&inner) == outer
}

const SIZE: Size = Size {
    width: 500,
    height: 500,
};

/// An element 1 of a random kind with all that it can have, in a group 2 with
/// a transform, whose stroke is one that can be drawn.
fn one(r: &mut Random) -> Vec<Change> {
    let kinds = [
        Kind::Rect,
        Kind::Rect,
        Kind::Line,
        Kind::Circle,
        Kind::Ellipse,
        Kind::Polyline,
        Kind::Polygon,
        Kind::Path,
    ];
    let kind = r.of(&kinds);
    let mut batch = vec![Change::Create(2, Kind::Group), Change::Create(1, kind)];
    for name in names_of(kind) {
        if !r.one_in(8) {
            batch.push(Change::Set(1, random::value(r, *name)));
        }
    }
    let style = |a| Change::Set(1, Value::Plain(a));
    if kind == Kind::Line {
        // Along the axis.
        batch.push(style(Attribute::Y1(n(7.25))));
        batch.push(style(Attribute::Y2(n(7.25))));
    }
    if kind == Kind::Rect && r.one_in(2) {
        batch.push(Change::Unset(1, Name::Ry));
    }
    if matches!(kind, Kind::Rect | Kind::Line) {
        batch.push(style(Attribute::Stroke(RED)));
        let width = Num::from_raw(r.within(0, 40_000) as i32);
        batch.push(style(Attribute::StrokeWidth(width)));
        if r.one_in(2) {
            batch.push(style(Attribute::Fill(Ink::None)));
        }
    }
    batch.push(Change::Set(2, random::value(r, Name::Transform)));
    batch.push(Change::Insert(1, 2, None));
    batch.push(Change::Insert(2, ROOT, None));
    batch
}

#[test]
fn a_box_holds_the_bounds_of_random_shapes_and_strokes() {
    let raster = Raster::new().unwrap();
    let mut r = Random(99);
    let (mut fills, mut strokes, mut turned, mut exact) = (0u64, 0u64, 0u64, 0u64);
    let runs = runs(12_000);
    for round in 0..runs {
        let batch = one(&mut r);
        let mut model = Model::new(SIZE, true);
        if model.batch(&batch).is_err() {
            continue;
        }
        let mut document = Document::new(SIZE, true);
        with_ops(&batch, |ops| {
            try_keep(&mut document, ops, ANY, &Uneven).unwrap();
        });
        let drawn = document.look(1).unwrap().drawn.unwrap();
        let Some(place) = drawn.place else {
            assert!(drawn.covers_all.is_empty());
            continue;
        };
        let outlines = model.outlines(&model.elements[&1], &drawn.style).unwrap();
        let [fill, stroke] = outlines;
        let fill = fill.filter(|_| drawn.style.fill != Ink::None);
        let mut both = PixelRect::EMPTY;
        for (path, count) in [(fill, &mut fills), (stroke, &mut strokes)] {
            let Some(path) = path else { continue };
            let bounds = raster.bounds(&path, &place);
            assert!(
                holds(drawn.covers, bounds),
                "round {round}: {:?} doesn't hold {bounds:?} of {batch:?}",
                drawn.covers
            );
            *count += u64::from(!bounds.is_empty());
            both = both.union(&bounds);
        }
        exact += u64::from(both == drawn.covers);
        turned += u64::from(place.b.raw() != 0 && !both.is_empty());
    }
    // It has met enough of each, and the boxes aren't just large.
    let met = (fills, strokes, turned, exact);
    assert!(
        fills > 3_000 && strokes > 1_000 && turned > 1_500,
        "{met:?}"
    );
    assert!(exact > 3_000, "{met:?}");
}
