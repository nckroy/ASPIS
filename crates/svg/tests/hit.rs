// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which element is at a place.

mod common;

use aspis_raster::{FillRule, Num, PixelRect, Point, Raster, Renderer};
use aspis_svg::{
    Attribute, Document, Hit, Ink, Inside, Kind, Name, ROOT, Size, Style, Tools, Visibility,
    limits::WORK,
};
use common::{
    ANY, RED, Random, SCREEN,
    change::with_ops,
    draw::{Inked, surface_of},
    keep,
    letters::Uneven,
    made,
    model::{Model, Seen},
    n, p, random, rect, runs, set, text, try_keep,
};

/// The model's way: each element that is seen, from the last one drawn.
fn topmost(model: &Model, raster: &mut Raster, x: i32, y: i32) -> Option<(u32, Option<u64>)> {
    let seen = model.seen(&Uneven);
    let pixel = PixelRect::new(x, y, x + 1, y + 1);
    let mut covers = |path: &aspis_raster::Path, one: &Seen, rule: FillRule| {
        let mut cover = [0];
        let place = one.place.unwrap();
        (raster.cover_path(path, &place, rule, pixel, &mut cover)).unwrap();
        cover[0] >= 128
    };
    let there = |handle: &u32| {
        let (element, Some(one)) = (&model.elements[handle], seen.get(handle)) else {
            return false;
        };
        let style: &Style = &one.style;
        if one.place.is_none() || style.visibility != Visibility::Visible {
            return false;
        }
        if matches!(element.kind, Kind::Surface | Kind::Text | Kind::Tspan) {
            return one.covers.contains(&pixel);
        }
        let [fill, stroke] = model.outlines(element, style).unwrap();
        fill.is_some_and(|path| style.fill != Ink::None && covers(&path, one, style.fill_rule))
            || stroke.is_some_and(|path| covers(&path, one, FillRule::NonZero))
    };
    let handle = model.order().into_iter().rev().find(there)?;
    let element = &model.elements[&handle];
    let surface = element.set.get(&Name::Surface).map_or(0, surface_of);
    Some((handle, (element.kind == Kind::Surface).then_some(surface)))
}

#[test]
fn a_hit_is_the_models() {
    let size = Size {
        width: 200,
        height: 150,
    };
    let mut raster = Raster::new().unwrap();
    let mut tools = Tools::new(Inked::default()).unwrap();
    let (mut some, mut none, mut surfaces) = (0, 0, 0);
    let runs = runs(40);
    for seed in 0..runs {
        let mut r = Random(seed);
        let mut model = Model::new(size, true);
        let mut document = Document::new(size, true);
        for round in 0..40 {
            let changes = random::touch(&mut r, &model);
            let mut next = model.clone();
            // One before itself is refused.
            let fine = next.batch(&changes).is_ok();
            let kept = with_ops(&changes, |ops| try_keep(&mut document, ops, ANY, &Uneven));
            if !fine || kept.is_err() {
                continue;
            }
            model = next;
            for _ in 0..4 {
                let (x, y) = (r.within(0, 200 << 12), r.within(0, 150 << 12));
                let at = Point::new(Num::from_raw(x as i32), Num::from_raw(y as i32));
                let hit = document.hit(&mut tools, at);
                let is = topmost(&model, &mut raster, (x >> 12) as i32, (y >> 12) as i32);
                let shows = |hit: Hit| (hit.element, hit.shows.map(|inside| inside.surface));
                assert_eq!(hit.map(shows), is, "seed {seed}, round {round}, {at:?}");
                match is {
                    None => none += 1,
                    Some((_, surface)) => {
                        some += 1;
                        surfaces += u64::from(surface.is_some());
                    }
                }
            }
        }
    }
    println!("{some} {none} {surfaces}");
    assert!(some > runs * 60 && none > runs * 20 && surfaces > runs * 2);
}

#[test]
fn a_hit_has_edges() {
    let mut document = Document::new(SCREEN, true);
    let mut tools = Tools::new(Inked::default()).unwrap();
    let mut surface = rect(1, ROOT, 10.0, 20.0, 100.0, 50.0);
    surface[0] = common::create(1, Kind::Surface);
    keep(&mut document, &surface);
    keep(&mut document, &[set(1, Attribute::Surface(7))]);
    let mut at = |document: &Document, x: f64, y: f64| {
        let hit = document.hit(&mut tools, p(x, y))?;
        Some((hit.element, hit.shows))
    };
    let shows = |x, y| {
        let at = p(x, y);
        Some((1, Some(Inside { surface: 7, at })))
    };
    // Its first and its last place, and those just outside.
    assert_eq!(at(&document, 10.0, 20.0), shows(0.0, 0.0));
    let last = 1.0 / 4096.0;
    assert_eq!(
        at(&document, 110.0 - last, 70.0 - last),
        shows(100.0 - last, 50.0 - last)
    );
    for (x, y) in [
        (10.0 - last, 30.0),
        (110.0, 30.0),
        (50.0, 20.0 - last),
        (50.0, 70.0),
        // Outside of the document.
        (-1.0, 5.0),
        (5.0, -last),
        (800.0, 5.0),
        (5.0, 600.0),
        (-524_288.0, 524_287.0),
    ] {
        assert_eq!(at(&document, x, y), None, "{x} {y}");
    }
    // A frame around it that has no fill: only its edge is there.
    keep(&mut document, &rect(2, ROOT, 9.0, 19.0, 102.0, 52.0));
    let frame = [
        set(2, Attribute::Fill(Ink::None)),
        set(2, Attribute::Stroke(RED)),
        set(2, Attribute::StrokeWidth(n(2.0))),
    ];
    keep(&mut document, &frame);
    assert_eq!(at(&document, 8.5, 30.0), Some((2, None)));
    assert_eq!(at(&document, 9.5, 30.0), Some((2, None)));
    assert_eq!(at(&document, 10.5, 30.0), shows(0.5, 10.0));
    // A color that nobody sees is there, and so are a text's gaps.
    let clear = Ink::Color(aspis_raster::Color::rgba(0, 0, 0, 0));
    keep(&mut document, &[set(2, Attribute::Fill(clear))]);
    assert_eq!(at(&document, 50.0, 30.0), Some((2, None)));
    let [create, put] = made(3, Kind::Text, ROOT);
    let words = [
        set(3, Attribute::X(n(300.0))),
        set(3, Attribute::Y(n(300.0))),
    ];
    keep(
        &mut document,
        &[create, words[0], words[1], text(3, " a b "), put],
    );
    assert_eq!(at(&document, 303.0, 290.0), Some((3, None)));
    let hide = [set(3, Attribute::Visibility(Visibility::Hidden))];
    keep(&mut document, &hide);
    assert_eq!(at(&document, 303.0, 290.0), None);
    // As the document is, whether it is drawn or not.
    assert!(document.damaged() && document.work() < WORK);
}
