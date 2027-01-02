// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share. Each uses a part of it.
#![allow(dead_code)]

pub mod change;
pub mod draw;
pub mod grown;
pub mod letters;
pub mod model;
pub mod random;
pub mod same;

use aspis_raster::{Color, Factor, Num, PixelRect, Point};
use aspis_svg::{Attribute, Batch, Document, Handle, Ink, Kind, Letters, Op, Price, Refused, Size};

/// A document's number, which has to be a whole part of 1/4096.
pub fn n(v: f64) -> Num {
    let raw = v * 4096.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no document number");
    Num::from_raw(raw as i32)
}

pub fn p(x: f64, y: f64) -> Point {
    Point::new(n(x), n(y))
}

/// A factor, which has to be a whole part of 1/65536.
pub fn k(v: f64) -> Factor {
    let raw = v * 65536.0;
    assert_eq!(raw, raw as i32 as f64, "{v} is no factor");
    Factor::from_raw(raw as i32)
}

pub const fn r(x0: i32, y0: i32, x1: i32, y1: i32) -> PixelRect {
    PixelRect::new(x0, y0, x1, y1)
}

pub const RED: Ink = Ink::Color(Color::rgb(255, 0, 0));

pub const SCREEN: Size = Size {
    width: 800,
    height: 600,
};

/// Room without an end.
pub const ANY: usize = usize::MAX;

pub fn create(element: Handle, kind: Kind) -> Op<'static> {
    Op::Create { element, kind }
}

pub fn set(element: Handle, value: Attribute<'_>) -> Op<'_> {
    Op::Set { element, value }
}

pub fn insert(element: Handle, into: Handle) -> Op<'static> {
    Op::Insert {
        element,
        into,
        before: None,
    }
}

pub fn before(element: Handle, into: Handle, before: Handle) -> Op<'static> {
    Op::Insert {
        element,
        into,
        before: Some(before),
    }
}

pub fn remove(element: Handle) -> Op<'static> {
    Op::Remove { element }
}

pub fn text(element: Handle, text: &str) -> Op<'_> {
    Op::Text { element, text }
}

/// An element that lies in another one from the start.
pub fn made(element: Handle, kind: Kind, into: Handle) -> [Op<'static>; 2] {
    [create(element, kind), insert(element, into)]
}

/// A rectangle in the root or in a group.
pub fn rect(
    element: Handle,
    into: Handle,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> [Op<'static>; 6] {
    [
        create(element, Kind::Rect),
        set(element, Attribute::X(n(x))),
        set(element, Attribute::Y(n(y))),
        set(element, Attribute::Width(n(width))),
        set(element, Attribute::Height(n(height))),
        insert(element, into),
    ]
}

/// Does a batch and keeps it.
pub fn try_keep<B: Batch + ?Sized>(
    document: &mut Document,
    batch: &B,
    room: usize,
    letters: &dyn Letters,
) -> Result<Price, Refused> {
    let prepared = document.prepare(batch, room, letters)?;
    let price = prepared.price();
    prepared.keep();
    Ok(price)
}

/// Does a batch that must be fine.
pub fn keep(document: &mut Document, batch: &[Op<'_>]) -> Price {
    try_keep(document, batch, ANY, &letters::Uneven).unwrap()
}

/// Does a batch that must be refused.
pub fn refuse(document: &mut Document, batch: &[Op<'_>]) -> Refused {
    let before = state(document);
    let refused = try_keep(document, batch, ANY, &letters::Uneven).unwrap_err();
    assert_eq!(state(document), before, "a refused batch left something");
    refused
}

/// Everything that a document tells of itself.
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    pub tree: Vec<(Handle, String)>,
    pub elements: usize,
    pub octets: usize,
    pub work: u64,
}

/// With the elements that lie in the root, in the order of drawing. A walk
/// that comes to more than there can be ends in a panic.
pub fn state(document: &Document) -> State {
    let mut tree = Vec::new();
    let mut open = vec![aspis_svg::ROOT];
    while let Some(handle) = open.pop() {
        assert!(tree.len() <= aspis_svg::limits::ELEMENTS, "a loop");
        let look = document.look(handle).unwrap();
        tree.push((handle, format!("{look:?}")));
        let children: Vec<_> = document
            .children(handle)
            .take(aspis_svg::limits::ELEMENTS + 1)
            .collect();
        open.extend(children.into_iter().rev());
    }
    State {
        tree,
        elements: document.elements(),
        octets: document.octets(),
        work: document.work(),
    }
}

/// How many seeds a test takes: `per_change`, times `KSCHED_RUNS_SCALE` if
/// that is set, as the nightly workflow sets it for other crates.
pub fn runs(per_change: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale = scale.and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
    per_change.saturating_mul(scale.max(1))
}

/// Seeded numbers: SplitMix64.
#[derive(Clone)]
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// From `low` up to `high`, that one left out.
    pub fn within(&mut self, low: i64, high: i64) -> i64 {
        low + (self.next() >> 1) as i64 % (high - low)
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }

    pub fn of<T: Copy>(&mut self, some: &[T]) -> T {
        some[self.next() as usize % some.len()]
    }
}
