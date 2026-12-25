// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random batches that mostly make sense for a document as it is.

use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};
use aspis_svg::{
    Attribute, Display, FontFamily, Handle, Ink, Kind, Name, ROOT, Segment, Step, TextAnchor,
    ViewBox, Visibility, WhiteSpace,
};

use super::{
    Random,
    change::{Change, OwnRule, Value},
    model::{Model, may_lie, names_of},
};

/// Numbers of elements that lie on one way in an index by the lowest bits, by
/// the highest ones, or next to each other.
fn handle(r: &mut Random) -> Handle {
    let small = r.within(1, 24) as u32;
    match r.next() % 4 {
        0 => small << 27,
        1 => 1 << (small % 32),
        _ => small,
    }
}

/// An element that is there, or now and then any number.
fn known(r: &mut Random, model: &Model) -> Handle {
    if r.one_in(40) {
        return handle(r);
    }
    let all: Vec<_> = model.elements.keys().copied().collect();
    r.of(&all)
}

fn num(r: &mut Random) -> Num {
    Num::from_raw(match r.next() % 40 {
        0 => r.of(&[i32::MIN, i32::MAX, i32::MIN + 1, 0, 1, -1]),
        1..=20 => 4096 * r.within(-50, 900) as i32,
        _ => r.within(-(1 << 18), 1 << 22) as i32,
    })
}

/// Mostly zero or more.
fn length(r: &mut Random) -> Num {
    let v = num(r);
    if r.one_in(60) {
        v
    } else {
        Num::from_raw(v.raw().saturating_abs())
    }
}

fn point(r: &mut Random) -> Point {
    Point::new(num(r), num(r))
}

fn factor(r: &mut Random) -> Factor {
    Factor::from_raw(match r.next() % 20 {
        0 => r.of(&[i32::MIN, i32::MAX, 0, 1]),
        1..=8 => 65536,
        9..=11 => -65536,
        _ => r.within(-3 << 16, 3 << 16) as i32,
    })
}

fn angle(r: &mut Random) -> Num {
    Num::from_raw(if r.one_in(2) {
        4096 * 45 * r.within(-9, 9) as i32
    } else {
        num(r).raw()
    })
}

fn step(r: &mut Random) -> Step {
    match r.next() % 12 {
        0 => {
            let [a, b, c, d] = [(); 4].map(|()| factor(r));
            let (e, f) = (num(r), num(r));
            Step::Matrix(Transform { a, b, c, d, e, f })
        }
        1 | 2 => Step::Scale(factor(r), factor(r)),
        3 => Step::Rotate(angle(r)),
        4 => Step::RotateAbout(angle(r), point(r)),
        5 => Step::SkewX(angle(r)),
        6 => Step::SkewY(angle(r)),
        _ => Step::Translate(num(r), num(r)),
    }
}

fn segment(r: &mut Random) -> Segment {
    match r.next() % 12 {
        0 | 1 => Segment::Move(point(r)),
        2..=5 => Segment::Line(point(r)),
        6 => Segment::Quad(point(r), point(r)),
        7 | 8 => Segment::Cubic(point(r), point(r), point(r)),
        9 | 10 => Segment::Arc {
            rx: num(r),
            ry: num(r),
            turn: angle(r),
            large: r.one_in(2),
            sweep: r.one_in(2),
            end: point(r),
        },
        _ => Segment::Close,
    }
}

fn color(r: &mut Random) -> Color {
    let v = r.next().to_be_bytes();
    let a = if r.one_in(3) { v[3] } else { 255 };
    Color::rgba(v[0], v[1], v[2], a)
}

fn ink(r: &mut Random) -> Ink {
    match r.next() % 5 {
        0 => Ink::None,
        1 => Ink::CurrentColor,
        _ => Ink::Color(color(r)),
    }
}

/// An attribute of style.
pub fn style(r: &mut Random) -> Attribute<'static> {
    match r.next() % 24 {
        0 | 1 => Attribute::Color(color(r)),
        2..=5 => Attribute::Fill(ink(r)),
        6 => Attribute::FillOpacity(Opacity(r.next() as u16)),
        7 => Attribute::FillRule(r.of(&[FillRule::NonZero, FillRule::EvenOdd])),
        // Most strokes are refused, since most shapes can't have one.
        8 if r.one_in(3) => Attribute::Stroke(ink(r)),
        8 => Attribute::Stroke(Ink::None),
        9 => Attribute::StrokeOpacity(Opacity(r.next() as u16)),
        10 => Attribute::StrokeWidth(length(r)),
        11 => Attribute::Display(r.of(&[Display::None, Display::Inline, Display::Inline])),
        12 | 13 => Attribute::Visibility(r.of(Visibility::ALL)),
        14 => Attribute::FontFamily(r.of(FontFamily::ALL)),
        15..=17 => Attribute::FontSize(Num::from_raw(4096 * r.within(0, 48) as i32)),
        18 => Attribute::FontWeight(r.within(1, 1001) as u16),
        19 | 20 => Attribute::TextAnchor(r.of(TextAnchor::ALL)),
        _ => Attribute::WhiteSpace(r.of(WhiteSpace::ALL)),
    }
}

/// A list that is mostly short.
fn some<T>(r: &mut Random, one: fn(&mut Random) -> T) -> Vec<T> {
    let most = if r.one_in(10) { 40 } else { 5 };
    (0..r.within(0, most)).map(|_| one(r)).collect()
}

fn class(r: &mut Random) -> u32 {
    r.within(0, 5) as u32
}

fn id(r: &mut Random) -> u32 {
    r.within(0, 6) as u32
}

pub fn value(r: &mut Random, name: Name) -> Value {
    Value::Plain(match name {
        Name::X => Attribute::X(num(r)),
        Name::Y => Attribute::Y(num(r)),
        Name::Width => Attribute::Width(length(r)),
        Name::Height => Attribute::Height(length(r)),
        Name::Rx => Attribute::Rx(length(r)),
        Name::Ry => Attribute::Ry(length(r)),
        Name::Cx => Attribute::Cx(num(r)),
        Name::Cy => Attribute::Cy(num(r)),
        Name::R => Attribute::R(length(r)),
        Name::X1 => Attribute::X1(num(r)),
        Name::Y1 => Attribute::Y1(num(r)),
        Name::X2 => Attribute::X2(num(r)),
        Name::Y2 => Attribute::Y2(num(r)),
        Name::Dx => Attribute::Dx(num(r)),
        Name::Dy => Attribute::Dy(num(r)),
        Name::ViewBox => Attribute::ViewBox(ViewBox {
            x: num(r),
            y: num(r),
            width: length(r),
            height: length(r),
        }),
        Name::Transform => {
            let most = 3;
            return Value::Transform((0..r.within(0, most)).map(|_| step(r)).collect());
        }
        Name::Points => return Value::Points(some(r, point)),
        Name::Path => {
            let mut path = some(r, segment);
            if !r.one_in(30) {
                path.insert(0, Segment::Move(point(r)));
            }
            return Value::Path(path);
        }
        Name::Id => Attribute::Id(id(r)),
        Name::Class => {
            let most = if r.one_in(50) { 18 } else { 4 };
            return Value::Class((0..r.within(0, most)).map(|_| class(r)).collect());
        }
        Name::Surface => Attribute::Surface(r.next()),
        _ => style(r),
    })
}

fn any_name(r: &mut Random, kind: Kind) -> Name {
    let own = names_of(kind);
    if r.one_in(50) {
        r.of(Name::ALL)
    } else if !own.is_empty() && !r.one_in(4) {
        r.of(own)
    } else {
        // Any of style stands for all of them.
        r.of(&[Name::Id, Name::Class, Name::Fill, Name::Fill])
    }
}

pub fn words(r: &mut Random) -> String {
    let letters = [
        ' ',
        ' ',
        ' ',
        '\t',
        '\n',
        'a',
        'b',
        'W',
        'i',
        '.',
        '\u{e9}',
        '\u{202e}',
        '\u{1f600}',
    ];
    (0..r.within(0, 14)).map(|_| r.of(&letters)).collect()
}

fn rule(r: &mut Random) -> OwnRule {
    let most = if r.one_in(100) { 18 } else { 3 };
    OwnRule {
        kind: r.one_in(2).then(|| r.of(Kind::ALL)),
        id: r.one_in(4).then(|| id(r)),
        classes: (0..r.within(0, most)).map(|_| class(r)).collect(),
        sets: (0..r.within(0, 5))
            .map(|_| {
                if r.one_in(300) {
                    Attribute::X(num(r))
                } else {
                    style(r)
                }
            })
            .collect(),
    }
}

/// One change to a document like `model`.
pub fn change(r: &mut Random, model: &Model) -> Change {
    let element = known(r, model);
    let kind = model.elements.get(&element).map_or(Kind::Rect, |e| e.kind);
    match r.next() % 32 {
        0..=4 => Change::Create(handle(r), r.of(Kind::ALL)),
        5..=15 => {
            let name = any_name(r, kind);
            Change::Set(element, value(r, name))
        }
        16 => Change::Unset(element, any_name(r, kind)),
        17..=20 => {
            let all = model.elements.iter();
            let has =
                |k: Kind| may_lie(Kind::Title, k) != may_lie(Kind::Rect, k) || k == Kind::Title;
            let texts: Vec<_> = all.filter(|(_, e)| has(e.kind)).map(|(h, _)| *h).collect();
            let element = if texts.is_empty() {
                element
            } else {
                r.of(&texts)
            };
            Change::Text(element, words(r))
        }
        21 => Change::Remove(element),
        22 if r.one_in(3) => Change::Sheet((0..r.within(0, 9)).map(|_| rule(r)).collect()),
        _ => {
            // Mostly one that may lie there.
            let into: Vec<_> = model
                .elements
                .iter()
                .filter(|(_, e)| may_lie(kind, e.kind))
                .map(|(h, _)| *h)
                .collect();
            let into = if into.is_empty() || r.one_in(30) {
                known(r, model)
            } else if r.one_in(4) {
                ROOT
            } else {
                r.of(&into)
            };
            let before = model
                .elements
                .get(&into)
                .filter(|e| !e.children.is_empty() && !r.one_in(3))
                .map(|e| r.of(&e.children));
            let before = if r.one_in(60) {
                Some(known(r, model))
            } else {
                before
            };
            Change::Insert(element, into, before)
        }
    }
}

/// A batch for a document like `model`.
pub fn batch(r: &mut Random, model: &Model) -> Vec<Change> {
    let mut next = model.clone();
    let count = if r.one_in(8) { 40 } else { 6 };
    let mut batch = Vec::new();
    for _ in 0..r.within(1, count) {
        let change = change(r, &next);
        // One that the model refuses is mostly left out, so that long batches
        // come through too.
        if next.batch(std::slice::from_ref(&change)).is_err() && !r.one_in(12) {
            continue;
        }
        batch.push(change);
    }
    batch
}
