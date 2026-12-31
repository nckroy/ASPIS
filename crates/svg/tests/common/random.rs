// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random batches that mostly make sense for a document as it is.

use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};
use aspis_svg::{
    Attribute, Display, FontFamily, Generic, Handle, Ink, Kind, Name, ROOT, Segment, Size, Step,
    TextAnchor, ViewBox, Visibility, WhiteSpace,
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

fn family(r: &mut Random) -> FontFamily {
    match r.next() % 8 {
        0 | 1 => FontFamily::Mono,
        2 | 3 => FontFamily::Sans,
        4 => FontFamily::Console,
        _ => FontFamily::List(r.within(0, 4) as u8),
    }
}

/// Lists of families called A to F, or now and then of what isn't allowed.
pub fn families(r: &mut Random) -> Change {
    let name = |r: &mut Random| match r.next() % 60 {
        0 => String::new(),
        1 => "a\nb".into(),
        2 => "\u{e9}".repeat(33),
        _ => char::from(b'A' + r.within(0, 6) as u8).into(),
    };
    let most = if r.one_in(40) { 20 } else { 5 };
    let lists = 0..r.within(0, most);
    Change::Families(
        lists
            .map(|_| {
                let most = if r.one_in(40) { 7 } else { 4 };
                let names = (0..r.within(0, most)).map(|_| name(r)).collect();
                (names, r.of(&[Generic::Mono, Generic::Sans]))
            })
            .collect(),
    )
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
        14 => Attribute::FontFamily(family(r)),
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
        22 if r.one_in(3) => families(r),
        22 if r.one_in(2) => Change::Sheet((0..r.within(0, 9)).map(|_| rule(r)).collect()),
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

// ---- Pictures --------------------------------------------------------------
//
// The batches above reach every corner of what can be said, and little of it
// is seen. These give documents that look like something.

/// A place on a screen, or a little outside of it. Mostly whole pixels.
fn on(r: &mut Random, side: u32) -> Num {
    let side = i64::from(side);
    let whole = r.within(-20, side + 20) * 4096;
    let part = if r.one_in(4) { r.within(0, 4096) } else { 0 };
    Num::from_raw((whole + part) as i32)
}

fn long(r: &mut Random, side: u32) -> Num {
    let most = if r.one_in(3) { side } else { side / 4 };
    Num::from_raw(on(r, most).raw().abs())
}

fn plain(name: Attribute<'static>) -> Value {
    Value::Plain(name)
}

/// A transform as a window has it, or now and then any.
fn placed(r: &mut Random) -> Value {
    let whole = |r: &mut Random| Num::from_raw(4096 * r.within(-30, 30) as i32);
    Value::Transform(match r.next() % 8 {
        0 => vec![Step::Rotate(Num::from_raw(4096 * r.within(-60, 60) as i32))],
        1 => vec![
            Step::Translate(whole(r), whole(r)),
            Step::Scale(Factor::from_raw(98_304), Factor::from_raw(98_304)),
        ],
        2 => vec![Step::Scale(Factor::from_raw(-65_536), Factor::ONE)],
        3 if r.one_in(4) => vec![Step::Translate(num(r), num(r))],
        _ => vec![Step::Translate(whole(r), whole(r))],
    })
}

pub fn sentence(r: &mut Random) -> String {
    let count = r.within(0, 30);
    (0..count)
        .map(|_| match r.next() % 12 {
            0 | 1 => ' ',
            2 => '\u{e9}',
            _ => char::from(b'a' + (r.next() % 26) as u8),
        })
        .collect()
}

/// What makes an element of a kind lie somewhere on the screen.
fn look(r: &mut Random, element: Handle, kind: Kind, size: Size) -> Vec<Change> {
    let (w, h) = (size.width, size.height);
    let mut all = match kind {
        Kind::Rect | Kind::Surface => vec![
            plain(Attribute::X(on(r, w))),
            plain(Attribute::Y(on(r, h))),
            plain(Attribute::Width(long(r, w))),
            plain(Attribute::Height(long(r, h))),
        ],
        Kind::Circle => vec![
            plain(Attribute::Cx(on(r, w))),
            plain(Attribute::Cy(on(r, h))),
            plain(Attribute::R(long(r, h / 2))),
        ],
        Kind::Polygon | Kind::Polyline => {
            let count = r.within(3, 8);
            let points = (0..count).map(|_| Point::new(on(r, w), on(r, h)));
            vec![Value::Points(points.collect())]
        }
        Kind::Path => {
            let mut p = || Point::new(on(r, w), on(r, h));
            vec![Value::Path(vec![
                Segment::Move(p()),
                Segment::Cubic(p(), p(), p()),
                Segment::Line(p()),
                Segment::Quad(p(), p()),
                Segment::Close,
            ])]
        }
        Kind::Text => vec![
            plain(Attribute::X(on(r, w))),
            plain(Attribute::Y(on(r, h))),
            plain(Attribute::FontSize(Num::from_raw(
                4096 * r.within(8, 30) as i32,
            ))),
        ],
        Kind::Group => vec![placed(r)],
        _ => Vec::new(),
    };
    if kind == Kind::Surface {
        all.push(plain(Attribute::Surface(r.next())));
    }
    if kind == Kind::Rect && r.one_in(5) {
        all.push(plain(Attribute::Stroke(Ink::Color(color(r)))));
        let width = 2048 * r.within(1, 9) as i32;
        all.push(plain(Attribute::StrokeWidth(Num::from_raw(width))));
    }
    if kind == Kind::Rect && r.one_in(9) {
        let round = Num::from_raw(4096 * r.within(1, 9) as i32);
        all.extend([plain(Attribute::Rx(round)), plain(Attribute::Ry(round))]);
    }
    if kind != Kind::Group {
        all.push(plain(Attribute::Fill(Ink::Color(color(r)))));
    }
    if kind == Kind::Text && r.one_in(12) {
        // It ends about where the document's numbers do, and is brought back.
        let far = 4096 * (524_287 - i64::from(w / 2)) as i32;
        let x = far.saturating_add(on(r, w).raw());
        all[0] = plain(Attribute::X(Num::from_raw(x)));
        let back = Num::from_raw(-far);
        all.push(Value::Transform(vec![Step::Translate(back, Num::ZERO)]));
    }
    let set = |value| Change::Set(element, value);
    let mut all: Vec<_> = all.into_iter().map(set).collect();
    if matches!(kind, Kind::Text | Kind::Tspan) {
        all.push(Change::Text(element, sentence(r)));
    }
    all
}

const SEEN: [Kind; 14] = [
    Kind::Group,
    Kind::Group,
    Kind::Rect,
    Kind::Rect,
    Kind::Rect,
    Kind::Rect,
    Kind::Circle,
    Kind::Polygon,
    Kind::Polyline,
    Kind::Path,
    Kind::Text,
    Kind::Text,
    Kind::Text,
    Kind::Surface,
];

/// A number that no element of the model has, away from those of [`handle`].
fn unused(r: &mut Random, model: &Model) -> Handle {
    loop {
        let handle = r.within(100, 1000) as Handle;
        if !model.elements.contains_key(&handle) {
            return handle;
        }
    }
}

/// An element more, somewhere in a picture.
fn one_more(r: &mut Random, model: &Model) -> Vec<Change> {
    let handle = unused(r, model);
    let kind = if r.one_in(8) {
        Kind::Tspan
    } else {
        r.of(&SEEN)
    };
    let all = model.elements.iter();
    let into: Vec<_> = all.filter(|(_, e)| may_lie(kind, e.kind)).collect();
    if into.is_empty() {
        return Vec::new();
    }
    let (mut into, mut element) = r.of(&into);
    if kind != Kind::Tspan && r.one_in(2) {
        (into, element) = (&ROOT, &model.elements[&ROOT]);
    }
    let before = (!element.children.is_empty() && r.one_in(2)).then(|| r.of(&element.children));
    let mut all = vec![Change::Create(handle, kind)];
    all.extend(look(r, handle, kind, model.size));
    all.push(Change::Insert(handle, *into, before));
    all
}

/// The changes of a typed or an edited line.
fn edited(r: &mut Random, was: &str) -> String {
    let mut letters: Vec<char> = was.chars().collect();
    let at = r.within(0, letters.len() as i64 + 1) as usize;
    match r.next() % 4 {
        0 if at < letters.len() => letters[at] = 'x',
        1 if at < letters.len() => letters.truncate(at),
        2 => letters.insert(at, r.of(&['m', ' ', '\u{fc}'])),
        _ => letters.push('e'),
    }
    letters.into_iter().collect()
}

/// A small change of a picture, as a person makes it who works with it.
pub fn touch(r: &mut Random, model: &Model) -> Vec<Change> {
    let all: Vec<_> = model.elements.iter().filter(|(h, _)| **h != ROOT).collect();
    if all.len() < 12 {
        return (0..4).flat_map(|_| one_more(r, model)).collect();
    }
    let (handle, element) = r.of(&all);
    let handle = *handle;
    let texts: Vec<_> = all.iter().filter(|(_, e)| !e.text.is_empty()).collect();
    match r.next() % 12 {
        0 if all.len() > 40 => vec![Change::Remove(handle)],
        0 | 1 => one_more(r, model),
        2 if element.children.is_empty() || r.one_in(4) => vec![Change::Remove(handle)],
        2..=5 if !texts.is_empty() => {
            let (handle, element) = r.of(&texts);
            let text = edited(r, &element.text);
            vec![Change::Text(**handle, text)]
        }
        6 => {
            // Before or behind its neighbors.
            let parent = element.parent.unwrap_or(ROOT);
            let others = &model.elements[&parent].children;
            let before = (!others.is_empty()).then(|| r.of(others));
            vec![Change::Insert(handle, parent, before)]
        }
        7 => {
            let what = r.of(&[
                Attribute::Visibility(Visibility::Hidden),
                Attribute::Visibility(Visibility::Visible),
                Attribute::Visibility(Visibility::Visible),
                Attribute::Display(Display::None),
                Attribute::Display(Display::Inline),
                Attribute::Display(Display::Inline),
                Attribute::TextAnchor(TextAnchor::Middle),
                Attribute::Fill(Ink::CurrentColor),
            ]);
            vec![Change::Set(handle, plain(what))]
        }
        8 => vec![Change::Set(handle, plain(Attribute::Color(color(r))))],
        9 if element.kind == Kind::Group => vec![Change::Set(handle, placed(r))],
        _ => {
            let mut look = look(r, handle, element.kind, model.size);
            let count = look.len() as i64;
            if count > 0 {
                look.swap(0, r.within(0, count) as usize);
            }
            look.truncate(1);
            look
        }
    }
}
