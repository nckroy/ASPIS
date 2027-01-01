// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A batch as `aspis.surface/1`'s `change` carries it: operations in the wire
//! encoding of that interface's `operation`, one after another.
//!
//! [`Sent`] reads one for a document, on the thread that draws, and [`write`]
//! is for whoever sends one. The interface's types are the form, and
//! `aspis-svg`'s are what the document and its clients work with.
//!
//! **One operation at a time.** The document has done an operation before the
//! next is read, and a batch that turns out to be none is taken back as a
//! whole. So nothing is checked twice, no memory grows with a batch but for the
//! rules of a style sheet, of which there are 256 at most, and the 16 lists of
//! font families, and an error names the operation's place exactly.

use alloc::vec::Vec;

use aspis_interfaces::aspis::surface::v1::{self as surface, types as wire};
use aspis_raster::{Color, Factor, FillRule, Num, Opacity, Point, Transform};
use aspis_svg::{
    Attribute, Batch, Display, Families, FontFamily, Generic, Ink, Kind, List, Name, Op, Problem,
    Refused, Rule, Segment, Step, TextAnchor, ViewBox, Visibility, WhiteSpace,
};
use idl_rt::{
    view::{Elem, Seq, Str},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer},
};

/// A batch as a client sent it. Places are octets from its start.
#[derive(Clone, Copy)]
pub struct Sent<'a>(pub &'a [u8]);

impl Batch for Sent<'_> {
    fn each(
        &self,
        take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let mut r = Reader::new(self.0);
        while !r.is_empty() {
            let at = place(r.pos());
            let one = wire::Operation::decode(&mut r, &mut strict());
            let one = one.map_err(|_| Refused::Bad {
                problem: Problem::Malformed,
                at,
                element: None,
            })?;
            // It has a list of its own, since what is read from octets can't
            // lend parts of them.
            let (mut rules, mut names) = (Vec::new(), Vec::new());
            match &one {
                wire::Operation::Sheet(sheet) => rules.extend(sheet.iter().map(rule)),
                wire::Operation::Families(lists) => names.extend(lists.iter().map(|list| {
                    let names = list.names.iter().filter_map(|name| name.lent());
                    (names.collect::<Vec<_>>(), generic(list.generic))
                })),
                _ => {}
            }
            let lists = names.iter().map(|(names, generic)| Families {
                names: List::new(names),
                generic: *generic,
            });
            let lists: Vec<_> = lists.collect();
            take(at, op(&one, &rules, &lists))?;
        }
        Ok(())
    }

    fn end(&self) -> u32 {
        place(self.0.len())
    }
}

/// The octets of a batch, for `change`. None if an operation holds what the
/// interface has no form for: a text or a list that is too long, a character
/// that no string may have (U+0000 and Unicode's noncharacters), or a rule that
/// sets more than style.
pub fn write(ops: &[Op<'_>]) -> Option<Vec<u8>> {
    let mut octets = Vec::new();
    for one in ops {
        add(&mut octets, one)?;
    }
    Some(octets)
}

/// Adds one operation to a batch, or nothing if the interface has no form for
/// it.
fn add(octets: &mut Vec<u8>, one: &Op<'_>) -> Option<()> {
    encoded(one, |one| {
        let cx = EncodeCx::at(surface::MINOR);
        let mut w = Writer::measure();
        one.encode(&mut w, &cx)?;
        let before = octets.len();
        octets.resize(before + w.len(), 0);
        let room = octets.get_mut(before..).unwrap_or_default();
        one.encode(&mut Writer::new(room), &cx)
    })
}

fn strict() -> DecodeCx {
    DecodeCx::new(surface::MINOR, Mode::Strict, 0)
}

fn place(at: usize) -> u32 {
    at.try_into().unwrap_or(u32::MAX)
}

/// Takes one of a decoded sequence's elements from the front.
fn next<'a, W: Elem<'a>>(from: &mut &'a [u8]) -> Option<W> {
    let mut r = Reader::new(from);
    let one = W::read(&mut r, &mut strict()).ok()?;
    *from = from.get(r.pos()..)?;
    Some(one)
}

/// A decoded sequence's octets.
fn octets<'a, W>(seq: &Seq<'a, W>) -> &'a [u8] {
    seq.octets().unwrap_or_default()
}

/// Two enumerations with the same members, there and back.
macro_rules! same {
    ($($there:ident, $back:ident: $ours:ident = $theirs:ident { $($one:ident $other:ident)* })*) => {$(
        const fn $there(is: $ours) -> wire::$theirs {
            match is {
                $($ours::$one => wire::$theirs::$other,)*
            }
        }

        pub(crate) const fn $back(is: wire::$theirs) -> $ours {
            match is {
                $(wire::$theirs::$other => $ours::$one,)*
            }
        }
    )*};
}

same! {
    kind_of, kind: Kind = ElementKind {
        Svg Svg Group Group Title Title Desc Desc Rect Rect Circle Circle Ellipse Ellipse Line Line
        Polyline Polyline Polygon Polygon Path Path Text Text Tspan Tspan Surface Surface
    }
    name_of, name: Name = AttributeName {
        X X Y Y Width Width Height Height Rx Rx Ry Ry Cx Cx Cy Cy R R X1 X1 Y1 Y1 X2 X2 Y2 Y2
        Dx Dx Dy Dy ViewBox ViewBox Transform Transform Points Points Path Path Id Id Class Class
        Surface Surface Color Color Fill Fill FillOpacity FillOpacity FillRule FillRule
        Stroke Stroke StrokeOpacity StrokeOpacity StrokeWidth StrokeWidth Display Display
        Visibility Visibility FontFamily FontFamily FontSize FontSize FontWeight FontWeight
        TextAnchor TextAnchor WhiteSpace WhiteSpace
    }
    rule_of, fill_rule: FillRule = FillRule { NonZero Nonzero EvenOdd Evenodd }
    display_of, display: Display = Display { None None Inline Inline }
    visibility_of, visibility: Visibility = Visibility { Hidden Hidden Visible Visible }
    generic_of, generic: Generic = GenericFamily { Mono Mono Sans Sans Console Console }
    anchor_of, anchor: TextAnchor = TextAnchor { Start Start Middle Middle End End }
    space_of, space: WhiteSpace = WhiteSpace { Normal Normal Pre Pre }
}

// ---- From the interface's types ------------------------------------------

const fn n(raw: wire::Fixed) -> Num {
    Num::from_raw(raw)
}

const fn point(p: wire::Point) -> Point {
    Point::new(n(p.x), n(p.y))
}

const fn color(c: wire::Color) -> Color {
    Color::rgba(c.red, c.green, c.blue, c.alpha)
}

const fn ink(i: wire::Ink) -> Ink {
    match i {
        wire::Ink::None(_) => Ink::None,
        wire::Ink::Color(c) => Ink::Color(color(c)),
        wire::Ink::CurrentColor(_) => Ink::CurrentColor,
    }
}

pub(crate) const fn family(f: wire::FontFamily) -> FontFamily {
    match f {
        wire::FontFamily::Generic(wire::GenericFamily::Mono) => FontFamily::Mono,
        wire::FontFamily::Generic(wire::GenericFamily::Sans) => FontFamily::Sans,
        wire::FontFamily::Generic(wire::GenericFamily::Console) => FontFamily::Console,
        wire::FontFamily::List(place) => FontFamily::List(place),
    }
}

const fn step(s: wire::Step) -> Step {
    match s {
        wire::Step::Matrix(m) => Step::Matrix(Transform {
            a: Factor::from_raw(m.a),
            b: Factor::from_raw(m.b),
            c: Factor::from_raw(m.c),
            d: Factor::from_raw(m.d),
            e: n(m.e),
            f: n(m.f),
        }),
        wire::Step::Translate(p) => Step::Translate(n(p.x), n(p.y)),
        wire::Step::Scale(s) => Step::Scale(Factor::from_raw(s.x), Factor::from_raw(s.y)),
        wire::Step::Rotate(angle) => Step::Rotate(n(angle)),
        wire::Step::RotateAbout(r) => Step::RotateAbout(n(r.angle), point(r.center)),
        wire::Step::SkewX(angle) => Step::SkewX(n(angle)),
        wire::Step::SkewY(angle) => Step::SkewY(n(angle)),
    }
}

const fn segment(s: wire::Segment) -> Segment {
    match s {
        wire::Segment::Move(p) => Segment::Move(point(p)),
        wire::Segment::Line(p) => Segment::Line(point(p)),
        wire::Segment::Quad(q) => Segment::Quad(point(q.control), point(q.end)),
        wire::Segment::Cubic(c) => Segment::Cubic(point(c.first), point(c.second), point(c.end)),
        wire::Segment::Arc(a) => Segment::Arc {
            rx: n(a.rx),
            ry: n(a.ry),
            turn: n(a.turn),
            large: a.large,
            sweep: a.sweep,
            end: point(a.end),
        },
        wire::Segment::Close(_) => Segment::Close,
    }
}

const fn style<'a>(s: wire::Style) -> Attribute<'a> {
    match s {
        wire::Style::Color(v) => Attribute::Color(color(v)),
        wire::Style::Fill(v) => Attribute::Fill(ink(v)),
        wire::Style::FillOpacity(v) => Attribute::FillOpacity(Opacity(v)),
        wire::Style::FillRule(v) => Attribute::FillRule(fill_rule(v)),
        wire::Style::Stroke(v) => Attribute::Stroke(ink(v)),
        wire::Style::StrokeOpacity(v) => Attribute::StrokeOpacity(Opacity(v)),
        wire::Style::StrokeWidth(v) => Attribute::StrokeWidth(n(v)),
        wire::Style::Display(v) => Attribute::Display(display(v)),
        wire::Style::Visibility(v) => Attribute::Visibility(visibility(v)),
        wire::Style::FontFamily(v) => Attribute::FontFamily(family(v)),
        wire::Style::FontSize(v) => Attribute::FontSize(n(v)),
        wire::Style::FontWeight(v) => Attribute::FontWeight(v),
        wire::Style::TextAnchor(v) => Attribute::TextAnchor(anchor(v)),
        wire::Style::WhiteSpace(v) => Attribute::WhiteSpace(space(v)),
    }
}

fn attribute<'a>(a: &wire::Attribute<'a>) -> Attribute<'a> {
    match a {
        wire::Attribute::X(v) => Attribute::X(n(*v)),
        wire::Attribute::Y(v) => Attribute::Y(n(*v)),
        wire::Attribute::Width(v) => Attribute::Width(n(*v)),
        wire::Attribute::Height(v) => Attribute::Height(n(*v)),
        wire::Attribute::Rx(v) => Attribute::Rx(n(*v)),
        wire::Attribute::Ry(v) => Attribute::Ry(n(*v)),
        wire::Attribute::Cx(v) => Attribute::Cx(n(*v)),
        wire::Attribute::Cy(v) => Attribute::Cy(n(*v)),
        wire::Attribute::R(v) => Attribute::R(n(*v)),
        wire::Attribute::X1(v) => Attribute::X1(n(*v)),
        wire::Attribute::Y1(v) => Attribute::Y1(n(*v)),
        wire::Attribute::X2(v) => Attribute::X2(n(*v)),
        wire::Attribute::Y2(v) => Attribute::Y2(n(*v)),
        wire::Attribute::Dx(v) => Attribute::Dx(n(*v)),
        wire::Attribute::Dy(v) => Attribute::Dy(n(*v)),
        wire::Attribute::ViewBox(v) => Attribute::ViewBox(ViewBox {
            x: n(v.x),
            y: n(v.y),
            width: n(v.width),
            height: n(v.height),
        }),
        wire::Attribute::Transform(v) => {
            Attribute::Transform(List::in_octets(octets(v), |from| next(from).map(step)))
        }
        wire::Attribute::Points(v) => {
            Attribute::Points(List::in_octets(octets(v), |from| next(from).map(point)))
        }
        wire::Attribute::Path(v) => {
            Attribute::Path(List::in_octets(octets(v), |from| next(from).map(segment)))
        }
        wire::Attribute::Id(v) => Attribute::Id(*v),
        wire::Attribute::Class(v) => {
            Attribute::Class(List::in_octets(octets(v), |from| next(from)))
        }
        wire::Attribute::Surface(v) => Attribute::Surface(*v),
        wire::Attribute::Style(v) => style(v.clone()),
    }
}

fn rule<'a>(r: wire::Rule<'a>) -> Rule<'a> {
    Rule {
        kind: r.kind.map(kind),
        id: r.id,
        classes: List::in_octets(octets(&r.classes), |from| next(from)),
        sets: List::in_octets(octets(&r.sets), |from| next(from).map(style)),
    }
}

fn op<'a>(o: &'a wire::Operation<'_>, rules: &'a [Rule<'a>], lists: &'a [Families<'a>]) -> Op<'a> {
    match o {
        wire::Operation::Create(o) => Op::Create {
            element: o.element,
            kind: kind(o.kind),
        },
        wire::Operation::Set(o) => Op::Set {
            element: o.element,
            value: attribute(&o.value),
        },
        wire::Operation::Unset(o) => Op::Unset {
            element: o.element,
            name: name(o.name),
        },
        wire::Operation::Text(o) => Op::Text {
            element: o.element,
            text: &o.text,
        },
        wire::Operation::Insert(o) => Op::Insert {
            element: o.element,
            into: o.into,
            before: o.before,
        },
        wire::Operation::Remove(element) => Op::Remove { element: *element },
        wire::Operation::Sheet(_) => Op::Sheet(List::new(rules)),
        wire::Operation::Families(_) => Op::Families(List::new(lists)),
    }
}

// ---- To the interface's types --------------------------------------------

const fn point_of(p: Point) -> wire::Point {
    wire::Point {
        x: p.x.raw(),
        y: p.y.raw(),
    }
}

const fn color_of(c: Color) -> wire::Color {
    wire::Color {
        red: c.r,
        green: c.g,
        blue: c.b,
        alpha: c.a,
    }
}

const fn ink_of(i: Ink) -> wire::Ink {
    match i {
        Ink::None => wire::Ink::None(wire::Nothing {}),
        Ink::Color(c) => wire::Ink::Color(color_of(c)),
        Ink::CurrentColor => wire::Ink::CurrentColor(wire::Nothing {}),
    }
}

const fn family_of(f: FontFamily) -> wire::FontFamily {
    wire::FontFamily::Generic(match f {
        FontFamily::Mono => wire::GenericFamily::Mono,
        FontFamily::Sans => wire::GenericFamily::Sans,
        FontFamily::Console => wire::GenericFamily::Console,
        FontFamily::List(place) => return wire::FontFamily::List(place),
    })
}

const fn step_of(s: Step) -> wire::Step {
    match s {
        Step::Matrix(t) => wire::Step::Matrix(wire::Matrix {
            a: t.a.raw(),
            b: t.b.raw(),
            c: t.c.raw(),
            d: t.d.raw(),
            e: t.e.raw(),
            f: t.f.raw(),
        }),
        Step::Translate(x, y) => wire::Step::Translate(point_of(Point::new(x, y))),
        Step::Scale(x, y) => wire::Step::Scale(wire::Scale {
            x: x.raw(),
            y: y.raw(),
        }),
        Step::Rotate(angle) => wire::Step::Rotate(angle.raw()),
        Step::RotateAbout(angle, center) => wire::Step::RotateAbout(wire::Rotation {
            angle: angle.raw(),
            center: point_of(center),
        }),
        Step::SkewX(angle) => wire::Step::SkewX(angle.raw()),
        Step::SkewY(angle) => wire::Step::SkewY(angle.raw()),
    }
}

const fn segment_of(s: Segment) -> wire::Segment {
    match s {
        Segment::Move(p) => wire::Segment::Move(point_of(p)),
        Segment::Line(p) => wire::Segment::Line(point_of(p)),
        Segment::Quad(control, end) => wire::Segment::Quad(wire::Quad {
            control: point_of(control),
            end: point_of(end),
        }),
        Segment::Cubic(first, second, end) => wire::Segment::Cubic(wire::Cubic {
            first: point_of(first),
            second: point_of(second),
            end: point_of(end),
        }),
        Segment::Arc {
            rx,
            ry,
            turn,
            large,
            sweep,
            end,
        } => wire::Segment::Arc(wire::Arc {
            rx: rx.raw(),
            ry: ry.raw(),
            turn: turn.raw(),
            large,
            sweep,
            end: point_of(end),
        }),
        Segment::Close => wire::Segment::Close(wire::Nothing {}),
    }
}

/// None for an attribute that no rule can set.
const fn style_of(a: &Attribute<'_>) -> Option<wire::Style> {
    Some(match *a {
        Attribute::Color(v) => wire::Style::Color(color_of(v)),
        Attribute::Fill(v) => wire::Style::Fill(ink_of(v)),
        Attribute::FillOpacity(v) => wire::Style::FillOpacity(v.0),
        Attribute::FillRule(v) => wire::Style::FillRule(rule_of(v)),
        Attribute::Stroke(v) => wire::Style::Stroke(ink_of(v)),
        Attribute::StrokeOpacity(v) => wire::Style::StrokeOpacity(v.0),
        Attribute::StrokeWidth(v) => wire::Style::StrokeWidth(v.raw()),
        Attribute::Display(v) => wire::Style::Display(display_of(v)),
        Attribute::Visibility(v) => wire::Style::Visibility(visibility_of(v)),
        Attribute::FontFamily(v) => wire::Style::FontFamily(family_of(v)),
        Attribute::FontSize(v) => wire::Style::FontSize(v.raw()),
        Attribute::FontWeight(v) => wire::Style::FontWeight(v),
        Attribute::TextAnchor(v) => wire::Style::TextAnchor(anchor_of(v)),
        Attribute::WhiteSpace(v) => wire::Style::WhiteSpace(space_of(v)),
        _ => return None,
    })
}

/// The lists that a value borrows while it is written.
#[derive(Default)]
struct Lists {
    steps: Vec<wire::Step>,
    points: Vec<wire::Point>,
    segments: Vec<wire::Segment>,
    numbers: Vec<u32>,
}

impl Lists {
    fn attribute(&mut self, a: &Attribute<'_>) -> Option<wire::Attribute<'_>> {
        Some(match *a {
            Attribute::X(v) => wire::Attribute::X(v.raw()),
            Attribute::Y(v) => wire::Attribute::Y(v.raw()),
            Attribute::Width(v) => wire::Attribute::Width(v.raw()),
            Attribute::Height(v) => wire::Attribute::Height(v.raw()),
            Attribute::Rx(v) => wire::Attribute::Rx(v.raw()),
            Attribute::Ry(v) => wire::Attribute::Ry(v.raw()),
            Attribute::Cx(v) => wire::Attribute::Cx(v.raw()),
            Attribute::Cy(v) => wire::Attribute::Cy(v.raw()),
            Attribute::R(v) => wire::Attribute::R(v.raw()),
            Attribute::X1(v) => wire::Attribute::X1(v.raw()),
            Attribute::Y1(v) => wire::Attribute::Y1(v.raw()),
            Attribute::X2(v) => wire::Attribute::X2(v.raw()),
            Attribute::Y2(v) => wire::Attribute::Y2(v.raw()),
            Attribute::Dx(v) => wire::Attribute::Dx(v.raw()),
            Attribute::Dy(v) => wire::Attribute::Dy(v.raw()),
            Attribute::ViewBox(v) => wire::Attribute::ViewBox(wire::ViewBox {
                x: v.x.raw(),
                y: v.y.raw(),
                width: v.width.raw(),
                height: v.height.raw(),
            }),
            Attribute::Transform(v) => {
                self.steps.extend(v.iter().map(step_of));
                wire::Attribute::Transform(Seq::Slice(&self.steps))
            }
            Attribute::Points(v) => {
                self.points.extend(v.iter().map(point_of));
                wire::Attribute::Points(Seq::Slice(&self.points))
            }
            Attribute::Path(v) => {
                self.segments.extend(v.iter().map(segment_of));
                wire::Attribute::Path(Seq::Slice(&self.segments))
            }
            Attribute::Id(v) => wire::Attribute::Id(v),
            Attribute::Class(v) => {
                self.numbers.extend(v.iter());
                wire::Attribute::Class(Seq::Slice(&self.numbers))
            }
            Attribute::Surface(v) => wire::Attribute::Surface(v),
            ref v => wire::Attribute::Style(style_of(v)?),
        })
    }
}

/// Lends an operation in the interface's types.
fn encoded(
    o: &Op<'_>,
    then: impl FnOnce(&wire::Operation<'_>) -> Result<(), EncodeError>,
) -> Option<()> {
    let mut lists = Lists::default();
    let done = match *o {
        Op::Create { element, kind } => then(&wire::Operation::Create(wire::Create {
            element,
            kind: kind_of(kind),
        })),
        Op::Set { element, value } => then(&wire::Operation::Set(wire::Set {
            element,
            value: lists.attribute(&value)?,
        })),
        Op::Unset { element, name } => then(&wire::Operation::Unset(wire::Unset {
            element,
            name: name_of(name),
        })),
        Op::Text { element, text } => then(&wire::Operation::Text(wire::Text {
            element,
            text: text.into(),
        })),
        Op::Insert {
            element,
            into,
            before,
        } => then(&wire::Operation::Insert(wire::Insert {
            element,
            into,
            before,
        })),
        Op::Remove { element } => then(&wire::Operation::Remove(element)),
        Op::Sheet(rules) => {
            let mut parts = Vec::new();
            for rule in rules {
                let classes: Vec<u32> = rule.classes.iter().collect();
                let sets: Option<Vec<_>> = rule.sets.iter().map(|set| style_of(&set)).collect();
                parts.push((rule.kind.map(kind_of), rule.id, classes, sets?));
            }
            let rules: Vec<_> = parts
                .iter()
                .map(|(kind, id, classes, sets)| wire::Rule {
                    kind: *kind,
                    id: *id,
                    classes: Seq::Slice(classes),
                    sets: Seq::Slice(sets),
                })
                .collect();
            then(&wire::Operation::Sheet(Seq::Slice(&rules)))
        }
        Op::Families(lists) => {
            let parts: Vec<(Vec<_>, _)> = lists
                .iter()
                .map(|list| (list.names.iter().map(Str::from).collect(), list.generic))
                .collect();
            let lists: Vec<_> = parts
                .iter()
                .map(|(names, generic)| wire::FamilyList {
                    names: Seq::Slice(names),
                    generic: generic_of(*generic),
                })
                .collect();
            then(&wire::Operation::Families(Seq::Slice(&lists)))
        }
    };
    done.ok()
}
