// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Operations that own what they say, for the model and for random batches.

use aspis_raster::Point;
use aspis_svg::{Attribute, Families, Generic, Handle, Kind, List, Name, Op, Rule, Segment, Step};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Plain(Attribute<'static>),
    Transform(Vec<Step>),
    Points(Vec<Point>),
    Path(Vec<Segment>),
    Class(Vec<u32>),
}

impl Value {
    fn of(value: &Attribute<'_>) -> Self {
        match *value {
            Attribute::Transform(v) => Self::Transform(v.iter().collect()),
            Attribute::Points(v) => Self::Points(v.iter().collect()),
            Attribute::Path(v) => Self::Path(v.iter().collect()),
            Attribute::Class(v) => Self::Class(v.iter().collect()),
            Attribute::X(v) => Self::Plain(Attribute::X(v)),
            Attribute::Y(v) => Self::Plain(Attribute::Y(v)),
            Attribute::Width(v) => Self::Plain(Attribute::Width(v)),
            Attribute::Height(v) => Self::Plain(Attribute::Height(v)),
            Attribute::Rx(v) => Self::Plain(Attribute::Rx(v)),
            Attribute::Ry(v) => Self::Plain(Attribute::Ry(v)),
            Attribute::Cx(v) => Self::Plain(Attribute::Cx(v)),
            Attribute::Cy(v) => Self::Plain(Attribute::Cy(v)),
            Attribute::R(v) => Self::Plain(Attribute::R(v)),
            Attribute::X1(v) => Self::Plain(Attribute::X1(v)),
            Attribute::Y1(v) => Self::Plain(Attribute::Y1(v)),
            Attribute::X2(v) => Self::Plain(Attribute::X2(v)),
            Attribute::Y2(v) => Self::Plain(Attribute::Y2(v)),
            Attribute::Dx(v) => Self::Plain(Attribute::Dx(v)),
            Attribute::Dy(v) => Self::Plain(Attribute::Dy(v)),
            Attribute::ViewBox(v) => Self::Plain(Attribute::ViewBox(v)),
            Attribute::Id(v) => Self::Plain(Attribute::Id(v)),
            Attribute::Surface(v) => Self::Plain(Attribute::Surface(v)),
            Attribute::Color(v) => Self::Plain(Attribute::Color(v)),
            Attribute::Fill(v) => Self::Plain(Attribute::Fill(v)),
            Attribute::FillOpacity(v) => Self::Plain(Attribute::FillOpacity(v)),
            Attribute::FillRule(v) => Self::Plain(Attribute::FillRule(v)),
            Attribute::Stroke(v) => Self::Plain(Attribute::Stroke(v)),
            Attribute::StrokeOpacity(v) => Self::Plain(Attribute::StrokeOpacity(v)),
            Attribute::StrokeWidth(v) => Self::Plain(Attribute::StrokeWidth(v)),
            Attribute::Display(v) => Self::Plain(Attribute::Display(v)),
            Attribute::Visibility(v) => Self::Plain(Attribute::Visibility(v)),
            Attribute::FontFamily(v) => Self::Plain(Attribute::FontFamily(v)),
            Attribute::FontSize(v) => Self::Plain(Attribute::FontSize(v)),
            Attribute::FontWeight(v) => Self::Plain(Attribute::FontWeight(v)),
            Attribute::TextAnchor(v) => Self::Plain(Attribute::TextAnchor(v)),
            Attribute::WhiteSpace(v) => Self::Plain(Attribute::WhiteSpace(v)),
        }
    }

    pub fn attribute(&self) -> Attribute<'_> {
        match self {
            Self::Plain(a) => *a,
            Self::Transform(v) => Attribute::Transform(List::new(v)),
            Self::Points(v) => Attribute::Points(List::new(v)),
            Self::Path(v) => Attribute::Path(List::new(v)),
            Self::Class(v) => Attribute::Class(List::new(v)),
        }
    }

    pub fn name(&self) -> Name {
        self.attribute().name()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OwnRule {
    pub kind: Option<Kind>,
    pub id: Option<u32>,
    pub classes: Vec<u32>,
    pub sets: Vec<Attribute<'static>>,
}

impl OwnRule {
    fn of(rule: &Rule<'_>) -> Self {
        let sets = rule.sets.iter().map(|set| match Value::of(&set) {
            Value::Plain(set) => set,
            // A rule that sets more than style is refused whatever it says.
            other => match other.name() {
                Name::Transform => Attribute::Transform(List::EMPTY),
                Name::Points => Attribute::Points(List::EMPTY),
                Name::Path => Attribute::Path(List::EMPTY),
                _ => Attribute::Class(List::EMPTY),
            },
        });
        Self {
            kind: rule.kind,
            id: rule.id,
            classes: rule.classes.iter().collect(),
            sets: sets.collect(),
        }
    }

    pub fn rule(&self) -> Rule<'_> {
        Rule {
            kind: self.kind,
            id: self.id,
            classes: List::new(&self.classes),
            sets: List::new(&self.sets),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Create(Handle, Kind),
    Set(Handle, Value),
    Unset(Handle, Name),
    Text(Handle, String),
    Insert(Handle, Handle, Option<Handle>),
    Remove(Handle),
    Sheet(Vec<OwnRule>),
    Families(Vec<(Vec<String>, Generic)>),
}

impl Change {
    /// What an operation says, with parts of its own.
    pub fn of(op: &Op<'_>) -> Self {
        match *op {
            Op::Create { element, kind } => Self::Create(element, kind),
            Op::Set { element, value } => Self::Set(element, Value::of(&value)),
            Op::Unset { element, name } => Self::Unset(element, name),
            Op::Text { element, text } => Self::Text(element, text.into()),
            Op::Insert {
                element,
                into,
                before,
            } => Self::Insert(element, into, before),
            Op::Remove { element } => Self::Remove(element),
            Op::Sheet(rules) => Self::Sheet(rules.iter().map(|rule| OwnRule::of(&rule)).collect()),
            Op::Families(lists) => {
                let own = |list: Families<'_>| {
                    let names = list.names.iter().map(String::from).collect();
                    (names, list.generic)
                };
                Self::Families(lists.iter().map(own).collect())
            }
        }
    }
}

/// Lends the changes as operations.
pub fn with_ops<R>(changes: &[Change], then: impl FnOnce(&[Op<'_>]) -> R) -> R {
    let sheets: Vec<Vec<Rule<'_>>> = changes
        .iter()
        .map(|change| match change {
            Change::Sheet(rules) => rules.iter().map(OwnRule::rule).collect(),
            _ => Vec::new(),
        })
        .collect();
    let names: Vec<Vec<Vec<&str>>> = changes
        .iter()
        .map(|change| match change {
            Change::Families(lists) => {
                let names = lists.iter().map(|(names, _)| names.iter());
                names.map(|n| n.map(String::as_str).collect()).collect()
            }
            _ => Vec::new(),
        })
        .collect();
    let families: Vec<Vec<Families<'_>>> = changes
        .iter()
        .zip(&names)
        .map(|(change, names)| match change {
            Change::Families(lists) => {
                let both = lists.iter().zip(names);
                both.map(|((_, generic), names)| Families {
                    names: List::new(names),
                    generic: *generic,
                })
                .collect()
            }
            _ => Vec::new(),
        })
        .collect();
    let ops: Vec<Op<'_>> = changes
        .iter()
        .zip(sheets.iter().zip(&families))
        .map(|(change, (rules, families))| match change {
            Change::Create(element, kind) => Op::Create {
                element: *element,
                kind: *kind,
            },
            Change::Set(element, value) => Op::Set {
                element: *element,
                value: value.attribute(),
            },
            Change::Unset(element, name) => Op::Unset {
                element: *element,
                name: *name,
            },
            Change::Text(element, text) => Op::Text {
                element: *element,
                text,
            },
            Change::Insert(element, into, before) => Op::Insert {
                element: *element,
                into: *into,
                before: *before,
            },
            Change::Remove(element) => Op::Remove { element: *element },
            Change::Sheet(_) => Op::Sheet(List::new(rules)),
            Change::Families(_) => Op::Families(List::new(families)),
        })
        .collect();
    then(&ops)
}
