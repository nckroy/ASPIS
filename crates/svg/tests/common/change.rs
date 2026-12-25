// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Operations that own what they say, for the model and for random batches.

use aspis_raster::Point;
use aspis_svg::{Attribute, Handle, Kind, List, Name, Op, Rule, Segment, Step};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Plain(Attribute<'static>),
    Transform(Vec<Step>),
    Points(Vec<Point>),
    Path(Vec<Segment>),
    Class(Vec<u32>),
}

impl Value {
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
    let ops: Vec<Op<'_>> = changes
        .iter()
        .zip(&sheets)
        .map(|(change, rules)| match change {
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
        })
        .collect();
    then(&ops)
}
