// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The attributes of an element or of a style rule, but for those with lists,
//! packed: which are there, and the words of each in the order of the names.

use alloc::{boxed::Box, vec::Vec};

use aspis_raster::{Color, Error, Factor, FillRule, Num, Opacity, Point, Transform};

use crate::{Attribute, Ink, List, Name, Problem, Step, ViewBox};

/// The names whose values take more than one word.
const WIDE: [(Name, usize); 5] = [
    (Name::ViewBox, 4),
    (Name::Transform, 6),
    (Name::Surface, 2),
    (Name::Fill, 2),
    (Name::Stroke, 2),
];

const fn bit(name: Name) -> u64 {
    1 << name.number()
}

/// An attribute's value in words.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Value {
    words: [i32; 6],
    len: usize,
}

impl Value {
    fn new(from: &[i32]) -> Self {
        let mut words = [0; 6];
        for (word, is) in words.iter_mut().zip(from) {
            *word = *is;
        }
        Self {
            words,
            len: from.len(),
        }
    }

    fn words(&self) -> &[i32] {
        self.words.get(..self.len).unwrap_or(&[])
    }

    /// The value of an attribute without a list, once it is looked at.
    pub(crate) fn of(attribute: &Attribute<'_>) -> Result<Self, Problem> {
        use Attribute::*;
        let length = |v: Num| {
            if v < Num::ZERO {
                return Err(Problem::BadValue);
            }
            Ok(Self::new(&[v.raw()]))
        };
        Ok(match *attribute {
            X(v) | Y(v) | Cx(v) | Cy(v) | X1(v) | Y1(v) | X2(v) | Y2(v) | Dx(v) | Dy(v) => {
                Self::new(&[v.raw()])
            }
            Width(v) | Height(v) | Rx(v) | Ry(v) | R(v) | StrokeWidth(v) | FontSize(v) => {
                length(v)?
            }
            ViewBox(v) => {
                length(v.width)?;
                length(v.height)?;
                Self::new(&[v.x, v.y, v.width, v.height].map(Num::raw))
            }
            Transform(steps) => {
                let t = joined(steps).map_err(|_| Problem::TooLarge)?;
                let [a, b, c, d] = [t.a, t.b, t.c, t.d].map(Factor::raw);
                Self::new(&[a, b, c, d, t.e.raw(), t.f.raw()])
            }
            Id(v) => Self::new(&[v.cast_signed()]),
            Surface(v) => Self::new(&[(v >> 32) as i32, v as i32]),
            Color(v) => Self::new(&[color_word(v)]),
            Fill(v) | Stroke(v) => match v {
                Ink::None => Self::new(&[0, 0]),
                Ink::Color(v) => Self::new(&[1, color_word(v)]),
                Ink::CurrentColor => Self::new(&[2, 0]),
            },
            FillOpacity(v) | StrokeOpacity(v) => Self::new(&[v.0.into()]),
            FillRule(v) => Self::new(&[(v == aspis_raster::FillRule::EvenOdd).into()]),
            Display(v) => Self::new(&[v.number().into()]),
            Visibility(v) => Self::new(&[v.number().into()]),
            FontFamily(v) => Self::new(&[v.number().into()]),
            FontWeight(v) => {
                if !(1..=1000).contains(&v) {
                    return Err(Problem::BadValue);
                }
                Self::new(&[v.into()])
            }
            TextAnchor(v) => Self::new(&[v.number().into()]),
            WhiteSpace(v) => Self::new(&[v.number().into()]),
            // Lists are kept elsewhere, and whoever has one never comes here.
            Points(_) | Path(_) | Class(_) => return Err(Problem::NotAllowed),
        })
    }
}

/// SVG's list `"A B"` is `B`, then `A`.
fn joined(steps: List<'_, Step>) -> Result<Transform, Error> {
    let mut all = Transform::IDENTITY;
    for step in steps {
        let step = match step {
            Step::Matrix(t) => t,
            Step::Translate(x, y) => Transform::translate(x, y),
            Step::Scale(x, y) => Transform::scale(x, y),
            Step::Rotate(v) => Transform::rotate(v)?,
            Step::RotateAbout(v, center) => Transform::rotate_about(v, center)?,
            Step::SkewX(v) => Transform::skew_x(v)?,
            Step::SkewY(v) => Transform::skew_y(v)?,
        };
        all = step.then(&all)?;
    }
    Ok(all)
}

fn color_word(v: Color) -> i32 {
    i32::from_be_bytes([v.r, v.g, v.b, v.a])
}

fn color_of(word: i32) -> Color {
    let [r, g, b, a] = word.to_be_bytes();
    Color { r, g, b, a }
}

/// Attributes with their values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Props {
    set: u64,
    words: Box<[i32]>,
}

impl Props {
    /// How many words come before those of `name`.
    fn start(&self, name: Name) -> usize {
        let before = self.set & (bit(name) - 1);
        let more = WIDE
            .iter()
            .filter(|(wide, _)| before & bit(*wide) != 0)
            .map(|(_, words)| words - 1);
        before.count_ones() as usize + more.sum::<usize>()
    }

    pub(crate) fn get(&self, name: Name) -> Option<&[i32]> {
        if self.set & bit(name) == 0 {
            return None;
        }
        let words = WIDE.iter().find(|(wide, _)| *wide == name);
        let start = self.start(name);
        self.words.get(start..start + words.map_or(1, |(_, n)| *n))
    }

    fn word(&self, name: Name) -> Option<i32> {
        self.get(name)?.first().copied()
    }

    pub(crate) const fn names(&self) -> Names {
        Names(self.set)
    }

    /// How many octets of the heap it has.
    pub(crate) const fn octets(&self) -> usize {
        size_of_val::<[i32]>(&*self.words)
    }

    /// The octets that [`Props::with`] takes for its answer.
    pub(crate) fn octets_with(&self, name: Name, value: &Value) -> usize {
        let was = self.get(name).map_or(0, <[i32]>::len);
        self.octets() + (value.len - was.min(value.len)) * size_of::<i32>()
    }

    /// The same with one more, or with another value for it.
    pub(crate) fn with(&self, name: Name, value: &Value) -> Self {
        self.replaced(name, value.words(), bit(name))
    }

    pub(crate) fn without(&self, name: Name) -> Self {
        self.replaced(name, &[], 0)
    }

    fn replaced(&self, name: Name, value: &[i32], bits: u64) -> Self {
        let start = self.start(name);
        let was = self.get(name).map_or(0, <[i32]>::len);
        let before = self.words.get(..start).unwrap_or(&[]);
        let after = self.words.get(start + was..).unwrap_or(&[]);
        let mut words = Vec::with_capacity(before.len() + value.len() + after.len());
        for part in [before, value, after] {
            words.extend_from_slice(part);
        }
        Self {
            set: self.set & !bit(name) | bits,
            words: words.into_boxed_slice(),
        }
    }

    pub(crate) fn num(&self, name: Name) -> Option<Num> {
        self.word(name).map(Num::from_raw)
    }

    /// 0 if it isn't there, as SVG has it for places and most lengths.
    pub(crate) fn num_or_0(&self, name: Name) -> Num {
        self.num(name).unwrap_or(Num::ZERO)
    }

    pub(crate) fn point(&self, x: Name, y: Name) -> Point {
        Point::new(self.num_or_0(x), self.num_or_0(y))
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.word(Name::Id).map(i32::cast_unsigned)
    }

    pub(crate) fn surface(&self) -> u64 {
        match self.get(Name::Surface) {
            Some(&[high, low]) => {
                u64::from(high.cast_unsigned()) << 32 | u64::from(low.cast_unsigned())
            }
            _ => 0,
        }
    }

    pub(crate) fn view_box(&self) -> Option<ViewBox> {
        let &[x, y, width, height] = self.get(Name::ViewBox)?.as_array()?;
        let [x, y, width, height] = [x, y, width, height].map(Num::from_raw);
        Some(ViewBox {
            x,
            y,
            width,
            height,
        })
    }

    pub(crate) fn transform(&self) -> Transform {
        match self.get(Name::Transform) {
            Some(&[a, b, c, d, e, f]) => {
                let [a, b, c, d] = [a, b, c, d].map(Factor::from_raw);
                let [e, f] = [e, f].map(Num::from_raw);
                Transform { a, b, c, d, e, f }
            }
            _ => Transform::IDENTITY,
        }
    }
}

/// Reads a word back that [`Value::of`] made.
pub(crate) mod word {
    use super::{Color, FillRule, Ink, Opacity, color_of};

    pub(crate) fn color(words: &[i32]) -> Color {
        color_of(one(words))
    }

    pub(crate) fn ink(words: &[i32]) -> Ink {
        match *words {
            [1, color] => Ink::Color(color_of(color)),
            [2, _] => Ink::CurrentColor,
            _ => Ink::None,
        }
    }

    pub(crate) fn opacity(words: &[i32]) -> Opacity {
        Opacity(one(words) as u16)
    }

    pub(crate) fn rule(words: &[i32]) -> FillRule {
        if one(words) == 1 {
            FillRule::EvenOdd
        } else {
            FillRule::NonZero
        }
    }

    pub(crate) fn one(words: &[i32]) -> i32 {
        words.first().copied().unwrap_or(0)
    }
}

/// Some names, the first of the list first.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Names(u64);

impl Names {
    /// Those that are not among `others`.
    pub(crate) const fn but(self, others: Self) -> Self {
        Self(self.0 & !others.0)
    }

    pub(crate) const fn and(self, others: Self) -> Self {
        Self(self.0 | others.0)
    }

    pub(crate) const NONE: Self = Self(0);

    /// Those of style.
    pub(crate) const STYLE: Self = Self(!(bit(Name::Color) - 1));

    pub(crate) const fn only(self, others: Self) -> Self {
        Self(self.0 & others.0)
    }
}

impl Iterator for Names {
    type Item = Name;

    fn next(&mut self) -> Option<Name> {
        // No bit is set that isn't a name's.
        let name = Name::from_number(self.0.trailing_zeros() as u8)?;
        self.0 &= self.0 - 1;
        Some(name)
    }
}

/// Classes as they are kept: each once, and in order.
pub(crate) fn classes(from: List<'_, u32>) -> Box<[u32]> {
    let mut all: Vec<u32> = from.iter().collect();
    all.sort_unstable();
    all.dedup();
    all.into_boxed_slice()
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test may panic"
)]
mod tests {
    use super::*;

    fn n(v: i32) -> Num {
        Num::from_raw(v)
    }

    /// Whatever is set and taken away, in any order, the others keep their
    /// words.
    #[test]
    fn each_name_keeps_its_own_words() {
        let numbered = |name: Name, v: i32| Value {
            words: [v, v + 1, v + 2, v + 3, v + 4, v + 5],
            len: WIDE.iter().find(|w| w.0 == name).map_or(1, |w| w.1),
        };
        let mut state = 7u64;
        let mut props = Props::default();
        let mut kept: std::collections::BTreeMap<Name, Value> = Default::default();
        for round in 0..5_000 {
            state = state
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f);
            let name = Name::ALL[(state >> 33) as usize % Name::ALL.len()];
            if state >> 62 == 0 {
                props = props.without(name);
                kept.remove(&name);
            } else {
                let value = numbered(name, round * 8);
                let octets = props.octets_with(name, &value);
                props = props.with(name, &value);
                assert_eq!(props.octets(), octets);
                kept.insert(name, value);
            }
            for name in Name::ALL {
                let is = kept.get(name).map(Value::words);
                assert_eq!(props.get(*name), is, "round {round}: {name:?}");
            }
            assert!(props.names().eq(kept.keys().copied()));
        }
    }

    #[test]
    fn a_transform_joins_the_last_step_first() {
        let steps = [
            Step::Translate(n(4096), n(0)),
            Step::Scale(Factor::from_raw(2 << 16), Factor::ONE),
        ];
        let t = joined(List::new(&steps)).unwrap();
        // Twice as wide, and then a pixel to the right.
        assert_eq!((t.a.raw(), t.e.raw()), (2 << 16, 4096));
    }
}
