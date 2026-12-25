// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Styles as CSS works them out: what the rules set, then what the element's
//! attributes do, then what its parent has.

use alloc::{boxed::Box, vec::Vec};

use aspis_raster::{Color, FillRule, Num, Opacity};

use crate::{
    Bound, Display, FontFamily, Ink, Kind, List, Name, Problem, Rule, TextAnchor, Visibility,
    WhiteSpace,
    limits::{CLASSES, RULES},
    memory::block,
    props::{Names, Props, Value, classes, word},
    refused::Fault,
};

/// What holds for an element, all worked out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub color: Color,
    pub fill: Ink,
    pub fill_opacity: Opacity,
    pub fill_rule: FillRule,
    pub stroke: Ink,
    pub stroke_opacity: Opacity,
    pub stroke_width: Num,
    /// The one that isn't handed on.
    pub display: Display,
    pub visibility: Visibility,
    pub font_family: FontFamily,
    pub font_size: Num,
    pub font_weight: u16,
    pub text_anchor: TextAnchor,
    pub white_space: WhiteSpace,
}

impl Style {
    /// What holds where nobody has said anything. For the two that SVG leaves
    /// to whoever draws, the font is a monospaced one of 16 pixels.
    pub const INITIAL: Self = Self {
        color: Color::rgb(0, 0, 0),
        fill: Ink::Color(Color::rgb(0, 0, 0)),
        fill_opacity: Opacity::FULL,
        fill_rule: FillRule::NonZero,
        stroke: Ink::None,
        stroke_opacity: Opacity::FULL,
        stroke_width: Num::ONE,
        display: Display::Inline,
        visibility: Visibility::Visible,
        font_family: FontFamily::Mono,
        font_size: Num::from_raw(16 * Num::ONE.raw()),
        font_weight: 400,
        text_anchor: TextAnchor::Start,
        white_space: WhiteSpace::Normal,
    };

    /// The color that an ink has here. None for no ink.
    pub const fn of(&self, ink: Ink) -> Option<Color> {
        match ink {
            Ink::None => None,
            Ink::Color(color) => Some(color),
            Ink::CurrentColor => Some(self.color),
        }
    }

    pub(crate) const fn has_stroke(&self) -> bool {
        !matches!(self.stroke, Ink::None) && self.stroke_width.raw() > 0
    }

    /// Whether letters lie as they do with `other`.
    pub(crate) fn has_letters_of(&self, other: &Self) -> bool {
        let font = |s: &Self| (s.font_family, s.font_size, s.font_weight, s.white_space);
        font(self) == font(other)
    }

    fn take(&mut self, name: Name, words: &[i32]) {
        let one = word::one(words);
        let number = one as u8;
        match name {
            Name::Color => self.color = word::color(words),
            Name::Fill => self.fill = word::ink(words),
            Name::FillOpacity => self.fill_opacity = word::opacity(words),
            Name::FillRule => self.fill_rule = word::rule(words),
            Name::Stroke => self.stroke = word::ink(words),
            Name::StrokeOpacity => self.stroke_opacity = word::opacity(words),
            Name::StrokeWidth => self.stroke_width = Num::from_raw(one),
            Name::Display => set(&mut self.display, Display::from_number(number)),
            Name::Visibility => set(&mut self.visibility, Visibility::from_number(number)),
            Name::FontFamily => set(&mut self.font_family, FontFamily::from_number(number)),
            Name::FontSize => self.font_size = Num::from_raw(one),
            Name::FontWeight => self.font_weight = one as u16,
            Name::TextAnchor => set(&mut self.text_anchor, TextAnchor::from_number(number)),
            Name::WhiteSpace => set(&mut self.white_space, WhiteSpace::from_number(number)),
            _ => {}
        }
    }
}

fn set<T>(what: &mut T, to: Option<T>) {
    if let Some(to) = to {
        *what = to;
    }
}

/// A rule as it is kept.
#[derive(Debug)]
struct Kept {
    kind: Option<Kind>,
    id: Option<u32>,
    classes: Box<[u32]>,
    /// CSS's specificity: an `id` counts more than any classes, and a class
    /// more than a kind. A class that is named twice counts twice.
    weight: (bool, u8, bool),
    sets: Props,
}

impl Kept {
    fn is_for(&self, whom: &Whom<'_>) -> bool {
        self.kind.is_none_or(|kind| kind == whom.kind)
            && self.id.is_none_or(|id| whom.props.id() == Some(id))
            && all_in(&self.classes, whom.classes)
    }
}

/// Whether each of the first is among the others. Both are in order.
fn all_in(some: &[u32], others: &[u32]) -> bool {
    let mut others = others.iter();
    some.iter().all(|one| others.any(|other| other == one))
}

/// What of an element a style depends on.
pub(crate) struct Whom<'a> {
    pub(crate) kind: Kind,
    pub(crate) classes: &'a [u32],
    pub(crate) props: &'a Props,
}

/// A style sheet, with the rule that wins over all others first.
#[derive(Debug, Default)]
pub(crate) struct Sheet {
    rules: Vec<Kept>,
    octets: usize,
}

impl Sheet {
    /// Counts and checks the rules, and then calls `room` with the octets that
    /// they will take before it takes them.
    pub(crate) fn new(
        rules: List<'_, Rule<'_>>,
        room: impl FnOnce(usize) -> Result<(), Fault>,
    ) -> Result<Self, Fault> {
        let count = rules.iter().take(RULES + 1).count();
        if count > RULES {
            return Err(Fault::Over(Bound::Rules, RULES));
        }
        if count == 0 {
            return Ok(Self::default());
        }
        let mut octets = block(count * size_of::<Kept>());
        for rule in rules {
            octets += classes_octets(rule.classes)? + sets_octets(rule.sets)?;
        }
        room(octets)?;
        let mut kept = Vec::with_capacity(count);
        for rule in rules {
            let mut sets = Props::default();
            for one in rule.sets {
                sets = sets.with(one.name(), &Value::of(&one)?);
            }
            kept.push(Kept {
                kind: rule.kind,
                id: rule.id,
                classes: classes(rule.classes),
                weight: (
                    rule.id.is_some(),
                    // At most CLASSES, which was looked at before.
                    rule.classes.iter().count() as u8,
                    rule.kind.is_some(),
                ),
                sets,
            });
        }
        // Of two that weigh the same the later one wins, and sorting keeps
        // the order of such.
        kept.reverse();
        kept.sort_by_key(|rule| core::cmp::Reverse(rule.weight));
        Ok(Self {
            rules: kept,
            octets,
        })
    }

    /// The most octets of the heap that it has.
    pub(crate) const fn octets(&self) -> usize {
        self.octets
    }

    pub(crate) const fn len(&self) -> usize {
        self.rules.len()
    }

    /// The style of an element whose parent has `parent`. It looks at each
    /// rule once.
    pub(crate) fn style(&self, whom: &Whom<'_>, parent: &Style) -> Style {
        let mut style = Style {
            display: Display::Inline,
            ..*parent
        };
        let mut done = Names::NONE;
        let rules = self.rules.iter().filter(|rule| rule.is_for(whom));
        for props in rules.map(|rule| &rule.sets).chain([whom.props]) {
            for name in props.names().only(Names::STYLE).but(done) {
                if let Some(words) = props.get(name) {
                    style.take(name, words);
                }
            }
            done = done.and(props.names());
        }
        style
    }
}

/// What a list of classes takes at most: one may be there twice.
pub(crate) fn classes_octets(classes: List<'_, u32>) -> Result<usize, Fault> {
    let count = classes.iter().take(CLASSES + 1).count();
    if count > CLASSES {
        return Err(Fault::Over(Bound::Classes, CLASSES));
    }
    Ok(block(count * size_of::<u32>()))
}

/// What a rule's settings take at most, once each is looked at.
fn sets_octets(sets: List<'_, crate::Attribute<'_>>) -> Result<usize, Problem> {
    let mut most = Props::default();
    for one in sets {
        if !one.name().is_style() {
            return Err(Problem::NotAllowed);
        }
        most = most.with(one.name(), &Value::of(&one)?);
    }
    Ok(block(most.octets()))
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
    use crate::Attribute;
    use alloc::vec;

    fn fill(r: u8) -> Attribute<'static> {
        Attribute::Fill(Ink::Color(Color::rgb(r, 0, 0)))
    }

    type Said<'a> = (Option<Kind>, Option<u32>, &'a [u32], u8);

    /// The red of the fill that a path with an `id` of 1 and the classes 5 and
    /// 7 gets.
    fn red(rules: &[Said<'_>]) -> u8 {
        let sets: Vec<_> = rules.iter().map(|rule| [fill(rule.3)]).collect();
        let rules: Vec<_> = rules
            .iter()
            .zip(&sets)
            .map(|((kind, id, classes, _), sets)| Rule {
                kind: *kind,
                id: *id,
                classes: List::new(classes),
                sets: List::new(sets),
            })
            .collect();
        let sheet = Sheet::new(List::new(&rules), |_| Ok(())).unwrap();
        let own = Props::default()
            .with(Name::Id, &Value::of(&Attribute::Id(1)).unwrap())
            .with(Name::Fill, &Value::of(&fill(99)).unwrap());
        let whom = Whom {
            kind: Kind::Path,
            classes: &[5, 7],
            props: &own,
        };
        match sheet.style(&whom, &Style::INITIAL).fill {
            Ink::Color(color) => color.r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_heavier_rule_wins_and_then_the_later_one() {
        const PATH: Option<Kind> = Some(Kind::Path);
        // The element's own attribute is below every rule.
        assert_eq!(red(&[]), 99);
        assert_eq!(red(&[(None, None, &[], 1)]), 1);
        // A kind, then a class, then an id, whatever the order.
        assert_eq!(red(&[(PATH, None, &[], 1), (None, None, &[], 2)]), 1);
        assert_eq!(red(&[(None, None, &[5], 1), (PATH, None, &[], 2)]), 1);
        assert_eq!(red(&[(None, Some(1), &[], 1), (PATH, None, &[5, 7], 2)]), 1);
        assert_eq!(red(&[(None, None, &[5, 7], 1), (PATH, None, &[5], 2)]), 1);
        // One that is named twice counts twice, as in CSS.
        assert_eq!(red(&[(None, None, &[5, 5], 1), (None, None, &[7], 2)]), 1);
        // Of two alike the later one.
        assert_eq!(red(&[(None, None, &[5], 1), (None, None, &[7], 2)]), 2);
        // Those for others: another kind, another id, one class too many.
        assert_eq!(red(&[(Some(Kind::Rect), None, &[], 1)]), 99);
        assert_eq!(red(&[(None, Some(2), &[5], 1)]), 99);
        assert_eq!(red(&[(None, None, &[5, 6, 7], 1)]), 99);
    }

    #[test]
    fn a_sheet_counts_what_it_takes_before_it_takes_it() {
        let sets = [fill(1), Attribute::FontWeight(700), fill(2)];
        let rule = Rule {
            kind: None,
            id: None,
            classes: List::new(&[1, 2]),
            sets: List::new(&sets),
        };
        let mut asked = Vec::new();
        let sheet = Sheet::new(List::new(&[rule, rule]), |octets| {
            asked.push(octets);
            Ok(())
        });
        // Two rules in one block, and for each two classes and three words.
        let octets = block(2 * size_of::<Kept>()) + 2 * (block(8) + block(12));
        assert_eq!((asked, sheet.unwrap().octets()), (vec![octets], octets));
        let no = Sheet::new(List::new(&[rule]), |_| Err(Fault::Memory));
        assert_eq!(no.err(), Some(Fault::Memory));
        // What is wrong is told before memory is asked for.
        let bad = Rule {
            sets: List::new(&[Attribute::FontWeight(0)]),
            ..rule
        };
        let no = Sheet::new(List::new(&[bad]), |_| panic!("asked"));
        assert_eq!(no.err(), Some(Fault::Bad(Problem::BadValue)));
    }
}
