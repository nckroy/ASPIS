// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A simple document to compare the real one with. It shares no code with it:
//! a map of elements that own their children, copied for each batch, and
//! everything worked out anew whenever it is asked for.
//!
//! Shapes and transforms are the drawing library's, which has tests of its
//! own.

use std::collections::BTreeMap;

use aspis_raster::{
    Color, Error, Factor, FillRule, Num, Opacity, Path, Piece, PixelRect, Point, Transform,
};
use aspis_svg::{
    Ask, Attribute, Bound, Display, FontFamily, Generic, Handle, Ink, Kind, Letters, Looks, Name,
    Problem, ROOT, Segment, Size, Step, Style, TextAnchor, Visibility, WhiteSpace, limits,
};

use super::change::{Change, OwnRule, Value};

#[derive(Clone, Debug)]
pub struct Element {
    pub kind: Kind,
    pub parent: Option<Handle>,
    pub children: Vec<Handle>,
    pub set: BTreeMap<Name, Value>,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Model {
    pub size: Size,
    pub shows: bool,
    pub elements: BTreeMap<Handle, Element>,
    pub sheet: Vec<OwnRule>,
    pub families: Vec<(String, Generic)>,
}

/// Why the model refuses a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    Over(Bound, usize),
    Bad(Problem),
}

/// What the model works out for an element.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub style: Style,
    pub place: Option<Transform>,
    pub covers: PixelRect,
}

/// A letter, and the pixel that it stands at.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Written {
    pub whose: Handle,
    pub letter: char,
    pub x: i32,
    pub y: i32,
    /// Where that is in the document's numbers.
    pub at: Point,
}

impl Element {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            parent: None,
            children: Vec::new(),
            set: BTreeMap::new(),
            text: String::new(),
        }
    }

    pub fn num(&self, name: Name) -> Option<Num> {
        use Attribute::*;
        match self.set.get(&name)?.attribute() {
            X(v) | Y(v) | Width(v) | Height(v) | Rx(v) | Ry(v) | Cx(v) | Cy(v) | R(v) | X1(v)
            | Y1(v) | X2(v) | Y2(v) | Dx(v) | Dy(v) => Some(v),
            _ => None,
        }
    }

    fn zero(&self, name: Name) -> Num {
        self.num(name).unwrap_or(Num::ZERO)
    }

    fn pieces(&self) -> usize {
        self.set.values().map(value_pieces).sum()
    }
}

fn value_pieces(value: &Value) -> usize {
    match value {
        Value::Points(v) if !v.is_empty() => v.len() + 1,
        Value::Path(v) => v
            .iter()
            .map(|s| match s {
                Segment::Arc { .. } => 4,
                _ => 1,
            })
            .sum(),
        _ => 0,
    }
}

fn has_words(kind: Kind) -> bool {
    matches!(kind, Kind::Text | Kind::Tspan | Kind::Title | Kind::Desc)
}

/// Whether an element of the kind `child` may lie in one of the kind `parent`.
pub fn may_lie(child: Kind, parent: Kind) -> bool {
    match (parent, child) {
        (_, Kind::Svg) | (Kind::Title | Kind::Desc, _) => false,
        (_, Kind::Title | Kind::Desc) => true,
        (Kind::Svg | Kind::Group, child) => child != Kind::Tspan,
        (Kind::Text | Kind::Tspan, child) => child == Kind::Tspan,
        _ => false,
    }
}

/// The names that a kind has beside those of style, `id` and `class`.
pub fn names_of(kind: Kind) -> &'static [Name] {
    use Name::*;
    match kind {
        Kind::Svg => &[Width, Height, ViewBox],
        Kind::Group => &[Transform],
        Kind::Title | Kind::Desc => &[],
        Kind::Rect => &[X, Y, Width, Height, Rx, Ry, Transform],
        Kind::Circle => &[Cx, Cy, R, Transform],
        Kind::Ellipse => &[Cx, Cy, Rx, Ry, Transform],
        Kind::Line => &[X1, Y1, X2, Y2, Transform],
        Kind::Polyline | Kind::Polygon => &[Points, Transform],
        Kind::Path => &[Path, Transform],
        Kind::Text => &[X, Y, Dx, Dy, Transform],
        Kind::Tspan => &[X, Y, Dx, Dy],
        Kind::Surface => &[X, Y, Width, Height, Surface, Transform],
    }
}

fn has(kind: Kind, name: Name) -> bool {
    name.is_style() || matches!(name, Name::Id | Name::Class) || names_of(kind).contains(&name)
}

fn joined(steps: &[Step]) -> Result<Transform, Error> {
    let mut all = Transform::IDENTITY;
    for step in steps {
        let one = match *step {
            Step::Matrix(t) => t,
            Step::Translate(x, y) => Transform::translate(x, y),
            Step::Scale(x, y) => Transform::scale(x, y),
            Step::Rotate(v) => Transform::rotate(v)?,
            Step::RotateAbout(v, c) => Transform::rotate_about(v, c)?,
            Step::SkewX(v) => Transform::skew_x(v)?,
            Step::SkewY(v) => Transform::skew_y(v)?,
        };
        all = one.then(&all)?;
    }
    Ok(all)
}

impl Model {
    pub fn new(size: Size, shows: bool) -> Self {
        Self {
            size,
            shows,
            elements: BTreeMap::from([(ROOT, Element::new(Kind::Svg))]),
            sheet: Vec::new(),
            families: Vec::new(),
        }
    }

    /// Does all of a batch, or answers where it stops and why. What only shows
    /// at the end is at the batch's length.
    pub fn batch(&mut self, changes: &[Change]) -> Result<(), (usize, No)> {
        let mut next = self.clone();
        for (i, change) in changes.iter().enumerate() {
            next.apply(change).map_err(|no| (i, no))?;
        }
        // All but the root.
        if (next.elements.len() - 1) * next.sheet.len() > limits::STYLED {
            let no = No::Over(Bound::Styled, limits::STYLED);
            return Err((changes.len(), no));
        }
        if let Some(problem) = next.problem() {
            return Err((changes.len(), No::Bad(problem)));
        }
        *self = next;
        Ok(())
    }

    fn find(&mut self, handle: Handle) -> Result<&mut Element, No> {
        self.elements
            .get_mut(&handle)
            .ok_or(No::Bad(Problem::NoSuchElement))
    }

    fn apply(&mut self, change: &Change) -> Result<(), No> {
        let not_allowed = Err(No::Bad(Problem::NotAllowed));
        match change {
            Change::Create(handle, kind) => {
                if self.elements.contains_key(handle) {
                    return Err(No::Bad(Problem::ElementExists));
                }
                if *kind == Kind::Svg || *kind == Kind::Surface && !self.shows {
                    return not_allowed;
                }
                if self.elements.len() > limits::ELEMENTS {
                    return Err(No::Over(Bound::Elements, limits::ELEMENTS));
                }
                self.elements.insert(*handle, Element::new(*kind));
            }
            Change::Set(handle, value) => {
                let kind = self.find(*handle)?.kind;
                if !has(kind, value.name()) {
                    return not_allowed;
                }
                self.check(value)?;
                let old = self.elements[handle].pieces();
                let all: usize = self.elements.values().map(Element::pieces).sum();
                let new = value_pieces(value);
                if new > 0 && all - old + new > limits::PIECES {
                    return Err(No::Over(Bound::Pieces, limits::PIECES));
                }
                self.find(*handle)?.set.insert(value.name(), value.clone());
            }
            Change::Unset(handle, name) => {
                let element = self.find(*handle)?;
                if !has(element.kind, *name) {
                    return not_allowed;
                }
                element.set.remove(name);
            }
            Change::Text(handle, text) => {
                let element = self.find(*handle)?;
                if !has_words(element.kind) {
                    return not_allowed;
                }
                if text.len() > limits::TEXT_OF_ONE {
                    return Err(No::Over(Bound::Text, limits::TEXT_OF_ONE));
                }
                element.text.clone_from(text);
                let all: usize = self.elements.values().map(|e| e.text.len()).sum();
                if all > limits::TEXT {
                    return Err(No::Over(Bound::Text, limits::TEXT));
                }
            }
            Change::Insert(handle, into, before) => {
                let child = self.find(*handle)?.kind;
                let parent = self.find(*into)?.kind;
                if let Some(before) = before {
                    self.find(*before)?;
                }
                if !may_lie(child, parent) {
                    return not_allowed;
                }
                if let Some(before) = before
                    && (before == handle || self.elements[before].parent != Some(*into))
                {
                    return not_allowed;
                }
                let above = self.above(*into);
                if above.contains(handle) {
                    return Err(No::Bad(Problem::Loop));
                }
                // Above the parent, itself counted, are as many as its level
                // says, but for one that lies nowhere.
                let level = above.len() - usize::from(above.contains(&ROOT));
                if level + 1 + self.height(*handle) > limits::LEVELS {
                    return Err(No::Over(Bound::Levels, limits::LEVELS));
                }
                self.leave(*handle);
                let children = &mut self.find(*into)?.children;
                let at = before.map_or(children.len(), |before| {
                    children.iter().position(|c| *c == before).unwrap()
                });
                children.insert(at, *handle);
                self.find(*handle)?.parent = Some(*into);
            }
            Change::Remove(handle) => {
                self.find(*handle)?;
                if *handle == ROOT {
                    return not_allowed;
                }
                self.leave(*handle);
                self.erase(*handle);
            }
            Change::Sheet(rules) => {
                if rules.len() > limits::RULES {
                    return Err(No::Over(Bound::Rules, limits::RULES));
                }
                for rule in rules {
                    if rule.classes.len() > limits::CLASSES {
                        return Err(No::Over(Bound::Classes, limits::CLASSES));
                    }
                    for one in &rule.sets {
                        if !one.name().is_style() {
                            return not_allowed;
                        }
                        self.check(&Value::Plain(*one))?;
                    }
                }
                self.sheet.clone_from(rules);
            }
            Change::Families(lists) => {
                if lists.len() > limits::FAMILIES {
                    return Err(No::Over(Bound::Families, limits::FAMILIES));
                }
                for (names, _) in lists {
                    for (i, name) in names.iter().enumerate() {
                        if i == limits::NAMES {
                            return Err(No::Over(Bound::Families, limits::NAMES));
                        }
                        let controls = name.chars().any(char::is_control);
                        if name.is_empty() || name.len() > limits::NAME || controls {
                            return Err(No::Bad(Problem::BadValue));
                        }
                    }
                }
                let joined =
                    |(names, generic): &(Vec<String>, Generic)| (names.join("\n"), *generic);
                self.families = lists.iter().map(joined).collect();
            }
        }
        Ok(())
    }

    fn check(&self, value: &Value) -> Result<(), No> {
        let bad = Err(No::Bad(Problem::BadValue));
        match value {
            Value::Transform(steps) if joined(steps).is_err() => Err(No::Bad(Problem::TooLarge)),
            Value::Path(v) if v.first().is_some_and(|s| !matches!(s, Segment::Move(_))) => bad,
            Value::Path(_) | Value::Points(_) if value_pieces(value) > limits::PIECES_OF_ONE => {
                Err(No::Over(Bound::Pieces, limits::PIECES_OF_ONE))
            }
            Value::Class(v) if v.len() > limits::CLASSES => {
                Err(No::Over(Bound::Classes, limits::CLASSES))
            }
            Value::Plain(
                Attribute::Width(v)
                | Attribute::Height(v)
                | Attribute::Rx(v)
                | Attribute::Ry(v)
                | Attribute::R(v)
                | Attribute::StrokeWidth(v)
                | Attribute::FontSize(v),
            ) if v.raw() < 0 => bad,
            Value::Plain(Attribute::ViewBox(v)) if v.width.raw() < 0 || v.height.raw() < 0 => bad,
            Value::Plain(Attribute::FontWeight(v)) if *v == 0 || *v > 1000 => bad,
            _ => Ok(()),
        }
    }

    /// An element and all that it lies in.
    fn above(&self, handle: Handle) -> Vec<Handle> {
        let mut all = vec![handle];
        while let Some(parent) = self.elements[all.last().unwrap()].parent {
            all.push(parent);
        }
        all
    }

    /// How many levels lie below an element.
    fn height(&self, handle: Handle) -> usize {
        let children = &self.elements[&handle].children;
        children
            .iter()
            .map(|c| 1 + self.height(*c))
            .max()
            .unwrap_or(0)
    }

    fn leave(&mut self, handle: Handle) {
        if let Some(parent) = self.elements.get_mut(&handle).unwrap().parent.take() {
            let children = &mut self.elements.get_mut(&parent).unwrap().children;
            children.retain(|c| *c != handle);
        }
    }

    fn erase(&mut self, handle: Handle) {
        for child in self.elements.remove(&handle).unwrap().children {
            self.erase(child);
        }
    }

    // ---- What is worked out ----------------------------------------------

    /// The elements that lie in the root, in the order of drawing.
    pub fn order(&self) -> Vec<Handle> {
        fn add(model: &Model, handle: Handle, to: &mut Vec<Handle>) {
            to.push(handle);
            for child in &model.elements[&handle].children {
                add(model, *child, to);
            }
        }
        let mut order = Vec::new();
        add(self, ROOT, &mut order);
        order
    }

    /// The first element whose shape or stroke can't be drawn. A text comes
    /// where it is.
    fn problem(&self) -> Option<Problem> {
        self.order().into_iter().find_map(|handle| {
            let element = &self.elements[&handle];
            match self.outlines(element, &self.style(handle)) {
                Err(Error::Unsupported) => Some(Problem::Unsupported),
                Err(_) => Some(Problem::TooLarge),
                Ok(_) => None,
            }
        })
    }

    pub fn style(&self, handle: Handle) -> Style {
        let element = &self.elements[&handle];
        let inherited = element.parent.map_or(Style::INITIAL, |p| self.style(p));
        let mut style = Style {
            display: Display::Inline,
            ..inherited
        };
        // Weakest first, so that the last one stays.
        let mut said: Vec<((usize, usize, usize, usize), Attribute<'_>)> = Vec::new();
        for value in element.set.values() {
            said.push(((0, 0, 0, 0), value.attribute()));
        }
        let classes = match element.set.get(&Name::Class) {
            Some(Value::Class(v)) => v.clone(),
            _ => Vec::new(),
        };
        let id = match element.set.get(&Name::Id) {
            Some(Value::Plain(Attribute::Id(v))) => Some(*v),
            _ => None,
        };
        for (i, rule) in self.sheet.iter().enumerate() {
            let is_for = rule.kind.is_none_or(|k| k == element.kind)
                && (rule.id.is_none() || rule.id == id)
                && rule.classes.iter().all(|c| classes.contains(c));
            if !is_for {
                continue;
            }
            let weight = (
                usize::from(rule.id.is_some()),
                rule.classes.len(),
                usize::from(rule.kind.is_some()),
                i + 1,
            );
            said.extend(rule.sets.iter().map(|set| (weight, *set)));
        }
        said.sort_by_key(|(weight, _)| *weight);
        for (_, what) in said {
            match what {
                Attribute::Color(v) => style.color = v,
                Attribute::Fill(v) => style.fill = v,
                Attribute::FillOpacity(v) => style.fill_opacity = v,
                Attribute::FillRule(v) => style.fill_rule = v,
                Attribute::Stroke(v) => style.stroke = v,
                Attribute::StrokeOpacity(v) => style.stroke_opacity = v,
                Attribute::StrokeWidth(v) => style.stroke_width = v,
                Attribute::Display(v) => style.display = v,
                Attribute::Visibility(v) => style.visibility = v,
                Attribute::FontFamily(v) => style.font_family = v,
                Attribute::FontSize(v) => style.font_size = v,
                Attribute::FontWeight(v) => style.font_weight = v,
                Attribute::TextAnchor(v) => style.text_anchor = v,
                Attribute::WhiteSpace(v) => style.white_space = v,
                _ => {}
            }
        }
        style
    }

    pub fn place(&self, handle: Handle) -> Option<Transform> {
        let element = &self.elements[&handle];
        if self.style(handle).display == Display::None {
            return None;
        }
        let outer = match element.parent {
            Some(parent) => self.place(parent)?,
            None => self.view()?,
        };
        let own = match element.set.get(&Name::Transform) {
            Some(Value::Transform(steps)) => joined(steps).unwrap(),
            _ => Transform::IDENTITY,
        };
        own.then(&outer).ok()
    }

    /// `viewBox`, in more digits than any number here needs.
    fn view(&self) -> Option<Transform> {
        let root = &self.elements[&ROOT];
        let Some(Value::Plain(Attribute::ViewBox(v))) = root.set.get(&Name::ViewBox) else {
            return Some(Transform::IDENTITY);
        };
        let raw = |v: Num| i128::from(v.raw());
        let width = root
            .num(Name::Width)
            .map_or(i128::from(self.size.width) * 4096, raw);
        let height = root
            .num(Name::Height)
            .map_or(i128::from(self.size.height) * 4096, raw);
        if v.width.raw() == 0 || v.height.raw() == 0 || width == 0 || height == 0 {
            return None;
        }
        // To the nearest, and up from halfway.
        let nearest = |a: i128, b: i128| (2 * a + b).div_euclid(2 * b);
        let one = |room: i128, of: Num| nearest(room * 65_536, raw(of));
        let scale = one(width, v.width).min(one(height, v.height));
        let factor = aspis_raster::Factor::from_raw(i32::try_from(scale).ok()?);
        let shift = |room: i128, start: Num, length: Num| {
            let half = (room * 65_536 - raw(length) * scale).div_euclid(2);
            let shift = nearest(half - raw(start) * scale, 65_536);
            i32::try_from(shift).ok().map(Num::from_raw)
        };
        Some(Transform {
            e: shift(width, v.x, v.width)?,
            f: shift(height, v.y, v.height)?,
            ..Transform::scale(factor, factor)
        })
    }

    /// The paths that an element's shape is drawn with: its fill and its
    /// stroke, whether they are seen or not.
    pub fn outlines(&self, element: &Element, style: &Style) -> Result<[Option<Path>; 2], Error> {
        let stroked = style.stroke != Ink::None && style.stroke_width.raw() > 0;
        let refused = |path: &Path| {
            if stroked && !path.is_empty() {
                return Err(Error::Unsupported);
            }
            Ok(())
        };
        let z = |name| element.zero(name);
        let either = |a: Name, b: Name| element.num(a).or(element.num(b)).unwrap_or(Num::ZERO);
        let (rx, ry) = (either(Name::Rx, Name::Ry), either(Name::Ry, Name::Rx));
        let fill = match element.kind {
            Kind::Rect | Kind::Surface => {
                let (x, y) = (z(Name::X), z(Name::Y));
                let (w, h) = (z(Name::Width), z(Name::Height));
                let fill = Path::rounded_rect(x, y, w, h, rx, ry)?;
                if stroked && element.kind == Kind::Rect {
                    let stroke = Path::rect_stroke(x, y, w, h, rx, ry, style.stroke_width)?;
                    return Ok([Some(fill), Some(stroke)]);
                }
                fill
            }
            Kind::Circle => {
                let r = z(Name::R);
                Path::ellipse(Point::new(z(Name::Cx), z(Name::Cy)), r, r)?
            }
            Kind::Ellipse => Path::ellipse(Point::new(z(Name::Cx), z(Name::Cy)), rx, ry)?,
            Kind::Line => {
                let from = Point::new(z(Name::X1), z(Name::Y1));
                let to = Point::new(z(Name::X2), z(Name::Y2));
                if stroked {
                    let stroke = Path::line_stroke(from, to, style.stroke_width)?;
                    return Ok([None, Some(stroke)]);
                }
                return Ok([None, None]);
            }
            Kind::Polyline | Kind::Polygon => match element.set.get(&Name::Points) {
                Some(Value::Points(points)) => Path::polyline(points)?,
                _ => Path::new(),
            },
            Kind::Path => match element.set.get(&Name::Path) {
                Some(Value::Path(segments)) => path_of(segments)?,
                _ => Path::new(),
            },
            Kind::Text | Kind::Tspan if stroked && !element.text.is_empty() => {
                return Err(Error::Unsupported);
            }
            _ => return Ok([None, None]),
        };
        if element.kind != Kind::Surface && element.kind != Kind::Rect {
            refused(&fill)?;
        }
        Ok([Some(fill), None])
    }

    /// All that is worked out for the elements that lie in the root, but for
    /// `title` and `desc`.
    pub fn seen(&self, letters: &dyn Letters) -> BTreeMap<Handle, Seen> {
        self.seen_and_written(letters).0
    }

    /// The same, and all letters that are drawn, in order.
    pub fn seen_and_written(
        &self,
        letters: &dyn Letters,
    ) -> (BTreeMap<Handle, Seen>, Vec<Written>) {
        let mut seen = BTreeMap::new();
        let mut written = Vec::new();
        for handle in self.order() {
            let element = &self.elements[&handle];
            if matches!(element.kind, Kind::Title | Kind::Desc) {
                continue;
            }
            let (style, place) = (self.style(handle), self.place(handle));
            let mut covers = PixelRect::EMPTY;
            if let Some(place) = &place
                && style.visibility == Visibility::Visible
                && let Ok([fill, stroke]) = self.outlines(element, &style)
            {
                let filled = style.fill != Ink::None || element.kind == Kind::Surface;
                for path in [fill.filter(|_| filled), stroke].iter().flatten() {
                    covers = covers.union(&around(path, place));
                }
            }
            seen.insert(
                handle,
                Seen {
                    style,
                    place,
                    covers,
                },
            );
        }
        for handle in self.order() {
            if self.elements[&handle].kind == Kind::Text {
                self.lay_out(handle, letters, &mut seen, &mut written);
            }
        }
        (seen, written)
    }

    /// What a style asks for where it is.
    pub fn ask(&self, style: &Style, place: Option<&Transform>) -> Ask<'_> {
        let (names, generic) = match style.font_family {
            FontFamily::Mono => ("", Generic::Mono),
            FontFamily::Sans => ("", Generic::Sans),
            FontFamily::Console => ("", Generic::Console),
            FontFamily::List(i) => match self.families.get(usize::from(i)) {
                Some((names, generic)) => (names.as_str(), *generic),
                None => ("", Generic::Mono),
            },
        };
        let upright = |p: &&Transform| {
            let turned = p.b != Factor::ZERO || p.c != Factor::ZERO;
            !turned && p.a == p.d && p.a.raw() > 0
        };
        Ask {
            names,
            generic,
            weight: style.font_weight,
            size: style.font_size,
            scale: place.filter(upright).map(|p| p.a),
        }
    }

    /// One text, letter by letter.
    fn lay_out(
        &self,
        text: Handle,
        letters: &dyn Letters,
        seen: &mut BTreeMap<Handle, Seen>,
        written: &mut Vec<Written>,
    ) {
        struct One {
            whose: Handle,
            part: usize,
            x: i64,
            y: i64,
            width: i64,
            kept: bool,
            letter: char,
        }
        let mut order = Vec::new();
        let mut open = vec![text];
        while let Some(handle) = open.pop() {
            if seen.get(&handle).is_some_and(|s| s.place.is_some()) {
                order.push(handle);
                open.extend(self.elements[&handle].children.iter().rev());
            }
        }
        let mut all: Vec<One> = Vec::new();
        let (mut x, mut y, mut part) = (0i64, 0i64, 0);
        for handle in order {
            let element = &self.elements[&handle];
            let style = seen[&handle].style;
            let raw = |name| element.num(name).map(|v| i64::from(v.raw()));
            if raw(Name::X).is_some() || raw(Name::Y).is_some() {
                part += 1;
            }
            x = raw(Name::X).unwrap_or(x) + raw(Name::Dx).unwrap_or(0);
            y = raw(Name::Y).unwrap_or(y) + raw(Name::Dy).unwrap_or(0);
            let face = letters.face(&self.ask(&style, seen[&handle].place.as_ref()));
            for letter in element.text.chars() {
                let space = [' ', '\t', '\r', '\n'].contains(&letter);
                let kept = !space || style.white_space == WhiteSpace::Pre;
                if !kept && all.last().is_none_or(|one| !one.kept) {
                    continue;
                }
                // Unicode's controls of direction, which nobody may use.
                let turns = "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\
                             \u{2066}\u{2067}\u{2068}\u{2069}";
                let letter = match letter {
                    _ if space => ' ',
                    _ if turns.contains(letter) => '\u{fffd}',
                    _ => letter,
                };
                let width = i64::from(letters.letter(face, letter).advance.raw());
                all.push(One {
                    whose: handle,
                    part,
                    x,
                    y,
                    width,
                    kept,
                    letter,
                });
                x += width;
            }
        }
        // The space at the end stands where it stood, and has no width.
        let last = all.len().wrapping_sub(1);
        let mut parts: BTreeMap<usize, Vec<(usize, &One)>> = BTreeMap::new();
        for (i, one) in all.iter().enumerate() {
            parts.entry(one.part).or_default().push((i, one));
        }
        let mut places: BTreeMap<Handle, Vec<(i64, i64, char)>> = BTreeMap::new();
        for some in parts.values() {
            let (_, first) = some[0];
            let low = some.iter().map(|(_, one)| one.x).min().unwrap();
            let ends = some.iter().map(|(i, one)| {
                if *i == last && !one.kept {
                    one.x
                } else {
                    one.x + one.width
                }
            });
            let high = ends.max().unwrap();
            let shift = first.x
                - match seen[&first.whose].style.text_anchor {
                    TextAnchor::Start => low,
                    TextAnchor::Middle => (low + high).div_euclid(2),
                    TextAnchor::End => high,
                };
            for (_, one) in some {
                let places = places.entry(one.whose).or_default();
                places.push((one.x + shift, one.y, one.letter));
            }
        }
        for (handle, places) in places {
            let one = seen.get_mut(&handle).unwrap();
            if one.style.visibility == Visibility::Hidden || one.style.fill == Ink::None {
                continue;
            }
            let Some(place) = one.place else {
                continue;
            };
            let face = letters.face(&self.ask(&one.style, Some(&place)));
            // None is drawn when the first one is past the numbers, and none
            // of those after it that are. The box goes up to their end then.
            let within = |v: i64| i32::try_from(v).is_ok();
            let (x, y, _) = places[0];
            if !within(x) || !within(y) {
                continue;
            }
            for (x, y, letter) in places {
                let drawn = within(x);
                let x = x.min(i64::from(i32::MAX)) as i32;
                let at = Point::new(Num::from_raw(x), Num::from_raw(y as i32));
                let on = place.apply(at);
                // A cast stops at the ends of the numbers.
                let whole = |v: i64, by: f64| (((v as f64) / 256.0 + 0.5).floor() + by) as i32;
                if drawn {
                    written.push(Written {
                        whose: handle,
                        letter,
                        x: whole(on.x, 0.0),
                        y: whole(on.y, 0.0),
                        at,
                    });
                }
                // Letters that come from outlines have a box that only holds them.
                let Looks::Mask { reach, .. } = letters.letter(face, letter).looks else {
                    continue;
                };
                let letter = PixelRect::new(
                    whole(on.x, f64::from(reach.x0)),
                    whole(on.y, f64::from(reach.y0)),
                    whole(on.x, f64::from(reach.x1)),
                    whole(on.y, f64::from(reach.y1)),
                );
                // At the ends of the numbers nothing may be left of it.
                if !letter.is_empty() {
                    one.covers = one.covers.union(&letter);
                }
            }
        }
    }

    /// Changes that make a document like this one from an empty one.
    pub fn anew(&self) -> Vec<Change> {
        let list = |(names, generic): &(String, Generic)| {
            let names = names.split('\n').filter(|name| !name.is_empty());
            (names.map(String::from).collect(), *generic)
        };
        let families = self.families.iter().map(list).collect();
        let mut changes = vec![
            Change::Sheet(self.sheet.clone()),
            Change::Families(families),
        ];
        for (handle, element) in &self.elements {
            if *handle != ROOT {
                changes.push(Change::Create(*handle, element.kind));
            }
            for value in element.set.values() {
                changes.push(Change::Set(*handle, value.clone()));
            }
            if !element.text.is_empty() {
                changes.push(Change::Text(*handle, element.text.clone()));
            }
        }
        // From the top, so that no level is counted that doesn't come about.
        let mut open: Vec<_> = self.elements.keys().copied().collect();
        open.retain(|handle| self.elements[handle].parent.is_none());
        while let Some(handle) = open.pop() {
            for child in &self.elements[&handle].children {
                changes.push(Change::Insert(*child, handle, None));
                open.push(*child);
            }
        }
        changes
    }
}

fn path_of(segments: &[Segment]) -> Result<Path, Error> {
    let mut path = Path::new();
    for segment in segments {
        match *segment {
            Segment::Move(to) => path.move_to(to)?,
            Segment::Line(to) => path.line_to(to)?,
            Segment::Quad(a, to) => path.quad_to(a, to)?,
            Segment::Cubic(a, b, to) => path.cubic_to(a, b, to)?,
            Segment::Arc {
                rx,
                ry,
                turn,
                large,
                sweep,
                end,
            } => path.arc_to(rx, ry, turn, large, sweep, end)?,
            Segment::Close => path.close()?,
        }
    }
    Ok(path)
}

/// The box that the document keeps for a path: that of its points and control
/// points, whose corners are put on the screen.
fn around(path: &Path, place: &Transform) -> PixelRect {
    let mut points = Vec::new();
    for piece in path.pieces() {
        match piece {
            Piece::Move(a) | Piece::Line(a) => points.push(a),
            Piece::Quad(a, b) => points.extend([a, b]),
            Piece::Cubic(a, b, c) => points.extend([a, b, c]),
            Piece::Close => {}
        }
    }
    let Some(first) = points.first() else {
        return PixelRect::EMPTY;
    };
    let xs = |f: fn(Num, Num) -> Num| points.iter().fold(first.x, |a, p| f(a, p.x));
    let ys = |f: fn(Num, Num) -> Num| points.iter().fold(first.y, |a, p| f(a, p.y));
    let mut on_x = Vec::new();
    let mut on_y = Vec::new();
    for x in [xs(Num::min), xs(Num::max)] {
        for y in [ys(Num::min), ys(Num::max)] {
            let on = place.apply(Point::new(x, y));
            on_x.push(on.x as f64 / 256.0);
            on_y.push(on.y as f64 / 256.0);
        }
    }
    let low = |v: &[f64]| v.iter().copied().fold(f64::INFINITY, f64::min);
    let high = |v: &[f64]| v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if low(&on_x) >= high(&on_x) || low(&on_y) >= high(&on_y) {
        return PixelRect::EMPTY;
    }
    // A cast stops at the ends of the numbers.
    PixelRect::new(
        low(&on_x).floor() as i32,
        low(&on_y).floor() as i32,
        high(&on_x).ceil() as i32,
        high(&on_y).ceil() as i32,
    )
}

/// So that a new member is met here too.
const _: fn(Style) = |s| {
    let Style {
        color: Color { .. },
        fill: _,
        fill_opacity: Opacity(_),
        fill_rule: FillRule::NonZero | FillRule::EvenOdd,
        stroke: _,
        stroke_opacity: _,
        stroke_width: _,
        display: _,
        visibility: _,
        font_family: FontFamily::Mono | FontFamily::Sans | FontFamily::Console | FontFamily::List(_),
        font_size: _,
        font_weight: _,
        text_anchor: _,
        white_space: _,
    } = s;
};
