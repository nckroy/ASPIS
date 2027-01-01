// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a surface is to show, what Display SVG has of it, and the difference.
//!
//! dm holds states and no queue. A [`Scene`] is all of a surface as it is to be
//! now, made anew each time. [`Drawn`] is the document as Display SVG took it
//! last. [`Drawn::towards`] says which operations lead from the one to the
//! other, so whatever came in between is never drawn.
//!
//! **A difference that is too long for one batch is cut.** What was sent of it
//! is a state too, and the next one goes on from there.
//!
//! **An element's number says what it is,** and is the same as long as that is
//! there. So a window that moves is one operation.
//!
//! All text here is wiped when it goes: it can be what somebody typed.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    vec::Vec,
};

use aspis_pad::wiped::Wiped;
use aspis_raster::{Color, FillRule, Num};
use aspis_svg::{Attribute, Handle, Ink, Kind, List, Name, Op, ROOT, Segment, Step, WhiteSpace};

use crate::{
    look::{LETTERS, Letters},
    windows::Area,
};

/// A whole number of pixels.
pub(crate) fn px(pixels: i32) -> Num {
    Num::whole(pixels).unwrap_or(Num::ZERO)
}

/// A text that every copy of a scene shares. The last one wipes it.
#[derive(Clone)]
pub struct Words(Rc<Wiped>);

impl PartialEq for Words {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Words {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A list that never changes: one that the program has, or one that was made for
/// this scene and that every copy of it shares.
#[derive(Clone)]
pub enum Fixed<T: 'static> {
    Own(&'static [T]),
    Made(Rc<[T]>),
}

impl<T> Fixed<T> {
    pub fn all(&self) -> &[T] {
        match self {
            Self::Own(all) => all,
            Self::Made(all) => all,
        }
    }
}

/// The same place in memory is the same list. So the logo, whose shapes have some
/// hundred pieces, isn't read through each time a scene is compared.
impl<T: PartialEq> PartialEq for Fixed<T> {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.all(), other.all());
        core::ptr::eq(a, b) || a == b
    }
}

/// What an element is, with all that is set of it.
#[derive(Clone, PartialEq)]
pub enum Shape {
    /// Moves all that lies in it.
    Group([Step; 1]),
    Rect {
        at: Area,
        fill: Color,
    },
    /// One line of letters, from here on.
    Text {
        x: i32,
        /// The line that they stand on.
        y: i32,
        fill: Color,
        bold: bool,
        text: Words,
    },
    /// Another surface. Only the root document can have it.
    Surface {
        at: Area,
        surface: u64,
    },
    Path {
        /// One after another, the outermost first.
        to: Fixed<Step>,
        path: Fixed<Segment>,
        rule: FillRule,
        fill: Color,
    },
}

/// Says what it is and where, and no text.
impl core::fmt::Debug for Shape {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Shape::Group(to) => write!(f, "Group({to:?})"),
            Shape::Rect { at, fill } => write!(f, "Rect({at:?}, {fill:?})"),
            Shape::Text { x, y, text, .. } => {
                write!(f, "Text({x}, {y}, {} octets)", text.as_str().len())
            }
            Shape::Surface { at, surface } => write!(f, "Surface({at:?}, {surface})"),
            Shape::Path { to, .. } => write!(f, "Path({:?})", to.all()),
        }
    }
}

impl Shape {
    fn kind(&self) -> Kind {
        match self {
            Shape::Group(_) => Kind::Group,
            Shape::Rect { .. } => Kind::Rect,
            Shape::Text { .. } => Kind::Text,
            Shape::Surface { .. } => Kind::Surface,
            Shape::Path { .. } => Kind::Path,
        }
    }

    /// The operations that make `element` this from what it was, or from
    /// nothing.
    fn set<'a>(&'a self, element: Handle, was: Option<&Shape>, ops: &mut Vec<Op<'a>>) {
        // What nobody says of an element: all numbers are 0, and it is black.
        const NOWHERE: Area = Area::new(0, 0, 0, 0);
        let black = Color::rgb(0, 0, 0);
        let mut set = |value| ops.push(Op::Set { element, value });
        let fill_with = |set: &mut dyn FnMut(Attribute<'a>), was: &Color, fill: &Color| {
            if was != fill {
                set(Attribute::Fill(Ink::Color(*fill)));
            }
        };
        match self {
            Shape::Group(to) => {
                if !matches!(was, Some(Shape::Group(other)) if other == to) {
                    set(Attribute::Transform(List::new(to)));
                }
            }
            Shape::Rect { at, fill } => {
                let (area, color) = match was {
                    Some(Shape::Rect { at, fill }) => (at, fill),
                    _ => (&NOWHERE, &black),
                };
                placed(at, area, &mut set);
                fill_with(&mut set, color, fill);
            }
            Shape::Surface { at, surface } => {
                let (area, other) = match was {
                    Some(Shape::Surface { at, surface }) => (at, Some(surface)),
                    _ => (&NOWHERE, None),
                };
                placed(at, area, &mut set);
                if other != Some(surface) {
                    set(Attribute::Surface(*surface));
                }
            }
            Shape::Path {
                to,
                path,
                rule,
                fill,
            } => {
                let (place, other, old, color) = match was {
                    Some(Shape::Path {
                        to,
                        path,
                        rule,
                        fill,
                    }) => (Some(to), Some(path), *rule, fill),
                    _ => (None, None, FillRule::NonZero, &black),
                };
                if place != Some(to) {
                    set(Attribute::Transform(List::new(to.all())));
                }
                if other != Some(path) {
                    set(Attribute::Path(List::new(path.all())));
                }
                if old != *rule {
                    set(Attribute::FillRule(*rule));
                }
                fill_with(&mut set, color, fill);
            }
            Shape::Text {
                x,
                y,
                fill,
                bold,
                text,
            } => {
                let (left, stand, color, heavy, old) = match was {
                    Some(Shape::Text {
                        x,
                        y,
                        fill,
                        bold,
                        text,
                    }) => (*x, *y, fill, *bold, Some(text)),
                    _ => (0, 0, &black, false, None),
                };
                if left != *x {
                    set(Attribute::X(px(*x)));
                }
                if stand != *y {
                    set(Attribute::Y(px(*y)));
                }
                fill_with(&mut set, color, fill);
                match (heavy, *bold) {
                    (false, true) => set(Attribute::FontWeight(BOLD)),
                    (true, false) => ops.push(Op::Unset {
                        element,
                        name: Name::FontWeight,
                    }),
                    _ => {}
                }
                if old != Some(text) {
                    ops.push(Op::Text {
                        element,
                        text: text.as_str(),
                    });
                }
            }
        }
    }
}

/// SVG's word for bold.
const BOLD: u16 = 700;

fn placed<'a>(at: &Area, was: &Area, set: &mut dyn FnMut(Attribute<'a>)) {
    if was.x != at.x {
        set(Attribute::X(px(at.x)));
    }
    if was.y != at.y {
        set(Attribute::Y(px(at.y)));
    }
    if was.wide != at.wide {
        set(Attribute::Width(px(at.wide)));
    }
    if was.high != at.high {
        set(Attribute::Height(px(at.high)));
    }
}

/// An element of a [`Scene`].
#[derive(Clone, Debug, PartialEq)]
pub struct Element {
    pub number: Handle,
    /// What it lies in, which comes before it.
    pub into: Handle,
    pub shape: Shape,
}

/// All that a surface is to show, in the order of drawing. No number stands
/// twice.
#[derive(Clone, Debug, PartialEq)]
pub struct Scene {
    /// The size of all letters in it.
    size: i32,
    elements: Vec<Element>,
    /// There was no memory for a text, so this isn't all.
    lacks: bool,
}

impl Default for Scene {
    fn default() -> Self {
        Self::new()
    }
}

impl Scene {
    /// With the letters that there are if nobody asks for others.
    pub const fn new() -> Self {
        Self {
            size: LETTERS.size,
            elements: Vec::new(),
            lacks: false,
        }
    }

    /// With these letters.
    pub const fn of(letters: &Letters) -> Self {
        let mut scene = Self::new();
        scene.size = letters.size;
        scene
    }

    pub fn elements(&self) -> &[Element] {
        &self.elements
    }

    /// Whether it is all that is to be shown.
    pub fn is_whole(&self) -> bool {
        !self.lacks
    }

    fn put(&mut self, number: Handle, into: Handle, shape: Shape) {
        self.elements.push(Element {
            number,
            into,
            shape,
        });
    }

    /// What lies in it is this far to the right and down.
    pub fn group(&mut self, number: Handle, into: Handle, x: i32, y: i32) {
        self.group_by(number, into, Step::Translate(px(x), px(y)));
    }

    /// What lies in it is drawn with this step.
    pub fn group_by(&mut self, number: Handle, into: Handle, to: Step) {
        self.put(number, into, Shape::Group([to]));
    }

    /// Nothing at all if it has no size.
    pub fn rect(&mut self, number: Handle, into: Handle, at: Area, fill: Color) {
        if !at.is_empty() {
            self.put(number, into, Shape::Rect { at, fill });
        }
    }

    /// A frame of one pixel: four rectangles, with this number and the next
    /// three.
    pub fn frame(&mut self, number: Handle, into: Handle, at: Area, fill: Color) {
        let (x, y) = (at.x, at.y);
        self.rect(number, into, Area::new(x, y, at.wide, 1), fill);
        self.rect(
            number + 1,
            into,
            Area::new(x, at.below() - 1, at.wide, 1),
            fill,
        );
        self.rect(number + 2, into, Area::new(x, y, 1, at.high), fill);
        self.rect(
            number + 3,
            into,
            Area::new(at.right() - 1, y, 1, at.high),
            fill,
        );
    }

    pub fn surface(&mut self, number: Handle, into: Handle, at: Area, surface: u64) {
        if !at.is_empty() {
            self.put(number, into, Shape::Surface { at, surface });
        }
    }

    pub fn path(
        &mut self,
        number: Handle,
        into: Handle,
        (x, y): (i32, i32),
        path: &'static [Segment],
        fill: Color,
    ) {
        let to = Rc::new([Step::Translate(px(x), px(y))]);
        let shape = Shape::Path {
            to: Fixed::Made(to),
            path: Fixed::Own(path),
            rule: FillRule::NonZero,
            fill,
        };
        self.put(number, into, shape);
    }

    /// A shape with several steps, and with parts that may be holes.
    pub fn shape(
        &mut self,
        number: Handle,
        into: Handle,
        (to, path): (Fixed<Step>, Fixed<Segment>),
        rule: FillRule,
        fill: Color,
    ) {
        let shape = Shape::Path {
            to,
            path,
            rule,
            fill,
        };
        self.put(number, into, shape);
    }

    /// Nothing at all if the text is empty.
    pub fn text(
        &mut self,
        number: Handle,
        into: Handle,
        (x, y): (i32, i32),
        (fill, bold): (Color, bool),
        text: Wiped,
    ) {
        if !text.is_empty() {
            let text = Words(Rc::new(text));
            self.put(
                number,
                into,
                Shape::Text {
                    x,
                    y,
                    fill,
                    bold,
                    text,
                },
            );
        }
    }

    /// The same of a text that is somebody else's.
    pub fn letters(
        &mut self,
        number: Handle,
        into: Handle,
        at: (i32, i32),
        fill: Color,
        text: &str,
    ) {
        match Wiped::of(text) {
            Ok(text) => self.text(number, into, at, (fill, false), text),
            Err(_) => self.lacks = true,
        }
    }

    /// Something is missing here, for want of memory.
    pub fn lack(&mut self) {
        self.lacks = true;
    }
}

#[derive(Clone)]
struct Node {
    into: Handle,
    /// None for the root.
    shape: Option<Shape>,
    /// What lies in it, in the order of drawing.
    below: Vec<Handle>,
}

/// A document as Display SVG has it.
#[derive(Clone)]
pub struct Drawn {
    nodes: BTreeMap<Handle, Node>,
    /// The size of the letters, once the root has one.
    size: Option<i32>,
}

/// Operations, and what the document is once they are done.
pub struct Way<'a> {
    pub ops: Vec<Op<'a>>,
    pub then: Drawn,
    /// Whether that is all of the scene.
    pub whole: bool,
}

/// At least as many octets as an operation takes in a batch, and not many more.
/// A number is never more than 6 octets there, with what says which one it is.
pub fn cost(op: &Op<'_>) -> usize {
    match op {
        Op::Text { text, .. } => 16 + text.len(),
        Op::Set {
            value: Attribute::Path(path),
            ..
        } => 32 + path.iter().map(of_segment).sum::<usize>(),
        Op::Set {
            value: Attribute::Transform(steps),
            ..
        } => 32 + steps.iter().count() * 48,
        _ => 32,
    }
}

fn of_segment(segment: Segment) -> usize {
    match segment {
        Segment::Close => 8,
        Segment::Move(_) | Segment::Line(_) => 20,
        Segment::Quad(..) => 40,
        Segment::Cubic(..) | Segment::Arc { .. } => 56,
    }
}

impl Default for Drawn {
    fn default() -> Self {
        Self::new()
    }
}

impl Drawn {
    /// An empty document.
    pub fn new() -> Self {
        let root = Node {
            into: ROOT,
            shape: None,
            below: Vec::new(),
        };
        Self {
            nodes: BTreeMap::from([(ROOT, root)]),
            size: None,
        }
    }

    /// The elements, as a scene has them.
    pub fn scene(&self) -> Scene {
        let mut scene = Scene::new();
        scene.size = self.size.unwrap_or(scene.size);
        let mut next = Vec::from([ROOT]);
        while let Some(number) = next.pop() {
            let Some(node) = self.nodes.get(&number) else {
                continue;
            };
            if let Some(shape) = &node.shape {
                scene.put(number, node.into, shape.clone());
            }
            next.extend(node.below.iter().rev());
        }
        scene
    }

    /// Whether this element stays the one that it is.
    fn keeps(&self, element: &Element) -> bool {
        self.nodes.get(&element.number).is_some_and(|node| {
            node.into == element.into
                && node.shape.as_ref().map(Shape::kind) == Some(element.shape.kind())
        })
    }

    fn remove(&mut self, number: Handle) {
        let mut next = Vec::from([number]);
        if let Some(node) = self.nodes.get(&number) {
            let into = node.into;
            if let Some(parent) = self.nodes.get_mut(&into) {
                parent.below.retain(|n| *n != number);
            }
        }
        while let Some(number) = next.pop() {
            next.extend(self.nodes.remove(&number).into_iter().flat_map(|n| n.below));
        }
    }

    fn insert(&mut self, number: Handle, into: Handle, before: Option<Handle>) {
        if let Some(parent) = self.nodes.get_mut(&into) {
            parent.below.retain(|n| *n != number);
            let at = before.and_then(|b| parent.below.iter().position(|n| *n == b));
            parent
                .below
                .insert(at.unwrap_or(parent.below.len()), number);
        }
    }

    /// The operations that lead to this scene, of `most` octets together. None
    /// if there is nothing to do.
    pub fn towards<'a>(&self, scene: &'a Scene, most: usize) -> Option<Way<'a>> {
        let mut then = self.clone();
        let mut ops = Vec::new();
        let mut octets = 0;
        let mut whole = true;

        let mut keeps = BTreeSet::from([ROOT]);
        for element in &scene.elements {
            if keeps.contains(&element.into) && self.keeps(element) {
                keeps.insert(element.number);
            }
        }

        // What goes, first: that is short, and nobody is to see it any longer.
        let mut next = Vec::from([ROOT]);
        while let Some(number) = next.pop() {
            let below = self.nodes.get(&number).map_or(&[][..], |n| &n.below);
            for number in below {
                if keeps.contains(number) {
                    next.push(*number);
                } else if octets + 32 > most {
                    whole = false;
                } else {
                    let op = Op::Remove { element: *number };
                    octets += cost(&op);
                    ops.push(op);
                    then.remove(*number);
                }
            }
        }
        if !whole {
            return Some(Way { ops, then, whole });
        }
        if self.size != Some(scene.size) {
            let mut set = |value| {
                ops.push(Op::Set {
                    element: ROOT,
                    value,
                });
            };
            set(Attribute::FontSize(px(scene.size)));
            if self.size.is_none() {
                // The family is `monospace` if nobody says another one.
                set(Attribute::WhiteSpace(WhiteSpace::Pre));
            }
            octets += 64;
            then.size = Some(scene.size);
        }

        let before = self.order(scene, &keeps);
        let mut one = Vec::new();
        for element in &scene.elements {
            let number = element.number;
            let kept = keeps.contains(&number);
            let was = self.nodes.get(&number).filter(|_| kept);
            if !kept {
                one.push(Op::Create {
                    element: number,
                    kind: element.shape.kind(),
                });
            }
            let was = was.and_then(|node| node.shape.as_ref());
            element.shape.set(number, was, &mut one);
            let place = before.get(&number);
            if let Some(before) = place {
                one.push(Op::Insert {
                    element: number,
                    into: element.into,
                    before: *before,
                });
            }
            if one.is_empty() {
                continue;
            }
            // An element is in one batch with all that is said of it.
            let more: usize = one.iter().map(cost).sum();
            if octets + more > most {
                whole = false;
                break;
            }
            octets += more;
            ops.append(&mut one);
            match then.nodes.get_mut(&number) {
                Some(node) => node.shape = Some(element.shape.clone()),
                None => {
                    let node = Node {
                        into: element.into,
                        shape: Some(element.shape.clone()),
                        below: Vec::new(),
                    };
                    then.nodes.insert(number, node);
                }
            }
            if let Some(before) = place {
                then.insert(number, element.into, *before);
            }
        }
        (!ops.is_empty() || !whole).then_some(Way { ops, then, whole })
    }

    /// Which elements have to be inserted, and before which other one of those
    /// that stay in their place, or at the end. As few as can be are moved.
    fn order(&self, scene: &Scene, keeps: &BTreeSet<Handle>) -> BTreeMap<Handle, Option<Handle>> {
        // The order of drawing in each group, as it is to be.
        let mut groups: BTreeMap<Handle, Vec<Handle>> = BTreeMap::new();
        for element in &scene.elements {
            groups.entry(element.into).or_default().push(element.number);
        }
        let mut inserts = BTreeMap::new();
        for (into, below) in groups {
            let old = self.nodes.get(&into).filter(|_| keeps.contains(&into));
            let old = old.map_or(&[][..], |n| &n.below);
            let places: BTreeMap<Handle, usize> =
                old.iter().enumerate().map(|(at, n)| (*n, at)).collect();
            let stay = rising(
                below
                    .iter()
                    .filter(|n| keeps.contains(n))
                    .filter_map(|n| Some((*n, *places.get(n)?))),
            );
            let mut next = None;
            for number in below.iter().rev() {
                if stay.contains(number) {
                    next = Some(*number);
                } else {
                    inserts.insert(*number, next);
                }
            }
        }
        inserts
    }
}

/// The most elements whose old places rise, in the order in which they come.
fn rising(all: impl Iterator<Item = (Handle, usize)>) -> BTreeSet<Handle> {
    // For each length, the element that ends such a row at the lowest place,
    // and for each element the one before it in its row.
    let mut ends: Vec<(usize, Handle)> = Vec::new();
    let mut before: BTreeMap<Handle, Handle> = BTreeMap::new();
    for (number, place) in all {
        let long = ends.partition_point(|(other, _)| *other < place);
        if let Some((_, last)) = long.checked_sub(1).and_then(|n| ends.get(n)) {
            before.insert(number, *last);
        }
        match ends.get_mut(long) {
            Some(end) => *end = (place, number),
            None => ends.push((place, number)),
        }
    }
    let mut stay = BTreeSet::new();
    let mut next = ends.last().map(|(_, number)| *number);
    while let Some(number) = next {
        stay.insert(number);
        next = before.get(&number).copied();
    }
    stay
}
