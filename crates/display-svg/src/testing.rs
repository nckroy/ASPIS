// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A small document for tests and `fuzz-gate`, in place of the real one
//! ([`Svg`](crate::Svg)): a flat list of rectangles, texts and elements that
//! show a surface. It draws no pixels. Its picture is a copy of the list, and
//! drawing costs what each element says.

use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

use aspis_raster::PixelRect;
use aspis_svg::Face;

use crate::{
    Block, Bound, Damage, Document, Easel, Fixed, Font, Handle, Hit, Inside, PIXEL, Painted,
    Placed, Price, Problem, Refused, Size, Width,
};

/// Most elements of a document.
pub const ELEMENTS: usize = 8_192;
/// Most letters of all its texts.
pub const TEXT: usize = 1 << 20;
/// Most work to draw it once.
pub const WORK: u64 = 1_000_000;
/// The octets of a document without elements, as it prices itself.
pub const EMPTY: usize = 512;
/// The octets of an element but for its letters.
pub const ELEMENT: usize = 128;
/// How wide a letter is.
pub const LETTER: Fixed = 8 * PIXEL;

/// What an element is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Rect,
    /// So many letters.
    Text(u32),
    /// The surface of this number.
    Surface(u64),
}

/// An element, without its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element {
    pub what: What,
    pub x: Fixed,
    pub y: Fixed,
    pub width: Fixed,
    pub height: Fixed,
    /// The work to draw it.
    pub cost: u32,
}

/// One operation of a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Puts an element on top of the others.
    Create(Handle, Element),
    Remove(Handle),
    Move(Handle, Fixed, Fixed),
}

/// The octets of a batch. Every number is big-endian.
pub fn batch(ops: &[Op]) -> Vec<u8> {
    let mut out = Vec::new();
    for op in ops {
        match *op {
            Op::Create(handle, e) => {
                let (tag, more) = match e.what {
                    What::Rect => (1, 0),
                    What::Text(letters) => (2, letters.into()),
                    What::Surface(n) => (3, n),
                };
                out.push(tag);
                out.extend(handle.to_be_bytes());
                for n in [e.x, e.y, e.width, e.height] {
                    out.extend(n.to_be_bytes());
                }
                out.extend(e.cost.to_be_bytes());
                out.extend(more.to_be_bytes());
            }
            Op::Remove(handle) => {
                out.push(4);
                out.extend(handle.to_be_bytes());
            }
            Op::Move(handle, x, y) => {
                out.push(5);
                out.extend(handle.to_be_bytes());
                out.extend(x.to_be_bytes());
                out.extend(y.to_be_bytes());
            }
        }
    }
    out
}

struct Octets<'a> {
    all: &'a [u8],
    at: usize,
}

impl Octets<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let out = self.all.get(self.at..end)?.try_into().ok()?;
        self.at = end;
        Some(out)
    }

    fn number(&mut self) -> Option<i32> {
        self.take().map(i32::from_be_bytes)
    }

    /// The next operation. None past the end or for octets that are none.
    fn op(&mut self) -> Option<Op> {
        let [tag] = self.take()?;
        let handle = u32::from_be_bytes(self.take()?);
        Some(match tag {
            1..=3 => {
                let (x, y) = (self.number()?, self.number()?);
                let (width, height) = (self.number()?, self.number()?);
                let cost = u32::from_be_bytes(self.take()?);
                let more = u64::from_be_bytes(self.take()?);
                let what = match tag {
                    1 if more == 0 => What::Rect,
                    2 => What::Text(more.try_into().ok()?),
                    3 => What::Surface(more),
                    _ => return None,
                };
                if width < 0 || height < 0 {
                    return None;
                }
                Op::Create(
                    handle,
                    Element {
                        what,
                        x,
                        y,
                        width,
                        height,
                        cost,
                    },
                )
            }
            4 => Op::Remove(handle),
            5 => Op::Move(handle, self.number()?, self.number()?),
            _ => return None,
        })
    }
}

/// An element with the memory that its letters take.
struct Kept {
    handle: Handle,
    element: Element,
    #[allow(dead_code, reason = "it takes the memory that is priced")]
    letters: Box<[u8]>,
}

fn letters(e: &Element) -> usize {
    match e.what {
        What::Text(n) => n as usize,
        _ => 0,
    }
}

/// A document as it was drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drawn {
    pub size: Size,
    /// The topmost last.
    pub elements: Vec<(Handle, Element)>,
}

/// The pictures of one surface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Picture {
    /// The size that its pictures have. The root document has none.
    pub size: Option<Size>,
    /// The last drawing that was done.
    canvas: Option<Drawn>,
    /// What the root document's drawing has from it. For the root document, what
    /// the last whole frame has.
    pub shown: Option<Drawn>,
    /// How often it was drawn to the end.
    pub drawn: u64,
    /// The work of all pieces, those of dropped drawings too.
    pub work: u64,
    /// A drawing is in progress. What it has done isn't in `shown`.
    pub half: bool,
}

/// What the root document is drawn into.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub root: Option<Drawn>,
    /// The surfaces that lie in the root document's size and may be seen, as
    /// they were when its drawing began.
    pub surfaces: BTreeMap<u64, Option<Drawn>>,
    /// The text cursor's block, since its drawing began.
    pub block: Option<Block>,
}

/// Every picture, without a pixel. It holds the studio to what
/// [`Easel`](crate::Easel) says of the order.
#[derive(Debug, Default)]
pub struct Pictures {
    pub of: BTreeMap<u64, Picture>,
    pub screen: Option<Size>,
    /// The last whole frame.
    pub front: Frame,
    /// What every surface showed when that was done.
    pub at_front: BTreeMap<u64, Option<Drawn>>,
    back: Frame,
    cleared: bool,
    block: Option<Block>,
}

impl Pictures {
    fn shown(&self, surface: u64) -> Option<Drawn> {
        self.of.get(&surface)?.shown.clone()
    }
}

impl Easel for Pictures {
    fn set_block(&mut self, block: Option<Block>) {
        assert_ne!(block, self.block, "it is another one");
        self.block = block;
    }

    fn set_screen(&mut self, size: Size) {
        self.screen = Some(size);
        self.cleared = true;
    }

    fn make(&mut self, surface: u64, size: Size) {
        let new = Picture {
            size: Some(size),
            ..Picture::default()
        };
        assert!(self.of.insert(surface, new).is_none(), "it is new");
    }

    fn resize(&mut self, surface: u64, size: Size) {
        let picture = self.of.get_mut(&surface).expect("it was made");
        (picture.size, picture.canvas) = (Some(size), None);
    }

    fn end(&mut self, surface: u64) {
        self.of.remove(&surface);
    }

    fn show(&mut self, surface: u64, drawn: &Damage) {
        let picture = self.of.get_mut(&surface).expect("it was made");
        assert!(!drawn.is_empty() && !picture.half);
        assert!(picture.canvas.is_some(), "its drawing is done");
        picture.shown = picture.canvas.clone();
    }

    fn clear(&mut self) {
        self.back = Frame::default();
        self.cleared = true;
    }

    /// Nothing that lies on the screen may have changed since it was drawn.
    fn frame(&mut self, drawn: &Damage) -> bool {
        for (surface, was) in &self.back.surfaces {
            assert_eq!(*was, self.shown(*surface), "{surface} has another picture");
        }
        self.front = self.back.clone();
        self.front.block = self.block;
        let all = self.of.iter();
        self.at_front = all.map(|(n, p)| (*n, p.shown.clone())).collect();
        core::mem::take(&mut self.cleared) || !drawn.is_empty()
    }
}

/// The document (module docs).
pub struct Flat {
    size: Size,
    root: bool,
    elements: Vec<Kept>,
    damaged: bool,
    /// The work that is left of a drawing in progress.
    left: Option<u64>,
    /// One for each operation that was looked at.
    steps: u64,
}

impl Flat {
    pub fn elements(&self) -> Vec<(Handle, Element)> {
        self.elements
            .iter()
            .map(|k| (k.handle, k.element))
            .collect()
    }

    pub fn size(&self) -> Size {
        self.size
    }

    /// The work to draw it once: one for its ground, and each element's.
    fn cost(&self) -> u64 {
        let all = self.elements.iter().map(|k| u64::from(k.element.cost));
        1 + all.sum::<u64>()
    }

    fn find(&self, handle: Handle) -> Option<&Kept> {
        self.elements.iter().find(|k| k.handle == handle)
    }

    fn pixels(&self) -> PixelRect {
        PixelRect::sized(0, 0, self.size.width, self.size.height)
    }

    /// The surfaces that it names and that lie on it.
    fn named(&self) -> Vec<u64> {
        let mut out = Vec::new();
        self.placed(&mut |p| {
            if !p.covers.intersect(&self.pixels()).is_empty() {
                out.push(p.surface);
            }
        });
        out
    }

    /// Unlike the real one it takes memory for each operation.
    fn check(&self, batch: &[u8], steps: &mut u64) -> Result<Price, Refused> {
        let mut octets = Octets { all: batch, at: 0 };
        // The elements that the batch makes or removes, by their numbers.
        let mut changed: BTreeMap<Handle, Option<Element>> = BTreeMap::new();
        let mut count = self.elements.len();
        let mut text: usize = self.elements.iter().map(|k| letters(&k.element)).sum();
        let mut work = self.cost();
        while octets.at < batch.len() {
            let at = octets.at as u32;
            let bad = |problem| Refused::Bad {
                problem,
                at,
                element: None,
            };
            *steps += 1;
            let op = octets.op().ok_or(bad(Problem::Malformed))?;
            let now = |changed: &BTreeMap<_, Option<Element>>, h: Handle| match changed.get(&h) {
                Some(e) => *e,
                None => self.find(h).map(|k| k.element),
            };
            match op {
                Op::Create(h, e) => {
                    if now(&changed, h).is_some() {
                        return Err(bad(Problem::ElementExists));
                    }
                    if matches!(e.what, What::Surface(_)) && !self.root {
                        return Err(bad(Problem::NotAllowed));
                    }
                    count += 1;
                    text = text.saturating_add(letters(&e));
                    work = work.saturating_add(e.cost.into());
                    changed.insert(h, Some(e));
                }
                Op::Remove(h) => {
                    let e = now(&changed, h).ok_or(bad(Problem::NoSuchElement))?;
                    count -= 1;
                    text -= letters(&e);
                    work -= u64::from(e.cost);
                    changed.insert(h, None);
                }
                Op::Move(h, ..) => {
                    now(&changed, h).ok_or(bad(Problem::NoSuchElement))?;
                }
            }
        }
        for (bound, is, maximum) in [
            (Bound::Elements, count as u64, ELEMENTS as u64),
            (Bound::Text, text as u64, TEXT as u64),
            (Bound::Work, work, WORK),
        ] {
            if is > maximum {
                let at = batch.len() as u32;
                return Err(Refused::Over { bound, maximum, at });
            }
        }
        Ok(Price {
            octets: EMPTY + count * ELEMENT + text,
            work,
            steps: *steps,
        })
    }

    fn apply(&mut self, batch: &[u8]) {
        assert!(self.left.is_none(), "it changes under a drawing");
        let mut octets = Octets { all: batch, at: 0 };
        while let Some(op) = octets.op() {
            self.damaged = true;
            match op {
                Op::Create(handle, element) => {
                    // Room for eight at a time, so that growing never takes
                    // more than the price.
                    if self.elements.len() == self.elements.capacity() {
                        self.elements.reserve_exact(8);
                    }
                    self.elements.push(Kept {
                        handle,
                        element,
                        letters: vec![b'x'; letters(&element)].into(),
                    });
                }
                Op::Remove(h) => self.elements.retain(|k| k.handle != h),
                Op::Move(h, x, y) => {
                    let mut all = self.elements.iter_mut();
                    let e = &mut all.find(|k| k.handle == h).unwrap().element;
                    (e.x, e.y) = (x, y);
                }
            }
        }
        assert_eq!(octets.at, batch.len(), "a batch that was checked");
        self.elements.shrink_to(self.elements.len() + 8);
    }
}

/// The whole pixels that an element lies on.
fn covers(e: &Element) -> PixelRect {
    let end = |from: Fixed, long: Fixed| from.saturating_add(long);
    let up = |v: Fixed| v.div_euclid(PIXEL) + i32::from(v.rem_euclid(PIXEL) > 0);
    PixelRect {
        x0: e.x.div_euclid(PIXEL),
        y0: e.y.div_euclid(PIXEL),
        x1: up(end(e.x, e.width)),
        y1: up(end(e.y, e.height)),
    }
}

impl Document for Flat {
    type Easel = Pictures;

    fn new(size: Size, root: bool) -> Self {
        Flat {
            size,
            root,
            elements: Vec::new(),
            damaged: true,
            left: None,
            steps: 0,
        }
    }

    fn resize(&mut self, size: Size, _: &Pictures) {
        self.size = size;
        self.drop_paint();
        self.damaged = true;
    }

    fn refresh(&mut self, _: &Pictures) -> bool {
        false
    }

    /// Its letters are plain rectangles.
    fn letters_used(&self, _: &mut dyn FnMut(Face, u32)) {}

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        _: &Pictures,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused> {
        let mut steps = 0;
        let price = self.check(batch, &mut steps);
        self.steps += steps;
        let price = price?;
        if price.octets > room {
            return Err(Refused::Memory { room, at: 0 });
        }
        if keep(&price) {
            self.apply(batch);
        }
        Ok(())
    }

    fn octets(&self) -> usize {
        let text: usize = self.elements.iter().map(|k| letters(&k.element)).sum();
        EMPTY + self.elements.len() * ELEMENT + text
    }

    fn damaged(&self) -> bool {
        self.damaged
    }

    fn steps(&self) -> u64 {
        self.steps
    }

    fn drawing(&self) -> bool {
        self.left.is_some()
    }

    fn redraw(&mut self, pixels: PixelRect) {
        self.drop_paint();
        self.damaged |= !pixels.intersect(&self.pixels()).is_empty();
    }

    fn paint(&mut self, surface: u64, seen: &[u64], easel: &mut Pictures, budget: u32) -> Painted {
        assert!(budget > 0 && self.damaged);
        let begins = self.left.is_none();
        let left = self.left.unwrap_or_else(|| self.cost());
        let work = left.min(budget.into());
        if self.root {
            let named = self.named();
            let of = seen.iter().filter(|s| **s != surface && named.contains(s));
            let of: BTreeMap<_, _> = of.map(|s| (*s, easel.shown(*s))).collect();
            if begins {
                easel.back.surfaces = of;
            } else {
                assert_eq!(easel.back.surfaces, of, "they change under the drawing");
            }
        }
        let canvas = if self.root {
            easel.of.entry(surface).or_default()
        } else {
            let canvas = easel.of.get_mut(&surface).expect("it was made");
            assert_eq!(canvas.size, Some(self.size));
            canvas
        };
        canvas.work += work;
        let done = work == left;
        self.left = (!done).then_some(left - work);
        canvas.half = !done;
        if done {
            let drawn = Some(Drawn {
                size: self.size,
                elements: self.elements(),
            });
            canvas.drawn += 1;
            if self.root {
                canvas.shown.clone_from(&drawn);
                easel.back.root = drawn;
            } else {
                canvas.canvas = drawn;
            }
            self.damaged = false;
        }
        Painted {
            work: work as u32,
            done,
            drawn: if done {
                Damage::of(self.pixels())
            } else {
                Damage::NONE
            },
        }
    }

    fn drop_paint(&mut self) {
        self.left = None;
    }

    fn hit(&self, x: Fixed, y: Fixed, _: &mut Pictures) -> Option<Hit> {
        let inside = |from: Fixed, length: Fixed, at: Fixed| {
            let off = i64::from(at) - i64::from(from);
            (0..i64::from(length))
                .contains(&off)
                .then_some(off as Fixed)
        };
        self.elements.iter().rev().find_map(|k| {
            let e = &k.element;
            let (x, y) = (inside(e.x, e.width, x)?, inside(e.y, e.height, y)?);
            Some(Hit {
                element: k.handle,
                shows: match e.what {
                    What::Surface(surface) => Some(Inside { surface, x, y }),
                    _ => None,
                },
            })
        })
    }

    fn placed(&self, tell: &mut dyn FnMut(Placed)) {
        for k in &self.elements {
            if let What::Surface(surface) = k.element.what {
                tell(Placed {
                    element: k.handle,
                    surface,
                    covers: covers(&k.element),
                });
            }
        }
    }

    /// Each character is as wide as another, and the font is ignored.
    fn measure(&self, _: Font, text: &str, at: Option<Fixed>, _: &Pictures) -> Width {
        let all = text.chars().count() as i64;
        let wide = |n: i64| (n * i64::from(LETTER)).clamp(0, Fixed::MAX.into()) as Fixed;
        let letter = at.map(|at| {
            let near = (i64::from(at) + i64::from(LETTER) / 2).div_euclid(LETTER.into());
            let n = near.clamp(0, all) as usize;
            text.char_indices().nth(n).map_or(text.len(), |(i, _)| i) as u32
        });
        Width {
            width: wide(all),
            letter,
            monospaced: true,
            ascent: LETTER,
            descent: 0,
        }
    }
}
