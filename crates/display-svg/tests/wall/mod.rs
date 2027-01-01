// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real document and the real pictures, watched: beside each is what it
//! must be, drawn from nothing.
//!
//! A watched document keeps every batch that was kept. When its drawing is
//! shown, a fresh document does all of them, and is drawn as a whole into a
//! picture that was full of something else. When a frame is whole, a fresh root
//! document is drawn from nothing with those pictures. The front must be the
//! same, octet for octet. The text cursor's block and the arrow are drawn here
//! once more, by other means: the block pixel by pixel, and the arrow from the
//! path data in the window manager's design, over the whole picture.

#![allow(dead_code, reason = "each test file uses some of it")]

use std::collections::BTreeMap;

use aspis_display_svg::{
    Block, Damage, Document, Easel, Fixed, Font, Glass, Hit, Painted, Pictures, Placed, Price,
    Refused, Size, Svg, Width, batch::Sent,
};
use aspis_raster::{
    Canvas, Color, FillRule, Format, Num, Paint, Path, PixelRect, Point, Renderer, Transform,
};
use aspis_svg::{Face, Surfaces, Tools};

use super::stage::{Letters, real};

/// Pixels, row after row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pixels {
    pub width: i32,
    pub height: i32,
    pub all: Vec<[u8; 4]>,
}

impl Pixels {
    pub fn new(size: Size) -> Self {
        Self {
            width: size.width as i32,
            height: size.height as i32,
            all: vec![[0; 4]; size.width as usize * size.height as usize],
        }
    }

    pub fn at(&self, x: i32, y: i32) -> Option<[u8; 4]> {
        let there = (0..self.width).contains(&x) && (0..self.height).contains(&y);
        there.then(|| self.all[(y * self.width + x) as usize])
    }
}

/// The pixels that the arrow can touch when it points at this one: ten by
/// eighteen, with the tip in the ninth of the second row.
pub fn field((x, y): (i32, i32)) -> PixelRect {
    PixelRect::new(x - 8, y - 1, x + 2, y + 17)
}

const OUTLINE: &str = "M8.6 0H10V13H8.6L7.2 11.6L3.6 18H0V16.8L3.4 10H0V8.6Z";
const ARROW: &str = "M9 1V12L7 10L3 17H1L5 9H1Z";

/// Path data with the letters M, H, V, L and Z.
fn path(data: &str) -> Path {
    let mut path = Path::new();
    let (mut x, mut y) = (0.0, 0.0);
    for piece in data.split_inclusive(|c: char| c.is_ascii_uppercase()) {
        // A letter's numbers are in the next piece, before the next letter.
        let numbers = piece.trim_end_matches(|c: char| c.is_ascii_uppercase());
        let numbers: Vec<f64> = numbers
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let at = piece.as_ptr() as usize - data.as_ptr() as usize;
        let letter = data[..at].chars().last();
        match (letter, &numbers[..]) {
            (None, _) => continue,
            (Some('M' | 'L'), [to_x, to_y]) => (x, y) = (*to_x, *to_y),
            (Some('H'), [to]) => x = *to,
            (Some('V'), [to]) => y = *to,
            other => panic!("{other:?}"),
        }
        let fixed = |v: f64| Num::from_raw((v * 4096.0).round() as i32);
        let to = Point::new(fixed(x), fixed(y));
        if letter == Some('M') {
            path.move_to(to).unwrap();
        } else {
            path.line_to(to).unwrap();
        }
    }
    path.close().unwrap();
    path
}

/// The glass as a test has it: what was written since it looked last.
#[derive(Clone, Debug, Default)]
pub struct Paper {
    pub pixels: Pixels,
    pub written: Vec<PixelRect>,
}

impl Paper {
    /// Full of something else than any picture.
    pub fn new(size: Size) -> Self {
        let mut pixels = Pixels::new(size);
        pixels.all.fill([0x77; 4]);
        Self {
            pixels,
            written: vec![],
        }
    }
}

impl Glass for Paper {
    fn row(&mut self, x: u32, y: u32, pixels: &[u8]) {
        let (new, rest) = pixels.as_chunks::<4>();
        assert!(!new.is_empty() && rest.is_empty());
        let (x, y, count) = (x as i32, y as i32, new.len() as i32);
        assert!(x + count <= self.pixels.width && y < self.pixels.height);
        let at = (y * self.pixels.width + x) as usize;
        self.pixels.all[at..at + new.len()].copy_from_slice(new);
        self.written.push(PixelRect::new(x, y, x + count, y + 1));
    }
}

/// The batches of a document that were kept, each with the size that it had
/// then, and the size that it has. One that is much to draw may be kept only
/// while little of it is seen.
#[derive(Clone, Debug, Default)]
pub struct Log {
    pub batches: Vec<(Size, Vec<u8>)>,
    pub size: Option<Size>,
}

/// What a surface's shown picture must be.
#[derive(Clone, Debug, Default)]
pub struct Want {
    pub pixels: Pixels,
    /// It was drawn once.
    pub whole: bool,
    /// How many of its batches are in it, and in which size it was drawn. A new
    /// size cuts it, or leaves the ground beside it, until the next.
    pub batches: usize,
    pub drawn: Option<Size>,
}

pub struct Watched {
    svg: Svg<Letters>,
    root: bool,
    pub log: Log,
}

/// The pictures, and what they must be.
pub struct Wall {
    pub real: Pictures<Letters>,
    tools: Tools<Letters>,
    pub want: BTreeMap<u64, Want>,
    /// The drawings that are done and not shown yet.
    done: BTreeMap<u64, Log>,
    /// The root document's last drawing, and whom it may show.
    back: Option<(Log, Vec<u64>)>,
    screen: Size,
    /// What the front must be.
    pub front: Pixels,
    /// The text cursor's block for the next drawing, and which pixels of the
    /// front are its.
    pub block: Option<Block>,
    pub blocked: Vec<bool>,
    /// How many drawings of the root document were begun.
    pub begun: u64,
}

const RED: [u8; 4] = [0, 0, 255, 0];

impl Wall {
    pub fn new() -> Self {
        Self {
            real: Pictures::new(Tools::new(real()).unwrap(), Format::Bgrx8888),
            tools: Tools::new(real()).unwrap(),
            want: BTreeMap::new(),
            done: BTreeMap::new(),
            back: None,
            screen: Size {
                width: 0,
                height: 0,
            },
            front: Pixels::default(),
            block: None,
            blocked: vec![],
            begun: 0,
        }
    }

    /// The front with the arrow over it, as the glass must be.
    pub fn with_arrow(&mut self, points: Option<(i32, i32)>) -> Pixels {
        let mut pixels = self.front.clone();
        let Some(points) = points else { return pixels };
        let at = field(points);
        let (width, height) = (pixels.width as u32, pixels.height as u32);
        let (stride, format) = (width as usize * 4, Format::Bgrx8888);
        let octets = pixels.all.as_flattened_mut();
        let mut canvas = Canvas::new(octets, width, height, stride, format).unwrap();
        let place = Transform::translate(Num::whole(at.x0).unwrap(), Num::whole(at.y0).unwrap());
        for (data, color) in [
            (OUTLINE, Color::rgb(255, 255, 255)),
            (ARROW, Color::rgb(255, 0, 0)),
        ] {
            let (path, paint) = (path(data), Paint::new(color));
            let renderer = self.tools.renderer();
            let done = renderer.fill_path(&mut canvas, &path, &place, FillRule::NonZero, &paint);
            done.unwrap();
        }
        pixels
    }

    /// Hands over what the glass lacks, and checks all that the display's
    /// driver relies on: the glass is the whole front with the arrow, whatever
    /// was on it, and the rectangles say all that is new.
    pub fn put(&mut self, arrow: Option<(i32, i32)>, paper: &mut Paper) -> Damage {
        let before = paper.pixels.clone();
        paper.written.clear();
        let damage = self.real.put(arrow, paper);
        assert!(!self.real.wants_put(arrow));
        let want = self.with_arrow(arrow);
        let (screen, parts) = (self.area(), damage.rects());
        assert!(parts.len() <= 16);
        assert!(parts.iter().all(|p| !p.is_empty() && screen.contains(p)));
        assert!(parts.iter().map(PixelRect::area).sum::<u64>() <= screen.area());
        for row in &paper.written {
            assert!(parts.iter().any(|p| p.contains(row)), "{row:?} isn't said");
        }
        let told = |x: i32, y: i32| {
            let pixel = PixelRect::new(x, y, x + 1, y + 1);
            parts.iter().any(|p| p.contains(&pixel))
        };
        if paper.pixels != want {
            let all = paper.pixels.all.iter().zip(&want.all);
            let at = all.clone().position(|(a, b)| a != b).unwrap() as i32;
            let (x, y) = (at % want.width, at / want.width);
            let (is, want) = (paper.pixels.at(x, y), want.at(x, y));
            panic!("the glass at {x}, {y}: {is:?} and not {want:?}");
        }
        for (i, (was, is)) in (0..).zip(before.all.iter().zip(&want.all)) {
            let (x, y) = (i % want.width, i / want.width);
            assert!(was == is || told(x, y), "{x}, {y} isn't said");
        }
        damage
    }

    /// Which pixels of the root document's last drawing are the block's, with
    /// that in it.
    fn with_block(&mut self, log: &Log, seen: &[u64], pixels: &mut Pixels) {
        self.blocked = vec![false; pixels.all.len()];
        let Some(block) = self.block else { return };
        if let Some(surface) = block.surface {
            // Of the surface's own pixels only those are its, and one that is
            // drawn over them hides it.
            let (with, without) = (Tint::Block(surface, block.at), Tint::None);
            *pixels = self.draw(log, Some(seen), self.screen, with);
            let was = self.draw(log, Some(seen), self.screen, without);
            for (i, (is, was)) in pixels.all.iter().zip(&was.all).enumerate() {
                self.blocked[i] = is != was;
            }
            return;
        }
        // A pixel is a surface's if it is black when all surfaces are black, and
        // white when they are white.
        let [black, white] =
            [0, 255].map(|v| self.draw(log, Some(seen), self.screen, Tint::All([v, v, v, 0])));
        let size = log.size.unwrap();
        let on = PixelRect::sized(0, 0, size.width, size.height).intersect(&block.at);
        for y in 0..pixels.height {
            for x in 0..pixels.width {
                let pixel = PixelRect::new(x, y, x + 1, y + 1);
                let i = (y * pixels.width + x) as usize;
                let surfaces = black.all[i] == [0; 4] && white.all[i] == [255, 255, 255, 0];
                if on.contains(&pixel) && !surfaces {
                    pixels.all[i] = RED;
                    self.blocked[i] = true;
                }
            }
        }
    }

    /// Draws a document from nothing into a picture of this size.
    pub fn fresh(&mut self, log: &Log, root: Option<&[u64]>, picture: Size) -> Pixels {
        self.draw(log, root, picture, Tint::None)
    }

    fn draw(&mut self, log: &Log, root: Option<&[u64]>, picture: Size, tint: Tint) -> Pixels {
        let size = log.size.unwrap();
        let mut document = aspis_svg::Document::new(size, root.is_some());
        for (then, batch) in &log.batches {
            if document.size() != *then {
                document.resize(*then, self.tools.letters());
            }
            let prepared = document.prepare(&Sent(batch), usize::MAX, self.tools.letters());
            prepared.expect("it was kept before").keep();
        }
        document.resize(size, self.tools.letters());
        let mut pixels = Pixels::new(picture);
        // What a document doesn't draw over is seen.
        for y in 0..pixels.height.min(size.height as i32) {
            for x in 0..pixels.width.min(size.width as i32) {
                pixels.all[(y * picture.width as i32 + x) as usize] = [0x5a; 4];
            }
        }
        let stride = picture.width as usize * 4;
        let octets = pixels.all.as_flattened_mut();
        let format = Format::Bgrx8888;
        let mut canvas =
            Canvas::new(octets, picture.width, picture.height, stride, format).unwrap();
        let mut surfaces = Beside {
            want: &self.want,
            seen: root.unwrap_or(&[]),
            tint,
        };
        for _ in 0..10_000 {
            let painted = document.paint(&mut self.tools, &mut surfaces, &mut canvas, 100_000);
            if painted.done {
                return pixels;
            }
        }
        panic!("it is never done");
    }
}

/// The surfaces as they must be, pixel by pixel.
struct Beside<'a> {
    want: &'a BTreeMap<u64, Want>,
    seen: &'a [u64],
    tint: Tint,
}

/// What is drawn in place of a surface's pixels.
#[derive(Clone, Copy)]
enum Tint {
    None,
    /// The text cursor's block, over these pixels of this surface.
    Block(u64, PixelRect),
    All([u8; 4]),
}

impl Surfaces for Beside<'_> {
    fn draw(&mut self, placed: &Placed, canvas: &mut Canvas<'_>) {
        let Some(want) = self.want.get(&placed.surface) else {
            return;
        };
        if !want.whole || !self.seen.contains(&placed.surface) {
            return;
        }
        let part = canvas.clip().intersect(&placed.covers);
        for y in part.y0..part.y1 {
            for (x, to) in (part.x0..).zip(canvas.row(y, part.x0, part.x1)) {
                let (x, y) = (x - placed.covers.x0, y - placed.covers.y0);
                let Some(pixel) = want.pixels.at(x, y) else {
                    continue;
                };
                *to = match self.tint {
                    Tint::All(v) => v,
                    Tint::Block(s, at)
                        if s == placed.surface
                            && at.contains(&PixelRect::new(x, y, x + 1, y + 1)) =>
                    {
                        RED
                    }
                    _ => pixel,
                };
            }
        }
    }
}

impl Easel for Wall {
    fn set_block(&mut self, block: Option<Block>) {
        assert_ne!(block, self.block);
        self.real.set_block(block);
        self.block = block;
    }

    fn set_screen(&mut self, size: Size) {
        self.real.set_screen(size);
        assert_eq!(self.real.screen(), size);
        self.screen = size;
        self.front = Pixels::new(size);
        self.blocked = vec![false; self.front.all.len()];
        self.same();
    }

    fn make(&mut self, surface: u64, size: Size) {
        self.real.make(surface, size);
        let pixels = Pixels::new(size);
        let new = Want {
            pixels,
            ..Want::default()
        };
        assert!(self.want.insert(surface, new).is_none());
    }

    fn resize(&mut self, surface: u64, size: Size) {
        self.real.resize(surface, size);
        let want = self.want.get_mut(&surface).unwrap();
        let mut new = Pixels::new(size);
        for y in 0..new.height {
            for x in 0..new.width {
                if let Some(pixel) = want.pixels.at(x, y) {
                    new.all[(y * new.width + x) as usize] = pixel;
                }
            }
        }
        want.pixels = new;
        self.done.remove(&surface);
    }

    fn end(&mut self, surface: u64) {
        self.real.end(surface);
        self.want.remove(&surface);
        self.done.remove(&surface);
    }

    fn show(&mut self, surface: u64, drawn: &Damage) {
        self.real.show(surface, drawn);
        let log = self.done.remove(&surface).expect("it was drawn");
        let pixels = self.fresh(&log, None, log.size.unwrap());
        let want = self.want.get_mut(&surface).unwrap();
        *want = Want {
            pixels,
            whole: true,
            batches: log.batches.len(),
            drawn: log.size,
        };
    }

    fn clear(&mut self) {
        self.real.clear();
        self.back = None;
    }

    fn frame(&mut self, drawn: &Damage) -> bool {
        let changed = self.real.frame(drawn);
        let new = match self.back.clone() {
            Some((log, seen)) => {
                let mut new = self.fresh(&log, Some(&seen), self.screen);
                self.with_block(&log, &seen, &mut new);
                new
            }
            None => {
                self.blocked.fill(false);
                Pixels::new(self.screen)
            }
        };
        assert!(changed || new == self.front, "it says that nothing changed");
        self.front = new;
        self.same();
        changed
    }
}

impl Wall {
    /// The front is what it must be.
    fn same(&self) {
        let front = &self.front;
        for y in 0..front.height {
            let row = self.real.front(y, 0, front.width);
            let at = (y * front.width) as usize;
            let want = &front.all[at..at + front.width as usize];
            if row != want.as_flattened() {
                let (is, _) = row.as_chunks::<4>();
                let x = is.iter().zip(want).position(|(a, b)| a != b);
                let x = x.expect("as many pixels");
                panic!("at {x}, {y}: {:?} and not {:?}", is[x], want[x]);
            }
        }
    }

    pub fn rows(&self) -> impl Iterator<Item = (i32, &[u8])> {
        let front = &self.front;
        (0..front.height).map(|y| (y, self.real.front(y, 0, front.width)))
    }

    /// All pixels of the screen.
    pub fn area(&self) -> PixelRect {
        PixelRect::sized(0, 0, self.screen.width, self.screen.height)
    }
}

impl Document for Watched {
    type Easel = Wall;

    fn new(size: Size, root: bool) -> Self {
        Self {
            svg: Svg::new(size, root),
            root,
            log: Log {
                batches: vec![],
                size: Some(size),
            },
        }
    }

    fn resize(&mut self, size: Size, easel: &Wall) {
        self.svg.resize(size, &easel.real);
        self.log.size = Some(size);
    }

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        easel: &Wall,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused> {
        assert!(!self.drawing(), "it changes under its drawing");
        let mut kept = false;
        self.svg.change(batch, room, &easel.real, &mut |price| {
            kept = keep(price);
            kept
        })?;
        if kept {
            let size = self.log.size.unwrap();
            self.log.batches.push((size, batch.to_vec()));
        }
        Ok(())
    }

    fn octets(&self) -> usize {
        self.svg.octets()
    }

    fn steps(&self) -> u64 {
        self.svg.steps()
    }

    fn damaged(&self) -> bool {
        self.svg.damaged()
    }

    fn drawing(&self) -> bool {
        self.svg.drawing()
    }

    fn redraw(&mut self, pixels: PixelRect) {
        self.svg.redraw(pixels);
    }

    fn paint(&mut self, surface: u64, seen: &[u64], easel: &mut Wall, budget: u32) -> Painted {
        easel.begun += u64::from(self.root && !self.svg.drawing());
        let painted = self.svg.paint(surface, seen, &mut easel.real, budget);
        if painted.done {
            if self.root {
                easel.back = Some((self.log.clone(), seen.to_vec()));
            } else {
                easel.done.insert(surface, self.log.clone());
            }
        }
        painted
    }

    fn drop_paint(&mut self) {
        self.svg.drop_paint();
    }

    fn hit(&self, x: Fixed, y: Fixed, easel: &mut Wall) -> Option<Hit> {
        self.svg.hit(x, y, &mut easel.real)
    }

    fn placed(&self, tell: &mut dyn FnMut(Placed)) {
        self.svg.placed(tell);
    }

    fn refresh(&mut self, easel: &Wall) -> bool {
        self.svg.refresh(&easel.real)
    }

    fn letters_used(&self, tell: &mut dyn FnMut(Face, u32)) {
        self.svg.letters_used(tell);
    }

    fn measure(&self, font: Font, text: &str, at: Option<Fixed>, easel: &Wall) -> Width {
        self.svg.measure(font, text, at, &easel.real)
    }
}
