// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real document and the real pictures, watched: beside each is what it
//! must be, drawn from nothing.
//!
//! A watched document keeps every batch that was kept. When its drawing is
//! shown, a fresh document does all of them, and is drawn as a whole into a
//! picture that was full of something else. When a frame is whole, a fresh root
//! document is drawn from nothing with those pictures. The front must be the
//! same, octet for octet.

#![allow(dead_code, reason = "each test file uses some of it")]

use std::collections::BTreeMap;

use aspis_display_svg::{
    Damage, Document, Easel, Fixed, Hit, Painted, Pictures, Placed, Price, Refused, Size, Svg,
    Width,
};
use aspis_raster::{Canvas, Format, PixelRect};
use aspis_svg::{Surfaces, Tools, batch::Written};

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
    /// How many of its batches are in it.
    pub batches: usize,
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
}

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
        }
    }

    /// Draws a document from nothing into a picture of this size.
    pub fn fresh(&mut self, log: &Log, root: Option<&[u64]>, picture: Size) -> Pixels {
        let size = log.size.unwrap();
        let mut document = aspis_svg::Document::new(size, root.is_some());
        for (then, batch) in &log.batches {
            if document.size() != *then {
                document.resize(*then, self.tools.letters());
            }
            let prepared = document.prepare(&Written(batch), usize::MAX, self.tools.letters());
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
                let at = want.pixels.at(x - placed.covers.x0, y - placed.covers.y0);
                *to = at.unwrap_or(*to);
            }
        }
    }
}

impl Easel for Wall {
    fn set_screen(&mut self, size: Size) {
        self.real.set_screen(size);
        assert_eq!(self.real.screen(), size);
        self.screen = size;
        self.front = Pixels::new(size);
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
        };
    }

    fn clear(&mut self) {
        self.real.clear();
        self.back = None;
    }

    fn frame(&mut self, drawn: &Damage) -> bool {
        let changed = self.real.frame(drawn);
        let new = match self.back.clone() {
            Some((log, seen)) => self.fresh(&log, Some(&seen), self.screen),
            None => Pixels::new(self.screen),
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

    fn measure(style: u32, text: &str, at: Option<Fixed>, easel: &Wall) -> Width {
        Svg::measure(style, text, at, &easel.real)
    }
}
