// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The document and the pictures of a test build. They do what [`Svg`] and
//! [`Pictures`] do, and tell the [`meter`](crate::meter) which part of the
//! studio's work it is.

use core::ops::{Deref, DerefMut};

use aspis_display_svg::arrivals::Lettered;
use aspis_display_svg::{
    Block, Damage, Document, Easel, Fixed, Font, Hit, Painted, Pictures, Placed, Price, Refused,
    Size, Svg, Width,
};
use aspis_raster::PixelRect;
use aspis_svg::Face;

use crate::letters::Fonts;
use crate::meter::{Part, during};

pub struct Board(Pictures<Fonts>);

impl From<Pictures<Fonts>> for Board {
    fn from(pictures: Pictures<Fonts>) -> Self {
        Board(pictures)
    }
}

impl Deref for Board {
    type Target = Pictures<Fonts>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Board {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Lettered for Board {
    fn letters(&mut self) -> &mut Fonts {
        self.0.letters_mut()
    }
}

impl Easel for Board {
    fn set_block(&mut self, block: Option<Block>) {
        self.0.set_block(block);
    }

    fn set_screen(&mut self, size: Size) {
        self.0.set_screen(size);
    }

    fn make(&mut self, surface: u64, size: Size) {
        self.0.make(surface, size);
    }

    fn resize(&mut self, surface: u64, size: Size) {
        self.0.resize(surface, size);
    }

    fn end(&mut self, surface: u64) {
        self.0.end(surface);
    }

    fn show(&mut self, surface: u64, drawn: &Damage) {
        during(Part::Shown, || self.0.show(surface, drawn));
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn frame(&mut self, drawn: &Damage) -> bool {
        during(Part::Front, || self.0.frame(drawn))
    }
}

pub struct Timed {
    document: Svg<Fonts>,
    root: bool,
}

impl Document for Timed {
    type Easel = Board;

    fn new(size: Size, root: bool) -> Self {
        Timed {
            document: Svg::new(size, root),
            root,
        }
    }

    fn resize(&mut self, size: Size, easel: &Board) {
        self.document.resize(size, easel);
    }

    fn refresh(&mut self, easel: &Board) -> bool {
        self.document.refresh(easel)
    }

    fn letters_used(&self, tell: &mut dyn FnMut(Face, u32)) {
        self.document.letters_used(tell);
    }

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        easel: &Board,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused> {
        during(Part::Checks, || {
            self.document.change(batch, room, easel, keep)
        })
    }

    fn octets(&self) -> usize {
        self.document.octets()
    }

    fn steps(&self) -> u64 {
        self.document.steps()
    }

    fn damaged(&self) -> bool {
        self.document.damaged()
    }

    fn drawing(&self) -> bool {
        self.document.drawing()
    }

    fn redraw(&mut self, pixels: PixelRect) {
        self.document.redraw(pixels);
    }

    fn paint(&mut self, surface: u64, seen: &[u64], easel: &mut Board, budget: u32) -> Painted {
        let part = match self.root {
            true => Part::Composing,
            false => Part::Drawing,
        };
        during(part, || {
            self.document.paint(surface, seen, &mut easel.0, budget)
        })
    }

    fn drop_paint(&mut self) {
        self.document.drop_paint();
    }

    fn hit(&self, x: Fixed, y: Fixed, easel: &mut Board) -> Option<Hit> {
        self.document.hit(x, y, &mut easel.0)
    }

    fn placed(&self, tell: &mut dyn FnMut(Placed)) {
        self.document.placed(tell);
    }

    fn measure(&self, font: Font, text: &str, at: Option<Fixed>, easel: &Board) -> Width {
        self.document.measure(font, text, at, easel)
    }
}
