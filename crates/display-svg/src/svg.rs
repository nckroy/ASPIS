// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The document of a surface as it is on a real screen: `aspis-svg`'s tree,
//! drawn into [`Pictures`].

use core::marker::PhantomData;

use aspis_raster::{Num, PixelRect, Point};
use aspis_svg::{Damage, Face, Glyphs, Painted, Placed, Price, Refused, Size, Style};

use crate::{
    batch::Sent,
    document::{Document, Fixed, Font, Hit, Inside, Width},
    pictures::Pictures,
};

/// One surface's document, with letters from an `L`.
pub struct Svg<L> {
    document: aspis_svg::Document,
    root: bool,
    letters: PhantomData<fn() -> L>,
}

impl<L> Svg<L> {
    /// The document itself, to look at.
    pub const fn document(&self) -> &aspis_svg::Document {
        &self.document
    }
}

impl<L: Glyphs> Document for Svg<L> {
    type Easel = Pictures<L>;

    fn new(size: Size, root: bool) -> Self {
        Self {
            document: aspis_svg::Document::new(size, root),
            root,
            letters: PhantomData,
        }
    }

    fn resize(&mut self, size: Size, easel: &Pictures<L>) {
        self.document.resize(size, easel.tools().letters());
    }

    fn refresh(&mut self, easel: &Pictures<L>) -> bool {
        self.document.refresh(easel.tools().letters())
    }

    fn letters_used(&self, tell: &mut dyn FnMut(Face, u32)) {
        self.document.letters_used(tell);
    }

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        easel: &Pictures<L>,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused> {
        let letters = easel.tools().letters();
        let prepared = self.document.prepare(&Sent(batch), room, letters)?;
        if keep(&prepared.price()) {
            prepared.keep();
        }
        Ok(())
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

    fn paint(
        &mut self,
        surface: u64,
        seen: &[u64],
        easel: &mut Pictures<L>,
        budget: u32,
    ) -> Painted {
        let document = &mut self.document;
        let whose = (!self.root).then_some(surface);
        let mut begun = 0;
        if !document.drawing() {
            // The root document's surfaces are copied to their places as fast as
            // the back would be moved.
            let scroll = (!self.root).then(|| document.begin()).flatten();
            let new = match scroll {
                Some(_) => document.to_draw(),
                None => *document.damage(),
            };
            begun = easel.begin(whose, scroll, &new);
        }
        // The copies are one piece, with as much of the drawing as fits.
        let budget = budget.saturating_sub(begun).max(1);
        let painted = if self.root {
            easel
                .for_root(seen)
                .map(|(tools, mut surfaces, mut canvas)| {
                    document.paint(tools, &mut surfaces, &mut canvas, budget)
                })
        } else {
            easel
                .for_surface(surface)
                .map(|(tools, mut canvas)| document.paint(tools, &mut (), &mut canvas, budget))
        };
        debug_assert!(painted.is_some(), "each document has a canvas");
        let mut painted = painted.unwrap_or(Painted {
            work: budget,
            done: false,
            drawn: Damage::NONE,
        });
        painted.work = painted.work.saturating_add(begun);
        let touched = match painted.done {
            true => painted.drawn,
            false => document.in_progress(),
        };
        easel.goes_on(whose, &touched);
        painted
    }

    fn drop_paint(&mut self) {
        self.document.drop_paint();
    }

    fn hit(&self, x: Fixed, y: Fixed, easel: &mut Pictures<L>) -> Option<Hit> {
        let at = Point::new(Num::from_raw(x), Num::from_raw(y));
        let hit = self.document.hit(easel.tools_mut(), at)?;
        Some(Hit {
            element: hit.element,
            shows: hit.shows.map(|inside| Inside {
                surface: inside.surface,
                x: inside.at.x.raw(),
                y: inside.at.y.raw(),
            }),
        })
    }

    fn placed(&self, tell: &mut dyn FnMut(Placed)) {
        self.document.placed(tell);
    }

    fn measure(&self, font: Font, text: &str, at: Option<Fixed>, easel: &Pictures<L>) -> Width {
        let style = Style {
            font_family: font.family,
            font_size: Num::from_raw(font.size.max(0)),
            font_weight: font.weight.clamp(1, 1000),
            ..Style::INITIAL
        };
        let at = at.map(Num::from_raw);
        let letters = easel.tools().letters();
        let width = self.document.measure(letters, &style, text, at);
        Width {
            width: width.width.raw(),
            letter: width.letter,
            monospaced: width.line.monospaced,
            ascent: width.line.ascent.raw(),
            descent: width.line.descent.raw(),
        }
    }
}
