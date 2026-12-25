// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The document of a surface as it is on a real screen: `aspis-svg`'s tree,
//! drawn into [`Pictures`].

use core::marker::PhantomData;

use aspis_raster::{Num, PixelRect, Point};
use aspis_svg::{Damage, Glyphs, Painted, Placed, Price, Refused, Size, Style, batch::Written};

use crate::{
    document::{Document, Fixed, Hit, Inside, Width},
    pictures::Pictures,
};

/// What a number of a style means in `measure`, until `aspis.surface` has the
/// styles themselves. Any other number means the first one.
const STYLES: [Style; 1] = [Style::INITIAL];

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

    fn change(
        &mut self,
        batch: &[u8],
        room: usize,
        easel: &Pictures<L>,
        keep: &mut dyn FnMut(&Price) -> bool,
    ) -> Result<(), Refused> {
        let letters = easel.tools().letters();
        let prepared = self.document.prepare(&Written(batch), room, letters)?;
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
        painted.unwrap_or(Painted {
            work: budget,
            done: false,
            drawn: Damage::NONE,
        })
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

    fn measure(style: u32, text: &str, at: Option<Fixed>, easel: &Pictures<L>) -> Width {
        let [first] = &STYLES;
        let style = STYLES.get(style as usize).unwrap_or(first);
        let width = aspis_svg::measure(easel.tools().letters(), style, text, at.map(Num::from_raw));
        Width {
            width: width.width.raw(),
            letter: width.letter,
        }
    }
}
