// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is at a place on the screen.

use aspis_raster::{FillRule, Num, PixelRect, Point, Renderer};

use crate::{
    Document, Handle, Kind, Tools,
    layer::{Form, Layer},
    table::{NONE, Node, Own},
    text::near,
};

/// What is at a place on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The topmost element there.
    pub element: Handle,
    /// If that one shows a surface.
    pub shows: Option<Inside>,
}

/// A place in a surface that an element shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inside {
    pub surface: u64,
    /// From the surface's own corner.
    pub at: Point,
}

impl Document {
    /// The topmost element at a place of the screen, as the document is now,
    /// whatever is drawn yet. None where there is nothing but the ground, and
    /// outside of the document.
    ///
    /// It asks which element's pixel it is: a shape has those that it covers by
    /// half at least, whatever its color lets through. A text has its whole
    /// box, and a surface too. What is hidden or has neither a fill nor a
    /// stroke is not there.
    ///
    /// It looks at each element and at each piece of a path once at the most.
    pub fn hit<L>(&self, tools: &mut Tools<L>, at: Point) -> Option<Hit> {
        let (x, y) = (at.x.raw() >> 12, at.y.raw() >> 12);
        // A number's whole part is far from the end of an i32.
        let pixel = PixelRect::new(x, y, x + 1, y + 1);
        if !self.size.pixels().contains(&pixel) {
            return None;
        }
        let (mut slot, mut within) = (self.root, false);
        loop {
            let node = self.table.get(slot);
            if node.covers_all.contains(&pixel) {
                if !within && node.last != NONE {
                    slot = node.last;
                    continue;
                }
                if node.covers.contains(&pixel) && self.touches(tools, node, &pixel) {
                    return Some(Hit {
                        element: node.handle,
                        shows: inside(node, at),
                    });
                }
            }
            (slot, within) = self.table.previous(self.root, slot)?;
        }
    }

    fn touches<L>(&self, tools: &mut Tools<L>, node: &Node, pixel: &PixelRect) -> bool {
        if node.kind == Kind::Surface || matches!(node.own, Own::Run(_)) {
            return true;
        }
        let [fill, stroke] = self.layers(node);
        let mut on = |layer: Option<Layer>, stroked: bool| {
            let Some(layer) = layer.filter(|layer| layer.covers.contains(pixel)) else {
                return false;
            };
            let shape = match &layer.form {
                Form::Plain { hole } => return !hole.contains(pixel),
                Form::Path(shape) => shape,
            };
            let Some(place) = &node.place else {
                return false;
            };
            self.strips(shape, node).is_some()
                && tools.build(node, stroked)
                && tools.covers(place, layer.rule, pixel)
        };
        on(stroke, true) || on(fill, false)
    }
}

impl<L> Tools<L> {
    /// Whether the path at hand covers a pixel by half.
    fn covers(
        &mut self,
        place: &aspis_raster::Transform,
        rule: FillRule,
        pixel: &PixelRect,
    ) -> bool {
        let mut cover = [0];
        let done = (self.raster).cover_path(&self.path, place, rule, *pixel, &mut cover);
        done.is_ok() && cover[0] >= 128
    }
}

fn inside(node: &Node, at: Point) -> Option<Inside> {
    let from = |v: Num, corner: i32| {
        // The pixel lies on the surface, so this is no less than 0.
        Num::from_raw(near(i64::from(v.raw()) - (i64::from(corner) << 12)))
    };
    (node.kind == Kind::Surface).then(|| Inside {
        surface: node.props.surface(),
        at: Point::new(from(at.x, node.covers.x0), from(at.y, node.covers.y0)),
    })
}
