// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a shape is painted: its fill, and its stroke over that. Whoever counts
//! what drawing costs and whoever draws take it from here.

use aspis_raster::{FillRule, Opacity, Paint, PixelRect, Transform};

use crate::{
    Ink, Style,
    shape::{Geometry, Shape},
    work::{self, Strips},
};

/// One of the two.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layer {
    pub(crate) form: Form,
    pub(crate) paint: Paint,
    pub(crate) rule: FillRule,
    /// The pixels that it may touch.
    pub(crate) covers: PixelRect,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Form {
    /// The whole pixels that it covers, but for a hole of whole pixels.
    Plain { hole: PixelRect },
    /// All others.
    Path(Shape),
}

impl Layer {
    /// The fill and the stroke of a shape that is seen. `stroke` is the shape
    /// of the stroke, if it has one that can be drawn.
    pub(crate) fn both(
        geometry: &Geometry<'_>,
        shape: &Shape,
        stroke: Option<&Shape>,
        style: &Style,
        place: &Transform,
    ) -> [Option<Self>; 2] {
        let fill = Self::fill(geometry, shape, style, place);
        [
            fill,
            stroke.and_then(|stroke| Self::stroke(geometry, shape, stroke, style, place)),
        ]
    }

    fn fill(
        geometry: &Geometry<'_>,
        shape: &Shape,
        style: &Style,
        place: &Transform,
    ) -> Option<Self> {
        let paint = paint(style, style.fill, style.fill_opacity)?;
        if matches!(geometry, Geometry::Line { .. }) {
            return None;
        }
        let whole = geometry.is_box().then(|| shape.whole_pixels(place));
        let hole = PixelRect::EMPTY;
        let (form, covers) = match whole.flatten() {
            Some(pixels) => (Form::Plain { hole }, pixels),
            None => (Form::Path(*shape), shape.covers(place)),
        };
        Some(Self {
            form,
            paint,
            rule: style.fill_rule,
            covers,
        })
    }

    fn stroke(
        geometry: &Geometry<'_>,
        shape: &Shape,
        stroke: &Shape,
        style: &Style,
        place: &Transform,
    ) -> Option<Self> {
        let paint = paint(style, style.stroke, style.stroke_opacity)?;
        let (form, covers) = match geometry.frame(shape, stroke, place) {
            Some((outer, hole)) => (Form::Plain { hole }, outer),
            None => (Form::Path(*stroke), stroke.covers(place)),
        };
        Some(Self {
            form,
            paint,
            // Its hole goes around the other way.
            rule: FillRule::NonZero,
            covers,
        })
    }

    /// Nothing of what lies below can be seen in these pixels.
    pub(crate) fn hides(&self, pixels: &PixelRect) -> bool {
        matches!(self.form, Form::Plain { hole } if hole.is_empty())
            && is_opaque(&self.paint)
            && self.covers.contains(pixels)
    }

    /// The most that it takes to draw it on a screen.
    pub(crate) fn work(&self, place: &Transform, screen: &PixelRect) -> u64 {
        let seen = self.covers.intersect(screen);
        match self.form {
            Form::Plain { hole } => {
                let hole = hole.intersect(&seen);
                // A row with a hole in it is two.
                let rows = u64::from(seen.height()) + u64::from(hole.height());
                rows * work::ROW + (seen.area() - hole.area()) * self.each()
            }
            Form::Path(shape) => Strips::of(&shape, place, seen).work,
        }
    }

    /// What a whole pixel weighs.
    pub(crate) fn each(&self) -> u64 {
        if is_opaque(&self.paint) {
            work::PLAIN
        } else {
            work::MIXED
        }
    }
}

fn paint(style: &Style, ink: Ink, opacity: Opacity) -> Option<Paint> {
    Some(Paint::with_opacity(style.of(ink)?, opacity))
}

fn is_opaque(paint: &Paint) -> bool {
    paint.color().a == 255 && paint.opacity() == Opacity::FULL
}
