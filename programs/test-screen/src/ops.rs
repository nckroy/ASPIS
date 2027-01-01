// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a document's batches are made of.

use alloc::vec::Vec;

use aspis_raster::{Color, Num};
use aspis_svg::{Attribute, Ink, Kind as Element, Op, ROOT};

use crate::look::{self, Rect, Rgb};

/// So many pixels.
pub fn px(n: u32) -> Num {
    match i32::try_from(n).map(Num::whole) {
        Ok(Ok(n)) => n,
        _ => panic!("{n} pixels"),
    }
}

pub fn ink([r, g, b]: Rgb) -> Attribute<'static> {
    Attribute::Fill(Ink::Color(Color::rgb(r, g, b)))
}

pub fn set<'a>(element: u32, value: Attribute<'a>) -> Op<'a> {
    Op::Set { element, value }
}

pub fn into_root(element: u32) -> Op<'static> {
    Op::Insert {
        element,
        into: ROOT,
        before: None,
    }
}

pub fn place<'a>(element: u32, [x, y, width, height]: Rect) -> [Op<'a>; 4] {
    [
        set(element, Attribute::X(px(x))),
        set(element, Attribute::Y(px(y))),
        set(element, Attribute::Width(px(width))),
        set(element, Attribute::Height(px(height))),
    ]
}

/// A rectangle in the document.
pub fn rect(ops: &mut Vec<Op<'_>>, element: u32, at: Rect, color: Rgb) {
    let kind = Element::Rect;
    ops.push(Op::Create { element, kind });
    ops.extend(place(element, at));
    ops.extend([set(element, ink(color)), into_root(element)]);
}

/// A line of text, whose letters stand on `y`.
pub fn text<'a>(ops: &mut Vec<Op<'a>>, element: u32, (x, y): (u32, u32), text: &'a str) {
    let kind = Element::Text;
    ops.extend([
        Op::Create { element, kind },
        set(element, Attribute::X(px(x))),
        set(element, Attribute::Y(px(y))),
        set(element, Attribute::FontSize(px(look::SIZE))),
        set(element, ink(look::TEXT)),
        Op::Text { element, text },
        into_root(element),
    ]);
}

/// An element that shows a surface.
pub fn shows(ops: &mut Vec<Op<'_>>, element: u32, surface: u64, at: Rect) {
    let kind = Element::Surface;
    ops.push(Op::Create { element, kind });
    ops.extend(place(element, at));
    ops.extend([
        set(element, Attribute::Surface(surface)),
        into_root(element),
    ]);
}
