// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's logo and its name in letters of its own, as paths.
//!
//! `build.rs` makes them from `assets/logo/aspis-boot.svg`. **Nobody types a shape
//! in here,** and nothing in here has a color. dm is to read that file itself,
//! late, once there is a reader of SVG's text (C44b). Then this module goes.

use aspis_raster::{Factor, FillRule, Num, Point};
use aspis_svg::{Segment, Step};

use crate::look::LOGO_GROOVE;

/// The part that is the name. The groove in the shield comes before it.
pub const WORD: &str = "word";

/// A part of the logo. A later one lies over those before it.
#[derive(Debug)]
pub struct Part {
    /// Its `id` in the file, or `word`.
    pub name: &'static str,
    pub pieces: &'static [Piece],
}

/// One path in it.
#[derive(Debug)]
pub struct Piece {
    /// To the places of [`VIEW`].
    pub steps: &'static [Step],
    pub rule: FillRule,
    pub path: &'static [Segment],
}

const GROOVE: i32 = LOGO_GROOVE * 4096;

/// A number of the file, in 1/4096.
const fn n(raw: i32) -> Num {
    Num::from_raw(raw)
}

const fn f(raw: i32) -> Factor {
    Factor::from_raw(raw)
}

const fn p(x: i32, y: i32) -> Point {
    Point::new(n(x), n(y))
}

/// Around once from its right, as SVG has it. All in 1/4096.
const fn ellipse(cx: i32, cy: i32, rx: i32, ry: i32) -> [Segment; 6] {
    const fn to(rx: i32, ry: i32, end: Point) -> Segment {
        Segment::Arc {
            rx: n(rx),
            ry: n(ry),
            turn: Num::ZERO,
            large: false,
            sweep: true,
            end,
        }
    }
    [
        Segment::Move(p(cx + rx, cy)),
        to(rx, ry, p(cx, cy + ry)),
        to(rx, ry, p(cx - rx, cy)),
        to(rx, ry, p(cx, cy - ry)),
        to(rx, ry, p(cx + rx, cy)),
        Segment::Close,
    ]
}

include!(concat!(env!("OUT_DIR"), "/logo.rs"));
