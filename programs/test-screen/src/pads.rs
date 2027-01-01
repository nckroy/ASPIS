// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A window full of text that scrolls, in the two ways that programs have:
//!
//! - **By its texts** ([`Way::Texts`]), as the console and a terminal do
//!   (`crates/display-svg/src/console.rs`): each element stays at its place, and
//!   gets the text of the one below it.
//! - **By its group** ([`Way::Group`]), as dm's pads do
//!   (`crates/dm/src/paint.rs`): each row keeps its element for as long as it is
//!   seen. All of them lie in one group, whose transform moves them, over a
//!   ground that stays.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use aspis_raster::Num;
use aspis_svg::{Attribute, Kind as Element, List, Op, Step};

use crate::PAGE_ROOM;
use crate::look;
use crate::ops::{into_root, rect, set, text};
use crate::surface::{Got, Surface};
use crate::times::{LETTERS, ROWS, TERMINAL, row_of, texts};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way {
    Texts,
    Group,
}

/// Dm's rows (`crates/dm/src/look.rs`): how high each is, and where its letters
/// stand.
const LINE: u32 = 19;
const STAND: u32 = look::SIZE;
/// So many are seen, above a rule and the line that a person types into.
const SEEN: u32 = 35;
/// As many letters as fit.
const LONG: usize = (TERMINAL[2] / look::LETTER.0) as usize;
/// A page of output, in either way: about half of what is seen.
pub const PAGE: u32 = 18;
/// One row in so many is dm's own, with a ground of another color.
const TITLES: u32 = 6;

const GROUND: u32 = 1;
const RULE: u32 = 2;
const GROUP: u32 = 3;
const INPUT: u32 = 4;
/// The first number of a row, of two.
const FIRST: u32 = 10;

const PALE: look::Rgb = [0x10, 0x10, 0x18];
const DARK: look::Rgb = [0x30, 0x30, 0x50];

/// How far it has scrolled, in rows.
pub struct Pad {
    way: Way,
    top: u32,
}

impl Pad {
    /// Fills the surface, which has the size of [`TERMINAL`].
    pub fn new(way: Way, w: &mut Surface<'_, PAGE_ROOM>) -> Got<Pad> {
        let [_, _, width, height] = TERMINAL;
        if way == Way::Texts {
            crate::times::terminal(w)?;
        } else {
            let mut ops = vec![];
            rect(&mut ops, GROUND, [0, 0, width, height], PALE);
            ops.push(Op::Create {
                element: GROUP,
                kind: Element::Group,
            });
            ops.push(into_root(GROUP));
            rect(&mut ops, RULE, [0, SEEN * LINE + 4, width, 1], DARK);
            text(&mut ops, INPUT, (0, SEEN * LINE + 5 + STAND), "Command: ");
            w.draws(&ops)?;
        }
        let mut pad = Pad { way, top: 0 };
        for _ in 0..SEEN.div_ceil(PAGE) {
            pad.scrolls(PAGE, |ops| w.draws(ops))?;
        }
        Ok(pad)
    }

    /// Goes on by so many rows, in one change, which `sends` sends.
    pub fn scrolls<T>(&mut self, by: u32, sends: impl FnOnce(&[Op<'_>]) -> Got<T>) -> Got<T> {
        let before = self.top;
        self.top += by;
        if self.way == Way::Texts {
            let from = self.top as usize;
            let rows: Vec<String> = (0..ROWS as usize)
                .map(|n| row_of(from + n, LETTERS))
                .collect();
            return sends(&texts(&rows));
        }
        let new = before + SEEN..self.top + SEEN;
        let rows: Vec<(u32, String)> = new.map(|n| (n, row_of(n as usize, LONG))).collect();
        let mut ops = vec![];
        for (n, row) in &rows {
            let (element, place) = (FIRST + 2 * n, n * LINE);
            if n.is_multiple_of(TITLES) {
                rect(&mut ops, element, [0, place, TERMINAL[2], LINE], DARK);
                // It belongs into the group.
                ops.pop();
                ops.push(into_group(element));
            }
            text(&mut ops, element + 1, (0, place + STAND), row);
            ops.pop();
            ops.push(into_group(element + 1));
        }
        let to = [Step::Translate(Num::ZERO, up(self.top * LINE))];
        ops.push(set(GROUP, Attribute::Transform(List::new(&to))));
        // The first pages come into an empty window.
        for n in before..self.top {
            if n >= SEEN {
                let element = FIRST + 2 * n;
                ops.push(Op::Remove {
                    element: element + 1,
                });
                if n.is_multiple_of(TITLES) {
                    ops.push(Op::Remove { element });
                }
            }
        }
        sends(&ops)
    }
}

const fn into_group(element: u32) -> Op<'static> {
    Op::Insert {
        element,
        into: GROUP,
        before: None,
    }
}

/// So many pixels up.
fn up(n: u32) -> Num {
    match i32::try_from(n).map(|n| Num::whole(-n)) {
        Ok(Ok(n)) => n,
        _ => panic!("{n} pixels"),
    }
}
