// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use crate::{
    Name,
    limits::{EMS, UNITS},
};

/// What a font says of itself, as far as somebody who draws with it has to know
/// it.
///
/// All lengths are in the font's units, of which an em has [`About::units`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct About {
    pub family: Name,
    /// 1 to 1,000, as CSS has it: 400 is regular, and 700 bold.
    pub weight: u16,
    /// It leans.
    pub italic: bool,
    /// All letters of printable ASCII are there and are as wide.
    pub monospaced: bool,
    pub units: u16,
    /// How far lines reach above the one that the letters stand on, and below
    /// it, both counted away from it.
    pub ascent: u16,
    pub descent: u16,
    /// The width of `0`. In a monospaced font that is every letter's.
    pub advance: u16,
    /// The box of U+2588, the full block, if there is one. The letters for
    /// drawing boxes are made for this cell.
    pub cell: Option<Frame>,
}

/// A box in a font's units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub left: i16,
    pub bottom: i16,
    pub right: i16,
    pub top: i16,
}

impl About {
    /// Whether its numbers are those that a font may have. One that comes from
    /// somebody else is held to this before anything is worked out with it.
    pub fn is_sound(&self) -> bool {
        let units = i32::from(self.units);
        let far = |v: i16| i32::from(v).abs() <= EMS * units;
        let within = |v: u16| i32::from(v) <= EMS * units;
        UNITS.contains(&self.units)
            && (1..=1_000).contains(&self.weight)
            && [self.ascent, self.descent, self.advance]
                .into_iter()
                .all(within)
            && (!self.monospaced || self.advance > 0)
            && self.cell.is_none_or(|cell| {
                self.monospaced
                    && i32::from(cell.top) - i32::from(cell.bottom) >= units / 2
                    && 2 * (i32::from(cell.right) - i32::from(cell.left)) >= self.advance.into()
                    && [cell.left, cell.bottom, cell.right, cell.top]
                        .into_iter()
                        .all(far)
            })
    }
}
