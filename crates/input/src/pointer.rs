// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the pointer is. There is one, which every mouse and tablet moves.
//!
//! It never leaves the screen, whatever a driver says: a movement stops at
//! the edge, and a position outside the device's own range counts as the
//! nearest one in it.

/// The range of an axis of a device that gives positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    min: i32,
    max: i32,
}

impl Range {
    /// From the smallest to the largest position. None if there aren't two.
    pub const fn new(min: i32, max: i32) -> Option<Range> {
        if min < max {
            Some(Range { min, max })
        } else {
            None
        }
    }

    /// The pixel for a position: the smallest is the first pixel, and the
    /// largest the last one.
    fn pixel(self, at: i32, size: u32) -> u32 {
        let last = u64::from(size.saturating_sub(1));
        let from_min = u64::from(at.clamp(self.min, self.max).abs_diff(self.min));
        let all = u64::from(self.max.abs_diff(self.min));
        // To the nearest pixel. Both factors are below 2^32, so this stays
        // below 2^64, also with half of the range added.
        let scaled = (from_min * last + all / 2).checked_div(all).unwrap_or(0);
        u32::try_from(scaled).unwrap_or(u32::MAX)
    }
}

/// How a device moves the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moves {
    /// By movements, as a mouse does. One step is one pixel.
    Relative,
    /// To positions, as a tablet does.
    Absolute {
        /// Left to right.
        x: Range,
        /// Top to bottom.
        y: Range,
    },
}

/// The pointer's place on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    width: u32,
    height: u32,
    x: u32,
    y: u32,
}

impl Pointer {
    /// In the middle of a screen of this many pixels. A side of 0 counts as 1.
    pub const fn new(width: u32, height: u32) -> Pointer {
        let mut pointer = Pointer {
            width: 1,
            height: 1,
            x: 0,
            y: 0,
        };
        pointer.set_size(width, height);
        pointer.x = pointer.width / 2;
        pointer.y = pointer.height / 2;
        pointer
    }

    const fn set_size(&mut self, width: u32, height: u32) {
        self.width = if width == 0 { 1 } else { width };
        self.height = if height == 0 { 1 } else { height };
    }

    /// The screen has another size. The pointer stays, or goes to the edge.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.set_size(width, height);
        self.x = self.x.min(self.width - 1);
        self.y = self.y.min(self.height - 1);
    }

    /// The pixel that it is on, from the top left.
    pub const fn at(&self) -> (u32, u32) {
        (self.x, self.y)
    }

    /// The device's X said this.
    pub fn x(&mut self, moves: Moves, value: i32) {
        self.x = match moves {
            Moves::Relative => step(self.x, value, self.width),
            Moves::Absolute { x, .. } => x.pixel(value, self.width),
        };
    }

    /// The device's Y said this.
    pub fn y(&mut self, moves: Moves, value: i32) {
        self.y = match moves {
            Moves::Relative => step(self.y, value, self.height),
            Moves::Absolute { y, .. } => y.pixel(value, self.height),
        };
    }
}

fn step(from: u32, by: i32, size: u32) -> u32 {
    from.saturating_add_signed(by).min(size.saturating_sub(1))
}
