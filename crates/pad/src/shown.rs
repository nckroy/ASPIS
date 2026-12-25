// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a drawer was last told of a window, and what is different now. So one
//! line of output is one new row and one move, and not a page.
//!
//! **A drawer has the transcript's rows as a list,** in the order in which they
//! stand. Each has a number, which it keeps while it is there, and is drawn at
//! that number times a row's height. All of them are moved together, so that
//! the row [`Change::top`] is at the window's top, and what lies outside of the
//! window is cut. A change says which rows go at both ends of the list and
//! which come there.
//!
//! No text is kept here: a line never changes, so its key says enough.

use alloc::{collections::VecDeque, vec::Vec};
use core::ops::Range;

use crate::{
    NoMemory,
    limits::ROW_NUMBERS,
    picture::{Cell, Ground, InputFrame, Modes, Picture, RowId},
};

/// What decides how every row of the transcript looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frame {
    columns: usize,
    left: usize,
}

/// See the [module](self). One belongs to one window on one pad.
#[derive(Debug, Default)]
pub struct Shown {
    /// None before the first picture.
    frame: Option<Frame>,
    rows: VecDeque<(RowId, Ground)>,
    /// The number of the first of them.
    number: i64,
    top: i64,
    height: usize,
    input: InputFrame,
    cursor: Option<Cell>,
    modes: Option<Modes>,
}

/// What a drawer has to do, in this order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// So many rows go at the beginning of the drawer's list and at its end.
    pub gone_above: usize,
    pub gone_below: usize,
    /// These rows of the picture come before what is left, and these after it.
    pub new_above: Range<usize>,
    pub new_below: Range<usize>,
    /// These rows of the picture stay and look different: something else of
    /// them is marked.
    pub again: Vec<usize>,
    /// The number of the picture's first row. The others follow.
    pub number: i64,
    /// The number of the row at the window's top.
    pub top: i64,
    /// Whether that is another one than before.
    pub moved: bool,
    /// Whether the transcript has another height in the window.
    pub height: bool,
    /// Whether the input's rows are to be drawn again, all of them.
    pub input: bool,
    /// Whether the text cursor is in another place.
    pub cursor: bool,
    /// Whether the title says something else.
    pub modes: bool,
}

impl Change {
    /// Whether there is nothing to do.
    pub fn is_empty(&self) -> bool {
        self.rows() == 0
            && self.gone_above == 0
            && self.gone_below == 0
            && !(self.moved || self.height || self.input || self.cursor || self.modes)
    }

    /// How many rows of the transcript are to be drawn.
    pub fn rows(&self) -> usize {
        self.new_above.len() + self.new_below.len() + self.again.len()
    }
}

impl Shown {
    pub fn new() -> Self {
        Self::default()
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        self.rows.capacity() * size_of::<(RowId, Ground)>()
    }

    /// The drawer is told of this picture. If there is no memory for that, it
    /// has to be told nothing, and nothing changes here.
    pub fn tell(&mut self, picture: &Picture<'_>) -> Result<Change, NoMemory> {
        let modes = picture.modes();
        let frame = Frame {
            columns: picture.columns(),
            left: modes.left,
        };
        let count = picture.rows().len();
        let above = picture.window().start;
        let new = |nth| picture.told(nth);
        let id = |nth| new(nth).map(|(id, _)| id);

        // The rows that stay are one piece, since lines go at the ends alone.
        let old = |nth: usize| self.rows.get(nth).map(|(id, _)| *id);
        let mut from = (0, 0);
        while let (Some(a), Some(b)) = (old(from.0), id(from.1)) {
            match a.cmp(&b) {
                core::cmp::Ordering::Less => from.0 += 1,
                core::cmp::Ordering::Equal => break,
                core::cmp::Ordering::Greater => from.1 += 1,
            }
        }
        let mut stay = (0..count)
            .take_while(|n| id(from.1 + n).is_some_and(|new| old(from.0 + n) == Some(new)))
            .count();
        let mut number = self.number + from.0 as i64 - from.1 as i64;
        let far = number.abs() + count as i64 > ROW_NUMBERS;
        if stay == 0 || far || self.frame != Some(frame) {
            (from, stay, number) = ((self.rows.len(), 0), 0, 0);
        }

        let mut change = Change {
            gone_above: from.0,
            gone_below: self.rows.len() - from.0 - stay,
            new_above: 0..from.1,
            new_below: from.1 + stay..count,
            again: Vec::new(),
            number,
            top: number + above as i64,
            moved: false,
            height: picture.height() != self.height,
            input: *picture.input_frame() != self.input
                || self.frame.map(|f| f.columns) != Some(frame.columns),
            cursor: picture.cursor() != self.cursor,
            modes: Some(modes) != self.modes,
        };
        change.moved = change.top != self.top || self.frame.is_none();
        let other = |n: &usize| {
            self.rows.get(from.0 + n).map(|(_, marked)| marked) != new(from.1 + n).map(|(_, m)| m)
        };
        let again = || (0..stay).filter(other).map(|n| from.1 + n);
        change.again.try_reserve_exact(again().count())?;
        change.again.extend(again());

        // All the memory first.
        let mut rows = VecDeque::new();
        rows.try_reserve_exact(count)?;
        rows.extend((0..count).filter_map(new).map(|(id, m)| (id, m.clone())));
        *self = Self {
            frame: Some(frame),
            rows,
            number,
            top: change.top,
            height: picture.height(),
            input: picture.input_frame().clone(),
            cursor: picture.cursor(),
            modes: Some(modes),
        };
        Ok(change)
    }
}
