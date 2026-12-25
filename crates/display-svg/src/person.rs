// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person did last, and so whether the arrow or the text cursor is to
//! be seen: never both.
//!
//! The arrow is there from a movement until [`ARROW_STAYS`] after the last one,
//! or until a key goes down. The text cursor blinks while the arrow isn't
//! there: on for [`BLOCK_ON`], off for [`BLOCK_OFF`]. A key, a new place of the
//! cursor and the arrow's end begin with "on".
//!
//! Time is handed in. Nothing here asks a clock.

use crate::{
    document::Size,
    look::{ARROW_STAYS, BLOCK_OFF, BLOCK_ON},
    message::By,
};

#[derive(Debug, Default)]
pub(crate) struct Person {
    /// The pixel that the pointer is at. None before the first movement.
    pointer: Option<(i32, i32)>,
    /// What was done since [`Person::time`] was called last.
    did: Option<By>,
    /// The text cursor has a new place since then.
    placed: bool,
    /// The newest time that was handed in. A clock that goes back stands still.
    now: u64,
    /// The arrow is there up to this time.
    arrow_until: Option<u64>,
    /// When the text cursor began to blink.
    began: u64,
    block: bool,
}

impl Person {
    pub(crate) const fn stirred(&mut self, by: By, pointer: Option<(i32, i32)>) {
        self.pointer = pointer;
        self.did = Some(by);
    }

    pub(crate) const fn placed(&mut self) {
        self.placed = true;
    }

    /// The pointer stays on a screen that gets smaller.
    pub(crate) fn screen(&mut self, size: Size) {
        self.pointer = self.pointer.map(|(x, y)| on_screen(size, x, y));
    }

    /// Where the arrow points, if it is to be there.
    pub(crate) fn arrow(&self) -> Option<(i32, i32)> {
        self.arrow_until.and(self.pointer)
    }

    /// Whether the text cursor's block is on.
    pub(crate) const fn block(&self) -> bool {
        self.block
    }

    /// It is `now`. Returns when something changes by itself. `cursor` says
    /// whether there is a text cursor to be seen.
    pub(crate) fn time(&mut self, now: u64, cursor: bool) -> Option<u64> {
        self.now = self.now.max(now);
        let now = self.now;
        match self.did.take() {
            Some(By::Pointer) => self.arrow_until = Some(now.saturating_add(ARROW_STAYS)),
            Some(By::Key) => {
                self.arrow_until = None;
                self.began = now;
            }
            None => {}
        }
        if self.arrow_until.is_some_and(|until| until <= now) {
            self.arrow_until = None;
            self.began = now;
        }
        if core::mem::take(&mut self.placed) {
            self.began = now;
        }
        self.block = false;
        if self.arrow_until.is_some() {
            return self.arrow_until;
        }
        let since = now.saturating_sub(self.began) % (BLOCK_ON + BLOCK_OFF);
        self.block = since < BLOCK_ON;
        let lasts = if self.block {
            BLOCK_ON
        } else {
            BLOCK_ON + BLOCK_OFF
        };
        // One may come to be seen before the next call, so what is on is known
        // without it. But for one that nobody sees, nobody is woken.
        cursor.then(|| now.saturating_add(lasts - since))
    }
}

/// The nearest pixel of a screen of this size.
fn on_screen(size: Size, x: i32, y: i32) -> (i32, i32) {
    let last = |side: u32| i32::try_from(side.saturating_sub(1)).unwrap_or(i32::MAX);
    (x.clamp(0, last(size.width)), y.clamp(0, last(size.height)))
}
