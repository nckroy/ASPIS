// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person did last, and so whether the arrow and the text cursor are to
//! be seen. Neither asks for the other: both may be there, and then the arrow
//! lies above.
//!
//! The arrow is there from a movement until [`ARROW_STAYS`] after the last one,
//! or until a key goes down. The text cursor blinks: on for [`BLOCK_ON`], off
//! for [`BLOCK_OFF`]. A key and a new place of the cursor begin with "on", and
//! so a window that gets the keys shows it at once.
//!
//! Time is handed in. Nothing here asks a clock.

use crate::{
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

    /// The screen has another size, and the pointer is at this pixel of it.
    pub(crate) const fn screen(&mut self, pointer: Option<(i32, i32)>) {
        self.pointer = pointer;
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
        }
        if core::mem::take(&mut self.placed) {
            self.began = now;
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
        let flip = cursor.then(|| now.saturating_add(lasts - since));
        [self.arrow_until, flip].into_iter().flatten().min()
    }
}
