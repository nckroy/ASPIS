// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The arrow on a display that has a layer of its own for a pointer: what the
//! display was told last, and what it is to be told next.
//!
//! The arrow and the text cursor's block may be on the screen together, and the
//! layer is above the picture, as the arrow is in a drawn one. So nothing rests
//! on the order of the calls. An arrow that goes is hidden before the next
//! frame and one that moves is shown behind it, so a key takes the arrow before
//! its letter is there. A blink says nothing to the layer, and the arrow
//! doesn't flicker.
//!
//! Without a layer all of this says nothing, and the arrow is drawn.

/// What a display's driver is told of the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    pub x: u32,
    pub y: u32,
    pub shown: bool,
}

/// The layer, as far as this side knows it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Layer {
    has: bool,
    /// Where the arrow is on it.
    at: Option<(i32, i32)>,
}

impl Layer {
    /// The display was claimed, and has nothing on its layer yet. `has` says
    /// whether it has one, and the arrow's image.
    pub const fn begins(&mut self, has: bool) {
        *self = Layer { has, at: None };
    }

    /// The claim is over, and the arrow with it.
    pub const fn ends(&mut self) {
        self.at = None;
    }

    /// The arrow that is drawn into the picture
    /// ([`Pictures::put`](crate::Pictures::put)): none where there is a layer.
    pub fn drawn(&self, arrow: Option<(i32, i32)>) -> Option<(i32, i32)> {
        arrow.filter(|_| !self.has)
    }

    /// Whether the layer isn't as it should be, with the arrow there.
    pub fn wants(&self, arrow: Option<(i32, i32)>) -> bool {
        self.has && self.at != arrow
    }

    /// What to say before the next frame.
    pub fn before(&self, arrow: Option<(i32, i32)>) -> Option<Pointer> {
        let hides = self.wants(arrow) && arrow.is_none();
        self.at.filter(|_| hides).map(|at| pointer(at, false))
    }

    /// What to say after it, or without one.
    pub fn after(&self, arrow: Option<(i32, i32)>) -> Option<Pointer> {
        arrow
            .filter(|_| self.wants(arrow))
            .map(|at| pointer(at, true))
    }

    /// The driver has heard that.
    pub fn told(&mut self, arrow: Option<(i32, i32)>) {
        self.at = arrow;
    }
}

/// The place is on the screen (`Studio::arrow`), so no number is less than 0.
fn pointer((x, y): (i32, i32), shown: bool) -> Pointer {
    let on_it = |v: i32| u32::try_from(v).unwrap_or(0);
    Pointer {
        x: on_it(x),
        y: on_it(y),
        shown,
    }
}
