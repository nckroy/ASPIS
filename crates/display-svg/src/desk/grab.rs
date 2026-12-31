// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which buttons of the pointer are down, and who has what it does until they
//! are up.
//!
//! **From the first press until no button is down, all that the pointer does
//! goes to the surface where the first button went down.** So whoever has a
//! window by its edge, or marks text, hears of the release wherever it is. The
//! studio isn't asked about any of it: a place is worked out from that of the
//! press, and may be outside of the surface.
//!
//! If there is no such surface, or none any longer, nobody has it. Then what
//! the pointer does is dropped until all buttons are up.

use aspis_input::usage::BUTTONS;
use aspis_interfaces::aspis::surface::v1::types::PointerAction;

use super::input::Point;
use crate::document::Fixed;

/// The buttons, a bit for each.
type Mask = u8;
const _: () = assert!(BUTTONS as u32 == Mask::BITS);

/// Who has what the pointer does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Grab {
    /// Whoever is under it: no button is down.
    #[default]
    None,
    Nobody,
    Surface(Held),
}

/// The surface that has the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Held {
    pub(super) surface: u64,
    /// What a place in the surface has more than the same one on the screen.
    shift: (Fixed, Fixed),
}

impl Held {
    /// The surface where the button went down, at this place in it.
    pub(super) fn at(surface: u64, p: &Point, x: Fixed, y: Fixed) -> Held {
        Held {
            surface,
            shift: (x.saturating_sub(p.x), y.saturating_sub(p.y)),
        }
    }

    /// Where an event is in the surface.
    pub(super) fn place(&self, p: &Point) -> (Fixed, Fixed) {
        let (x, y) = self.shift;
        (p.x.saturating_add(x), p.y.saturating_add(y))
    }
}

/// Whose an event is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Whose {
    /// The studio has to say.
    Under,
    Its(Held),
    Nobodys,
}

/// See the module docs.
///
/// The events wait in a queue. So there are two answers to which buttons are
/// down: at its end, where they come in, and at its front, where they are
/// handed out.
#[derive(Debug, Default)]
pub(super) struct Buttons {
    /// At the queue's end. An up is taken only if its down was.
    taken: Mask,
    /// At its front.
    given: Mask,
    grab: Grab,
}

/// The input side numbers them from 1 to [`BUTTONS`].
fn bit(p: &Point) -> Mask {
    1 << (p.button.clamp(1, BUTTONS) - 1)
}

impl Buttons {
    /// Whether an event may wait, if there is `room` for it. **An up whose down
    /// was taken always may:** otherwise the button would stay down. There are
    /// at most [`BUTTONS`] of those.
    pub(super) fn takes(&mut self, p: &Point, room: bool) -> bool {
        match p.action {
            PointerAction::UP => {
                let was = self.taken & bit(p) != 0;
                self.taken &= !bit(p);
                was
            }
            PointerAction::DOWN if room => {
                self.taken |= bit(p);
                true
            }
            _ => room,
        }
    }

    /// Whose the next event is. A button that is down and goes down again has
    /// lost its up, so with it all begins anew.
    pub(super) fn whose(&mut self, p: &Point) -> Whose {
        let was = self.grab;
        match p.action {
            PointerAction::DOWN if self.given & bit(p) != 0 => {
                self.given = bit(p);
                return Whose::Under;
            }
            PointerAction::DOWN => self.given |= bit(p),
            PointerAction::UP => {
                self.given &= !bit(p);
                if self.given == 0 {
                    self.grab = Grab::None;
                }
            }
            _ => {}
        }
        match was {
            Grab::None => Whose::Under,
            Grab::Nobody => Whose::Nobodys,
            Grab::Surface(held) => Whose::Its(held),
        }
    }

    /// The studio has said where the first button went down. Another surface
    /// that has the pointer still, since an up was lost.
    pub(super) fn begins(&mut self, by: Option<Held>) -> Option<u64> {
        let had = self.holder();
        self.grab = by.map_or(Grab::Nobody, Grab::Surface);
        had.filter(|had| Some(*had) != self.holder())
    }

    /// Nobody has the pointer any more, until all buttons are up. The surface
    /// that had it, if one did.
    pub(super) fn breaks(&mut self) -> Option<u64> {
        let had = self.holder();
        self.grab = match self.given {
            0 => Grab::None,
            _ => Grab::Nobody,
        };
        had
    }

    /// The same when the queue was emptied.
    pub(super) fn emptied(&mut self) -> Option<u64> {
        self.given = self.taken;
        self.breaks()
    }

    pub(super) fn holder(&self) -> Option<u64> {
        match self.grab {
            Grab::Surface(held) => Some(held.surface),
            _ => None,
        }
    }
}
