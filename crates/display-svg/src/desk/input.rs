// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person does: keys, the pointer, and to whom each goes.
//!
//! **A key** goes to one at most. Whoever was told of its down is told of its
//! repeats and of its up, whatever has the focus by then. If nobody was, those
//! are dropped too.
//!
//! **A pointer event** waits until the studio has said what is at its place,
//! one after the other. At most [`POINTS`] wait. Moves are merged, and what
//! comes past that is dropped. Nobody is told, since nobody knows yet whose it
//! was.

use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};

use super::{Desk, Live, reading::screen};
use crate::{
    desk::Mode,
    document::{Fixed, PIXEL},
    events::Pointer,
    key::{Action, Key, Told},
    kind::Kind,
    limits::POINTS,
    message::{By, ToStudio, Under},
};

/// A pointer event as the input side gives it (step D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub action: PointerAction,
    /// The place on the screen.
    pub x: Fixed,
    pub y: Fixed,
    /// Which button, from 1, for a down and an up. Otherwise 0.
    pub button: u16,
    /// How many lines, for a wheel. Otherwise 0.
    pub wheel: i32,
    pub modifiers: Modifiers,
}

impl<G: Copy + Eq> Desk<G> {
    /// A key went down or up, or is still down. The caller wipes what it has of
    /// it afterwards, as [`Key`] does by itself.
    ///
    /// Each that goes down takes the arrow away, whoever gets it, or nobody. The
    /// studio isn't told which it was.
    pub fn key(&mut self, key: &Key) {
        self.goes(key);
        if key.action == Action::Down {
            self.stirred(By::Key);
        }
    }

    fn goes(&mut self, key: &Key) {
        if key.is_attention() {
            // Its up and its repeats are nobody's.
            if key.action == Action::Down {
                self.press();
            }
            return;
        }
        match key.action {
            Action::Down => {
                // Its up was lost.
                if let Some(told) = self.keys.up(key.usage) {
                    self.let_go(key.usage, told);
                }
                let to = self.whose(key);
                if let Some((usage, told)) = self.keys.down(key.usage, to) {
                    self.let_go(usage, told);
                }
                self.give(key, to);
            }
            Action::Repeat => {
                if let Some(told) = self.keys.told(key.usage) {
                    self.give(key, told);
                }
            }
            Action::Up => {
                if let Some(told) = self.keys.up(key.usage) {
                    self.give(key, told);
                }
            }
        }
    }

    /// Who is to be told of a key that goes down now.
    fn whose(&self, key: &Key) -> Told {
        if !matches!(self.mode, Mode::Open | Mode::Entry { .. }) {
            return Told::Nobody;
        }
        if self.chords.iter().any(|c| key.is(c)) {
            return Told::Manager;
        }
        self.target().map_or(Told::Nobody, Told::Surface)
    }

    pub(super) fn give(&mut self, key: &Key, to: Told) {
        let kept = match to {
            Told::Nobody => return,
            Told::Manager => {
                // It isn't told what the key types, so nobody keeps that.
                let kept = match Key::new(key.usage, key.action, key.modifiers, "") {
                    Some(plain) => self.events.key(&plain),
                    None => true,
                };
                self.ring_manager();
                kept
            }
            Told::Surface(surface) => {
                let Some(live) = self.get_mut(surface) else {
                    return;
                };
                let kept = live.events.key(key);
                self.ring_surface(surface);
                kept
            }
        };
        if !kept {
            // After what is lost, no key is down.
            self.keys.forget(to);
        }
    }

    fn stirred(&mut self, by: By) {
        let pixel = |v: Fixed| v.div_euclid(PIXEL);
        let pointer = self.pointer.map(|(x, y)| (pixel(x), pixel(y)));
        self.out.push(ToStudio::Stirred { by, pointer });
    }

    /// The place of the screen that is nearest to this one.
    pub(super) fn on_screen(&self, x: Fixed, y: Fixed) -> (Fixed, Fixed) {
        let nearest = |v: Fixed, side: u32| {
            let last = i64::from(side) * i64::from(PIXEL) - 1;
            v.clamp(0, Fixed::try_from(last.max(0)).unwrap_or(Fixed::MAX))
        };
        (nearest(x, self.size.width), nearest(y, self.size.height))
    }

    /// The pointer moved, or a button or the wheel did something. A place
    /// outside the screen is the nearest one on it, so the arrow points at each
    /// pixel of the screen and at no other. The input side goes on from
    /// [`Desk::pointer`].
    pub fn point(&mut self, p: Point) {
        let mut p = p;
        if self.size.width > 0 && self.size.height > 0 {
            (p.x, p.y) = self.on_screen(p.x, p.y);
            let place = Some((p.x, p.y));
            if p.action == PointerAction::MOVED || self.pointer != place {
                self.pointer = place;
                self.stirred(By::Pointer);
            }
        }
        let moved = |p: &Point| p.action == PointerAction::MOVED;
        let room = self.points.len() < POINTS;
        match self.points.back_mut() {
            Some(last) if moved(&p) && moved(last) => *last = p,
            _ if room => self.points.push_back(p),
            _ => {}
        }
        self.ask();
    }

    /// Where the pointer is on the screen. None before it was moved.
    pub const fn pointer(&self) -> Option<(Fixed, Fixed)> {
        self.pointer
    }

    /// Asks the studio about the next one, if it has answered the last.
    fn ask(&mut self) {
        if self.asked.is_some() {
            return;
        }
        let Some(p) = self.points.pop_front() else {
            return;
        };
        self.tickets = self.tickets.saturating_add(1);
        let ticket = self.tickets;
        self.asked = Some((ticket, Some(p)));
        self.out.push(ToStudio::Hit {
            ticket,
            x: p.x,
            y: p.y,
        });
    }

    /// The studio's answer. The surface may have ended since, or have been
    /// hidden.
    pub(super) fn hit(&mut self, ticket: u64, under: Option<Under>) {
        if self.asked.is_none_or(|(t, _)| t != ticket) {
            return;
        }
        let asked = self.asked.take().and_then(|(_, p)| p);
        // Nobody reads what a person does over the console.
        let hears = |l: &Live| l.kind != Kind::Console && self.may_show(l);
        if let (Some(p), Some(under)) = (asked, under)
            && self.get(under.surface).is_some_and(hears)
            && let Some(live) = self.get_mut(under.surface)
        {
            let kept = live.events.pointer(Pointer {
                action: p.action,
                x: under.x,
                y: under.y,
                button: p.button,
                wheel: p.wheel,
                modifiers: p.modifiers,
                element: under.element,
            });
            self.ring_surface(under.surface);
            if !kept {
                self.keys.forget(Told::Surface(under.surface));
            }
            self.tell_click(p.action, under.surface);
        }
        self.ask();
    }

    /// A window's holder has its clicks and may be a program, but only the
    /// window manager can give it the focus. So that is told where a person
    /// wants it.
    fn tell_click(&mut self, action: PointerAction, surface: u64) {
        let window = self.get(surface).is_some_and(|l| l.kind == Kind::Window);
        if action == PointerAction::DOWN
            && window
            && self.mode == Mode::Open
            && self.focus != Some(surface)
        {
            self.clicked = surface;
            self.tell_manager(screen::CLICKED);
        }
    }
}
