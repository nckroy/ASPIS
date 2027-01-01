// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person does: keys, the pointer, and to whom each goes.
//!
//! **A key** goes to one at most. Whoever was told of its down is told of its
//! repeats and of its up, whatever has the focus by then. If nobody was, those
//! are dropped too.
//!
//! **A pointer event** waits until the studio has said what is at its place,
//! one after the other. At most [`POINTS`] wait, and the ups of buttons that
//! went down. Moves are merged, and what comes past that is dropped. Nobody is
//! told, since nobody knows yet whose it was. **While a button is down,** all
//! goes to the surface where it went down, and nobody is asked ([`super::grab`]).
//!
//! **At a pad no letter overtakes a click.** One of its boxes shows its letters,
//! so a passphrase that is typed right behind a click into the other must not go
//! there. From a button's down on, each pointer event holds its place among the
//! pad's keys ([`Hold`]), and the pad's reader gets nothing from behind it until
//! the studio has said whose it is. Between windows there is no such order.
//!
//! **Nobody reads what a person does over the console.** So that goes to the
//! window manager's root document, at the screen's place.

use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};

use super::{
    Desk, Place,
    grab::{Held, Whose},
    reading::screen,
};
use crate::{
    desk::Mode,
    document::{Fixed, PIXEL},
    events::{Behind, Pointer},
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

/// A pointer event's place in a pad's queue, while nobody knows whose it is.
#[derive(Clone, Copy, Debug)]
pub(super) struct Hold {
    pad: u64,
    position: u64,
}

/// A pointer event that waits.
#[derive(Clone, Copy, Debug)]
pub(super) struct Waits {
    point: Point,
    hold: Option<Hold>,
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

    /// Who is to be told of a key that goes down now. **The system's own keys
    /// never reach a surface,** also if nobody has reserved them, and whatever
    /// is held beside them.
    fn whose(&self, key: &Key) -> Told {
        if !matches!(self.mode, Mode::Open | Mode::Entry { .. }) {
            return Told::Nobody;
        }
        if key.is_window_managers() || self.chords.iter().any(|c| key.is(c)) {
            return Told::Manager;
        }
        self.target().map_or(Told::Nobody, Told::Surface)
    }

    /// What was typed before a key of the window manager's that comes now.
    fn behind(&self) -> Behind {
        let surface = self.target();
        let live = surface.and_then(|s| self.get(s));
        Behind {
            surface,
            after: live.map_or(0, |l| l.events.last()),
        }
    }

    pub(super) fn give(&mut self, key: &Key, to: Told) {
        let kept = match to {
            Told::Nobody => return,
            Told::Manager => {
                // It isn't told what the key types, so nobody keeps that.
                let behind = self.behind();
                let kept = match Key::new(key.usage, key.action, key.modifiers, "") {
                    Some(plain) => self.events.key_behind(&plain, behind),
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

    /// Keys are missing: what a person typed up to here may not be all of it.
    /// Whoever gets the keys has one `lost` entry next, and is told that no key
    /// is down. What waits at a pad is wiped before that, since a passphrase with
    /// a gap is good for nothing. If nobody gets the keys, nobody is told.
    ///
    /// Nothing was typed, so the arrow stays.
    pub fn lost(&mut self) {
        if let Some(to) = self.target() {
            let by = Told::Surface(to);
            if self.get(to).is_some_and(|l| l.kind == Kind::Pad) {
                let held = self.keys.forget(by);
                if let Some(live) = self.get_mut(to) {
                    live.events.wipe_known(held.saturating_add(1));
                }
            } else {
                self.let_go_all(by);
                if let Some(live) = self.get_mut(to) {
                    live.events.missing();
                }
            }
            self.ring_surface(to);
        }
        // Its own keys are missing only if it was told that one is down.
        if self.let_go_all(Told::Manager) {
            self.events.missing();
            self.ring_manager();
        }
    }

    pub(super) fn stirred(&mut self, by: By) {
        let pointer = self.pointed();
        self.out.push(ToStudio::Stirred { by, pointer });
    }

    /// The pixel that the pointer is at, once it was moved.
    pub(super) fn pointed(&self) -> Option<(i32, i32)> {
        let pixel = |v: Fixed| v.div_euclid(PIXEL);
        self.pointer.map(|(x, y)| (pixel(x), pixel(y)))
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
            // Nobody reads it, and the sentence stands alone.
            if self.gone.says.is_some() {
                self.pointer = place;
                // A button may still go up.
                self.buttons.takes(&p, false);
                self.points.clear();
                self.buttons.emptied();
                return;
            }
            if p.action == PointerAction::MOVED || self.pointer != place {
                self.pointer = place;
                self.stirred(By::Pointer);
            }
        }
        let moved = |p: &Point| p.action == PointerAction::MOVED;
        match self.points.back_mut() {
            Some(last) if moved(&p) && moved(&last.point) => last.point = p,
            _ => {
                let room = self.points.len() < POINTS;
                if self.buttons.takes(&p, room) {
                    let hold = self.hold(p.action);
                    self.points.push_back(Waits { point: p, hold });
                }
            }
        }
        self.ask();
    }

    /// Holds a place for an event that comes now, if a pad has the keys: for a
    /// button's down, and for all behind one that waits. What waits in front of
    /// the first down gets its place before it.
    fn hold(&mut self, action: PointerAction) -> Option<Hold> {
        let pad = self.target()?;
        let events = self.places.iter_mut().find_map(|p| match p {
            Place::Live { surface, live } if *surface == pad && live.kind == Kind::Pad => {
                Some(&mut live.events)
            }
            _ => None,
        })?;
        if !events.holds() {
            if action != PointerAction::DOWN {
                return None;
            }
            let asked = self.asked.iter_mut().filter_map(|(_, w)| w.as_mut());
            for w in asked.chain(&mut self.points) {
                let position = events.hold();
                w.hold = position.map(|position| Hold { pad, position });
            }
        }
        let position = events.hold();
        if position.is_none() {
            // After what is lost, no key is down.
            self.keys.forget(Told::Surface(pad));
        }
        position.map(|position| Hold { pad, position })
    }

    /// An event isn't this pad's, or nobody's, so its place there is free.
    fn release(&mut self, hold: Option<Hold>) {
        if let Some(Hold { pad, position }) = hold
            && let Some(live) = self.get_mut(pad)
            && live.events.settle(position, None)
        {
            // What is behind it can be read now.
            self.ring_surface(pad);
        }
    }

    /// Where the pointer is on the screen. None before it was moved.
    pub const fn pointer(&self) -> Option<(Fixed, Fixed)> {
        self.pointer
    }

    /// Hands out what waits, up to the next one that the studio has to be asked
    /// about, if it has answered the last.
    fn ask(&mut self) {
        while self.asked.is_none()
            && let Some(waits) = self.points.pop_front()
        {
            let Waits { point: p, hold } = waits;
            match self.buttons.whose(&p) {
                Whose::Under => {
                    self.tickets = self.tickets.saturating_add(1);
                    let ticket = self.tickets;
                    self.asked = Some((ticket, Some(waits)));
                    self.out.push(ToStudio::Hit {
                        ticket,
                        x: p.x,
                        y: p.y,
                    });
                }
                Whose::Its(held) => self.hand(&p, &held, None, hold),
                Whose::Nobodys => self.release(hold),
            }
        }
    }

    /// The studio's answer. The surface may have ended since, or have been
    /// hidden.
    pub(super) fn hit(&mut self, ticket: u64, under: Option<Under>) {
        if self.asked.is_none_or(|(t, _)| t != ticket) {
            return;
        }
        if let Some((_, Some(Waits { point: p, hold }))) = self.asked.take() {
            let found = under.and_then(|under| self.found(&p, under));
            if p.action == PointerAction::DOWN {
                let had = self.buttons.begins(found.map(|(held, _)| held));
                self.let_go_pointer(had);
            }
            match found {
                Some((held, element)) => {
                    self.hand(&p, &held, element, hold);
                    self.tell_click(p.action, held.surface);
                }
                None => self.release(hold),
            }
        }
        self.ask();
    }

    /// Who hears of an event at this place, if anybody does.
    fn found(&self, p: &Point, under: Under) -> Option<(Held, Option<u32>)> {
        let live = self.get(under.surface).filter(|l| self.may_show(l))?;
        if live.kind == Kind::Console {
            self.manager?;
            let root = self.root()?;
            return Some((Held::at(root, p, p.x, p.y), None));
        }
        let held = Held::at(under.surface, p, under.x, under.y);
        Some((held, under.element))
    }

    /// Tells a surface of a pointer event, in the place that was held for it there.
    fn hand(&mut self, p: &Point, held: &Held, element: Option<u32>, hold: Option<Hold>) {
        let own = hold.filter(|h| h.pad == held.surface);
        if own.is_none() {
            self.release(hold);
        }
        let Some(live) = self.get_mut(held.surface) else {
            return;
        };
        let (x, y) = held.place(p);
        let pointer = Pointer {
            action: p.action,
            x,
            y,
            button: p.button,
            wheel: p.wheel,
            modifiers: p.modifiers,
            element,
        };
        // If the pad has lost the keys since, its place is gone.
        let is_there = own.is_some_and(|h| live.events.settle(h.position, Some(pointer)));
        let kept = is_there || live.events.pointer(pointer);
        self.ring_surface(held.surface);
        if !kept {
            self.keys.forget(Told::Surface(held.surface));
        }
    }

    /// This surface had the pointer and won't hear that the button goes up. So
    /// it is told that something is missing: then no button is down. A pad has
    /// no use for that, and would take it for a passphrase with a gap.
    pub(super) fn let_go_pointer(&mut self, had: Option<u64>) {
        if let Some(surface) = had
            && self.get(surface).is_some_and(|l| l.kind != Kind::Pad)
        {
            // After that no key is down either.
            self.let_go_all(Told::Surface(surface));
            if let Some(live) = self.get_mut(surface) {
                live.events.missing();
            }
            self.ring_surface(surface);
        }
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
