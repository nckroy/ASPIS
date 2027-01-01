// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! All of it together: events of the sources go in, and what clients and dm
//! get comes out.
//!
//! [`Input`] belongs to the server that has the keyboard and the pointer. The
//! caller:
//!
//! - opens a source for each device, and says when it ends, is back or lost
//!   events;
//! - gives each batch of events as it came;
//! - calls [`Input::due`] when the time of [`Input::next`] has come;
//! - calls [`Input::release_all`] when the focus moves, before it gives another
//!   event;
//! - says with [`Input::taken`] that a repeat reached its client, or was
//!   thrown away.
//!
//! Each call has the time, in nanoseconds, from the caller's own clock and
//! never from a driver. A time that goes back counts as no time passed.
//!
//! **What it costs.** An event takes a fixed amount of work and gives at most
//! [`OUTPUTS_PER_EVENT`] outputs. What goes up at once, since a source ended
//! or for the like, gives one more for each key and button that was held, so
//! at most [`MOST_HELD`]. The state has a fixed size.
//!
//! **Outputs hold what was typed.** The caller overwrites its copies.

use core::fmt;

use zeroize::Zeroize;

use crate::keys::{HELD, Keys, SOURCES, To, Up};
use crate::layout::{AMERICAN, Layout, Locks, Text, Typing};
use crate::pointer::{Moves, Pointer};
use crate::repeat::{Press, Repeat};
use crate::system::{self, Means};
use crate::usage::{self, Event, Modifiers, Usage, axes};

/// The most outputs for one event, beside what goes up at once. In a batch,
/// movements are joined: the bound is for all of its events together.
pub const OUTPUTS_PER_EVENT: usize = 2;

/// The most keys and buttons that can be held at once, and so the most that
/// one call lifts.
pub const MOST_HELD: usize = SOURCES * (HELD + 8);

/// What a source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// Whether it has keys. If not, its keys are ignored.
    pub keyboard: bool,
    /// How it moves the pointer, if it does. If not, its buttons, axes and
    /// wheel are ignored.
    pub pointer: Option<Moves>,
}

/// An open source. The caller forgets it when it closes the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceId {
    at: usize,
    /// Its number among all that were opened.
    number: u64,
}

/// This source isn't open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOpen;

/// What comes out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    /// A key went down.
    Down(Press),
    /// A key that is held repeats.
    Repeat(Press),
    /// A key went up.
    Up {
        /// Which.
        usage: Usage,
        /// The modifiers that are still held.
        modifiers: Modifiers,
        /// Where it goes: where its down went.
        to: To,
    },
    /// A button of the pointer went down or up.
    Button {
        /// Its number, from 1.
        number: u16,
        /// Whether it went down.
        down: bool,
        /// The modifiers that are held.
        modifiers: Modifiers,
    },
    /// The pointer is on another pixel.
    Moved {
        /// From the left.
        x: u32,
        /// From the top.
        y: u32,
    },
    /// The wheel turned.
    Wheel {
        /// By this many steps, positive away from the person.
        steps: i32,
    },
    /// Keys are missing from here on: what was typed may not be what the
    /// person typed, so a login pad empties its field.
    Lost,
    /// The attention key. Every key that was down is up already. **A button that
    /// was down goes up right behind it:** whoever has a window by its edge gives
    /// that up because of the attention key. A release before it would look like the
    /// person's own, and leave the window where the mouse had it.
    Attention,
}

impl Output {
    /// Where it goes. For the pointer's, the focus means that they aren't
    /// dm's by the system's keys. Which surface gets them is the caller's
    /// to say.
    pub fn to(&self) -> To {
        match self {
            Output::Down(press) | Output::Repeat(press) => press.to,
            Output::Up { to, .. } => *to,
            Output::Attention => To::Dm,
            Output::Button { .. } | Output::Moved { .. } | Output::Wheel { .. } | Output::Lost => {
                To::Focus
            }
        }
    }
}

/// Overwrites what was typed. What is left is a [`Output::Lost`].
impl Zeroize for Output {
    fn zeroize(&mut self) {
        match self {
            Output::Down(press) | Output::Repeat(press) => press.zeroize(),
            Output::Up {
                usage, modifiers, ..
            } => {
                usage.zeroize();
                modifiers.zeroize();
            }
            Output::Button {
                number, modifiers, ..
            } => {
                number.zeroize();
                modifiers.zeroize();
            }
            Output::Moved { .. } | Output::Wheel { .. } | Output::Lost | Output::Attention => {}
        }
        *self = Output::Lost;
    }
}

/// The keyboards and pointers of one person.
pub struct Input {
    devices: [Option<Device>; SOURCES],
    /// The number of the last source at each place, from 1.
    numbers: [u64; SOURCES],
    /// How many sources were opened.
    opened: u64,
    keys: Keys,
    typing: Typing,
    layout: &'static Layout,
    repeat: Repeat,
    pointer: Pointer,
    /// The latest time that the caller gave.
    now: u64,
}

impl Input {
    /// No source, the American layout, and the pointer in the middle of a
    /// screen of this many pixels.
    pub const fn new(width: u32, height: u32) -> Input {
        Input {
            devices: [None; SOURCES],
            numbers: [0; SOURCES],
            opened: 0,
            keys: Keys::new(),
            typing: Typing::new(),
            layout: &AMERICAN,
            repeat: Repeat::new(),
            pointer: Pointer::new(width, height),
            now: 0,
        }
    }

    /// Opens a source. None if there are [`SOURCES`] already.
    pub fn open(&mut self, device: Device) -> Option<SourceId> {
        // The places of which nothing is known come first: a source that
        // closed may be back.
        let at = (0..SOURCES)
            .filter(|at| matches!(self.devices.get(*at), Some(None)))
            .min_by_key(|at| !self.keys.is_empty(*at))?;
        self.keys.clear(at);
        self.put(at, device)
    }

    /// A source that was closed is back, since its driver started again. It
    /// may be another device now. Keys may be missing, as after
    /// [`Input::lost`]. None if there are [`SOURCES`] already.
    ///
    /// What the host goes on repeating is no press, unless another source
    /// has got the place since.
    pub fn reopen(
        &mut self,
        was: SourceId,
        device: Device,
        now: u64,
        out: &mut impl FnMut(Output),
    ) -> Option<SourceId> {
        self.pass(now, out);
        let closed = matches!(self.devices.get(was.at), Some(None));
        let source = if closed && self.numbers.get(was.at) == Some(&was.number) {
            if !device.keyboard {
                self.keys.clear(was.at);
            }
            self.put(was.at, device)
        } else {
            self.open(device)
        }?;
        // It is open.
        let _ = self.lost(source, now, out);
        Some(source)
    }

    /// Events of this source are missing. All that it held goes up, and
    /// counts for nobody until it is pressed again: a repeat of the host's is
    /// no press. If it is a keyboard, no key repeats, a dead key doesn't wait
    /// any more, and clients learn of it.
    pub fn lost(
        &mut self,
        source: SourceId,
        now: u64,
        out: &mut impl FnMut(Output),
    ) -> Result<(), NotOpen> {
        let device = self.device(source)?;
        self.pass(now, out);
        self.empty(source, device, out);
        self.keys.sign(source.at, self.now);
        if device.keyboard {
            out(Output::Lost);
        }
        Ok(())
    }

    /// This source is gone. All that it held goes up.
    pub fn close(
        &mut self,
        source: SourceId,
        now: u64,
        out: &mut impl FnMut(Output),
    ) -> Result<(), NotOpen> {
        let device = self.device(source)?;
        self.pass(now, out);
        self.empty(source, device, out);
        if let Some(open) = self.devices.get_mut(source.at) {
            *open = None;
        }
        Ok(())
    }

    /// A batch of a source's events, in their order. Those that say nothing
    /// here, or that the source has no part for, are ignored.
    ///
    /// The pointer's movements are joined: one output says where it is, before
    /// a button or the wheel, or at the end.
    pub fn events(
        &mut self,
        source: SourceId,
        now: u64,
        events: &[Event],
        out: &mut impl FnMut(Output),
    ) -> Result<(), NotOpen> {
        let device = self.device(source)?;
        self.pass(now, out);
        if !events.is_empty() {
            self.keys.sign(source.at, self.now);
        }
        let mut shown = self.pointer.at();
        for event in events {
            let usage = event.usage;
            if usage.is_key() && device.keyboard {
                self.key(source.at, event, out);
            } else if let Some(moves) = device.pointer {
                if usage == axes::X {
                    self.pointer.x(moves, event.value);
                } else if usage == axes::Y {
                    self.pointer.y(moves, event.value);
                } else if usage == axes::WHEEL && event.value != 0 {
                    self.show(&mut shown, out);
                    out(Output::Wheel { steps: event.value });
                } else if usage.is_button() {
                    self.show(&mut shown, out);
                    self.key(source.at, event, out);
                }
            }
        }
        self.show(&mut shown, out);
        Ok(())
    }

    /// The focus moves. Each key that is down goes up where its down went, no
    /// key repeats, and no dead key waits. One that is still held counts for
    /// nobody until it is pressed again. But dm sees with its next key that
    /// Shift is still held. **A pointer's button stays down:** where it goes has
    /// nothing to do with the focus, and a person who clicks into a window may
    /// go on and mark text there.
    pub fn release_all(&mut self, now: u64, out: &mut impl FnMut(Output)) {
        self.pass(now, out);
        self.release(Usage::is_key, out);
    }

    /// Does what is due at this time: lifts what a silent source held, and
    /// repeats a key, once at most.
    pub fn due(&mut self, now: u64, out: &mut impl FnMut(Output)) {
        self.pass(now, out);
        if let Some(press) = self.repeat.due(self.now) {
            out(Output::Repeat(press));
        }
    }

    /// When to call [`Input::due`]. None if nothing will be due before
    /// another call.
    pub fn next(&self) -> Option<u64> {
        let stale = self.keys.next_stale();
        self.repeat.next().into_iter().chain(stale).min()
    }

    /// The last repeat reached its client, or was thrown away. Until then
    /// there is no other.
    pub fn taken(&mut self) {
        self.repeat.taken();
    }

    /// Another layout. A dead key of the old one doesn't wait any more.
    pub fn set_layout(&mut self, layout: &'static Layout) {
        self.typing.drop_dead();
        self.layout = layout;
    }

    /// The screen has another size.
    pub fn resize(&mut self, width: u32, height: u32, out: &mut impl FnMut(Output)) {
        let mut shown = self.pointer.at();
        self.pointer.resize(width, height);
        self.show(&mut shown, out);
    }

    /// Where the pointer is.
    pub const fn pointer(&self) -> (u32, u32) {
        self.pointer.at()
    }

    /// Which locks are on, and so which lights of every keyboard.
    pub const fn locks(&self) -> Locks {
        self.typing.locks()
    }

    fn device(&self, source: SourceId) -> Result<Device, NotOpen> {
        let there = self.numbers.get(source.at) == Some(&source.number);
        let device = self.devices.get(source.at).copied().flatten();
        device.filter(|_| there).ok_or(NotOpen)
    }

    fn put(&mut self, at: usize, device: Device) -> Option<SourceId> {
        let number = self.opened.saturating_add(1);
        *self.devices.get_mut(at)? = Some(device);
        *self.numbers.get_mut(at)? = number;
        self.opened = number;
        Some(SourceId { at, number })
    }

    /// Time passed. What silent sources held goes up.
    fn pass(&mut self, now: u64, out: &mut impl FnMut(Output)) {
        self.now = self.now.max(now);
        for source in 0..SOURCES {
            if self.keys.is_stale(source, self.now) {
                self.lift(source, |_| false, out);
            }
        }
        self.keys.forget_old(self.now);
    }

    fn lift(&mut self, source: usize, keep: impl Fn(Usage) -> bool, out: &mut impl FnMut(Output)) {
        while let Some(up) = self.keys.lift_next(source, &keep) {
            self.up(up, out);
        }
    }

    /// Nothing of this source counts any more.
    fn empty(&mut self, source: SourceId, device: Device, out: &mut impl FnMut(Output)) {
        self.lift(source.at, host_repeats, out);
        if device.keyboard {
            self.repeat.stop();
            self.typing.drop_dead();
        }
    }

    fn release(&mut self, which: impl Fn(Usage) -> bool, out: &mut impl FnMut(Output)) {
        while let Some(up) = self.keys.release_next(&which) {
            self.up(up, out);
        }
        self.repeat.stop();
        self.typing.drop_dead();
    }

    /// The modifiers for an output that goes there. dm's keys work with those
    /// that are really held, also after a change of focus.
    fn modifiers(&self, to: To) -> Modifiers {
        match to {
            To::Focus => self.keys.modifiers(),
            To::Dm => self.keys.held(),
        }
    }

    /// Gives an up out, if there is one.
    fn up(&mut self, up: Option<Up>, out: &mut impl FnMut(Output)) {
        let Some(Up { usage, to }) = up else {
            return;
        };
        self.repeat.up(usage);
        let modifiers = self.modifiers(to);
        out(if usage.is_button() {
            Output::Button {
                number: usage.id(),
                down: false,
                modifiers,
            }
        } else {
            Output::Up {
                usage,
                modifiers,
                to,
            }
        });
    }

    /// A key's or button's event.
    fn key(&mut self, source: usize, event: &Event, out: &mut impl FnMut(Output)) {
        let (usage, now) = (event.usage, self.now);
        match event.value {
            usage::UP => {
                let up = self.keys.up(source, usage);
                self.up(up, out);
            }
            usage::DOWN => {
                let down = self.keys.down(source, usage, now);
                self.up(down.lifted, out);
                if down.press {
                    self.press(source, usage, out);
                }
            }
            usage::HELD => self.keys.still(source, usage, now),
            _ => {}
        }
    }

    fn press(&mut self, source: usize, usage: Usage, out: &mut impl FnMut(Output)) {
        let to = match system::means(usage) {
            Some(Means::Attention) => {
                self.release(Usage::is_key, out);
                self.keys.press(source, usage, None, self.now);
                out(Output::Attention);
                self.release(Usage::is_button, out);
                return;
            }
            Some(Means::Dm) => To::Dm,
            None => To::Focus,
        };
        if !self.keys.press(source, usage, Some(to), self.now) {
            return;
        }
        let modifiers = self.modifiers(to);
        if usage.is_button() {
            out(Output::Button {
                number: usage.id(),
                down: true,
                modifiers,
            });
            return;
        }
        self.typing.toggle(usage);
        let text = match to {
            To::Focus => self.typing.press(self.layout, usage, modifiers),
            To::Dm => {
                self.typing.drop_dead();
                Text::NONE
            }
        };
        let press = Press {
            usage,
            modifiers,
            text,
            to,
        };
        self.repeat.start(&press, self.now);
        out(Output::Down(press));
    }

    /// Says where the pointer is, if it isn't where it was shown last.
    fn show(&self, shown: &mut (u32, u32), out: &mut impl FnMut(Output)) {
        let (x, y) = self.pointer.at();
        if (x, y) != *shown {
            *shown = (x, y);
            out(Output::Moved { x, y });
        }
    }
}

/// Whether a host may go on repeating this key after its source lost events.
/// It never repeats a button, and a modifier has to count again at once. The
/// attention key is left out on purpose: its next down always counts, and one
/// that is only a repeat leads to the real login once more.
fn host_repeats(usage: Usage) -> bool {
    usage.is_key() && !usage.is_modifier() && system::means(usage) != Some(Means::Attention)
}

/// Says nothing of what is held or typed.
impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Input(..)")
    }
}
