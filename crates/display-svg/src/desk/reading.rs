// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who reads which events, and what a pull is answered with.
//!
//! **One stream has a surface's events, and one the window manager's.** Each
//! stream has a number of its own, its cookie. A newer one takes the events
//! over, and a pull of the older one is told so ([`EndReason::SUPERSEDED`]).
//!
//! **Bells.** Each place for a surface has one, and the window manager has one:
//! what a reader waits for, an eventcount in the program. [`Desk::next_bell`]
//! says which to ring.

use aspis_call::{
    stream::{BatchWriter, EndReason},
    streams::Pulled,
};
use aspis_interfaces::aspis::{
    screen::v1::types::{
        self as screens, Attention, Chord, Clicked, Ended, Overrun, ReservedKey,
        u1::Modifiers as Beside,
    },
    surface::v1::types::{
        self as surfaces, Answered, Closed, Event, Focus, FontsChanged, Happening, KeyAction,
        Modifiers, Shown, Visible,
    },
};
use idl_rt::{
    view::{Str, Unknown},
    wire::{EncodeCx, EncodeError, Writer},
};

use super::{Desk, Live, Place};
use crate::{
    events::{Entry, Waiting},
    key::Action,
    limits::SURFACES,
    refusal::{NotDone, Refusal},
};

/// The states that a surface's holder is told of, by their marks.
pub(super) mod surface {
    pub const FOCUS: usize = 0;
    pub const RESIZED: usize = 1;
    pub const SHOWN: usize = 2;
    pub const VISIBLE: usize = 3;
    pub const ANSWERED: usize = 4;
    pub const CLOSED: usize = 5;
    pub const FONTS: usize = 6;
    pub const MARKS: usize = 7;
}

/// Those that the window manager is told of.
pub(super) mod screen {
    pub const ATTENTION: usize = 0;
    pub const SIZE: usize = 1;
    pub const CLICKED: usize = 2;
    /// From here on, one for each place.
    pub const OVERRUN: usize = 3;
}

const ENDED: usize = screen::OVERRUN + SURFACES;
pub(super) const SCREEN_MARKS: usize = ENDED + SURFACES;

/// The surface at this place used its budget up.
pub(super) fn overrun_mark(place: usize) -> usize {
    screen::OVERRUN + place
}

/// The surface at this place ended by itself.
pub(super) fn ended_mark(place: usize) -> usize {
    ENDED + place
}

/// What a reader waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bell {
    /// That of a place for surfaces, below [`SURFACES`]. **The next surface at
    /// the place has it too.** Whoever read the events of the one before must
    /// not hear it any more, since it tells when somebody types.
    Place(usize),
    Manager,
}

/// Whose events a stream has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// The window manager's, for the session with this badge.
    Manager(u64),
    Surface(u64),
}

/// A stream, by its cookie and by the number that the runtime gave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stream {
    cookie: u64,
    id: u32,
}

/// Who reads some events.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Ear {
    now: Option<Stream>,
    /// The one before, which hasn't heard yet that it is over.
    before: Option<Stream>,
}

impl Ear {
    pub(super) fn stream(&self) -> Option<u64> {
        self.now.map(|s| s.cookie)
    }

    fn ended(&mut self, cookie: u64) {
        for s in [&mut self.now, &mut self.before] {
            if s.is_some_and(|s| s.cookie == cookie) {
                *s = None;
            }
        }
    }
}

/// A stream that may be opened now ([`Desk::listen`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listening {
    /// What the runtime is to know it by.
    pub cookie: u64,
    /// What its reader waits for.
    pub bell: Bell,
    /// A stream of the same session that has been over for a while, to be
    /// closed first. So a session has two streams at most.
    pub close: Option<u32>,
}

impl<G: Copy + Eq> Desk<G> {
    fn place_of(&self, number: u64) -> Option<usize> {
        self.places
            .iter()
            .position(|p| matches!(p, Place::Live { surface, .. } if *surface == number))
    }

    pub(super) fn ring(&mut self, at: usize) {
        if let Some(r) = self.rings.get_mut(at) {
            *r = true;
        }
    }

    pub(super) fn ring_manager(&mut self) {
        self.ring(SURFACES);
    }

    pub(super) fn ring_surface(&mut self, surface: u64) {
        if let Some(at) = self.place_of(surface) {
            self.ring(at);
        }
    }

    /// A state of a surface has a new value.
    pub(super) fn tell(&mut self, surface: u64, state: usize) {
        if let Some(live) = self.get_mut(surface) {
            live.events.mark(state);
            self.ring_surface(surface);
        }
    }

    pub(super) fn tell_manager(&mut self, state: usize) {
        self.events.mark(state);
        self.ring_manager();
    }

    /// A bell to ring, once for all that its reader may read now. The program
    /// asks until there is none, after each message of either side.
    pub fn next_bell(&mut self) -> Option<Bell> {
        let at = self.rings.iter().position(|r| *r)?;
        if let Some(r) = self.rings.get_mut(at) {
            *r = false;
        }
        Some(if at < SURFACES {
            Bell::Place(at)
        } else {
            Bell::Manager
        })
    }

    /// The bell of a surface's place.
    pub fn bell(&self, surface: u64) -> Option<Bell> {
        self.place_of(surface).map(Bell::Place)
    }

    // ---- Streams -----------------------------------------------------------

    /// The surface's holder wants its events. The program opens a stream as
    /// this says, and then calls [`Desk::listening`].
    pub fn listen(&mut self, surface: u64) -> Result<Listening, Refusal> {
        let bell = self.bell(surface).ok_or(Refusal::NoSuchSurface)?;
        let before = self.get(surface).and_then(|l| l.ear.before);
        Ok(self.offer(bell, before))
    }

    /// The same for the window manager.
    pub fn listen_screen(&mut self, badge: u64) -> Result<Listening, NotDone> {
        self.managed_by(badge)?;
        Ok(self.offer(Bell::Manager, self.ear.before))
    }

    fn offer(&mut self, bell: Bell, before: Option<Stream>) -> Listening {
        self.streams = self.streams.saturating_add(1);
        Listening {
            cookie: self.streams,
            bell,
            close: before.map(|s| s.id),
        }
    }

    /// The stream is open, and the runtime's number for it is `id`. It has the
    /// events from now on, and starts after the returned position: after
    /// `after`, or with all that waits.
    pub fn listening(&mut self, whose: Whose, l: Listening, id: u32, after: Option<u64>) -> u64 {
        let now = Some(Stream {
            cookie: l.cookie,
            id,
        });
        let turn = |ear: &mut Ear| {
            *ear = Ear {
                now,
                before: ear.now,
            }
        };
        let (read, last) = match whose {
            Whose::Manager(_) => {
                turn(&mut self.ear);
                (self.events.read(), self.events.last())
            }
            Whose::Surface(surface) => match self.get_mut(surface) {
                Some(live) => {
                    turn(&mut live.ear);
                    (live.events.read(), live.events.last())
                }
                None => (0, 0),
            },
        };
        // The older one learns that it is over.
        self.ring(match l.bell {
            Bell::Place(at) => at,
            Bell::Manager => SURFACES,
        });
        after.map_or(read, |a| a.min(last))
    }

    /// A stream has ended ([`Source::ended`](aspis_call::streams::Source)).
    pub fn ended(&mut self, cookie: u64) {
        self.ear.ended(cookie);
        for p in &mut self.places {
            match p {
                Place::Live { live, .. } => live.ear.ended(cookie),
                Place::Ending { farewell, .. } if farewell.is_some_and(|f| f.stream == cookie) => {
                    *farewell = None;
                }
                _ => {}
            }
        }
    }

    /// Answers a pull ([`Source::pull`](aspis_call::streams::Source)). All up to
    /// `after` is wiped.
    pub fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        if self.ear.stream() == Some(cookie) {
            self.pull_screen(after, out);
            self.free_places();
            return Pulled::Batch;
        }
        let (target, fonts) = (self.target(), self.fonts);
        for p in &mut self.places {
            match p {
                Place::Live { surface, live } if live.ear.stream() == Some(cookie) => {
                    pull_surface(live, (target == Some(*surface), fonts), after, out);
                    return Pulled::Batch;
                }
                Place::Ending { farewell, .. } => {
                    let Some(f) = farewell.filter(|f| f.stream == cookie) else {
                        continue;
                    };
                    // Its session ends once this is sent, so there is no pull
                    // after it.
                    let closed = Happening::Closed(Closed {
                        reason: f.reason,
                        unknown_: u(),
                    });
                    let position = f.position.max(after.saturating_add(1));
                    let written = out.item(position, &mut |w| event(closed.clone(), w));
                    if written.is_ok() {
                        *farewell = None;
                    }
                    return Pulled::Batch;
                }
                _ => {}
            }
        }
        Pulled::End(EndReason::SUPERSEDED)
    }

    fn pull_screen(&mut self, after: u64, out: &mut BatchWriter<'_>) {
        let (places, size, press) = (&self.places, self.size, self.presses);
        let clicked = self.clicked;
        let number = |mark: usize, first: usize| {
            mark.checked_sub(first)
                .and_then(|at| places.get(at))
                .map_or((0, 0), |p| match p {
                    Place::Free => (0, 0),
                    Place::Live { surface, live } => (*surface, live.overruns),
                    Place::Ending { surface, .. } => (*surface, 0),
                })
        };
        self.events.pull(after, out, &mut |entry, w| {
            let what = match entry {
                Entry::Key(k) => screens::Happening::ReservedKey(reserved(&k)),
                Entry::State(screen::SIZE) => screens::Happening::Screen(screens::Size {
                    width: size.width,
                    height: size.height,
                    unknown_: u(),
                }),
                Entry::State(screen::CLICKED) => screens::Happening::Clicked(Clicked {
                    surface: clicked,
                    unknown_: u(),
                }),
                Entry::State(mark) if mark >= ENDED => screens::Happening::Ended(Ended {
                    surface: number(mark, ENDED).0,
                    reason: screens::End::RELEASED,
                    unknown_: u(),
                }),
                Entry::State(mark) if mark >= screen::OVERRUN => {
                    let (surface, frames) = number(mark, screen::OVERRUN);
                    screens::Happening::Overrun(Overrun {
                        surface,
                        frames,
                        unknown_: u(),
                    })
                }
                // Pointer events go to surfaces alone.
                Entry::State(_) | Entry::Pointer(_) => screens::Happening::Attention(Attention {
                    press,
                    unknown_: u(),
                }),
            };
            screens::Event {
                what,
                unknown_: u(),
            }
            .encode(w, &EncodeCx::ANY)
        });
    }

    /// Every octet of a key that a place for one still has, whether it is free
    /// or not, by surface, or 0 for the window manager's.
    #[cfg(feature = "testing")]
    pub fn remains(&self) -> Vec<(u64, u32, [u8; crate::key::KEY_TEXT])> {
        let mut all: Vec<_> = self.events.remains().map(|(k, t)| (0, k, t)).collect();
        for p in &self.places {
            if let Place::Live { surface, live } = p {
                all.extend(live.events.remains().map(|(k, t)| (*surface, k, t)));
            }
        }
        all
    }
}

#[cfg(feature = "testing")]
use alloc::vec::Vec;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn event(what: Happening<'_>, w: &mut Writer<'_>) -> Result<(), EncodeError> {
    Event {
        what,
        unknown_: u(),
    }
    .encode(w, &EncodeCx::ANY)
}

fn reserved(k: &Waiting<'_>) -> ReservedKey<'static> {
    ReservedKey {
        key: Chord {
            modifiers: Beside(k.modifiers()),
            usage: k.usage(),
        },
        down: k.action() != Action::Up,
        surface: k.behind().surface,
        after: k.behind().after,
        unknown_: u(),
    }
}

fn pull_surface(
    live: &mut Live,
    (held, fonts): (bool, u32),
    after: u64,
    out: &mut BatchWriter<'_>,
) {
    let (size, shown, visible) = (live.size, live.shown, live.visible);
    let (change, measure) = (live.changes.answered_last(), live.measures.answered_last());
    live.events.pull(after, out, &mut |entry, w| {
        event(
            match &entry {
                Entry::Key(k) => Happening::Key(surfaces::Key {
                    usage: k.usage(),
                    action: match k.action() {
                        Action::Down => KeyAction::DOWN,
                        Action::Up => KeyAction::UP,
                        Action::Repeat => KeyAction::REPEAT,
                    },
                    modifiers: Modifiers(k.modifiers()),
                    text: Str::Borrowed(k.text()),
                    unknown_: u(),
                }),
                Entry::Pointer(p) => Happening::Pointer(surfaces::Pointer {
                    action: p.action,
                    x: p.x,
                    y: p.y,
                    button: p.button,
                    wheel: p.wheel,
                    modifiers: p.modifiers,
                    element: p.element,
                    unknown_: u(),
                }),
                Entry::State(surface::FOCUS) => Happening::Focus(Focus {
                    held,
                    unknown_: u(),
                }),
                Entry::State(surface::RESIZED) => Happening::Resized(surfaces::Size {
                    width: size.width,
                    height: size.height,
                    unknown_: u(),
                }),
                Entry::State(surface::SHOWN) => Happening::Shown(Shown {
                    change: shown,
                    unknown_: u(),
                }),
                Entry::State(surface::VISIBLE) => Happening::Visible(Visible {
                    visible,
                    unknown_: u(),
                }),
                Entry::State(surface::FONTS) => Happening::FontsChanged(FontsChanged {
                    generation: fonts,
                    unknown_: u(),
                }),
                // A live surface isn't closed.
                Entry::State(_) => Happening::Answered(Answered {
                    change,
                    measure,
                    unknown_: u(),
                }),
            },
            w,
        )
    });
}
