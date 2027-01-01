// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The half on the thread that takes keys: who the window manager is, which
//! surfaces there are, the answers to their holders, and who gets the keys
//! ([`Mode`]) and hears of what ([`Desk::pull`]).
//!
//! It never touches a document, and nothing that it does grows with one, so a
//! key never waits for a drawing.

mod gone;
mod grab;
mod input;
mod mode;
mod reading;

use alloc::{collections::VecDeque, vec::Vec};

use aspis_input::usage::BUTTONS;
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, Layout},
    surface::v1::types::End,
};

use crate::{
    document::{Cursor, Fixed, Font, Size, Width},
    events::Queue,
    key::{Keys, plain},
    kind::{CONSOLE, Kind, MANAGER},
    limits::{
        ATTENTION, BATCH, CHANGES, CHORDS, CLIENT_BUDGET, CLIENT_MEMORY, CONSOLE_BUDGET,
        CONSOLE_MEMORY, CURSORS, MADE, MANAGER_MEMORY, MEASURES, OCTETS, OF_ONE_KIND, PAD_BUDGET,
        PIXELS, POINTS, ROOT_BUDGET, SCREEN_PIXELS, SHORT_OF_MEMORY, SIDE, SURFACES,
    },
    message::{Limit, Outbox, Question, ToDesk, ToStudio, Unchanged, Words},
    rate::Meter,
    refusal::{NotDone, Refusal, TooMany},
};

use gone::Gone;
use grab::Buttons;
use input::Waits;

pub use input::Point;
pub use mode::Mode;
pub use reading::{Bell, Listening, Whose};
use reading::{Ear, SCREEN_MARKS, ended_mark, overrun_mark, screen, surface};

/// The session that is the window manager's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner<G> {
    /// The session's badge.
    pub badge: u64,
    /// The session's number, which is larger for a newer one
    /// (`aspis_call`'s `Session::number`). A badge is used again, so it gives
    /// no order.
    pub session: u64,
    /// What stands for its grant.
    pub grant: G,
}

/// What a holder numbered, one after the other, with the last one's answer.
#[derive(Clone, Copy, Debug)]
struct Asked<A> {
    /// The last number that was taken, 0 before the first.
    last: u64,
    /// None while it waits for its answer.
    answer: Option<A>,
}

impl<A> Default for Asked<A> {
    fn default() -> Self {
        Asked {
            last: 0,
            answer: None,
        }
    }
}

impl<A: Copy> Asked<A> {
    /// The answer to a repeat, or None if this is a new one, which may be
    /// taken now.
    fn known(&self, number: u64) -> Result<Option<A>, Refusal> {
        if number == self.last && number != 0 {
            return self.answer.map(Some).ok_or(Refusal::Checking);
        }
        let next = self.last.saturating_add(1);
        if number != next {
            return Err(Refusal::WrongNumber { next });
        }
        if self.last != 0 && self.answer.is_none() {
            return Err(Refusal::Later { after: 0 });
        }
        Ok(None)
    }

    fn take(&mut self, number: u64) {
        *self = Asked {
            last: number,
            answer: None,
        };
    }

    fn answered(&mut self, number: u64, answer: A) {
        if number == self.last {
            self.answer = Some(answer);
        }
    }

    /// The last number that has its answer.
    fn answered_last(&self) -> u64 {
        match self.answer {
            Some(_) => self.last,
            None => self.last.saturating_sub(1),
        }
    }
}

/// A surface that somebody may hold.
#[derive(Debug)]
struct Live {
    client: u32,
    kind: Kind,
    size: Size,
    changes: Asked<Result<(), Unchanged>>,
    measures: Asked<Width>,
    change_rate: Meter,
    octet_rate: Meter,
    measure_rate: Meter,
    cursor_rate: Meter,
    shown: u64,
    overruns: u64,
    /// The root document's last picture shows it.
    placed: bool,
    /// What its holder was last told of that ([`Desk::look`]).
    visible: bool,
    /// Where text goes in, as its holder says.
    cursor: Option<Cursor>,
    events: Queue<{ surface::MARKS }>,
    ear: Ear,
}

/// The last word to the holder of a surface that has ended.
#[derive(Clone, Copy, Debug)]
struct Farewell {
    /// The stream that gets it.
    stream: u64,
    position: u64,
    reason: End,
}

/// What a place for a surface holds.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "nearly all are live when it counts"
)]
enum Place {
    Free,
    Live {
        surface: u64,
        live: Live,
    },
    /// The surface has ended. The place is free once both have happened, and
    /// the window manager has read of an end that it didn't ask for.
    Ending {
        surface: u64,
        /// Its sessions are left as they are until it is read, or for as long
        /// as nobody needs the place ([`Desk::hurry`]).
        farewell: Option<Farewell>,
        /// The program was told to end its sessions ([`Desk::next_ended`]).
        told: bool,
        /// The studio has let its document go.
        gone: bool,
    },
}

/// A surface, as its holder is told of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Described {
    pub client: u32,
    pub kind: Kind,
    pub size: Size,
    /// The last numbers that were taken, 0 before the first.
    pub last_change: u64,
    pub last_measure: u64,
    /// The newest change on the screen, 0 before the first.
    pub shown: u64,
    /// In how many rounds its budget ended before its picture was done.
    pub overruns: u64,
    /// Most octets of its client's documents.
    pub client_memory: usize,
    /// How much is drawn of it in a round: the root's and the pad's own, and a
    /// window's for all windows of its client.
    pub budget: u32,
}

/// The surfaces, and who may do what with them (module docs).
///
/// **The program checks who asks.** A method of `aspis.surface` comes on a
/// session of one surface, and the program gives that surface's number here. No
/// method takes a number from its caller. The methods of `aspis.screen` do, and
/// so they take the badge that they came on first.
pub struct Desk<G> {
    manager: Option<Owner<G>>,
    /// The number of the newest session that ever was the window manager's. No
    /// older one gets the screen, whatever its grant.
    newest: u64,
    places: [Place; SURFACES],
    /// The last surface's number.
    last: u64,
    out: Outbox<ToStudio>,
    mode: Mode,
    /// Goes up whenever the screen gets darker, or a pad is to be shown. Each
    /// frame has the one that it was begun in.
    epoch: u64,
    /// How often the attention key was pressed.
    presses: u64,
    /// The surface that gets the keys while the screen is open.
    focus: Option<u64>,
    /// See [`Desk::moves`].
    moves: u64,
    /// The window that a button went down in last which didn't have it.
    clicked: u64,
    /// Where the pointer is, once it was moved on a screen that has a size.
    pointer: Option<(Fixed, Fixed)>,
    /// Who gets the keys, and the text cursor, as the studio was told last.
    told_focus: Option<u64>,
    cursor: Option<(u64, Cursor)>,
    /// How often the fonts were others, as the studio counts it.
    fonts: u32,
    keys: Keys,
    chords: Vec<Chord>,
    layout: Layout,
    /// What the window manager is told.
    events: Queue<SCREEN_MARKS>,
    ear: Ear,
    size: Size,
    /// The pointer's events that wait for a hit test, the oldest first.
    points: VecDeque<Waits>,
    /// The hit test that the studio was asked for, with its event, unless that
    /// is to be dropped.
    asked: Option<(u64, Option<Waits>)>,
    tickets: u64,
    buttons: Buttons,
    /// The last stream's cookie.
    streams: u64,
    /// Whose readers are to be woken.
    rings: [bool; SURFACES + 1],
    gone: Gone,
}

impl<G: Copy + Eq> Default for Desk<G> {
    fn default() -> Self {
        Self::new()
    }
}

impl<G: Copy + Eq> Desk<G> {
    pub fn new() -> Self {
        Desk {
            manager: None,
            newest: 0,
            places: [const { Place::Free }; SURFACES],
            last: 0,
            out: Outbox::new(),
            mode: Mode::Locked,
            epoch: 0,
            presses: 0,
            focus: None,
            moves: 0,
            clicked: 0,
            pointer: None,
            told_focus: None,
            cursor: None,
            fonts: 0,
            keys: Keys::new(),
            chords: Vec::with_capacity(CHORDS),
            layout: Layout::US,
            events: Queue::at_start(),
            ear: Ear::default(),
            size: Size {
                width: 0,
                height: 0,
            },
            points: VecDeque::with_capacity(POINTS + BUTTONS as usize),
            asked: None,
            tickets: 0,
            buttons: Buttons::default(),
            streams: 0,
            rings: [false; SURFACES + 1],
            gone: Gone::default(),
        }
    }

    pub fn manager(&self) -> Option<Owner<G>> {
        self.manager
    }

    /// The surfaces that haven't ended, by number.
    pub fn surfaces(&self) -> impl Iterator<Item = u64> {
        self.places.iter().filter_map(|p| match p {
            Place::Live { surface, .. } => Some(*surface),
            _ => None,
        })
    }

    fn live(&self) -> impl Iterator<Item = &Live> {
        self.places.iter().filter_map(|p| match p {
            Place::Live { live, .. } => Some(live),
            _ => None,
        })
    }

    fn get(&self, number: u64) -> Option<&Live> {
        self.places.iter().find_map(|p| match p {
            Place::Live { surface, live } if *surface == number => Some(live),
            _ => None,
        })
    }

    fn get_mut(&mut self, number: u64) -> Option<&mut Live> {
        self.places.iter_mut().find_map(|p| match p {
            Place::Live { surface, live } if *surface == number => Some(live),
            _ => None,
        })
    }

    fn managed_by(&self, badge: u64) -> Result<(), NotDone> {
        match self.manager {
            Some(m) if m.badge == badge => Ok(()),
            _ => Err(NotDone::NotTheWindowManager),
        }
    }

    // ---- aspis.screen ----------------------------------------------------

    /// `open`: this session is the window manager's from now on, unless a newer
    /// one is or was, or another grant's is.
    pub fn open(&mut self, by: Owner<G>) -> Result<(), NotDone> {
        match self.manager {
            Some(m) if m.badge == by.badge => return Ok(()),
            // A run that was slow to die would wake up as the window manager.
            _ if by.session < self.newest => return Err(NotDone::NotTheWindowManager),
            Some(m) if m.grant != by.grant || m.session == by.session => {
                return Err(NotDone::NotTheWindowManager);
            }
            // The run before of the same program is done with.
            Some(_) => self.end_manager(),
            None => {}
        }
        self.is_back();
        self.manager = Some(by);
        self.newest = by.session;
        // `open` answers with the size as it is now.
        self.events.unmark(screen::SIZE);
        Ok(())
    }

    /// `create_surface`, and the surface's number. The program then gives a
    /// session of it. If that fails, it calls [`Desk::unmade`].
    pub fn create(
        &mut self,
        badge: u64,
        client: u32,
        kind: Option<Kind>,
        size: Size,
    ) -> Result<u64, NotDone> {
        self.managed_by(badge)?;
        let kind = kind
            .filter(|k| k.made_for(client))
            .ok_or(NotDone::NoSuchKindHere)?;
        sides(size)?;
        if kind.is_rare() && self.live().filter(|l| l.kind == kind).count() >= OF_ONE_KIND {
            return Err(NotDone::OverLimit(TooMany::OfThisKind));
        }
        self.fits(kind, size, None)?;
        // The console has its own place.
        let made = self.live().filter(|l| l.kind != Kind::Console).count();
        if made >= MADE {
            return Err(NotDone::OverLimit(TooMany::Surfaces));
        }
        let ending = self
            .places
            .iter()
            .filter(|p| matches!(p, Place::Ending { .. }));
        if made + ending.count() >= MADE {
            self.hurry();
            return Err(NotDone::Later);
        }
        self.put(client, kind, size)
    }

    /// The console's surface, which the program makes once it knows the screen,
    /// before anybody calls. Asked again it says the number of the one that
    /// there is.
    ///
    /// It belongs to nobody: no session is of it, it stays when the window
    /// manager changes, and that can place it and give it a size, but neither
    /// close it nor give it the keys.
    pub fn make_console(&mut self, size: Size) -> Result<u64, NotDone> {
        if let Some(surface) = self.console() {
            return Ok(surface);
        }
        sides(size)?;
        self.fits(Kind::Console, size, None)?;
        self.put(CONSOLE, Kind::Console, size)
    }

    /// The console's surface, which `open` answers with.
    pub fn console(&self) -> Option<u64> {
        self.places.iter().find_map(|p| match p {
            Place::Live { surface, live } if live.kind == Kind::Console => Some(*surface),
            _ => None,
        })
    }

    /// The root document.
    fn root(&self) -> Option<u64> {
        self.places.iter().find_map(|p| match p {
            Place::Live { surface, live } if live.kind == Kind::Root => Some(*surface),
            _ => None,
        })
    }

    /// Puts a surface that may be made into a free place, and tells the studio.
    fn put(&mut self, client: u32, kind: Kind, size: Size) -> Result<u64, NotDone> {
        let events = Queue::new().ok_or(NotDone::Later)?;
        let place = self
            .places
            .iter_mut()
            .find(|p| matches!(p, Place::Free))
            .ok_or(NotDone::Later)?;
        // At one in each nanosecond they last for 584 years.
        self.last = self.last.saturating_add(1);
        let surface = self.last;
        *place = Place::Live {
            surface,
            live: Live {
                client,
                kind,
                size,
                changes: Asked::default(),
                measures: Asked::default(),
                change_rate: Meter::default(),
                octet_rate: Meter::default(),
                measure_rate: Meter::default(),
                cursor_rate: Meter::default(),
                shown: 0,
                overruns: 0,
                placed: false,
                visible: false,
                cursor: None,
                events,
                ear: Ear::default(),
            },
        };
        self.out.push(ToStudio::Create {
            surface,
            client,
            kind,
            size,
        });
        Ok(surface)
    }

    /// A surface just made gets no session, so nobody will ever hold it.
    pub fn unmade(&mut self, surface: u64) {
        self.end(surface, None);
    }

    /// `close_surface`. One that ended by itself, which the window manager
    /// hasn't read of, is closed too: then it needn't. The console is none that
    /// it can close.
    pub fn close(&mut self, badge: u64, surface: u64) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        if let Some(live) = self.get(surface) {
            if live.kind == Kind::Console {
                return Err(NotDone::NoSuchSurface);
            }
            self.end(surface, Some(End::CLOSED));
            return Ok(());
        }
        let ending = |p: &Place| matches!(p, Place::Ending { surface: s, .. } if *s == surface);
        let mark = self.places.iter().position(ending).map(ended_mark);
        let mark = mark.filter(|m| self.events.is_marked(*m));
        self.events.unmark(mark.ok_or(NotDone::NoSuchSurface)?);
        self.free_places();
        Ok(())
    }

    /// `resize_surface`.
    pub fn resize(&mut self, badge: u64, surface: u64, size: Size) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        let live = self.get(surface).ok_or(NotDone::NoSuchSurface)?;
        sides(size)?;
        if live.size == size {
            return Ok(());
        }
        self.fits(live.kind, size, Some(surface))?;
        if let Some(live) = self.get_mut(surface) {
            live.size = size;
        }
        self.out.resize(surface, size);
        self.tell(surface, surface::RESIZED);
        Ok(())
    }

    /// Whether there is memory for the pictures of a surface of this size, in
    /// place of `whose` it has now. The root document's is the screen's.
    fn fits(&self, kind: Kind, size: Size, whose: Option<u64>) -> Result<(), NotDone> {
        let (others, most) = match kind {
            // Its picture is the screen.
            Kind::Root => return Ok(()),
            Kind::Pad | Kind::Console => (0, pixels(self.size).max(SCREEN_PIXELS)),
            Kind::Window => {
                let others = self.places.iter().filter_map(|p| match p {
                    Place::Live { surface, live } if live.kind == Kind::Window => {
                        (Some(*surface) != whose).then(|| pixels(live.size))
                    }
                    _ => None,
                });
                (others.fold(0, u32::saturating_add), PIXELS)
            }
        };
        if others.saturating_add(pixels(size)) > most {
            return Err(NotDone::OverLimit(TooMany::Pixels { most }));
        }
        Ok(())
    }

    /// `reserve`: all of these, or none if one of them won't do. They come
    /// beside the window manager's keys in `aspis_input::system`, which are its
    /// anyway. A key that is down stays with whoever was told of it.
    pub fn reserve(
        &mut self,
        badge: u64,
        chords: impl IntoIterator<Item = Chord>,
    ) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        // No memory is taken, so no list is refused for want of it.
        let mut all = [ATTENTION; CHORDS];
        let mut count = 0;
        for chord in chords {
            let chord = plain(&chord);
            // Nobody is told of the attention key, whatever is held beside it.
            let bad = chord.usage == ATTENTION.usage || all.iter().take(count).any(|c| *c == chord);
            let free = all.get_mut(count).filter(|_| !bad);
            *free.ok_or(NotDone::BadChords)? = chord;
            count += 1;
        }
        self.chords.clear();
        // It has had room for all since it was made.
        self.chords.extend(all.into_iter().take(count));
        Ok(())
    }

    /// `set_layout`. It is kept here for the input side ([`Desk::layout`]).
    pub fn set_layout(&mut self, badge: u64, layout: Layout) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        if layout != Layout::US {
            return Err(NotDone::NoSuchLayout);
        }
        self.layout = layout;
        Ok(())
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// The screen's size in pixels, which `open` answers with.
    pub fn screen(&self) -> Size {
        self.size
    }

    /// The screen has this size now. The program says it when it has a
    /// display, before anybody calls, and whenever it changes.
    pub fn set_screen(&mut self, size: Size) {
        if self.size != size {
            self.size = size;
            self.pointer = self.pointer.map(|(x, y)| self.on_screen(x, y));
            let pointer = self.pointed();
            self.out.push(ToStudio::Screen { size, pointer });
            self.tell_manager(screen::SIZE);
        }
    }

    // ---- aspis.surface ---------------------------------------------------

    /// `describe`.
    pub fn describe(&self, surface: u64) -> Result<Described, Refusal> {
        let live = self.get(surface).ok_or(Refusal::NoSuchSurface)?;
        Ok(Described {
            client: live.client,
            kind: live.kind,
            size: live.size,
            last_change: live.changes.last,
            last_measure: live.measures.last,
            shown: live.shown,
            overruns: live.overruns,
            client_memory: match live.client {
                MANAGER => MANAGER_MEMORY,
                CONSOLE => CONSOLE_MEMORY,
                _ => CLIENT_MEMORY,
            },
            budget: match live.kind {
                Kind::Root => ROOT_BUDGET,
                Kind::Pad => PAD_BUDGET,
                Kind::Console => CONSOLE_BUDGET,
                Kind::Window => CLIENT_BUDGET,
            },
        })
    }

    /// `change`. `now` is in nanoseconds, from any beginning.
    pub fn change(
        &mut self,
        now: u64,
        surface: u64,
        number: u64,
        operations: &[u8],
    ) -> Result<(), Refusal> {
        let live = self.get_mut(surface).ok_or(Refusal::NoSuchSurface)?;
        if let Some(answer) = live.changes.known(number)? {
            return answer.map_err(Refusal::Unchanged);
        }
        if operations.len() > BATCH {
            let no = Unchanged::Over {
                limit: Limit::Batch,
                maximum: BATCH as u64,
            };
            live.changes.take(number);
            live.changes.answered(number, Err(no));
            return Err(Refusal::Unchanged(no));
        }
        // It fits, since it is no longer than a batch.
        let octets = operations.len() as u32;
        let after = live
            .change_rate
            .wait(now, 1, CHANGES)
            .max(live.octet_rate.wait(now, octets, OCTETS));
        if after > 0 {
            return Err(Refusal::Later { after });
        }
        let batch = copy(operations)?;
        live.change_rate.count(now, 1, CHANGES);
        live.octet_rate.count(now, octets, OCTETS);
        live.changes.take(number);
        self.out.push(ToStudio::Change {
            surface,
            number,
            batch,
        });
        Err(Refusal::Checking)
    }

    /// `measure`. The interface bounds the text's length.
    pub fn measure(
        &mut self,
        now: u64,
        surface: u64,
        number: u64,
        font: Font,
        text: &str,
        at: Option<Fixed>,
    ) -> Result<Width, Refusal> {
        let live = self.get_mut(surface).ok_or(Refusal::NoSuchSurface)?;
        if let Some(width) = live.measures.known(number)? {
            return Ok(width);
        }
        let after = live.measure_rate.wait(now, 1, MEASURES);
        if after > 0 {
            return Err(Refusal::Later { after });
        }
        let text = copy(text.as_bytes())?;
        live.measure_rate.count(now, 1, MEASURES);
        live.measures.take(number);
        self.out.push(ToStudio::Measure {
            surface,
            number,
            question: Question { font, text, at },
        });
        Err(Refusal::Checking)
    }

    /// `set_cursor`. It costs one message that waits, however often it is called.
    /// But each new place makes a frame, which nobody pays for but the root
    /// document. So it has a rate, as a change has. The same place again is
    /// free.
    pub fn set_cursor(
        &mut self,
        now: u64,
        surface: u64,
        cursor: Option<Cursor>,
    ) -> Result<(), Refusal> {
        let live = self.get_mut(surface).ok_or(Refusal::NoSuchSurface)?;
        if live.cursor == cursor {
            return Ok(());
        }
        let after = live.cursor_rate.wait(now, 1, CURSORS);
        if after > 0 {
            return Err(Refusal::Later { after });
        }
        live.cursor_rate.count(now, 1, CURSORS);
        live.cursor = cursor;
        Ok(())
    }

    // ---- Ends ------------------------------------------------------------

    /// A surface ends, and what waits at it is wiped. Whoever reads its events
    /// is told `why`, if there is a reason to tell.
    fn end(&mut self, number: u64, why: Option<End>) {
        self.lose(number);
        if self.buttons.holder() == Some(number) {
            self.buttons.breaks();
        }
        let at = |p: &Place| matches!(p, Place::Live { surface, .. } if *surface == number);
        let Some(at) = self.places.iter().position(at) else {
            return;
        };
        let Some(place) = self.places.get_mut(at) else {
            return;
        };
        let farewell = match place {
            Place::Live { live, .. } => {
                live.events.mark(surface::CLOSED);
                let position = live.events.last();
                live.ear.stream().zip(why).map(|(stream, reason)| Farewell {
                    stream,
                    position,
                    reason,
                })
            }
            _ => None,
        };
        *place = Place::Ending {
            surface: number,
            farewell,
            told: false,
            gone: false,
        };
        self.events.unmark(overrun_mark(at));
        if self.clicked == number {
            self.events.unmark(screen::CLICKED);
        }
        self.ring(at);
        self.out.close(number);
    }

    /// Ends all surfaces for which this holds, but for the server's own: the
    /// console, and what it says when the window manager is gone.
    fn end_which(&mut self, why: Option<End>, which: impl Fn(u64) -> bool) {
        let next = |desk: &Self| {
            desk.places.iter().position(|p| match p {
                Place::Live { surface, live } => {
                    let is_own = desk.gone.says.is_some_and(|(s, _)| s == *surface);
                    live.kind != Kind::Console && !is_own && which(*surface)
                }
                _ => false,
            })
        };
        while let Some(at) = next(self) {
            let Some(Place::Live { surface, .. }) = self.places.get(at) else {
                return;
            };
            self.end(*surface, why);
            if why.is_none() && self.manager.is_some() {
                self.tell_manager(ended_mark(at));
            }
        }
    }

    fn end_manager(&mut self) {
        self.go_dark(Mode::Locked);
        self.end_which(Some(End::WINDOW_MANAGER), |_| true);
        self.manager = None;
        self.gone.had = true;
        self.chords.clear();
        self.layout = Layout::US;
        self.events = Queue::at_start();
        self.ear = Ear::default();
        self.ring(SURFACES);
        self.free_places();
    }

    /// Ends what nobody holds any longer: all surfaces if the window manager's
    /// session has ended, and otherwise each one that has no session.
    ///
    /// A server isn't told when a session ends. So the program calls this
    /// after each message that it has answered, before it takes the next: a
    /// session's end is a message too, and a badge may be another session's
    /// later.
    pub fn settle(&mut self, lives: impl FnOnce(u64) -> bool, held: impl Fn(u64) -> bool) {
        if let Some(m) = self.manager
            && !lives(m.badge)
        {
            self.end_manager();
        }
        self.end_which(None, |surface| !held(surface));
        for p in &mut self.places {
            if let Place::Ending {
                surface, farewell, ..
            } = p
                && !held(*surface)
            {
                *farewell = None;
            }
        }
    }

    /// Whoever hasn't read yet that its surface ended won't. Somebody needs
    /// the places, or the sessions.
    pub fn hurry(&mut self) {
        for p in &mut self.places {
            if let Place::Ending { farewell, .. } = p {
                *farewell = None;
            }
        }
    }

    /// A surface that has ended, told once. The program ends the sessions that
    /// are left of it, which are on the window manager's account. It asks until
    /// there is none, after each [`Desk::settle`]: until then the surface's
    /// place isn't free.
    ///
    /// If its holder reads its events, it comes only once that has read
    /// `closed`, or won't.
    pub fn next_ended(&mut self) -> Option<u64> {
        let next = self.places.iter_mut().find_map(|p| match p {
            Place::Ending {
                surface,
                farewell: None,
                told: told @ false,
                ..
            } => {
                *told = true;
                Some(*surface)
            }
            _ => None,
        });
        self.free_places();
        next
    }

    /// Frees the places of the surfaces that nothing is left of.
    fn free_places(&mut self) {
        for (at, p) in self.places.iter_mut().enumerate() {
            if let Place::Ending {
                told: true,
                gone: true,
                ..
            } = p
                && !self.events.is_marked(ended_mark(at))
            {
                *p = Place::Free;
            }
        }
    }

    // ---- The studio ------------------------------------------------------

    /// The next message for the studio.
    pub fn next_message(&mut self) -> Option<ToStudio> {
        // The text cursor is at whoever gets the keys, and there are many ways
        // for those to go. So it is looked up here.
        let target = self.target();
        if target != self.told_focus {
            self.told_focus = target;
            self.out.push(ToStudio::Focus(target));
        }
        let cursor = target.and_then(|s| Some((s, self.get(s)?.cursor?)));
        if cursor != self.cursor {
            self.cursor = cursor;
            self.out.push(ToStudio::Cursor(cursor));
        }
        self.out.pop()
    }

    /// A message from the studio. One about a surface that has ended since is
    /// dropped.
    pub fn take(&mut self, m: ToDesk) {
        match m {
            ToDesk::Gone { surface: number } => {
                for p in &mut self.places {
                    if let Place::Ending { surface, gone, .. } = p
                        && *surface == number
                    {
                        *gone = true;
                    }
                }
                self.free_places();
            }
            ToDesk::Changed {
                surface,
                number,
                answer,
            } => {
                if let Some(live) = self.get_mut(surface) {
                    live.changes.answered(number, answer);
                    self.tell(surface, surface::ANSWERED);
                }
            }
            ToDesk::Measured {
                surface,
                number,
                width,
            } => {
                if let Some(live) = self.get_mut(surface) {
                    live.measures.answered(number, width);
                    self.tell(surface, surface::ANSWERED);
                }
            }
            ToDesk::Shown { surface, change } => {
                if let Some(live) = self.get_mut(surface) {
                    live.shown = change;
                    self.tell(surface, surface::SHOWN);
                }
            }
            ToDesk::Overrun { surface, frames } => {
                let is = |p: &Place| matches!(p, Place::Live { surface: s, .. } if *s == surface);
                let at = self.places.iter().position(is);
                if let (Some(at), Some(live)) = (at, self.get_mut(surface)) {
                    live.overruns = frames;
                    self.tell_manager(overrun_mark(at));
                }
            }
            ToDesk::Placed { surface, placed } => {
                if let Some(live) = self.get_mut(surface) {
                    live.placed = placed;
                }
                self.look();
            }
            ToDesk::PadShown { surface, epoch } => self.pad_shown(surface, epoch),
            ToDesk::Fonts { generation } => {
                self.fonts = generation;
                for at in 0..SURFACES {
                    if let Some(Place::Live { live, .. }) = self.places.get_mut(at) {
                        live.events.mark(surface::FONTS);
                        self.ring(at);
                    }
                }
            }
            ToDesk::Hit { ticket, under } => self.hit(ticket, under),
        }
    }
}

impl<G> core::fmt::Debug for Desk<G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Desk")
            .field("mode", &self.mode)
            .field("places", &self.places)
            .field("out", &self.out)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

/// Neither side is 0 or longer than [`SIDE`].
fn sides(size: Size) -> Result<(), NotDone> {
    let good = |side| (1..=SIDE).contains(&side);
    if good(size.width) && good(size.height) {
        Ok(())
    } else {
        Err(NotDone::OverLimit(TooMany::Side))
    }
}

fn pixels(size: Size) -> u32 {
    size.width.saturating_mul(size.height)
}

/// A copy of a caller's octets, unless the memory is short.
fn copy(octets: &[u8]) -> Result<Words, Refusal> {
    let mut out = Vec::new();
    out.try_reserve_exact(octets.len())
        .map_err(|_| Refusal::Later {
            after: SHORT_OF_MEMORY,
        })?;
    out.extend_from_slice(octets);
    Ok(Words(out))
}
