// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The half on the thread that takes keys: who the window manager is, which
//! surfaces there are, and the answers to their holders.
//!
//! It never touches a document, and nothing that it does grows with one, so a
//! key never waits for a drawing.

use alloc::vec::Vec;

use crate::{
    document::{Fixed, Size, Width},
    kind::{Kind, MANAGER},
    limits::{
        BATCH, CHANGES, CLIENT_MEMORY, MADE, MANAGER_MEMORY, MEASURES, OCTETS, OF_ONE_KIND,
        SHORT_OF_MEMORY, SIDE, SURFACES,
    },
    message::{Limit, Outbox, Question, ToDesk, ToStudio, Unchanged, Words},
    rate::Meter,
    refusal::{NotDone, Refusal, TooMany},
};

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
}

/// A surface that somebody may hold.
#[derive(Clone, Copy, Debug)]
struct Live {
    client: u32,
    kind: Kind,
    size: Size,
    changes: Asked<Result<(), Unchanged>>,
    measures: Asked<Width>,
    change_rate: Meter,
    octet_rate: Meter,
    measure_rate: Meter,
    shown: u64,
    overruns: u64,
}

/// What a place for a surface holds.
#[derive(Clone, Copy, Debug)]
enum Place {
    Free,
    Live {
        surface: u64,
        live: Live,
    },
    /// The surface has ended. The place is free once both have happened.
    Ending {
        surface: u64,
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
    /// In how many frames its budget ended before its picture was done.
    pub overruns: u64,
    /// Most octets of its client's documents.
    pub client_memory: usize,
}

/// The surfaces, and who may do what with them (module docs).
///
/// **The program checks who asks.** A method of `aspis.surface` comes on a
/// session of one surface, and the program gives that surface's number here. No
/// method takes a number from its caller. The methods of `aspis.screen` do, and
/// so they take the badge that they came on first.
#[derive(Debug)]
pub struct Desk<G> {
    manager: Option<Owner<G>>,
    places: [Place; SURFACES],
    /// The last surface's number.
    last: u64,
    out: Outbox<ToStudio>,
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
            places: [Place::Free; SURFACES],
            last: 0,
            out: Outbox::new(),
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
    /// one of its grant is, or another grant's.
    pub fn open(&mut self, by: Owner<G>) -> Result<(), NotDone> {
        match self.manager {
            Some(m) if m.badge == by.badge => return Ok(()),
            Some(m) if m.grant != by.grant || m.session >= by.session => {
                return Err(NotDone::NotTheWindowManager);
            }
            // The run before of the same program is done with.
            Some(_) => self.end_manager(),
            None => {}
        }
        self.manager = Some(by);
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
            return Err(NotDone::Later);
        }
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
                shown: 0,
                overruns: 0,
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
        self.end(surface);
    }

    /// `close_surface`.
    pub fn close(&mut self, badge: u64, surface: u64) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        self.get(surface).ok_or(NotDone::NoSuchSurface)?;
        self.end(surface);
        Ok(())
    }

    /// `resize_surface`.
    pub fn resize(&mut self, badge: u64, surface: u64, size: Size) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        let live = self.get_mut(surface).ok_or(NotDone::NoSuchSurface)?;
        sides(size)?;
        if live.size != size {
            live.size = size;
            self.out.push(ToStudio::Resize { surface, size });
        }
        Ok(())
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
            client_memory: if live.client == MANAGER {
                MANAGER_MEMORY
            } else {
                CLIENT_MEMORY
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
        style: u32,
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
            question: Question { style, text, at },
        });
        Err(Refusal::Checking)
    }

    // ---- Ends ------------------------------------------------------------

    fn end(&mut self, number: u64) {
        for p in &mut self.places {
            if let Place::Live { surface, .. } = *p
                && surface == number
            {
                *p = Place::Ending {
                    surface,
                    told: false,
                    gone: false,
                };
                self.out.forget(surface);
                self.out.push(ToStudio::Close { surface });
            }
        }
    }

    /// Ends all surfaces for which this holds, but for the console, which is
    /// the server's own.
    fn end_which(&mut self, which: impl Fn(u64) -> bool) {
        let next = |desk: &Self| {
            desk.places.iter().find_map(|p| match p {
                Place::Live { surface, live } if live.kind != Kind::Console && which(*surface) => {
                    Some(*surface)
                }
                _ => None,
            })
        };
        while let Some(surface) = next(self) {
            self.end(surface);
        }
    }

    fn end_manager(&mut self) {
        self.manager = None;
        self.end_which(|_| true);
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
        self.end_which(|surface| !held(surface));
    }

    /// A surface that has ended, told once. The program ends the sessions that
    /// are left of it, which are on the window manager's account. It asks until
    /// there is none, after each [`Desk::settle`]: until then the surface's
    /// place isn't free.
    pub fn next_ended(&mut self) -> Option<u64> {
        for p in &mut self.places {
            if let Place::Ending {
                surface,
                told: told @ false,
                gone,
            } = p
            {
                let surface = *surface;
                *told = true;
                if *gone {
                    *p = Place::Free;
                }
                return Some(surface);
            }
        }
        None
    }

    // ---- The studio ------------------------------------------------------

    /// The next message for the studio.
    pub fn next_message(&mut self) -> Option<ToStudio> {
        self.out.pop()
    }

    /// A message from the studio. One about a surface that has ended since is
    /// dropped.
    pub fn take(&mut self, m: ToDesk) {
        match m {
            ToDesk::Gone { surface: number } => {
                for p in &mut self.places {
                    if let Place::Ending {
                        surface,
                        told,
                        gone,
                    } = p
                        && *surface == number
                    {
                        *gone = true;
                        if *told {
                            *p = Place::Free;
                        }
                    }
                }
            }
            ToDesk::Changed {
                surface,
                number,
                answer,
            } => {
                if let Some(live) = self.get_mut(surface) {
                    live.changes.answered(number, answer);
                }
            }
            ToDesk::Measured {
                surface,
                number,
                width,
            } => {
                if let Some(live) = self.get_mut(surface) {
                    live.measures.answered(number, width);
                }
            }
            ToDesk::Shown { surface, change } => {
                if let Some(live) = self.get_mut(surface) {
                    live.shown = change;
                }
            }
            ToDesk::Overrun { surface, frames } => {
                if let Some(live) = self.get_mut(surface) {
                    live.overruns = frames;
                }
            }
            // The desk asks for no hit test yet: the pointer's events are the
            // next step's.
            ToDesk::Hit { .. } => {}
        }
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
