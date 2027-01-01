// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For how many days records are kept, and the stretches that give them room.
//!
//! **The days are a wish, and the room is what the disk has.** Both hold, and
//! [`Room`] says how far the room goes. The service is told the days. It keeps
//! the last ones in its object, and goes by them when nobody says any, as on a
//! node that can't read its realm's settings. **Without any it erases nothing
//! by age.** Room ends lines all the same.
//!
//! **More days make the log longer,** in two commits:
//!
//! 1. The object is made longer. The log still has its old number of
//!    stretches, and what comes after them is no part of it.
//! 2. The first page gets the new number.
//!
//! So a loss of power at any point leaves a log that works, and the next start
//! goes on. If the storage says no, the old size stays and works, and the next
//! try comes later. Nothing is deleted to make room, neither here nor
//! elsewhere: the log takes all that it wants or nothing, so that it never
//! creeps up to the last free block. **Fewer days make the object no shorter.**
//! Lines go by their age, and the stretches are used on.
//!
//! **A new stretch** begins with the first round on one of its days. Its first
//! page goes into the next commit, before all lines, together with where each
//! writer was ([`Was`]). If its place had other days before, their pages count
//! as blank from then on, and are overwritten with zeros some at a time. So
//! what the room ended isn't on the disk for longer than that takes.
//!
//! **A start reads one page for each stretch,** and what the third page says
//! of each writer spares it the search through all of them. Measured with the
//! largest log, of 366 stretches: 526 pages, and 32 in a round at most. The
//! table of the stretches has the same length in every log. With it a
//! [`Service`] has 231,992 octets on a 64-bit machine, its buffers included.

use core::fmt;

use aspis_object_id::ObjectId;

use super::{Object, Service, State};
use crate::form::{FORM_PAGE, Half, Head, KERNEL, Layout, STRETCH_DAYS, WRITERS};
use crate::limits;
use crate::names::{Was, WasAt};
use crate::view::Pages;
use crate::world::{Failed, Node, Said, Storage};

/// For how many days records are kept, and for how many there is room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// The days that somebody set. `None` if nobody ever said any: then
    /// nothing goes by age.
    pub days: Option<u32>,
    /// For how many days of the node's running time there is room, however
    /// much the servers log. With a single stretch it is 0: each new stretch
    /// then takes the place of the one before.
    pub room: u32,
}

impl Room {
    /// Whether lines go by room before they are as old as somebody set.
    pub fn is_short(&self) -> bool {
        self.days.is_none_or(|days| days > self.room)
    }
}

impl fmt::Display for Room {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.days {
            Some(days) => write!(f, "kept for {days} days")?,
            None => {
                f.write_str("kept until there is no room, since nobody set a number of days")?
            }
        }
        if self.is_short() {
            write!(f, "; this node has room for {}", self.room)?;
            if self.days.is_none() {
                f.write_str(" days")?;
            }
        }
        Ok(())
    }
}

/// How far the log's growth is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Grow {
    /// It has all the stretches that it wants, or may have.
    Done,
    /// It looks whether it wants more, from this count on. At 0 it hasn't
    /// tried yet.
    Look { next: u64 },
    /// The object is long enough for this layout for good, which its first
    /// page doesn't say yet.
    Longer { to: Layout, next: u64 },
}

/// Which page of the newest stretch is looked at next, for what is left of
/// its former days.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Stale {
    pub writer: usize,
    pub page: u32,
}

impl Service {
    /// Tells the service for how many days records are kept, as the realm's
    /// administrators set it: 7 to 3,650. False, and nothing changes, for any
    /// other number.
    ///
    /// It may be told at any time, and again and again.
    pub fn keep_for(&mut self, days: u32) -> bool {
        if !(limits::LEAST_DAYS..=limits::MOST_DAYS).contains(&days) {
            return false;
        }
        self.told = Some(days);
        if self.state == State::Open {
            self.take_days();
        }
        true
    }

    /// For how many days records are kept, if anybody ever said it.
    pub fn days(&self) -> Option<u32> {
        self.told.or(self.names.days)
    }

    /// What holds now. `None` while the log isn't open.
    pub fn room(&self) -> Option<Room> {
        let (_, layout) = self.object()?;
        Some(Room {
            days: self.days(),
            room: layout.room(),
        })
    }

    /// Puts down the days that the service was told, if they are new.
    fn take_days(&mut self) {
        if self.told.is_some() && self.told != self.names.days {
            self.names.days = self.told;
            self.names_dirty = true;
            // What is older now goes soon, and not within the hour.
            self.swept_at = None;
            self.looks_again();
            (self.room_said, self.no_more_on) = (None, None);
        }
    }

    /// Looks again at once whether the log wants more stretches, and gets them.
    pub(super) fn looks_again(&mut self) {
        self.grow = match self.grow {
            Grow::Longer { to, .. } => Grow::Longer { to, next: 0 },
            _ => Grow::Look { next: 0 },
        };
    }

    /// Goes on with the stretches and the days that the object has.
    pub(super) fn begin_keeping(&mut self, now: u64) {
        self.grow = Grow::Look { next: 0 };
        self.take_days();
        let newest = self.stretches.newest().map(|(_, stretch)| stretch);
        let stale = self.names.was.as_ref().is_some_and(|w| w.stale);
        self.stale = stale.then(Stale::default);
        if newest.is_none() {
            self.begin_stretch(now);
        }
        if self.names_dirty || self.stale.is_some() {
            self.waits(now);
        }
    }

    // ---- A new stretch -----------------------------------------------------

    /// Begins the stretch of today, if it isn't there yet. Until then lines
    /// count as those of the last day of the one before.
    pub(super) fn begin_stretch(&mut self, now: u64) {
        let today = self.day(now) / STRETCH_DAYS;
        let newest = self.stretches.newest().map(|(_, stretch)| stretch);
        if newest.is_some_and(|newest| newest >= today) {
            return;
        }
        let place = self.stretches.choose(self.layout.stretches());
        let former = self.stretches.at(place);
        // The log may be about to grow, and then nothing has to go.
        let grows = matches!(
            self.grow,
            Grow::Look { next: 0 } | Grow::Longer { next: 0, .. }
        );
        if former.is_some() && grows {
            return;
        }
        // Nor if the log of an earlier authority can go in its place.
        if former.is_some() && self.wants_their_room(now) {
            if self.grow == Grow::Done {
                self.grow = Grow::Look { next: 0 };
            }
            return;
        }
        // With one stretch its own lines may still wait. They are stored
        // first: the days' allowance ends, and so does this.
        let span = |writer| self.layout.day(writer, place, former);
        let waits = |w: usize| former.is_some() && self.writers[w].waits_in(&span(w));
        if (0..WRITERS).any(waits) {
            return;
        }
        if former.is_some() {
            for (n, writer) in self.writers.iter_mut().enumerate() {
                writer.lose_stretch(&self.layout.day(n, place, former));
            }
        }
        self.stretches.replace(place, today);
        let mut was = Was {
            stretch: today,
            stale: former.is_some(),
            writers: [WasAt::default(); WRITERS],
        };
        let before = self.names.was;
        for (n, writer) in self.writers.iter().enumerate() {
            let last = match &before {
                // What waits isn't kept yet.
                Some(before) if writer.dirty => before.writers[n].last,
                _ if writer.dirty => (0, 0),
                _ => (writer.key.boot, writer.key.sequence),
            };
            was.writers[n] = WasAt {
                page: writer.ends[Half::Day.at()].newest,
                last,
            };
        }
        self.names.was = Some(was);
        self.stale = was.stale.then(Stale::default);
        (self.names_dirty, self.first_page) = (true, true);
        self.waits(now);
    }

    /// Where the first page of the newest stretch lies, and its head.
    pub(super) fn first_page(&self) -> (u32, Head) {
        let span = self.place(KERNEL).spans[Half::Day.at()];
        let first = span.stretch.unwrap_or(0).saturating_mul(STRETCH_DAYS);
        (span.page(span.lowest()), Head::new(span.lowest(), first))
    }

    /// Looks at the next page of the newest stretch that may be left from its
    /// former days, and overwrites it. Gives whether it did, or `None` if the
    /// storage gave no page.
    pub(super) fn sweep_stale<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        stale: Stale,
    ) -> Result<Option<bool>, Failed> {
        let Stale { writer, page } = stale;
        let span = self.place(writer).spans[Half::Day.at()];
        let next = if page + 1 < span.count {
            Some(Stale {
                writer,
                page: page + 1,
            })
        } else {
            (writer + 1 < WRITERS).then_some(Stale {
                writer: writer + 1,
                page: 0,
            })
        };
        let number = span.lowest() + u64::from(page);
        // Those that were begun in these days are no longer the former ones',
        // and the stretch's first page is the kernel's.
        let first = writer == KERNEL && page == 0;
        if first || number <= self.writers[writer].ends[Half::Day.at()].newest {
            self.stale = next;
            return Ok(Some(false));
        }
        let at = span.page(number);
        let [buf, _] = &mut self.scratch;
        if (Object { storage, id }).page(at, buf).is_err() {
            self.stale = next;
            return Ok(None);
        }
        let blank = buf.iter().all(|o| *o == 0);
        if !blank {
            buf.fill(0);
            storage.write(id, at, buf)?;
        }
        self.stale = next;
        Ok(Some(!blank))
    }

    /// Notes that nothing is left of a stretch's former days.
    pub(super) fn nothing_stale(&mut self) {
        if let Some(was) = self.names.was.as_mut().filter(|w| w.stale) {
            was.stale = false;
            self.names_dirty = true;
        }
    }

    // ---- Growing -------------------------------------------------------------

    /// Does one step of the log's growth, if it is time for one. Each has a
    /// commit of its own.
    pub(super) fn grow<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) {
        let (Some((id, _)), now) = (self.object, node.now()) else {
            return;
        };
        let done = match self.grow {
            Grow::Done => return,
            Grow::Look { next } | Grow::Longer { next, .. } if next > now => return,
            Grow::Look { .. } => self.lengthen(storage, id, now),
            Grow::Longer { to, .. } => self.name_stretches(storage, id, now, to),
        };
        let later = |s: &Self, ms| node.now().saturating_add(s.counts(ms)).max(1);
        match done {
            Ok(next) => self.grow = next,
            Err(why) => {
                // A full disk isn't the storage's failure: the log works on.
                let (after, fails) = match why {
                    Failed::NoRoom => (limits::NO_ROOM_MS, false),
                    _ => (limits::FAILED_MS, true),
                };
                let next = later(self, after);
                self.grow = match self.grow {
                    Grow::Longer { to, .. } => Grow::Longer { to, next },
                    _ => Grow::Look { next },
                };
                if fails {
                    self.unanswered |= why == Failed::NoAnswer;
                    self.fails(node, why);
                    return;
                }
            }
        }
        if matches!(
            self.grow,
            Grow::Look { next: 0 } | Grow::Longer { next: 0, .. }
        ) {
            return;
        }
        let room = self.room().filter(|r| r.is_short());
        if let Some(Room {
            days: Some(days),
            room,
        }) = room
            && self.room_said != self.room()
        {
            self.room_said = self.room();
            node.say(Said::RoomFor { days, room });
        }
    }

    /// Makes the object long enough for the days, as far as the volume
    /// allows, beside the logs of earlier authorities. If this log has used all
    /// that it has, the oldest of them goes first.
    ///
    /// **How long the object is, only the storage knows.** If that ends in
    /// between, the object is as long as it was before, and a commit of nothing
    /// succeeds. So it is asked before and after.
    fn lengthen<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        now: u64,
    ) -> Result<Grow, Failed> {
        let Some(days) = self.days() else {
            return Ok(Grow::Done);
        };
        let (volume, has) = (storage.volume()?, self.layout.stretches());
        let to = self.layout.fitting(volume, self.beside(storage)?, days);
        let in_need = self.wants_their_room(now);
        if to.stretches() <= has {
            if !in_need {
                return Ok(Grow::Done);
            }
            if self.layout.fitting(volume, 0, days).stretches() > has {
                return self.make_room(storage, now);
            }
            self.no_more_on = Some(self.day(now) / STRETCH_DAYS);
            return Ok(Grow::Done);
        }
        if !is_long(storage, id, to)? {
            match storage.resize(id, to.pages()) {
                Err(Failed::NoRoom) if in_need => return self.make_room(storage, now),
                done => done?,
            }
        }
        // Also if it was long enough before: nobody knows whether that was
        // committed.
        storage.commit(&[id], limits::CREATE_MS)?;
        if !is_long(storage, id, to)? {
            return Err(Failed::NoAnswer);
        }
        self.is_stored(now);
        Ok(Grow::Longer { to, next: 0 })
    }

    /// Deletes the oldest log of an earlier authority, for this one to grow.
    fn make_room<S: Storage>(&mut self, storage: &mut S, now: u64) -> Result<Grow, Failed> {
        if self.drop_oldest(storage)? {
            self.waits(now);
        }
        Ok(Grow::Look { next: 0 })
    }

    /// Notes that a commit succeeded, and so all that came before it is over.
    fn is_stored(&mut self, now: u64) {
        (self.said, self.unanswered) = (None, false);
        self.last_commit = Some(now);
    }

    /// Writes the new number of stretches into the first page.
    fn name_stretches<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        now: u64,
        to: Layout,
    ) -> Result<Grow, Failed> {
        if !is_long(storage, id, to)? {
            return Ok(Grow::Look { next: 0 });
        }
        let [buf, _] = &mut self.scratch;
        to.write(buf);
        storage.write(id, FORM_PAGE, buf)?;
        storage.commit(&[id], limits::ANSWER_MS)?;
        self.is_stored(now);
        self.layout = to;
        // The days may have changed meanwhile.
        Ok(Grow::Look { next: 0 })
    }
}

/// Whether the object has all pages of this layout.
fn is_long<S: Storage>(storage: &mut S, id: ObjectId, to: Layout) -> Result<bool, Failed> {
    let pages = storage.open(id)?.ok_or(Failed::Refused)?;
    Ok(pages >= to.pages())
}
