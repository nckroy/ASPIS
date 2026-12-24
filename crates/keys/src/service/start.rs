// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start, and all that the service does without being asked.

use alloc::{boxed::Box, vec::Vec};
use core::num::NonZeroU32;

use aspis_crypto::{Zeroizing, composite};
use aspis_object_id::Class;

use super::{
    KeyState, Keys, MARKS, Place, Problem, ROWS, SEARCHES, Stage, Trouble, WAKE, WaitsFor,
    store::{Made, Otherwise, Then, Unsettled},
};
use crate::{
    Purpose, Scheme, Slot, SlotError,
    decide::{Case, Stored, case},
    job::{Found, Outcome},
    slot::{MAX_FORMER, MAX_SERIAL, Signs},
    world::{ENTROPY_LIMIT, Note, StoreError, Time, World},
};

/// A new identity's first start.
const FIRST: u64 = 1;

/// What a step says of the next one.
pub(super) enum Next {
    /// It can come at once.
    Now,
    /// There is nothing to do until something happens.
    Sleep,
}

impl<W: World, S: Scheme> Keys<W, S> {
    /// Does the next piece of the service's own work, and says when to call it
    /// again. That is at most [`WAKE`] away, and it may be now. The program
    /// calls it before that too: after each message, and when the searching
    /// thread is done.
    ///
    /// One call makes one change at most. Its calls to others end by their
    /// own limits.
    pub fn work(&mut self) -> Time {
        self.expire_root();
        let looked = match self.stage {
            Stage::Mark { .. } | Stage::Over | Stage::Failed => Ok(false),
            _ => self.watch(),
        };
        let next = match looked {
            Ok(_) => {
                self.poll();
                if self.world.now() < self.due {
                    Ok(Next::Sleep)
                } else {
                    let next = self.step();
                    if next.is_ok() {
                        self.waits_for = None;
                    }
                    next
                }
            }
            Err(e) => Err(e),
        };
        let now = self.world.now();
        let soonest = match next {
            Ok(Next::Now) | Err(Trouble::Stopped) => now,
            Ok(Next::Sleep) => self.due,
            Err(e) => {
                let (waits_for, due) = match e {
                    Trouble::NotNow(waits_for) => (waits_for, now.after(WAKE)),
                    _ => (WaitsFor::Storage, self.rest.max(now.after(WAKE))),
                };
                self.waits_for = Some(waits_for);
                self.due = due;
                due
            }
        };
        self.tell();
        let latest = now.after(WAKE);
        if soonest < now {
            latest
        } else {
            soonest.min(latest)
        }
    }

    fn step(&mut self) -> Result<Next, Trouble> {
        match &self.stage {
            Stage::Ask => self.ask(),
            Stage::Facts => self.facts(),
            Stage::Read => self.decide(),
            Stage::Count { adopt } => {
                let adopt = *adopt;
                self.count(adopt)
            }
            Stage::Renew { .. } => self.renew(),
            Stage::Load { row, .. } => {
                let row = *row;
                self.load_next(row)
            }
            Stage::Serve => self.serve(),
            Stage::Mark { tries } => {
                let tries = *tries;
                self.mark(tries)
            }
            Stage::Over | Stage::Failed => Ok(Next::Sleep),
        }
    }

    // ---- Deciding --------------------------------------------------------

    /// The eventcount comes first, so that an advance after it is seen again.
    fn ask(&mut self) -> Result<Next, Trouble> {
        let count = self.world.restores();
        let until = self.world.now().after(ENTROPY_LIMIT);
        let machine = self
            .world
            .machine(until)
            .map_err(|_| Trouble::NotNow(WaitsFor::Entropy))?;
        self.restores = Some(count);
        self.seen.signs.vm_generation = machine.vm_generation;
        self.seen.new_machine = machine.new_machines > 0;
        // The disk's serial doesn't matter for a new machine's one case.
        self.stage = if self.seen.new_machine {
            Stage::Read
        } else {
            Stage::Facts
        };
        Ok(Next::Now)
    }

    fn facts(&mut self) -> Result<Next, Trouble> {
        let facts = self
            .storage(|w, until| w.facts(until))
            .map_err(|_| Trouble::Offline)?;
        self.seen.counters = facts.counters;
        self.seen.signs.disk_serial = facts.serial.filter(|s| (1..=MAX_SERIAL).contains(&s.len()));
        if self.seen.signs == Signs::default() {
            self.world.note(Note::NoSigns);
        }
        self.stage = Stage::Read;
        Ok(Next::Now)
    }

    pub(super) fn decide(&mut self) -> Result<Next, Trouble> {
        let record = self.read_slot().map_err(|_| Trouble::Offline)?;
        let slot = match &record {
            None => Err(Problem::Damaged),
            Some(r) if r.octets().is_empty() => Ok(None),
            Some(r) => Slot::decode(r.octets())
                .map_err(|e| match e {
                    SlotError::Unknown(_) => Problem::UnknownFormat,
                    _ => Problem::Damaged,
                })
                .and_then(|slot| {
                    // The genesis key is opened once here, so that damage
                    // shows, and dropped.
                    match S::open(slot.private_key(), slot.public_key()) {
                        Some(_) => Ok(Some(slot)),
                        None => Err(Problem::Damaged),
                    }
                }),
        };
        let stored = match &slot {
            Err(_) => Stored::Unusable,
            Ok(None) => Stored::Empty,
            Ok(Some(slot)) => Stored::Identity {
                must_renew: slot.must_renew,
                signs: &slot.signs,
            },
        };
        let case = case(stored, &self.seen);
        self.slot = match slot {
            Ok(slot) => slot,
            Err(problem) => {
                self.fail(problem);
                return Ok(Next::Sleep);
            }
        };
        match case {
            Case::Fail => self.fail(Problem::Damaged),
            Case::Stop => self.stop(),
            Case::Renew(why) => {
                self.world.note(Note::Renewing(why));
                self.stage = Stage::Renew { next: None };
            }
            Case::GoOn { adopt } => {
                if adopt {
                    self.world.note(Note::Adopted);
                }
                self.stage = Stage::Count { adopt };
            }
        }
        Ok(Next::Now)
    }

    /// Counts the start. The service goes on whether that is stored or not.
    fn count(&mut self, adopt: bool) -> Result<Next, Trouble> {
        self.stage = Stage::Load {
            row: 0,
            renewed: false,
        };
        let slot = self.slot.as_ref().ok_or(Trouble::Stopped)?;
        if self.first_run || adopt {
            let mut new = Box::new(slot.again());
            if self.first_run {
                new.boots = new.boots.saturating_add(1);
                self.counted_as = Some(new.boots);
            }
            // Only a sign that the slot lacks is new: another would have led
            // to a new identity.
            new.signs = self.seen.signs.clone();
            if self.change_slot(new, Then::Nothing).is_err() {
                self.world.note(Note::StartNotStored);
            }
        }
        Ok(Next::Now)
    }

    /// Reads the key table, a row at a time, and then serves.
    fn load_next(&mut self, row: usize) -> Result<Next, Trouble> {
        self.table = self.slot.as_ref().and_then(|s| s.key_table);
        if self.table.is_some() && row < ROWS {
            match self.load(row) {
                Ok(()) => {
                    if let Stage::Load { row, .. } = &mut self.stage {
                        *row += 1;
                    }
                    return Ok(Next::Now);
                }
                Err(StoreError::Gone) => {
                    self.world.note(Note::TableGone);
                    self.places = [const { Place::Empty }; ROWS];
                    self.table = None;
                }
                Err(_) => return Err(Trouble::Offline),
            }
        }
        self.stage = Stage::Serve;
        Ok(Next::Now)
    }

    // ---- A new identity --------------------------------------------------

    fn renew(&mut self) -> Result<Next, Trouble> {
        if self.unsettled.is_some() {
            self.settle()?;
            return Ok(Next::Now);
        }
        // The decision outlasts this run, before the search.
        if let Some(slot) = &self.slot
            && !slot.must_renew
        {
            let mut marked = Box::new(slot.again());
            marked.must_renew = true;
            self.change_slot(marked, Then::Nothing)?;
            return Ok(Next::Now);
        }
        if matches!(self.stage, Stage::Renew { next: None }) {
            if self.nothing >= SEARCHES {
                self.fail(Problem::NoKeyFound);
                return Ok(Next::Sleep);
            }
            return self.search();
        }
        // A copy made during the search has the same key. So the entropy
        // service looks once more, just before. If the machine was resumed,
        // the key is dropped there ([`Self::resumed`]).
        let mut octets = Zeroizing::new([0; 32]);
        self.fresh(&mut octets[..], false, &[32])?;
        if let Stage::Renew { next } = &mut self.stage
            && let Some(next) = next.take()
        {
            self.renew_slot(next)?;
        }
        Ok(Next::Now)
    }

    /// The machine was resumed. **A copy that was resumed too may have every
    /// key that isn't stored yet,** and would store the same one. So a new
    /// identity and a spare are searched for again, from a seed drawn after
    /// the resume. Stored keys stay.
    ///
    /// The realm's root key goes too, one that was opened from a file as well:
    /// it is stored nowhere on the node, so either copy could use it.
    pub(super) fn resumed(&mut self) {
        if let Stage::Renew { next } = &mut self.stage {
            *next = None;
        }
        if let Some(Unsettled::Slot { then, .. }) = &mut self.unsettled
            && *then == Then::Renewed(Otherwise::Again)
        {
            *then = Then::Renewed(Otherwise::Resumed);
        }
        self.spare = None;
        self.root = None;
        if self.asked.take().is_some() {
            self.world.job().cancel();
            self.due = self.rest;
        }
    }

    /// The slot of the new identity.
    fn successor(&self, found: Found) -> Option<Slot> {
        S::open(&found.private, &found.public[..])?;
        let mut new = Slot::of(found.private, &found.public);
        new.boots = FIRST;
        new.signs = self.seen.signs.clone();
        if let Some(old) = &self.slot {
            // The locked keys must stay readable.
            new.wrapping_keys = old.wrapping_keys.again();
            // A next key that never signed is nobody's. With it there would be
            // two operational keys of the former identity.
            if let Some(next) = old.next {
                new.wrapping_keys.set(next.into(), None);
            }
            new.incarnation = old.incarnation.checked_add(1)?;
            new.former = core::iter::once(old.authority())
                .chain(old.former.iter().copied())
                .take(MAX_FORMER)
                .collect::<Vec<_>>();
            new.key_table = old.key_table;
            // The realm's administrators have its secret still, and nobody
            // would give the key again. `certify_node` for another realm drops
            // it.
            new.emergency = old.emergency.clone();
        } else {
            new.incarnation = NonZeroU32::MIN;
        }
        Some(new)
    }

    // ---- Searches --------------------------------------------------------

    /// Asks for a key, unless that was done.
    fn search(&mut self) -> Result<Next, Trouble> {
        if self.asked.is_some() {
            self.due = self.world.now().after(WAKE);
            return Ok(Next::Sleep);
        }
        // A search that was given up may still run. No seed is drawn for
        // nothing.
        if self.world.job().is_idle() {
            let mut seed = Zeroizing::new([0; composite::SEED_LEN]);
            self.fresh(&mut seed[..], true, &[32, composite::SEED_LEN - 32])?;
            if self.world.job().ask(&seed) {
                self.asked = Some(self.world.now());
                self.world.go();
            }
        }
        self.due = self.world.now().after(WAKE);
        Ok(Next::Sleep)
    }

    /// Takes what the searching thread found.
    fn poll(&mut self) {
        if self.asked.is_none() {
            return;
        }
        let found = match self.world.job().take() {
            Outcome::Busy => return,
            Outcome::Idle | Outcome::Nothing => None,
            Outcome::Found(found) => Some(found),
        };
        self.asked = None;
        self.due = self.rest;
        let renewing = matches!(self.stage, Stage::Renew { .. });
        let taken = match found {
            Some(found) if renewing => {
                let next = self.successor(found).map(Box::new);
                let taken = next.is_some();
                self.stage = Stage::Renew { next };
                taken
            }
            Some(found) => {
                self.spare = Some(found);
                self.nothing = 0;
                true
            }
            None => false,
        };
        if !taken {
            self.nothing = self.nothing.saturating_add(1);
            self.world.note(Note::NothingFound);
        }
        if self.nothing >= SEARCHES && !taken {
            if renewing {
                self.fail(Problem::NoKeyFound);
            } else {
                // The keys that are there go on signing.
                self.problem = Some(Problem::NoKeyFound);
                self.world.note(Note::Stopped(Problem::NoKeyFound));
            }
        }
    }

    // ---- Serving ---------------------------------------------------------

    /// What is to be done while it serves, the first thing first.
    fn serve(&mut self) -> Result<Next, Trouble> {
        if self.unsettled.is_some() {
            self.settle()?;
            return Ok(Next::Now);
        }
        if self.table.is_none() {
            return self.make_table();
        }
        let destroyed = (0..ROWS).find(|n| self.state(*n) == Some(KeyState::Destroyed));
        if let Some(row) = destroyed {
            self.clear_row(row)?;
            return Ok(Next::Now);
        }
        if let Some(row) = self.surplus() {
            self.end_key(row)?;
            return Ok(Next::Now);
        }
        if self.spare.is_some() && self.live(Purpose::Operational).is_none() {
            // With no room there is no operational key until a row is free.
            return Ok(match self.make_key(Purpose::Operational, false)? {
                Made::NoRoom => {
                    self.due = self.world.now().after(WAKE);
                    Next::Sleep
                }
                _ => Next::Now,
            });
        }
        if self.spare.is_none() && self.problem.is_none() {
            return self.search();
        }
        self.due = self.world.now().after(WAKE);
        Ok(Next::Sleep)
    }

    /// An operational key of a former identity that nobody needs: only the
    /// newest is kept, for the statement that hands the node's name on (C36).
    /// A damaged row isn't one, whatever it says.
    fn surplus(&self) -> Option<usize> {
        let former = (0..ROWS).filter_map(|n| {
            let about = self.places.get(n)?.about()?;
            (self.state(n) == Some(KeyState::Former)).then_some((about.incarnation, n))
        });
        let newest = former.clone().max()?;
        former.min().filter(|oldest| *oldest != newest).map(|f| f.1)
    }

    /// Makes the key table, then has the slot name it. A crash between the
    /// two leaves an object that nothing names.
    fn make_table(&mut self) -> Result<Next, Trouble> {
        let table = match self.making {
            Some(table) => table,
            None => {
                self.number()?;
                let mut random = [0; 5];
                self.fresh(&mut random, false, &[5])?;
                let table = self.mint(&random, Class::GENERAL).ok_or(Trouble::Offline)?;
                self.world.note(Note::Table(table));
                self.making = Some(table);
                table
            }
        };
        let slot = self.slot.as_ref().ok_or(Trouble::Stopped)?;
        if slot.key_table != Some(table) {
            let mut new = self.edited()?;
            new.key_table = Some(table);
            self.storage(|w, until| w.make_table(&table, until))
                .map_err(|_| Trouble::Offline)?;
            self.change_slot(new, Then::Nothing)?;
        }
        self.table = Some(table);
        self.making = None;
        Ok(Next::Now)
    }

    // ---- Stopping --------------------------------------------------------

    /// Marks the slot, if it holds an identity, and is then done.
    fn mark(&mut self, tries: u32) -> Result<Next, Trouble> {
        let marked = self.try_mark();
        if marked.is_err() && tries.saturating_add(1) < MARKS {
            self.stage = Stage::Mark {
                tries: tries.saturating_add(1),
            };
            self.due = self.world.now().after(WAKE);
            return Ok(Next::Sleep);
        }
        if marked.is_err() {
            self.world.note(Note::MarkNotStored);
        }
        self.slot = None;
        self.unsettled = None;
        self.stage = Stage::Over;
        Ok(Next::Now)
    }

    pub(super) fn try_mark(&mut self) -> Result<(), Trouble> {
        self.settle()?;
        match &self.slot {
            Some(slot) if !slot.must_renew => {
                let mut new = Box::new(slot.again());
                new.must_renew = true;
                self.change_slot(new, Then::Nothing)
            }
            _ => Ok(()),
        }
    }
}
