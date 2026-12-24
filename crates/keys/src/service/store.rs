// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service's side of the storage server: the slot in pieces, the key
//! table's rows, and changes whose outcome isn't known.

use alloc::boxed::Box;
use core::cmp::{Ordering, Reverse};

use aspis_crypto::{Zeroizing, aead};
use aspis_object_id::{Class, Counter, ObjectId, Random, Uuid};

use super::{
    Entry, KeyState, Keys, NUMBERS, Place, Problem, ROWS, Stage, Trouble, UNDATED, is_next,
};
use crate::{
    Page, PrivateKey, Purpose, Record, Row, RowError, Scheme, Slot, WrappingKey,
    row::{About, PAGE},
    slot::MAX_LEN,
    world::{Note, PIECE, StoreError, World},
};

/// Pieces in the longest record.
const PIECES: usize = MAX_LEN.div_ceil(PIECE);
/// Tries to fill the staging area.
const FILLS: usize = 3;

/// A change that was sent, and nobody answered for.
pub(super) enum Unsettled {
    /// The slot is this one, or still the one before.
    Slot { new: Box<Slot>, then: Then },
    /// The row is the one that was written, or still the one before.
    Row(usize),
}

/// What such a change of the slot was for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Then {
    /// Nothing else depends on it.
    Nothing,
    /// The end of the key in this row. It is certain once the slot was
    /// written with an answer, since a disk that failed may have the old slot
    /// in one of its copies.
    Destroyed(usize),
    /// A new identity, and what follows if it isn't there.
    Renewed(Otherwise),
    /// The identity is given up once it is there.
    Renounced,
}

/// What becomes of a new identity's key that wasn't stored.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Otherwise {
    /// It is tried again.
    Again,
    /// It is given up: its authority has a counter already, which isn't this
    /// node's unless an earlier try stored both.
    HasRow,
    /// It is given up: the machine was resumed since its seed was drawn, so
    /// a copy may have the same key.
    Resumed,
}

/// How a write of the slot ended.
enum Written {
    /// It is there.
    Done,
    /// It isn't, and nothing changed.
    Not(StoreError),
    /// Nobody knows.
    Unknown,
}

impl<W: World, S: Scheme> Keys<W, S> {
    // ---- The slot --------------------------------------------------------

    /// The slot's octets, or None if it is longer than a slot can be.
    pub(super) fn read_slot(&mut self) -> Result<Option<Record>, StoreError> {
        let mut part = Zeroizing::new([0; PIECE]);
        let mut piece = self.storage(|w, until| w.read(0, &mut part, until))?;
        if piece.record > MAX_LEN {
            return Ok(None);
        }
        let mut record = Record::zeros(piece.record);
        let mut at = 0;
        if piece.record == 0 {
            return Ok(Some(record));
        }
        for _ in 0..PIECES {
            let len = record.octets().len();
            let to = record.octets_mut().get_mut(at..at + piece.len);
            let from = part.get(..piece.len);
            let (Some(to), Some(from)) = (to, from) else {
                return Err(StoreError::Unknown);
            };
            if piece.record != len || from.is_empty() {
                return Err(StoreError::Unknown);
            }
            to.copy_from_slice(from);
            at += piece.len;
            if at == len {
                return Ok(Some(record));
            }
            piece = self.storage(|w, until| w.read(at, &mut part, until))?;
        }
        Err(StoreError::Unknown)
    }

    /// Puts a slot's pieces, then makes them the slot: with `renew`'s counter
    /// if there is an authority, and else with `replace`.
    fn write_slot(&mut self, slot: &Slot, authority: Option<Uuid>) -> Written {
        let Some(record) = slot.encode() else {
            return Written::Not(StoreError::Offline);
        };
        let octets = record.octets();
        for _ in 0..FILLS {
            match self.fill(octets) {
                Ok(()) => {}
                Err(StoreError::Staging) => continue,
                Err(e) => return Written::Not(e),
            }
            let changed = self.storage(|w, until| match authority {
                Some(authority) => w.renew(octets.len(), authority, until),
                None => w.replace(octets.len(), until),
            });
            match changed {
                Ok(()) => {
                    self.slot_written = true;
                    return Written::Done;
                }
                Err(StoreError::Staging) => {}
                Err(StoreError::Unknown) => {
                    // The disk may have failed between its two copies.
                    self.slot_written = false;
                    return Written::Unknown;
                }
                Err(e) => return Written::Not(e),
            }
        }
        Written::Not(StoreError::Staging)
    }

    fn fill(&mut self, octets: &[u8]) -> Result<(), StoreError> {
        for (n, part) in octets.chunks(PIECE).enumerate() {
            self.storage(|w, until| w.put(n * PIECE, part, until))?;
        }
        Ok(())
    }

    /// Stores a slot in the present one's place.
    pub(super) fn change_slot(&mut self, new: Box<Slot>, then: Then) -> Result<(), Trouble> {
        match self.write_slot(&new, None) {
            Written::Done if then == Then::Renounced => {
                self.renounced();
                Ok(())
            }
            Written::Done => {
                self.adopt(new);
                Ok(())
            }
            Written::Not(_) => Err(Trouble::Offline),
            Written::Unknown => {
                self.unsettled = Some(Unsettled::Slot { new, then });
                Err(Trouble::Unfinished)
            }
        }
    }

    /// Stores a new identity, with its counter.
    pub(super) fn renew_slot(&mut self, new: Box<Slot>) -> Result<(), Trouble> {
        let otherwise = match self.write_slot(&new, Some(new.authority())) {
            Written::Done => {
                self.renewed(new);
                return Ok(());
            }
            Written::Not(StoreError::Full) => {
                self.fail(Problem::AuthoritiesFull);
                return Err(Trouble::Stopped);
            }
            Written::Not(StoreError::HasRow) => Otherwise::HasRow,
            Written::Not(_) => {
                self.stage = Stage::Renew { next: Some(new) };
                return Err(Trouble::Offline);
            }
            Written::Unknown => Otherwise::Again,
        };
        let then = Then::Renewed(otherwise);
        self.unsettled = Some(Unsettled::Slot { new, then });
        if otherwise == Otherwise::HasRow {
            Ok(())
        } else {
            Err(Trouble::Unfinished)
        }
    }

    /// The new identity is stored, with its counter.
    fn renewed(&mut self, new: Box<Slot>) {
        // Its first start is in it.
        self.counted_as = Some(new.boots);
        self.adopt(new);
        self.nothing = 0;
        self.stage = Stage::Load {
            row: 0,
            renewed: true,
        };
    }

    /// The disk has this slot now, in the copy that is read. Whether the
    /// other one is the same is `slot_written`'s.
    fn adopt(&mut self, new: Box<Slot>) {
        let digest = |slot: &Slot| slot.emergency.as_ref().map(|e| *e.key.digest());
        let is = digest(&new);
        if let Some(was) = self.slot.as_ref().and_then(digest)
            && is != Some(was)
        {
            self.world.note(Note::OtherEmergency { was, is });
        }
        self.slot = Some(*new);
        self.refresh();
    }

    /// Brings the rows' places in line with the slot: a key without a
    /// wrapping key is destroyed, and a live one is open. The next key isn't.
    pub(super) fn refresh(&mut self) {
        let Some(slot) = &self.slot else { return };
        for (n, place) in self.places.iter_mut().enumerate() {
            let Some(wrapping_key) = slot.wrapping_keys.get(n) else {
                if matches!(place, Place::Key(_) | Place::Damaged(Some(_))) {
                    *place = Place::Destroyed;
                }
                continue;
            };
            if let Place::Key(entry) = place
                && entry.row.about().incarnation == slot.incarnation
                && !is_next(slot, n, entry.row.about())
                && entry.key.is_none()
            {
                entry.key = open::<S>(&entry.row, wrapping_key);
            }
        }
    }

    /// The wrapping key of this row is gone, since somebody asked for that.
    /// [`Self::refresh`] can't tell that of a row that can't be read: it could
    /// be one of a later version.
    pub(super) fn ended(&mut self, row: usize) {
        if let Some(place) = self.places.get_mut(row)
            && !matches!(place, Place::Empty)
        {
            *place = Place::Destroyed;
        }
    }

    /// Reads back a change that nobody answered for. When this returns
    /// `Ok`, what is stored is known.
    pub(super) fn settle(&mut self) -> Result<(), Trouble> {
        match self.unsettled.take() {
            None => Ok(()),
            Some(Unsettled::Slot { new, then }) => self.settle_slot(new, then),
            Some(Unsettled::Row(row)) => {
                if self.load(row).is_err() {
                    self.unsettled = Some(Unsettled::Row(row));
                    return Err(Trouble::Offline);
                }
                Ok(())
            }
        }
    }

    fn settle_slot(&mut self, new: Box<Slot>, then: Then) -> Result<(), Trouble> {
        let held = match self.read_slot() {
            Ok(held) => held,
            Err(_) => {
                self.unsettled = Some(Unsettled::Slot { new, then });
                return Err(Trouble::Offline);
            }
        };
        let is = |slot: Option<&Slot>| match (slot, &held) {
            (None, Some(held)) => held.octets().is_empty(),
            (Some(slot), Some(held)) => slot.encode().is_some_and(|r| r.octets() == held.octets()),
            (_, None) => false,
        };
        let renewing = matches!(self.stage, Stage::Renew { .. });
        if is(Some(&new)) {
            match then {
                Then::Nothing => self.adopt(new),
                Then::Destroyed(row) => match self.write_slot(&new, None) {
                    Written::Done => {
                        self.adopt(new);
                        self.ended(row);
                    }
                    _ => {
                        self.unsettled = Some(Unsettled::Slot { new, then });
                        return Err(Trouble::Offline);
                    }
                },
                Then::Renounced if matches!(self.stage, Stage::Serve) => {
                    self.renounced();
                    return Err(Trouble::Stopped);
                }
                Then::Renewed(_) if renewing => self.renewed(new),
                Then::Renewed(_) | Then::Renounced => self.adopt(new),
            }
            return Ok(());
        }
        if is(self.slot.as_ref()) {
            match then {
                Then::Renewed(Otherwise::Again) if renewing => {
                    self.stage = Stage::Renew { next: Some(new) };
                }
                Then::Renewed(Otherwise::HasRow) => {
                    self.nothing = self.nothing.saturating_add(1);
                }
                _ => {}
            }
            self.refresh();
            return Ok(());
        }
        // Nobody else writes the slot, so it is damaged.
        if matches!(self.stage, Stage::Mark { .. }) {
            self.slot = None;
            self.world.note(Note::MarkNotStored);
        } else {
            self.fail(Problem::Damaged);
        }
        Err(Trouble::Stopped)
    }

    // ---- The key table ---------------------------------------------------

    /// Reads a row of the key table, and opens its key if it is live.
    pub(super) fn load(&mut self, row: usize) -> Result<(), StoreError> {
        let Some(table) = self.table else {
            return Err(StoreError::Gone);
        };
        let mut page = Box::new([0; PAGE]);
        let read = self.storage(|w, until| w.read_row(&table, row, &mut page, until));
        let place = match read {
            Ok(()) => self.place(row, &page),
            Err(StoreError::Unreadable) => Place::Damaged(None),
            Err(e) => return Err(e),
        };
        if let Some(at) = self.places.get_mut(row) {
            *at = Place::Empty;
        }
        let place = self.only_live(place);
        if let Some(at) = self.places.get_mut(row) {
            *at = place;
        }
        Ok(())
    }

    fn place(&self, row: usize, page: &[u8; PAGE]) -> Place<S::Key> {
        let Some(slot) = &self.slot else {
            return Place::Damaged(None);
        };
        let wrapping_key = slot.wrapping_keys.get(row);
        let n = row;
        let row = match (Page::read(page, wrapping_key.is_some()), wrapping_key) {
            (Ok(Page::Empty), _) => return Place::Empty,
            (Ok(Page::Key(row)), Some(wrapping_key)) => (row, wrapping_key),
            (Ok(_), _) => return Place::Destroyed,
            (Err(RowError::Unknown(_)), _) => return Place::Unknown,
            (Err(RowError::Damaged), _) => return Place::Damaged(None),
        };
        let (row, wrapping_key) = row;
        let written = row.about().incarnation;
        // **Nothing that a row says is believed before its tag was checked,**
        // also of a key that doesn't sign. The two halves of such a key are
        // compared when it is confirmed, or takes the operational key's place.
        let key = match written.cmp(&slot.incarnation) {
            Ordering::Less => row.private_key(wrapping_key).ok().map(|_| None),
            Ordering::Equal if is_next(slot, n, row.about()) => {
                row.private_key(wrapping_key).ok().map(|_| None)
            }
            Ordering::Equal => open::<S>(&row, wrapping_key).map(Some),
            Ordering::Greater => None,
        };
        match key {
            Some(key) => Place::Key(Box::new(Entry { row, key })),
            None => Place::Damaged(Some(Box::new(row))),
        }
    }

    /// How new a key is: the smaller, the newer. Sequence numbers can be
    /// compared within one authority alone. A key that was made under an
    /// earlier one, and confirmed since, kept its ID, and is older.
    fn age(&self, key: &ObjectId) -> (usize, Reverse<u64>) {
        let authorities = self.slot.iter().flat_map(|slot| {
            // The newest first.
            core::iter::once(slot.authority()).chain(slot.former.iter().copied())
        });
        let at = authorities.zip(0..).find(|(a, _)| *a == key.authority());
        (at.map_or(usize::MAX, |(_, n)| n), Reverse(key.sequence()))
    }

    /// Of two live keys for one purpose, the newer one counts. There can be
    /// two if a row couldn't be read for a while, and its key was made anew.
    fn only_live(&mut self, place: Place<S::Key>) -> Place<S::Key> {
        let Place::Key(entry) = &place else {
            return place;
        };
        let about = entry.row.about();
        if entry.key.is_none() {
            return place;
        }
        let Some(at) = self.live(about.purpose) else {
            return place;
        };
        let other = self.places.get(at).and_then(Place::about);
        if other.is_some_and(|o| self.age(&o.key) < self.age(&about.key)) {
            return set_aside(place);
        }
        let Some(other) = self.places.get_mut(at) else {
            return place;
        };
        let old = core::mem::replace(other, Place::Empty);
        *other = set_aside(old);
        place
    }

    /// Clears the row of a destroyed key.
    pub(super) fn clear_row(&mut self, row: usize) -> Result<(), Trouble> {
        let Some(table) = self.table else {
            return Err(Trouble::Offline);
        };
        if !self.slot_written {
            // An earlier run, or a write that failed in the middle, may have
            // ended the key in one copy of the slot alone.
            let same = self.edited()?;
            self.change_slot(same, Then::Nothing)?;
        }
        self.storage(|w, until| w.write_row(&table, row, &[0; PAGE], until))
            .map_err(|_| Trouble::Offline)?;
        if let Some(place) = self.places.get_mut(row) {
            *place = Place::Empty;
        }
        Ok(())
    }

    /// Writes a key's row, and has the key in it from then on: open, or
    /// without `key` if it isn't to sign yet.
    pub(super) fn write_key(
        &mut self,
        n: usize,
        row: Row,
        key: Option<Box<S::Key>>,
    ) -> Result<(), Trouble> {
        let (Some(table), Some(page)) = (self.table, row.page()) else {
            return Err(Trouble::Offline);
        };
        match self.storage(|w, until| w.write_row(&table, n, &page, until)) {
            Ok(()) => {
                if let Some(place) = self.places.get_mut(n) {
                    *place = Place::Key(Box::new(Entry { row, key }));
                }
                Ok(())
            }
            Err(StoreError::Unknown) => {
                self.unsettled = Some(Unsettled::Row(n));
                Err(Trouble::Unfinished)
            }
            Err(_) => Err(Trouble::Offline),
        }
    }

    /// Makes the spare key the one for a purpose: a wrapping key into the
    /// slot, then the row. With `next` it is the key that is to take the
    /// operational one's place, and **the slot says so in that same write.**
    /// If it said so later, a crash in between would leave two keys that sign.
    pub(super) fn make_key(&mut self, purpose: Purpose, next: bool) -> Result<Made, Trouble> {
        let row = match self.free_row() {
            None => return Ok(Made::NoRoom),
            Some((row, false)) => row,
            // Its row must go first: with a wrapping key again, the old key
            // would look damaged.
            Some((row, true)) => {
                self.clear_row(row)?;
                row
            }
        };
        self.number()?;
        let mut octets = Zeroizing::new([0; 5 + aead::KEY_LEN]);
        self.fresh(&mut octets[..], false, &[5, aead::KEY_LEN])?;
        let key = self.mint(&octets[..], Class::KEY).ok_or(Trouble::Offline)?;
        let wrapping_key = octets.get(5..).and_then(WrappingKey::copied);
        let mut new = self.edited()?;
        let incarnation = new.incarnation;
        new.wrapping_keys.set(row, wrapping_key);
        if next {
            new.next = u8::try_from(row).ok();
        }
        self.change_slot(new, Then::Nothing)
            // Whichever slot holds, there is no key yet.
            .map_err(|_| Trouble::Offline)?;

        let mut nonce = [0; aead::NONCE_LEN];
        self.fresh(&mut nonce, false, &[aead::NONCE_LEN])?;
        let Some(spare) = self.spare.take() else {
            return Ok(Made::NoSpare);
        };
        let about = About {
            key,
            purpose,
            incarnation,
            created: UNDATED,
        };
        let open = S::open(&spare.private, &spare.public[..]);
        let wrapping_key = self.slot.as_ref().and_then(|s| s.wrapping_keys.get(row));
        let sealed = wrapping_key
            .and_then(|w| Row::seal_octets(about, &spare.private, &spare.public[..], w, &nonce));
        let (Some(open), Some(sealed)) = (open, sealed) else {
            return Ok(Made::NoSpare);
        };
        let open = (!next).then_some(open);
        match self.write_key(row, sealed, open) {
            Ok(()) => Ok(Made::Key(key)),
            Err(e) => {
                // Unless the row may be there, the key is still nobody's.
                if e == Trouble::Offline {
                    self.spare = Some(spare);
                }
                Err(e)
            }
        }
    }

    /// A row for a new key, and whether a destroyed one is still in it.
    fn free_row(&self) -> Option<(usize, bool)> {
        let find = |state| (0..ROWS).find(|n| self.state(*n) == state);
        match find(None) {
            Some(row) => Some((row, false)),
            None => find(Some(KeyState::Destroyed)).map(|row| (row, true)),
        }
    }

    // ---- IDs -------------------------------------------------------------

    /// Has a sequence number ready.
    pub(super) fn number(&mut self) -> Result<(), Trouble> {
        if self.block.as_ref().is_some_and(|b| b.remaining() > 0) {
            return Ok(());
        }
        let authority = self.slot.as_ref().ok_or(Trouble::Stopped)?.authority();
        let (first, last) = self
            .storage(|w, until| w.reserve(authority, NUMBERS, until))
            .map_err(|_| Trouble::Offline)?;
        let count = last.checked_sub(first).and_then(|n| n.checked_add(1));
        let block = count.and_then(|count| {
            let pending = Counter::resume(first.checked_sub(1)).reserve(count).ok()?;
            Some(pending.recorded())
        });
        // Numbers that no counter gives are refused.
        let block = block.filter(|b| b.bounds() == Some((first, last)));
        self.block = Some(block.ok_or(Trouble::Offline)?);
        Ok(())
    }

    /// An ID with the next number, and the first 5 of these octets.
    pub(super) fn mint(&mut self, random: &[u8], class: Class) -> Option<ObjectId> {
        let authority = self.slot.as_ref()?.authority();
        let random = Random::from_octets(*random.first_chunk()?);
        ObjectId::mint(authority, self.block.as_mut()?, class, random)
    }
}

/// What came of making a key.
pub(super) enum Made {
    Key(ObjectId),
    NoSpare,
    NoRoom,
}

/// Opens a row's key, if the row and the two halves are sound.
pub(super) fn open<S: Scheme>(row: &Row, wrapping_key: &WrappingKey) -> Option<Box<S::Key>> {
    let private: PrivateKey = row.private_key(wrapping_key).ok()?;
    S::open(&private, row.public_key())
}

/// A key that isn't used, though its row is sound.
fn set_aside<K>(place: Place<K>) -> Place<K> {
    match place {
        Place::Key(entry) => Place::Damaged(Some(Box::new(entry.row))),
        other => other,
    }
}
