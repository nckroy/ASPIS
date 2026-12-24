// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table of open objects.
//!
//! An open object has a row, and the row has four slots of the server's,
//! which are its own for the whole run ([`Slots`]). The kernel's object is
//! made in untyped memory of the row's own: such memory is used again only
//! once nothing made in it is left, so with one piece for all, a single
//! object that stays open would keep every closed one's memory.
//!
//! **A badge says whose page a request is about.** The kernel sends requests
//! for an object's pages with the badge of the endpoint that the object was
//! made with ([`Table::take`]):
//!
//! ```text
//! bit 60       clear: it marks a key of `aspis_pager`'s registry, whose
//!              requests come to the same endpoint
//! bits 59..48  the epoch, which is the run's number
//! bits 47..10  the generation, which goes up with each use of the row
//! bits 9..0    the row
//! ```
//!
//! So a request that comes late, for an object that was closed since or from
//! an earlier run, finds nothing.
//!
//! **No manager takes the rows that others count on** ([`Table::room`]). Each
//! manager that has a grant now can have [`KEPT_EACH`] objects open, whatever
//! the others do. The server is told who has one ([`Table::managers`]), since
//! a manager that hasn't called yet counts too. A row that somebody has when
//! another grant is made isn't taken back for it.

use aspis_object_id::ObjectId;
use aspis_pager::registry::Key;
use aspis_rt::slots::CSlot;

use crate::wire::LIMITS;

/// The most objects that are open at once. The boot manifest gives the
/// cache's untyped memory by this number (`aspis_boot::check::CACHE_ROWS`).
pub const ROWS: usize = 32;
/// The most that one manager has open at once.
pub const MOST_EACH: usize = ROWS / 2;
/// The rows that are kept for each manager with a grant.
pub const KEPT_EACH: usize = 3;

/// The most managers: as many as there can be grants.
pub const MANAGERS: usize = LIMITS.grants as usize;

const GENERATION_AT: u32 = 10;
const EPOCH_AT: u32 = 48;

/// The last epoch that a badge holds, as that of a session's.
pub const MAX_EPOCH: u16 = (1 << 12) - 1;
const MAX_GENERATION: u64 = (1 << (EPOCH_AT - GENERATION_AT)) - 1;

const _: () = {
    assert!(MANAGERS * KEPT_EACH <= ROWS);
    // One of four managers can still have its half.
    assert!(ROWS - 3 * KEPT_EACH >= MOST_EACH);
    assert!(ROWS <= 1 << GENERATION_AT);
    assert!(((MAX_EPOCH as u64) << EPOCH_AT) < Key::MARK);
    assert!(MAX_EPOCH == aspis_call::badge::MAX_EPOCH);
};

/// A row's slots.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slots {
    /// 4 KiB of the cache job's untyped memory, this row's alone.
    pub untyped: CSlot,
    /// The pager capability.
    pub pager: CSlot,
    /// The memory object, to read and write. Replies send copies.
    pub memory: CSlot,
    /// The same, only to read, once somebody opened it so.
    pub read_only: CSlot,
}

/// An open object.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Open {
    /// Its ID.
    pub id: ObjectId,
    /// The number of the manager whose object it is.
    pub manager: u32,
    /// The most octets that it can grow to while it is open.
    pub maximum: u64,
    /// The pages of its memory object: enough for `maximum`, and one at
    /// least.
    pub pages: u64,
    /// The end of the highest page that can be resident. A client can open
    /// a long object with nothing in it, so whoever looks for pages stops
    /// here and not at `pages`. Only a Supply makes a page resident, so
    /// only that raises it.
    pub reach: u64,
    /// Whether there is a capability only to read it.
    pub read_only: bool,
}

#[derive(Debug)]
struct Row {
    slots: Slots,
    generation: u64,
    open: Option<Open>,
}

/// The table (module docs).
#[derive(Debug)]
pub struct Table {
    rows: [Row; ROWS],
    epoch: u16,
    /// The managers that have a grant now, each once.
    managers: [Option<u32>; MANAGERS],
}

impl Table {
    /// An empty table, for the run of this number. None for a number over
    /// [`MAX_EPOCH`].
    pub fn new(epoch: u16, slots: [Slots; ROWS]) -> Option<Self> {
        let row = |slots| Row {
            slots,
            generation: 0,
            open: None,
        };
        (epoch <= MAX_EPOCH).then(|| Self {
            rows: slots.map(row),
            epoch,
            managers: [None; MANAGERS],
        })
    }

    /// These are the managers that have a grant now. Two grants may have one
    /// role, which is one manager.
    pub fn managers(&mut self, roles: &[Option<u32>; MANAGERS]) {
        self.managers = [None; MANAGERS];
        for &role in roles.iter().flatten() {
            let mut places = self.managers.iter_mut();
            // The first that is its own or free. There are as many places as
            // roles.
            if let Some(place) = places.find(|m| m.is_none_or(|m| m == role)) {
                *place = Some(role);
            }
        }
    }

    /// The object in a row, with its slots.
    pub fn get(&self, row: usize) -> Option<(&Open, &Slots)> {
        let r = self.rows.get(row)?;
        Some((r.open.as_ref()?, &r.slots))
    }

    /// The object in a row, to change.
    pub fn get_mut(&mut self, row: usize) -> Option<&mut Open> {
        self.rows.get_mut(row)?.open.as_mut()
    }

    /// The row of this object, if it is open.
    pub fn find(&self, id: &ObjectId) -> Option<usize> {
        let is = |r: &Row| r.open.as_ref().is_some_and(|o| o.id == *id);
        self.rows.iter().position(is)
    }

    /// The row that a kernel badge's value names, if the object that it was
    /// made for is still open.
    pub fn named(&self, value: u64) -> Option<usize> {
        let row = (value & ((1 << GENERATION_AT) - 1)) as usize;
        let r = self.rows.get(row)?;
        let is = r.open.is_some() && badge(self.epoch, r.generation, row) == value;
        is.then_some(row)
    }

    /// How many objects of this manager are open.
    fn open_of(&self, manager: u32) -> usize {
        let open = self.rows.iter().filter_map(|r| r.open.as_ref());
        open.filter(|o| o.manager == manager).count()
    }

    /// A free row for one more object of this manager. None if every row is
    /// taken, if the manager has [`MOST_EACH`], or if it has [`KEPT_EACH`] and
    /// the row is one of those that are kept for the others.
    pub fn room(&self, manager: u32) -> Option<usize> {
        let has = self.open_of(manager);
        if has >= MOST_EACH {
            return None;
        }
        // A row whose generations are used up isn't used again.
        let is_free = |r: &Row| r.open.is_none() && r.generation < MAX_GENERATION;
        if has >= KEPT_EACH {
            let others = self.managers.iter().flatten().filter(|m| **m != manager);
            let kept = others.map(|m| KEPT_EACH.saturating_sub(self.open_of(*m)));
            let free = self.rows.iter().filter(|r| is_free(r)).count();
            if free <= kept.sum() {
                return None;
            }
        }
        self.rows.iter().position(is_free)
    }

    /// Puts an object into a free row. Gives the value of the badge for its
    /// page requests, and its slots. None if the row isn't free.
    pub fn take(&mut self, row: usize, open: Open) -> Option<(u64, Slots)> {
        let r = self.rows.get_mut(row).filter(|r| r.open.is_none())?;
        r.generation += 1;
        r.open = Some(open);
        Some((badge(self.epoch, r.generation, row), r.slots))
    }

    /// Frees a row, and gives its slots, whose contents the caller destroys.
    pub fn free(&mut self, row: usize) -> Option<Slots> {
        let r = self.rows.get_mut(row)?;
        r.open.take().map(|_| r.slots)
    }
}

/// A badge's value (module docs).
fn badge(epoch: u16, generation: u64, row: usize) -> u64 {
    u64::from(epoch) << EPOCH_AT | generation << GENERATION_AT | row as u64
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// With every part at its largest, bit 60 is clear.
    #[test]
    fn no_badge_is_a_registrys_key() {
        let most = badge(MAX_EPOCH, MAX_GENERATION, (1 << GENERATION_AT) - 1);
        assert_eq!(most, Key::MARK - 1);
        assert_eq!(Key::from_value(most), None);
    }

    /// A row that was used as often as a badge can tell isn't used again.
    #[test]
    fn a_row_ends_with_its_generations() {
        let slot = CSlot {
            root: 0,
            address: 0,
            index: 0,
            depth: 64,
            node_index: 0,
            node_depth: 0,
            offset: 0,
        };
        let slots = Slots {
            untyped: slot,
            pager: slot,
            memory: slot,
            read_only: slot,
        };
        let mut t = Table::new(1, [slots; ROWS]).unwrap();
        t.rows.first_mut().unwrap().generation = MAX_GENERATION;
        assert_eq!(t.room(1), Some(1));
        assert!(Table::new(MAX_EPOCH + 1, [slots; ROWS]).is_none());
    }
}
