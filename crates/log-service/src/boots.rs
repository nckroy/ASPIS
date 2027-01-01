// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's last 64 boots, and how old a record is.
//!
//! A record has the count at which it was read, and no date. Its boot has
//! one **anchor** if the node knew the date in it: a date at a count. So a
//! date that is learned late counts for the whole boot.
//!
//! **What is asked is never how old a record is, but how old it is at
//! least.** Nothing is erased unless that is more than the days that records are
//! kept for:
//!
//! - A boot with an anchor gives its records their dates.
//! - A boot without one is no newer than the start of the next boot that has
//!   one.
//! - When a boot leaves the table, one bound stays: every boot below a number
//!   ended before a date. It only rises.
//! - If nothing of this is known, nothing is erased.
//!
//! An entry of the table has 60 octets and checks itself:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–3 | The check |
//! | 4–7 | The boot's number, u32 |
//! | 8–15 | The count at its start, u64 |
//! | 16–23 | The last count that is known of it, u64 |
//! | 24–27 | The counts in a second, u32 |
//! | 28–35 | How long the node ran in all boots before, in milliseconds, u64 |
//! | 36 | 1 if there is an anchor |
//! | 37–44 | The anchor's count, u64 |
//! | 45–52 | Its date in seconds since 1970, i64 |

use crate::form::{BOOTS_PAGE, Page, entry, put_entry};
use crate::limits;

/// How many boots the table has.
pub const BOOTS: usize = 64;
const ENTRY: usize = 60;
const _: () = assert!(BOOTS * ENTRY <= crate::form::PAGE);

/// A date at a count of the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub at: u64,
    /// Seconds since 1970.
    pub seconds: i64,
}

/// One boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub number: u32,
    /// The count when the log service first looked.
    pub start: u64,
    /// The last count that is known of it.
    pub last: u64,
    /// The counts in a second.
    pub frequency: u32,
    /// How long the node ran in all boots before, in milliseconds.
    pub ran_before: u64,
    pub anchor: Option<Anchor>,
}

impl Boot {
    /// The date at a count, if the boot has an anchor.
    pub fn date_at(&self, count: u64) -> Option<i64> {
        let anchor = self.anchor?;
        let frequency = i128::from(self.frequency.max(1));
        let counts = i128::from(count) - i128::from(anchor.at);
        let seconds = i128::from(anchor.seconds) + counts.div_euclid(frequency);
        i64::try_from(seconds).ok()
    }

    /// How long the node had run at a count, over all boots, in
    /// milliseconds. It never says more than was seen.
    pub fn ran_at(&self, count: u64) -> u64 {
        let counts = u128::from(count.saturating_sub(self.start));
        let ms = counts * 1000 / u128::from(self.frequency.max(1));
        self.ran_before
            .saturating_add(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    fn write(&self, to: &mut [u8], place: u64) {
        put_entry(to, place, |w| {
            w.u32(self.number)?;
            w.u64(self.start)?;
            w.u64(self.last)?;
            w.u32(self.frequency)?;
            w.u64(self.ran_before)?;
            let anchor = self.anchor.unwrap_or(Anchor { at: 0, seconds: 0 });
            w.bool(self.anchor.is_some())?;
            w.u64(anchor.at)?;
            w.i64(anchor.seconds)
        });
    }

    fn read(from: &[u8], place: u64) -> Option<Boot> {
        let mut r = entry(from, place)?;
        let mut boot = Boot {
            number: r.u32().ok()?,
            start: r.u64().ok()?,
            last: r.u64().ok()?,
            frequency: r.u32().ok()?,
            ran_before: r.u64().ok()?,
            anchor: None,
        };
        let known = r.bool().ok()?;
        let anchor = Anchor {
            at: r.u64().ok()?,
            seconds: r.i64().ok()?,
        };
        boot.anchor = known.then_some(anchor);
        (boot.number > 0).then_some(boot)
    }
}

/// What stays of the boots that left the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    /// Every boot below this number has left.
    pub below: u32,
    /// All of them ended before this date. `None` if nobody knows.
    pub before: Option<i64>,
}

impl Bound {
    /// The octets of its entry.
    pub(crate) const ENTRY: usize = 20;

    pub(crate) fn write(&self, to: &mut [u8], place: u64) {
        put_entry(to, place, |w| {
            w.u32(self.below)?;
            w.bool(self.before.is_some())?;
            w.i64(self.before.unwrap_or(0))
        });
    }

    pub(crate) fn read(from: &[u8], place: u64) -> Option<Bound> {
        let mut r = entry(from, place)?;
        let below = r.u32().ok()?;
        let known = r.bool().ok()?;
        let before = r.i64().ok()?;
        Some(Bound {
            below,
            before: known.then_some(before),
        })
    }
}

/// The table, by ascending number, and the bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Boots {
    list: [Option<Boot>; BOOTS],
    pub bound: Bound,
}

impl Default for Boots {
    fn default() -> Boots {
        Boots::new()
    }
}

impl Boots {
    /// An empty table.
    pub const fn new() -> Boots {
        Boots {
            list: [None; BOOTS],
            bound: Bound {
                below: 0,
                before: None,
            },
        }
    }

    /// The boots, by ascending number.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Boot> + Clone {
        self.list.iter().flatten()
    }

    /// The boot of this number, if it is still in the table.
    pub fn get(&self, number: u32) -> Option<&Boot> {
        self.iter().find(|b| b.number == number)
    }

    /// The newest.
    pub fn newest(&self) -> Option<&Boot> {
        self.iter().next_back()
    }

    pub(crate) fn newest_mut(&mut self) -> Option<&mut Boot> {
        self.list.iter_mut().flatten().next_back()
    }

    /// Puts a boot after the newest. The oldest leaves if there is no room.
    pub fn push(&mut self, boot: Boot) {
        if let (Some(oldest), true) = (self.list[0], self.list.iter().all(Option::is_some)) {
            let before = self.newest_date(oldest.number, oldest.last);
            // It ended after all that left before it. So its date holds for
            // them too, even if theirs wasn't known.
            self.bound = Bound {
                below: oldest.number + 1,
                before: before.map(|b| self.bound.before.map_or(b, |was| was.max(b))),
            };
            self.list.rotate_left(1);
            self.list[BOOTS - 1] = Some(boot);
        } else if let Some(free) = self.list.iter_mut().find(|b| b.is_none()) {
            *free = Some(boot);
        }
    }

    /// The newest date that something at this count of this boot can have,
    /// if anything is known about it.
    pub fn newest_date(&self, number: u32, count: u64) -> Option<i64> {
        if let Some(date) = self.get(number).and_then(|b| b.date_at(count)) {
            return Some(date);
        }
        let left = number < self.bound.below;
        if let Some(before) = self.bound.before.filter(|_| left) {
            return Some(before);
        }
        // The start of the next boot that has a date.
        let next = self.iter().filter(|b| b.number > number);
        let mut dates = next.filter_map(|b| b.date_at(b.start));
        dates.next()
    }

    /// Whether something at this count of this boot is more than so many days
    /// old for certain, if it is `now`.
    ///
    /// Of a boot that left the table only the bound is known. So what it left
    /// counts as newer than it is, never as older. If a node starts more often
    /// than 64 times in these days, its records stay for longer, until the
    /// bound is old enough or the room ends them.
    pub fn expired(&self, number: u32, count: u64, now: i64, days: u32) -> bool {
        let keep = i64::from(days) * 86_400;
        self.newest_date(number, count)
            .is_some_and(|date| date < now.saturating_sub(keep))
    }

    /// The date at a count of the newest boot, **if it is sure enough to
    /// erase by it.** `Err` has by how many seconds it jumped.
    ///
    /// One server says the date, and one wrong date could make everything of
    /// the boots before look old. So the date is held against theirs: it may
    /// be further on by the time that the node ran since, and by
    /// [`limits::DATE_JUMPS_S`]. If it is more, it counts only once it has
    /// stood for a day of running time. That a node was off for long looks the
    /// same, and costs that day.
    ///
    /// The boot's own records have their dates from the same anchor, so none
    /// of them gets older by a jump.
    pub fn sure_date(&self, count: u64) -> Option<Result<i64, i64>> {
        let newest = self.newest()?;
        let date = newest.date_at(count)?;
        let start = newest.date_at(newest.start)?;
        let ran = newest.ran_at(count);
        let stood = |b: &Boot| {
            let since = b.anchor.map(|a| b.ran_at(a.at));
            since.is_some_and(|since| ran.saturating_sub(since) >= limits::DATE_STANDS_MS)
        };
        if stood(newest) {
            return Some(Ok(date));
        }
        for before in self.iter().rev().skip(1) {
            let Some(last) = before.date_at(before.last) else {
                continue;
            };
            let ran = newest.ran_before.saturating_sub(before.ran_at(before.last));
            let ran = i64::try_from(ran / 1000).unwrap_or(i64::MAX);
            let jump = start.saturating_sub(last).saturating_sub(ran);
            if jump > limits::DATE_JUMPS_S {
                return Some(Err(jump));
            }
            // This one's date has stood for long enough, and fits.
            if stood(before) {
                return Some(Ok(date));
            }
        }
        let jump = self.bound.before.map_or(0, |b| start.saturating_sub(b));
        Some(if jump > limits::DATE_JUMPS_S {
            Err(jump)
        } else {
            Ok(date)
        })
    }

    /// Writes the table's page.
    pub fn write(&self, page: &mut Page) {
        page.fill(0);
        for (i, (boot, to)) in self
            .list
            .iter()
            .zip(page.as_chunks_mut::<ENTRY>().0)
            .enumerate()
        {
            if let Some(boot) = boot {
                boot.write(to, place(i));
            }
        }
    }

    /// Reads the table's page. Entries that are damaged, or that don't
    /// ascend, are left out.
    pub fn read(page: &Page) -> Boots {
        let mut boots = Boots::new();
        let mut last = 0;
        let found = page.as_chunks::<ENTRY>().0.iter().take(BOOTS).enumerate();
        for boot in found.filter_map(|(i, from)| Boot::read(from, place(i))) {
            if boot.number > last {
                last = boot.number;
                boots.push(boot);
            }
        }
        boots
    }
}

fn place(i: usize) -> u64 {
    u64::from(BOOTS_PAGE) << 32 | i as u64
}
