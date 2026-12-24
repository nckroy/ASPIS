// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who read the logs: for each reader and day one entry, with how often it
//! bound and how often it was refused.
//!
//! It is a count, so a reader that asks a thousand times writes no more than
//! one that asks once, and it can push out neither the logs nor what is
//! known of the others. The entries lie in 4 pages of their own. When all
//! are taken, the oldest goes. A day is one of the node's running time, as
//! for a writer's allowance.
//!
//! An entry has 96 octets and checks itself: the check (u32), the day (u32),
//! the boot (u32) and the count (u64) of the first time, how often it bound
//! (u32), how often it was refused (u32), and the label (string of at most
//! 64 octets).

use crate::form::{PAGE, Page, WHO_PAGES, entry, put_entry};

/// The octets of an entry, and how many fit.
const ENTRY: usize = 96;
const EACH: usize = PAGE / ENTRY;
pub const ENTRIES: usize = EACH * WHO_PAGES;
/// The longest label of a grant, in octets.
pub const LABEL: usize = 64;

/// A reader on a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reader<'a> {
    pub label: &'a str,
    pub day: u32,
    /// When it first came that day.
    pub boot: u32,
    pub first: u64,
    pub bound: u32,
    pub refused: u32,
}

/// The four pages, in memory.
#[derive(Clone)]
pub struct Who {
    pages: [Page; WHO_PAGES],
    pub(crate) dirty: [bool; WHO_PAGES],
}

impl Default for Who {
    fn default() -> Who {
        Who::new()
    }
}

impl Who {
    pub const fn new() -> Who {
        Who {
            pages: [[0; PAGE]; WHO_PAGES],
            dirty: [false; WHO_PAGES],
        }
    }

    pub(crate) fn page(&self, n: usize) -> Option<&Page> {
        self.pages.get(n)
    }

    pub fn page_mut(&mut self, n: usize) -> Option<&mut Page> {
        self.pages.get_mut(n)
    }

    /// The entry in this place.
    pub fn get(&self, i: usize) -> Option<Reader<'_>> {
        let from = self.pages.get(i / EACH)?.as_chunks::<ENTRY>().0;
        let mut r = entry(from.get(i % EACH)?, i as u64)?;
        let day = r.u32().ok()?;
        let boot = r.u32().ok()?;
        let first = r.u64().ok()?;
        let bound = r.u32().ok()?;
        let refused = r.u32().ok()?;
        let length = usize::try_from(r.u32().ok()?).ok()?;
        let label = r.take(length).ok().filter(|l| l.len() <= LABEL)?;
        Some(Reader {
            label: core::str::from_utf8(label).ok()?,
            day,
            boot,
            first,
            bound,
            refused,
        })
    }

    fn octets(&mut self, i: usize) -> Option<&mut [u8; ENTRY]> {
        let page = self.pages.get_mut(i / EACH)?;
        page.as_chunks_mut::<ENTRY>().0.get_mut(i % EACH)
    }

    fn put(&mut self, i: usize, reader: &Reader<'_>) {
        if let Some(to) = self.octets(i) {
            put_entry(to, i as u64, |w| {
                w.u32(reader.day)?;
                w.u32(reader.boot)?;
                w.u64(reader.first)?;
                w.u32(reader.bound)?;
                w.u32(reader.refused)?;
                w.str(reader.label, LABEL as u32)
            });
        }
        if let Some(dirty) = self.dirty.get_mut(i / EACH) {
            *dirty = true;
        }
    }

    /// Counts a bind, or one that was refused.
    pub fn count(&mut self, label: &str, day: u32, boot: u32, now: u64, refused: bool) {
        let label = cut(label);
        let mut to = (0, (u32::MAX, u32::MAX, u64::MAX));
        for i in 0..ENTRIES {
            let Some(r) = self.get(i) else {
                // An empty place is older than any.
                if to.1 != (0, 0, 0) {
                    to = (i, (0, 0, 0));
                }
                continue;
            };
            if r.label == label && r.day == day {
                let r = Reader {
                    // The caller's, so that nothing is borrowed.
                    label,
                    bound: r.bound.saturating_add(u32::from(!refused)),
                    refused: r.refused.saturating_add(u32::from(refused)),
                    ..r
                };
                self.put(i, &r);
                return;
            }
            let age = (r.day, r.boot, r.first);
            if age < to.1 {
                to = (i, age);
            }
        }
        let reader = Reader {
            label,
            day,
            boot,
            first: now,
            bound: u32::from(!refused),
            refused: u32::from(refused),
        };
        self.put(to.0, &reader);
    }

    /// Erases what `old` says of its boot and count.
    pub(crate) fn erase(&mut self, old: impl Fn(u32, u64) -> bool) {
        for i in 0..ENTRIES {
            if self.get(i).is_some_and(|r| old(r.boot, r.first)) {
                if let Some(to) = self.octets(i) {
                    to.fill(0);
                }
                if let Some(dirty) = self.dirty.get_mut(i / EACH) {
                    *dirty = true;
                }
            }
        }
    }
}

/// At most [`LABEL`] octets of a label, in whole characters.
fn cut(label: &str) -> &str {
    label
        .get(..label.floor_char_boundary(LABEL))
        .unwrap_or_default()
}
