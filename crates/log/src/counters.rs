// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's counters: 16 numbers with names, on a page of 4 KiB beside its
//! ring.
//!
//! | Octets of a counter | What |
//! |---|---|
//! | 0–30 | Its name, with zeros after it |
//! | 31 | Its kind: 1 a sum, 2 a level, 0 if the place is empty |
//! | 32–39 | Its value, little-endian |
//! | 40–63 | 0 |
//!
//! The rest of the page is 0, for later. A server adds to a counter with one
//! atomic step. The log service writes the values into the server's log once
//! an hour. **A counter outlives a crash:** the next run of the server goes
//! on from the value that it finds under the same name and kind.
//!
//! The first three are the front end's own: `lines`, the lines that went
//! into the ring; `refused`, those that the kernel's ring refused; and
//! `calls`, the calls that the server refused or that failed, those with no
//! line too, since only a few get one ([`Log::call`](crate::Log::call)).
//!
//! **The reader trusts nothing.** A name has to be a name, so a server can't
//! put anything else into the log by this way.

use crate::words::{Words, to_octets, to_words};

/// How many counters a server has.
pub const COUNTERS: usize = 16;
/// The words of a counter.
pub const COUNTER_WORDS: usize = 8;
/// The longest name, in octets.
pub const NAME: usize = 31;
/// The words of the page that hold counters.
pub const WORDS: usize = COUNTERS * COUNTER_WORDS;

/// The front end's own.
pub const LINES: Counter = Counter(0);
pub const REFUSED: Counter = Counter(1);
pub const CALLS: Counter = Counter(2);
/// The first place that is the server's to name.
pub const FIRST: usize = 3;

/// What a counter's value means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// It only grows: things that happened.
    Sum = 1,
    /// It goes up and down: how many there are now.
    Level = 2,
}

/// One of a server's counters, by its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter(usize);

/// Whether this can name a counter: 1 to 31 of `a`–`z`, `0`–`9`, `_` and
/// `.`.
pub const fn is_name(name: &[u8]) -> bool {
    let mut at = 0;
    while at < name.len() {
        if !matches!(name[at], b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.') {
            return false;
        }
        at += 1;
    }
    !name.is_empty() && name.len() <= NAME
}

/// The page, as its server has it.
#[derive(Debug)]
pub struct Counters<W>(W);

impl<W: Words> Counters<W> {
    pub const fn new(words: W) -> Counters<W> {
        Counters(words)
    }

    /// Names the front end's own, for a new run.
    pub(crate) fn start(&self) {
        for (counter, name) in [(LINES, "lines"), (REFUSED, "refused"), (CALLS, "calls")] {
            self.set(counter, name, Kind::Sum);
        }
    }

    /// Names a counter of the server's, at a start, before a second thread
    /// uses it. The value goes on if the last run had the same there, and
    /// begins at 0 otherwise. `None` if the name is none ([`is_name`]), or
    /// `place` isn't from [`FIRST`] up to 15. Without a page, the counter is
    /// given all the same, and counts nothing.
    pub fn name(&self, place: usize, name: &str, kind: Kind) -> Option<Counter> {
        let right = (FIRST..COUNTERS).contains(&place) && is_name(name.as_bytes());
        right.then(|| {
            self.set(Counter(place), name, kind);
            Counter(place)
        })
    }

    fn set(&self, Counter(place): Counter, name: &str, kind: Kind) {
        let at = place * COUNTER_WORDS;
        let mut octets = [0; NAME + 1];
        for (to, from) in octets.iter_mut().zip(name.as_bytes().iter().take(NAME)) {
            *to = *from;
        }
        octets[NAME] = kind as u8;
        let head = to_words(&octets);
        if (0..4).all(|i| self.0.load(at + i) == head[i]) {
            return;
        }
        // The kind goes first and comes last, so a reader sees the place
        // empty while it changes.
        self.0.store(at + 3, 0);
        self.0.fence_release();
        for i in (0..3).chain(4..COUNTER_WORDS) {
            self.0.store(at + i, head.get(i).copied().unwrap_or(0));
        }
        self.0.store_release(at + 3, head[3]);
    }

    /// Adds to a sum.
    pub fn add(&self, Counter(place): Counter, n: u64) {
        self.0.add(place * COUNTER_WORDS + 4, n);
    }

    /// Sets a level.
    pub fn put(&self, Counter(place): Counter, value: u64) {
        self.0.store(place * COUNTER_WORDS + 4, value);
    }
}

/// A counter, as somebody else reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    name: [u8; NAME],
    len: usize,
    pub kind: Kind,
    pub value: u64,
}

impl Reading {
    pub fn name(&self) -> &str {
        let name = self.name.get(..self.len).unwrap_or(&[]);
        core::str::from_utf8(name).unwrap_or("")
    }
}

/// What stands in one place of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Empty,
    /// No counter that a front end writes, or one that changed meanwhile.
    Damaged,
    Counter(Reading),
}

/// Reads one place of a server's page. The octets are copied once, and only
/// the copy is looked at.
pub fn read<W: Words + ?Sized>(page: &W, place: usize) -> Place {
    if place >= COUNTERS {
        return Place::Empty;
    }
    let at = place * COUNTER_WORDS;
    let last = page.load_acquire(at + 3);
    let head = [page.load(at), page.load(at + 1), page.load(at + 2), last];
    let value = page.load(at + 4);
    page.fence_acquire();
    if page.load(at + 3) != last {
        return Place::Damaged;
    }
    let [ref name @ .., kind] = to_octets(head);
    let kind = match kind {
        0 => return Place::Empty,
        1 => Kind::Sum,
        2 => Kind::Level,
        _ => return Place::Damaged,
    };
    let len = name.iter().position(|b| *b == 0).unwrap_or(NAME);
    let (text, rest) = name.split_at(len);
    if !is_name(text) || rest.iter().any(|b| *b != 0) {
        return Place::Damaged;
    }
    Place::Counter(Reading {
        name: *name,
        len,
        kind,
        value,
    })
}
