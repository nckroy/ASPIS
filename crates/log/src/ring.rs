// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's log ring, as the server writes it.
//!
//! **A ring is slots of 512 octets and nothing else:** 64 of them for a
//! server, 256 for the root server. No header says where it begins, so there
//! is none to be trusted or to be wrong.
//!
//! | Octets of a slot | What |
//! |---|---|
//! | 0–7 | Its state: twice the record's number, plus 1 while the record is being written. 0 if the slot is empty |
//! | 8–15 | The record's length in octets, or all ones if the number has no record ([`NO_RECORD`]) |
//! | 16–511 | The record, `aspis.log/1`'s `written`. What lies past its length is left over from older ones |
//!
//! Records are numbered from 1, over all runs of the server. Number n goes
//! into slot n modulo the slots. Integers are little-endian, as the
//! processor has them: both ends of a ring are on one node, in one image.
//!
//! # Writing
//!
//! A thread takes the next number, looks at its slot, and **claims it with
//! one compare-and-exchange**, from the state that it found to "being
//! written". **If another thread has the slot, or a newer record is there,
//! the line is dropped,** and nobody waits. The number is then missing, and
//! that is how the reader counts it. This happens when one thread stalls in
//! the middle of a line while the others write a whole round of the ring.
//!
//! The order of the accesses, and what goes wrong without it:
//!
//! 1. *The claim, with acquire.* It sees all of the slot's last record.
//!    Else that record's octets could still come in after the new ones.
//! 2. *A fence with release.* Nobody sees a new octet without the claim
//!    being there to see. Else a reader could copy new octets, look at the
//!    state again, and find the old number.
//! 3. *The length and the octets.*
//! 4. *The number, with release.* Whoever sees it sees the whole record.
//!
//! The reader's side of it is in [`read`](crate::read).
//!
//! # A new run
//!
//! [`resume`] looks at every slot once. It goes on after the highest number
//! that is plausible. It clears the claims of the dead run: such a slot
//! keeps its number, which says that no record comes for it, so the numbers
//! go on even if nothing else is left in the ring. A slot whose state makes
//! no sense is emptied. The dead run's records stay.

use core::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

use crate::words::Words;

/// A slot's words.
pub const SLOT_WORDS: usize = 64;
/// The words of a slot before its record: its state and the length.
pub const HEAD_WORDS: usize = 2;
/// The longest record, in octets.
pub const RECORD: usize = (SLOT_WORDS - HEAD_WORDS) * 8;
/// A server's slots.
pub const SLOTS: usize = 64;
/// The root server's slots.
pub const ROOT_SLOTS: usize = 256;
/// The length of a number that has no record: its writer died over it.
pub const NO_RECORD: u64 = u64::MAX;
/// The words of a server's ring: 8 pages of 4 KiB.
pub const WORDS: usize = SLOTS * SLOT_WORDS;

/// The highest number that counts. A server that logs a million lines a
/// second gets there in 146,000 years.
pub const HIGHEST: u64 = 1 << 62;
/// The furthest that one number may be ahead of the next lower one.
pub const JUMP: u64 = 1 << 32;

/// A slot's state, taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub number: u64,
    /// The record is being written, or its writer died over it.
    pub claimed: bool,
}

impl State {
    /// The state in slot `slot` of `slots`, if it says something plausible.
    pub fn of(word: u64, slot: usize, slots: usize) -> Option<State> {
        let number = word >> 1;
        let fits = (1..=HIGHEST).contains(&number) && place(number, slots) == slot;
        fits.then_some(State {
            number,
            claimed: word & 1 == 1,
        })
    }
}

/// How many slots a ring of these words has.
pub fn slots<W: Words + ?Sized>(words: &W) -> usize {
    words.count() / SLOT_WORDS
}

/// The slot of a record. 0 for a ring without slots.
pub fn place(number: u64, slots: usize) -> usize {
    number.checked_rem(slots as u64).unwrap_or(0) as usize
}

/// Makes the ring ready for a new run of its server, before any thread of it
/// logs, and gives the first number of the run. `None` if there is no ring.
///
/// The highest number is plausible if another is at most [`JUMP`] below it,
/// or if it is no higher than that itself. So one wild number, which a run
/// that went wrong left, doesn't send the next one off.
pub fn resume<W: Words + ?Sized>(words: &W) -> Option<u64> {
    let slots = slots(words);
    if slots == 0 {
        return None;
    }
    // The highest number of all that are at most `top`.
    let highest = |top: u64| {
        (0..slots)
            .filter_map(|i| State::of(words.load(i * SLOT_WORDS), i, slots))
            .map(|s| s.number)
            .filter(|n| *n <= top)
            .max()
    };
    let mut last = 0;
    let mut top = HIGHEST;
    for _ in 0..slots {
        let Some(n) = highest(top) else { break };
        let below = highest(n - 1).unwrap_or(0);
        if n - below <= JUMP {
            last = n;
            break;
        }
        top = n - 1;
    }
    for i in 0..slots {
        let at = i * SLOT_WORDS;
        let word = words.load(at);
        match State::of(word, i, slots) {
            Some(s) if s.number <= last && s.claimed => {
                words.store(at + 1, NO_RECORD);
                words.store_release(at, s.number << 1);
            }
            Some(s) if s.number <= last => {}
            _ if word == 0 => {}
            _ => words.store(at, 0),
        }
    }
    Some(last + 1)
}

/// Writes a record under a number that no other line has. False if it was
/// dropped: another thread has the slot, a newer record is there, or it is
/// longer than [`RECORD`].
pub fn write<W: Words + ?Sized>(words: &W, number: u64, record: &[u8]) -> bool {
    let slots = slots(words);
    if slots == 0 || record.len() > RECORD || !(1..=HIGHEST).contains(&number) {
        return false;
    }
    let slot = place(number, slots) * SLOT_WORDS;
    let found = words.load(slot);
    let taken = found & 1 == 1 || found >> 1 >= number;
    if taken || !words.claim(slot, found, number << 1 | 1) {
        return false;
    }
    words.fence_release();
    words.store(slot + 1, record.len() as u64);
    for (i, octets) in record.chunks(8).enumerate() {
        let mut word = [0; 8];
        word[..octets.len()].copy_from_slice(octets);
        words.store(slot + HEAD_WORDS + i, u64::from_le_bytes(word));
    }
    words.store_release(slot, number << 1);
    true
}

/// A server's ring, which all of its threads write.
#[derive(Debug)]
pub struct Ring<W> {
    words: W,
    /// The next number, or 0 before [`Ring::start`].
    next: AtomicU64,
    /// The lines that were dropped in this run.
    dropped: AtomicU32,
}

impl<W: Words> Ring<W> {
    /// A ring that isn't started: nothing is written into it.
    pub const fn new(words: W) -> Ring<W> {
        Ring {
            words,
            next: AtomicU64::new(0),
            dropped: AtomicU32::new(0),
        }
    }

    /// Starts the ring for a new run ([`resume`]). The process calls it
    /// once, before it has a second thread. False if there is no memory, or
    /// if it was started before.
    pub fn start(&self) -> bool {
        if self.started() {
            return false;
        }
        let Some(next) = resume(&self.words) else {
            return false;
        };
        self.next.store(next, Release);
        true
    }

    /// Whether lines go into it.
    pub fn started(&self) -> bool {
        self.next.load(Acquire) != 0
    }

    /// Writes a record, and gives its number. `None` if it was dropped, or
    /// if the ring isn't started. It has no loop but the one over the
    /// record's octets, and waits for nobody.
    pub fn push(&self, record: &[u8]) -> Option<u64> {
        if !self.started() {
            return None;
        }
        let number = self.next.fetch_add(1, Relaxed);
        if write(&self.words, number, record) {
            return Some(number);
        }
        self.dropped.fetch_add(1, Relaxed);
        None
    }

    /// How many lines of this run were dropped because two threads met in a
    /// slot. The reader counts them too: their numbers are missing.
    pub fn dropped(&self) -> u32 {
        self.dropped.load(Relaxed)
    }
}
