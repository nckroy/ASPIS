// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log ring's reference model, which [`crate::log_target`] holds
//! `aspis-log` to: a second reader of a ring, a second look at what a new
//! run and a line do to it, and a second reader of the counters' page.
//!
//! It is written from the tables and the rules in the texts of `aspis-log`'s
//! `ring`, `read` and `counters`, slow and plain, over a ring that nobody
//! changes meanwhile: it puts all the numbers of a ring in order first, where
//! the crate goes from slot to slot. It takes nothing from any ASPIS crate.
//! Whether some octets are a record is handed in, since the generated grammar
//! says that.

use std::collections::BTreeMap;

/// The words of a slot, of 8 octets each.
pub const SLOT: usize = 64;
/// The longest record: a slot without its two first words.
pub const RECORD: usize = 496;
/// The highest number that counts.
pub const HIGHEST: u64 = 1 << 62;
/// The furthest that a number may be ahead.
pub const JUMP: u64 = 1 << 32;
/// The places of the counters' page.
pub const PLACES: usize = 16;

/// What a slot has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// Somebody writes it, or died there.
    Claimed,
    /// A finished record of these octets.
    Record(Vec<u8>),
    /// Its number has no record, and says so.
    Without,
    /// A length that no record has.
    TooLong,
}

/// A ring's numbers, in order. What makes no sense is left out: a number that
/// belongs into another slot, 0, and one that is too high.
pub fn numbers(words: &[u64]) -> BTreeMap<u64, Slot> {
    let slots = words.len() / SLOT;
    let mut all = BTreeMap::new();
    for (i, slot) in words.as_chunks::<SLOT>().0.iter().enumerate() {
        let number = slot[0] / 2;
        if number == 0 || number > HIGHEST || number % slots as u64 != i as u64 {
            continue;
        }
        let has = if slot[0] % 2 == 1 {
            Slot::Claimed
        } else if slot[1] == u64::MAX {
            Slot::Without
        } else if slot[1] > RECORD as u64 {
            Slot::TooLong
        } else {
            let octets = slot[2..].iter().flat_map(|w| w.to_le_bytes());
            Slot::Record(octets.take(slot[1] as usize).collect())
        };
        all.insert(number, has);
    }
    all
}

/// What came out of one round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Each record's number, how many were lost before it, and its octets.
    pub records: Vec<(u64, u32, Vec<u8>)>,
    /// It ended at its bound.
    pub more: bool,
    /// Read, missed, damaged, and how often it began anew: since the
    /// beginning.
    pub counts: [u64; 4],
    /// The number that comes next.
    pub next: u64,
}

/// A reader of a ring.
#[derive(Clone, Debug)]
pub struct Reader {
    next: u64,
    waited: Option<u64>,
    lost: u64,
    counts: [u64; 4],
}

impl Reader {
    /// One that has everything up to `last`.
    pub fn after(last: u64) -> Self {
        Self {
            next: last.saturating_add(1),
            waited: None,
            lost: 0,
            counts: [0; 4],
        }
    }

    /// The first number of the gap that it waited for last.
    pub fn waited(&self) -> Option<u64> {
        self.waited
    }

    /// Reads at most `most` records, and looks for `2 * most + 2` numbers.
    pub fn round(
        &mut self,
        words: &[u64],
        most: usize,
        is_record: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Round {
        let all = numbers(words);
        let mut records = Vec::new();
        let mut looks = 2 * most + 2;
        let mut began_anew = false;
        let more = loop {
            if records.len() == most || looks == 0 {
                break words.len() >= SLOT;
            }
            if words.len() < SLOT {
                break false;
            }
            looks -= 1;
            // The number is there, and it is over with it.
            let lost = match all.get(&self.next) {
                Some(Slot::Record(octets)) if is_record(octets) => {
                    let lost = self.lost.min(u32::MAX.into()) as u32;
                    records.push((self.next, lost, octets.clone()));
                    self.counts[0] += 1;
                    self.lost = 0;
                    Some(0)
                }
                Some(Slot::Record(_) | Slot::TooLong) => {
                    self.counts[2] += 1;
                    Some(1)
                }
                Some(Slot::Without) => {
                    self.counts[1] += 1;
                    Some(1)
                }
                Some(Slot::Claimed) | None => None,
            };
            if let Some(lost) = lost {
                self.lost += lost;
                self.next += 1;
                continue;
            }
            // It isn't. What is there of the numbers around it?
            let around = self.next - 1..=self.next.saturating_add(JUMP);
            let around: Vec<_> = all.range(around).collect();
            let finished = |(n, slot): &(&u64, &Slot)| (**slot != Slot::Claimed).then_some(**n);
            let Some((highest, _)) = around.last() else {
                let lowest = all.iter().find_map(|s| finished(&s));
                if began_anew || (self.next == 1 && lowest.is_none()) {
                    break false;
                }
                began_anew = true;
                self.counts[3] += 1;
                self.next = lowest.unwrap_or(1);
                self.waited = None;
                continue;
            };
            let later = around.iter().filter(|(n, _)| **n > self.next);
            let Some(later) = later.filter_map(finished).next() else {
                break false;
            };
            // No slot has room for a number as old as this.
            let slots = (words.len() / SLOT) as u64;
            let over = (*highest + 1).saturating_sub(slots);
            let to = if over > self.next {
                over.min(later)
            } else if self.waited != Some(self.next) {
                self.waited = Some(self.next);
                break false;
            } else {
                later
            };
            self.counts[1] += to - self.next;
            self.lost += to - self.next;
            self.next = to;
        };
        Round {
            records,
            more,
            counts: self.counts,
            next: self.next,
        }
    }
}

/// What a new run makes of a ring, and its first number.
pub fn new_run(words: &mut [u64]) -> Option<u64> {
    if words.len() < SLOT {
        return None;
    }
    let all = numbers(words);
    // From the lowest up: a number counts if the one below isn't too far.
    let below = [0].into_iter().chain(all.keys().copied());
    let near = all.keys().zip(below).filter(|(n, b)| *n - b <= JUMP);
    let last = near.last().map_or(0, |(n, _)| *n);
    let slots = words.len() / SLOT;
    for (i, slot) in words.as_chunks_mut::<SLOT>().0.iter_mut().enumerate() {
        let number = slot[0] / 2;
        let stays = all.contains_key(&number) && number % slots as u64 == i as u64;
        if !stays || number > last {
            slot[0] = 0;
        } else if slot[0] % 2 == 1 {
            slot[0] -= 1;
            slot[1] = u64::MAX;
        }
    }
    Some(last + 1)
}

/// What a line under `number` makes of a ring. False if there is no place for
/// it.
pub fn line(words: &mut [u64], number: u64, record: &[u8]) -> bool {
    let slots = (words.len() / SLOT) as u64;
    if slots == 0 || record.len() > RECORD || number == 0 || number > HIGHEST {
        return false;
    }
    let at = (number % slots) as usize * SLOT;
    let slot = &mut words[at..at + SLOT];
    if slot[0] % 2 == 1 || slot[0] / 2 >= number {
        return false;
    }
    slot[0] = 2 * number;
    slot[1] = record.len() as u64;
    for (word, octets) in slot[2..].iter_mut().zip(record.chunks(8)) {
        let mut whole = [0; 8];
        whole[..octets.len()].copy_from_slice(octets);
        *word = u64::from_le_bytes(whole);
    }
    true
}

/// A record's first fields: its count, level, run and text.
pub fn first_fields(record: &[u8]) -> (u64, u8, u16, &[u8]) {
    let number =
        |at: std::ops::Range<usize>| record[at].iter().fold(0, |n, b| n << 8 | u64::from(*b));
    let text = 15..15 + number(11..15) as usize;
    (number(0..8), record[8], number(9..11) as u16, &record[text])
}

/// What a place of the counters' page has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Empty,
    Damaged,
    /// Its name, whether it is a sum, and its value.
    Counter(String, bool, u64),
}

/// Reads a place: 32 octets for the name and the kind, and then the value.
pub fn place(page: &[u64], place: usize) -> Place {
    if place >= PLACES {
        return Place::Empty;
    }
    let octets: Vec<u8> = page[place * 8..place * 8 + 5]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    if octets[31] == 0 {
        return Place::Empty;
    }
    let name: Vec<u8> = octets[..31]
        .iter()
        .copied()
        .take_while(|b| *b != 0)
        .collect();
    let clean = octets[name.len()..31].iter().all(|b| *b == 0);
    let allowed = |b: &u8| b"abcdefghijklmnopqrstuvwxyz0123456789_.".contains(b);
    if octets[31] > 2 || name.is_empty() || !clean || !name.iter().all(allowed) {
        return Place::Damaged;
    }
    let value = octets[32..40]
        .iter()
        .rev()
        .fold(0, |n, b| n << 8 | u64::from(*b));
    Place::Counter(
        String::from_utf8(name).expect("ASCII"),
        octets[31] == 1,
        value,
    )
}
