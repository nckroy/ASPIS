// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's log ring, as somebody else reads it.
//!
//! **The reader trusts nothing in the ring.** The server may write whatever
//! it wants, and at any moment, also while the reader looks. So:
//!
//! - It copies a slot into memory of its own, and decodes that copy alone.
//! - **It reads the slot's state before and after,** and takes the copy only
//!   if the state is the same. The first read is with acquire, so all that a
//!   finished record has is seen. A fence with acquire stands before the
//!   second, so if any octet of the copy came from a newer record, the
//!   second look sees that record's claim. ([`ring`](crate::ring) has the
//!   writer's side.)
//! - Every loop has a bound that the ring can't move.
//!
//! **Numbers only go up.** The reader keeps the number that it wants next.
//! What is missing before the next record that it finds is counted as
//! missed. A line that is being written may only be late, so a gap is waited
//! for once, until the next round, unless the ring has gone past it.
//!
//! **A ring that jumps** by more than [`JUMP`], or goes
//! back, is read anew from its lowest number, and [`Counts::anew`] says so.
//! A few wild numbers in a ring that is right otherwise are left alone.

use aspis_interfaces::aspis::log::v1::types::Written;

use crate::record;
use crate::ring::{HEAD_WORDS, JUMP, NO_RECORD, RECORD, SLOT_WORDS, State, place, slots};
use crate::words::Words;

/// What a reader has seen since it began.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Records that it handed out.
    pub read: u64,
    /// Records that were gone before it came, or never written.
    pub missed: u64,
    /// Records that don't decode.
    pub damaged: u64,
    /// How often the ring made no sense and was read anew.
    pub anew: u64,
}

/// A record, as [`Reader::round`] hands it out.
#[derive(Clone, Debug, PartialEq)]
pub struct Record<'a> {
    pub number: u64,
    /// How many were lost between it and the one before: missed or damaged.
    pub lost: u32,
    /// What the server wrote, or claims.
    pub written: Written<'a>,
}

/// What a round came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    /// How many records it handed out.
    pub taken: usize,
    /// It stopped at its bound, so there may be more.
    pub more: bool,
}

/// Who reads one ring, and how far it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    /// The number that comes next.
    next: u64,
    /// The gap that the last round ended at, by its first number.
    waited: u64,
    /// Lost since the last record that was handed out.
    lost: u64,
    counts: Counts,
}

impl Default for Reader {
    fn default() -> Reader {
        Reader::after(0)
    }
}

/// What a slot held for a number.
enum Found {
    Record(usize),
    /// The number has no record: its writer died over it.
    Nothing,
    /// A length that no record has.
    Nonsense,
    /// Another number, or one that changed under the reader.
    Other,
}

/// What a look over all the slots gives.
#[derive(Default)]
struct Seen {
    /// Some number is where the reader is, or up to [`JUMP`] ahead.
    near: bool,
    /// The highest of those, claimed ones too.
    high: u64,
    /// The lowest finished record after the next, of those.
    first: Option<u64>,
    /// The lowest finished record of all.
    lowest: Option<u64>,
}

impl Reader {
    /// A reader that has all records up to `last` already.
    pub const fn after(last: u64) -> Reader {
        Reader {
            next: last.saturating_add(1),
            waited: 0,
            lost: 0,
            counts: Counts {
                read: 0,
                missed: 0,
                damaged: 0,
                anew: 0,
            },
        }
    }

    /// The number that it wants next.
    pub const fn next(&self) -> u64 {
        self.next
    }

    pub const fn counts(&self) -> Counts {
        self.counts
    }

    /// Hands out at most `most` records, by ascending number. It looks at
    /// `2 * most + 2` numbers at most, and goes over the slots' states as
    /// often at most.
    pub fn round<W: Words + ?Sized>(
        &mut self,
        words: &W,
        most: usize,
        mut each: impl FnMut(Record<'_>),
    ) -> Round {
        let slots = slots(words);
        let mut taken = 0;
        let mut anew = false;
        if slots == 0 {
            return Round { taken, more: false };
        }
        let mut copy = [0; RECORD];
        for _ in 0..most.saturating_mul(2).saturating_add(2) {
            if taken == most {
                break;
            }
            match look(words, self.next, slots, &mut copy) {
                Found::Record(length) => {
                    match record::decode(copy.get(..length).unwrap_or(&[])) {
                        Ok(written) => {
                            taken += 1;
                            self.counts.read += 1;
                            each(Record {
                                number: self.next,
                                lost: u32::try_from(self.lost).unwrap_or(u32::MAX),
                                written,
                            });
                            self.lost = 0;
                        }
                        Err(_) => self.damaged(),
                    }
                    self.next += 1;
                    continue;
                }
                Found::Nonsense => {
                    self.damaged();
                    self.next += 1;
                    continue;
                }
                Found::Nothing => {
                    self.counts.missed += 1;
                    self.lost += 1;
                    self.next += 1;
                    continue;
                }
                Found::Other => {}
            }
            let seen = self.scan(words, slots);
            if !seen.near {
                // Nothing yet, or a ring that isn't the one it was.
                if (self.next == 1 && seen.lowest.is_none()) || anew {
                    return Round { taken, more: false };
                }
                anew = true;
                self.counts.anew += 1;
                self.next = seen.lowest.unwrap_or(1);
                self.waited = 0;
                continue;
            }
            let Some(first) = seen.first else {
                return Round { taken, more: false };
            };
            // Below this the ring has gone round, and nothing is late.
            let floor = (seen.high + 1).saturating_sub(slots as u64);
            let to = if floor > self.next {
                first.min(floor)
            } else if self.waited == self.next {
                first
            } else {
                self.waited = self.next;
                return Round { taken, more: false };
            };
            self.counts.missed += to - self.next;
            self.lost += to - self.next;
            self.next = to;
        }
        Round { taken, more: true }
    }

    fn damaged(&mut self) {
        self.counts.damaged += 1;
        self.lost += 1;
    }

    /// Goes over the slots' states once.
    fn scan<W: Words + ?Sized>(&self, words: &W, slots: usize) -> Seen {
        let mut seen = Seen::default();
        let near = self.next.saturating_sub(1)..=self.next.saturating_add(JUMP);
        for slot in 0..slots {
            let word = words.load(slot * SLOT_WORDS);
            let Some(state) = State::of(word, slot, slots) else {
                continue;
            };
            let n = state.number;
            let lower = |than: Option<u64>| Some(than.map_or(n, |t| t.min(n)));
            if !state.claimed {
                seen.lowest = lower(seen.lowest);
            }
            if near.contains(&n) {
                seen.near = true;
                seen.high = seen.high.max(n);
                if !state.claimed && n > self.next {
                    seen.first = lower(seen.first);
                }
            }
        }
        seen
    }
}

/// Copies the record `number` out of its slot, if it is there and stays
/// there meanwhile.
fn look<W: Words + ?Sized>(words: &W, number: u64, slots: usize, copy: &mut [u8; RECORD]) -> Found {
    let slot = place(number, slots) * SLOT_WORDS;
    let before = words.load_acquire(slot);
    if State::of(before, slot / SLOT_WORDS, slots)
        != Some(State {
            number,
            claimed: false,
        })
    {
        return Found::Other;
    }
    let said = words.load(slot + 1);
    let length = usize::try_from(said).unwrap_or(usize::MAX);
    let octets = copy.get_mut(..length);
    let sound = octets.is_some();
    for (i, to) in octets.unwrap_or(&mut []).chunks_mut(8).enumerate() {
        let word = words.load(slot + HEAD_WORDS + i).to_le_bytes();
        to.copy_from_slice(&word[..to.len()]);
    }
    words.fence_acquire();
    if words.load(slot) != before {
        Found::Other
    } else if sound {
        Found::Record(length)
    } else if said == NO_RECORD {
        Found::Nothing
    } else {
        Found::Nonsense
    }
}
