// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The witness: what the store leaves for its next run, in memory that the
//! disk and its driver can't reach (ADR 0077, rule 10).
//!
//! A restart of the storage server forgets everything, and the disk alone
//! can't say whether it is the newest state: an older one is as well sealed.
//! So the store writes down which root record it left, and how far that
//! record's log is durable. The next run in the same run of the computer
//! mounts that state or a later one, or nothing.
//!
//! | Octets | Field |
//! |---|---|
//! | 0 | the state, u8: 0 for none; 1 or 2, the place that counts; 4 more if the other place is *begun* |
//! | 1–7 | zero |
//! | 8–95 | place 1 |
//! | 96–183 | place 2 |
//!
//! A place:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–7 | the root record's generation, u64 |
//! | 8–39 | its checksum |
//! | 40–47 | the base generation of its log, u64 |
//! | 48–55 | the index that its log goes on at, u64 |
//! | 56–87 | the log's chain there |
//!
//! **A run may end between any two octets.** So a change writes the place
//! that doesn't count, and then the state, which is one octet:
//!
//! 1. What a mount finds counts before the mount writes anything.
//! 2. A root record is begun before it is written, and counts once it is
//!    flushed. In between, the disk may have it or not.
//! 3. A transaction moves the log's place once it is flushed.
//!
//! **The log's place is its end,** even while recovery is still replaying
//! the log and a root record says how far. What was durable stays so.

use core::sync::atomic::{Ordering, compiler_fence};

use crate::{
    Error, WITNESS_LEN,
    format::{
        log::Position,
        octets::{array, put, u8_at, u64_at},
        root::Root,
    },
};

const PLACES: [usize; 2] = [8, 96];
/// Added to the state while the other place is begun.
const BEGUN: u8 = 4;

/// A state of the volume: a root record, and how far its log is durable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Seen {
    generation: u64,
    checksum: [u8; 32],
    base: u64,
    index: u64,
    chain: [u8; 32],
}

impl Seen {
    /// This root record, with a log that goes on at `log`.
    pub(crate) fn new(root: &Root, log: &Position) -> Self {
        Self {
            generation: root.fields().generation,
            checksum: root.checksum(),
            base: log.base,
            index: log.index,
            chain: log.chain,
        }
    }

    /// Whether this is the root record that was seen.
    pub(crate) fn is_of(&self, root: &Root) -> bool {
        (self.generation, self.checksum) == (root.fields().generation, root.checksum())
    }

    /// Whether this is where the log was seen to go on.
    pub(crate) fn is_at(&self, log: &Position) -> bool {
        (self.base, self.index, self.chain) == (log.base, log.index, log.chain)
    }
}

/// Whether a run of the store can have left these octets, or none has, and
/// they are zeros. A mount refuses others as `Invalid`, and says that of too
/// little memory as well. So who has to tell the two apart asks first.
pub fn is_witness(octets: &[u8; WITNESS_LEN]) -> bool {
    matches!(u8_at(octets, 0), 0 | 1 | 2 | 5 | 6)
}

/// The witness's octets.
pub(crate) struct Witness<'m>(&'m mut [u8; WITNESS_LEN]);

impl<'m> Witness<'m> {
    pub(crate) fn new(octets: &'m mut [u8; WITNESS_LEN]) -> Self {
        Self(octets)
    }

    fn state(&self) -> u8 {
        u8_at(self.0, 0)
    }

    fn set_state(&mut self, state: u8) {
        // The place is there before the state says so, and the state before
        // whatever comes next.
        compiler_fence(Ordering::SeqCst);
        put(self.0, 0, &[state]);
        compiler_fence(Ordering::SeqCst);
    }

    /// The place that counts, and the other one.
    fn places(&self) -> Option<(usize, usize)> {
        let [first, second] = PLACES;
        match self.state() & !BEGUN {
            1 => Some((first, second)),
            2 => Some((second, first)),
            _ => None,
        }
    }

    fn get(&self, at: usize) -> Seen {
        Seen {
            generation: u64_at(self.0, at),
            checksum: array(self.0, at + 8),
            base: u64_at(self.0, at + 40),
            index: u64_at(self.0, at + 48),
            chain: array(self.0, at + 56),
        }
    }

    fn set(&mut self, at: usize, seen: &Seen) {
        put(self.0, at, &seen.generation.to_be_bytes());
        put(self.0, at + 8, &seen.checksum);
        put(self.0, at + 40, &seen.base.to_be_bytes());
        put(self.0, at + 48, &seen.index.to_be_bytes());
        put(self.0, at + 56, &seen.chain);
    }

    /// What the volume may be: the state that is begun, if one is, and the
    /// one that counts. `None` if no run left any. `Invalid` if this is no
    /// witness.
    pub(crate) fn read(&self) -> Result<Option<(Option<Seen>, Seen)>, Error> {
        match (self.state(), self.places()) {
            (0, _) => Ok(None),
            (1 | 2, Some((counts, _))) => Ok(Some((None, self.get(counts)))),
            (5 | 6, Some((counts, other))) => Ok(Some((Some(self.get(other)), self.get(counts)))),
            _ => Err(Error::Invalid),
        }
    }

    /// The volume is about to become this. If another state was begun, it is
    /// given up.
    pub(crate) fn begin(&mut self, seen: &Seen) {
        let state = self.state() & !BEGUN;
        if self.state() != state {
            self.set_state(state);
        }
        // Without a place that counts, there is none to go back to.
        let Some((_, other)) = self.places() else {
            return;
        };
        self.set(other, seen);
        self.set_state(state | BEGUN);
    }

    /// The state that was begun is durable, so it counts.
    pub(crate) fn settle(&mut self) {
        match self.state() {
            5 => self.set_state(2),
            6 => self.set_state(1),
            _ => {}
        }
    }

    /// The volume is this.
    pub(crate) fn note(&mut self, seen: &Seen) {
        if self.places().is_none() {
            let [first, _] = PLACES;
            self.set(first, seen);
            self.set_state(1);
            return;
        }
        self.begin(seen);
        self.settle();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn seen(n: u8) -> Seen {
        Seen {
            generation: n.into(),
            checksum: [n; 32],
            base: n.into(),
            index: 0,
            chain: [n; 32],
        }
    }

    #[test]
    fn a_place_counts_once_it_is_settled() {
        let mut octets = [0; WITNESS_LEN];
        let mut w = Witness::new(&mut octets);
        assert_eq!(w.read(), Ok(None));
        w.note(&seen(1));
        assert_eq!(w.read(), Ok(Some((None, seen(1)))));
        w.begin(&seen(2));
        assert_eq!(w.read(), Ok(Some((Some(seen(2)), seen(1)))));
        w.settle();
        assert_eq!(w.read(), Ok(Some((None, seen(2)))));
        // A state that was begun and never settled is given up.
        w.begin(&seen(3));
        w.begin(&seen(4));
        assert_eq!(w.read(), Ok(Some((Some(seen(4)), seen(2)))));
        w.note(&seen(5));
        assert_eq!(w.read(), Ok(Some((None, seen(5)))));
        assert!(octets[1..8].iter().all(|&o| o == 0));
    }

    /// A run may end between any two octets of a change. Then the place that
    /// counted before still counts, or the new one does.
    #[test]
    fn a_run_that_ends_within_a_change() {
        let mut before = [0; WITNESS_LEN];
        let mut w = Witness::new(&mut before);
        w.note(&seen(1));
        for n in 2..9 {
            // The last one may have been begun and never settled.
            for begun in [false, true] {
                let mut w = Witness::new(&mut before);
                if begun {
                    w.begin(&seen(99));
                }
                let counts = w.read().unwrap().unwrap().1;
                let mut after = before;
                Witness::new(&mut after).begin(&seen(n));
                // The first octet to change is the state's, if another
                // place was begun. Then the place changes, and then the
                // state again.
                let mut torn = before;
                torn[0] &= !BEGUN;
                for at in 1..WITNESS_LEN {
                    torn[at] = after[at];
                    let read = Witness::new(&mut torn).read();
                    assert_eq!(read, Ok(Some((None, counts))));
                }
                torn[0] = after[0];
                assert_eq!(torn, after);
                let read = Witness::new(&mut after).read();
                assert_eq!(read, Ok(Some((Some(seen(n)), counts))));
            }
            Witness::new(&mut before).note(&seen(n));
        }
    }

    /// What an unknown state says is nobody's guess.
    #[test]
    fn an_unknown_state_is_refused() {
        for state in 0..=u8::MAX {
            let mut octets = [0; WITNESS_LEN];
            octets[0] = state;
            let read = Witness::new(&mut octets).read();
            assert_eq!(read.is_ok(), [0, 1, 2, 5, 6].contains(&state), "{state}");
            assert_eq!(read.is_ok(), is_witness(&octets), "{state}");
        }
    }

    /// A root record is known by its checksum too. Two records of one
    /// generation, of which each keeps the same log up to the same place,
    /// are two states: two recoveries of one image write such a pair.
    #[test]
    fn a_record_is_known_by_its_checksum_too() {
        use crate::format::root::{ROOT_LEN, Root};
        const CHECKSUM: usize = ROOT_LEN - 32;
        let mut root = std::boxed::Box::new(Root::ZERO);
        root.octets_mut()[CHECKSUM..].fill(5);
        // It keeps a log up to a place. A log of its own would begin with
        // its checksum.
        root.octets_mut()[191] = 7;
        let log = root.log();
        assert_eq!(log.index, 7);
        let seen = Seen::new(&root, &log);
        assert!(seen.is_of(&root) && seen.is_at(&log));
        for at in CHECKSUM..ROOT_LEN {
            root.octets_mut()[at] ^= 1;
            assert_eq!(root.log(), log);
            assert!(!seen.is_of(&root), "octet {at}");
            root.octets_mut()[at] ^= 1;
        }
        // And by its generation.
        root.octets_mut()[63] ^= 1;
        assert!(root.fields().generation == 1 && !seen.is_of(&root));
    }
}
