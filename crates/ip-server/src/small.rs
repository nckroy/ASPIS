// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A short list, the random octets for the stack, and the limit on lines
//! for the log.

use aspis_crypto::hash::Sha3_256;

/// At most `N` of something, in order.
#[derive(Clone, Copy, Debug)]
pub(crate) struct List<T, const N: usize> {
    all: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> List<T, N> {
    /// An empty one. Nobody sees what it is filled with.
    pub(crate) const fn empty(filled: T) -> Self {
        List {
            all: [filled; N],
            len: 0,
        }
    }
}

impl<T: Copy + Default, const N: usize> List<T, N> {
    pub(crate) fn new() -> Self {
        List::empty(T::default())
    }

    /// The first `N` of them.
    pub(crate) fn of(items: impl Iterator<Item = T>) -> Self {
        let mut list = List::new();
        for item in items.take(N) {
            list.push(item);
        }
        list
    }

    /// Whether there was room.
    pub(crate) fn push(&mut self, item: T) -> bool {
        match self.all.get_mut(self.len) {
            Some(to) => {
                *to = item;
                self.len += 1;
                true
            }
            None => false,
        }
    }

    pub(crate) fn as_slice(&self) -> &[T] {
        self.all.get(..self.len).unwrap_or_default()
    }

    /// Takes the first `n` away, or all if there are fewer.
    pub(crate) fn take_first(&mut self, n: usize) {
        let n = n.min(self.len);
        self.all.copy_within(n.., 0);
        self.len -= n;
    }
}

/// Random octets from one draw of the entropy service's.
///
/// A draw for each timer would let a slow entropy service hold the network
/// up. So each 32 octets are SHA3-256 of a state, and another hash gives the
/// next state. Who learns some of them learns neither the others nor the
/// state.
///
/// **It is over at a restore,** since two copies of one machine would go on
/// with the same octets (ADR 0076, rule 8). The worker looks for one before
/// each draw, and begins another chain with new octets
/// ([`Machine::fresh`](crate::Machine::fresh)).
pub(crate) struct Chain([u8; 32]);

impl Chain {
    pub(crate) fn new(seed: &[u8; 32]) -> Self {
        Chain(*seed)
    }

    pub(crate) fn draw(&mut self) -> [u8; 32] {
        let hash = |label: &[u8]| {
            let mut hash = Sha3_256::new();
            hash.update(label);
            hash.update(&self.0);
            hash.finalize()
        };
        let octets = hash(b"aspis-ip-server octets 1");
        self.0 = hash(b"aspis-ip-server state 1");
        octets
    }
}

/// Without its state.
impl core::fmt::Debug for Chain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Chain")
    }
}

/// At most `N` lines in any minute: the times of the last `N`.
#[derive(Clone, Debug)]
pub(crate) struct Lines<const N: usize> {
    times: [Option<u64>; N],
    /// The place of the earliest.
    first: usize,
}

impl<const N: usize> Lines<N> {
    pub(crate) const fn new() -> Self {
        Lines {
            times: [None; N],
            first: 0,
        }
    }

    /// Counts a line, if one may go now.
    pub(crate) fn allow(&mut self, now: u64, minute: u64) -> bool {
        let Some(earliest) = self.times.get_mut(self.first) else {
            return false;
        };
        let may = earliest.is_none_or(|at| at.saturating_add(minute) <= now);
        if may {
            *earliest = Some(now);
            self.first = (self.first + 1) % N;
        }
        may
    }
}
