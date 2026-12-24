// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Shared memory, as words of 64 bits that two processes use at once.
//!
//! Every access is atomic, since the other side may write at any moment and
//! is trusted by neither. The names say what order each access gives, as
//! Rust's memory model has it. `ring`'s documentation says why each is
//! there.

use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};

/// Words of 64 bits in memory that is shared with another process.
///
/// `[AtomicU64]` is the plain one. A program's own is a mapping that it has
/// from its start on or gets later: until then [`Words::count`] is 0. An
/// index past the count reads as 0, and a write there does nothing.
pub trait Words {
    /// How many words there are. 0 while there is no memory.
    fn count(&self) -> usize;
    /// Reads a word, in no order with other words.
    fn load(&self, at: usize) -> u64;
    /// Reads a word. What was written before the [`Words::store_release`]
    /// whose value it reads is seen by every later read.
    fn load_acquire(&self, at: usize) -> u64;
    /// Writes a word, in no order with other words.
    fn store(&self, at: usize, to: u64);
    /// Writes a word after everything that was written before.
    fn store_release(&self, at: usize, to: u64);
    /// Writes `to` if the word is `from`, in one step, as
    /// [`Words::load_acquire`] and [`Words::store`] in one. True if it did.
    fn claim(&self, at: usize, from: u64, to: u64) -> bool;
    /// Adds to a word in one step, in no order with other words.
    fn add(&self, at: usize, n: u64);
    /// What was read before it is read before anything that comes after. If
    /// one of those reads saw a write that came after a
    /// [`Words::fence_release`], what was written before that fence is seen
    /// from here on.
    fn fence_acquire(&self) {
        fence(Acquire);
    }
    /// What was written before it is written before anything that comes
    /// after.
    fn fence_release(&self) {
        fence(Release);
    }
}

impl Words for [AtomicU64] {
    fn count(&self) -> usize {
        self.len()
    }

    fn load(&self, at: usize) -> u64 {
        self.get(at).map_or(0, |w| w.load(Relaxed))
    }

    fn load_acquire(&self, at: usize) -> u64 {
        self.get(at).map_or(0, |w| w.load(Acquire))
    }

    fn store(&self, at: usize, to: u64) {
        if let Some(w) = self.get(at) {
            w.store(to, Relaxed);
        }
    }

    fn store_release(&self, at: usize, to: u64) {
        if let Some(w) = self.get(at) {
            w.store(to, Release);
        }
    }

    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        self.get(at)
            .is_some_and(|w| w.compare_exchange(from, to, Acquire, Relaxed).is_ok())
    }

    fn add(&self, at: usize, n: u64) {
        if let Some(w) = self.get(at) {
            w.fetch_add(n, Relaxed);
        }
    }
}

impl<const N: usize> Words for [AtomicU64; N] {
    fn count(&self) -> usize {
        N
    }

    fn load(&self, at: usize) -> u64 {
        self.as_slice().load(at)
    }

    fn load_acquire(&self, at: usize) -> u64 {
        self.as_slice().load_acquire(at)
    }

    fn store(&self, at: usize, to: u64) {
        self.as_slice().store(at, to);
    }

    fn store_release(&self, at: usize, to: u64) {
        self.as_slice().store_release(at, to);
    }

    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        self.as_slice().claim(at, from, to)
    }

    fn add(&self, at: usize, n: u64) {
        self.as_slice().add(at, n);
    }
}

impl<T: Words + ?Sized> Words for &T {
    fn count(&self) -> usize {
        T::count(self)
    }

    fn load(&self, at: usize) -> u64 {
        T::load(self, at)
    }

    fn load_acquire(&self, at: usize) -> u64 {
        T::load_acquire(self, at)
    }

    fn store(&self, at: usize, to: u64) {
        T::store(self, at, to);
    }

    fn store_release(&self, at: usize, to: u64) {
        T::store_release(self, at, to);
    }

    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        T::claim(self, at, from, to)
    }

    fn add(&self, at: usize, n: u64) {
        T::add(self, at, n);
    }

    fn fence_acquire(&self) {
        T::fence_acquire(self);
    }

    fn fence_release(&self) {
        T::fence_release(self);
    }
}

/// 32 octets as four words, little-endian: a name of the front end's.
pub(crate) fn to_words(octets: &[u8; 32]) -> [u64; 4] {
    let mut words = [0; 4];
    for (to, from) in words.iter_mut().zip(octets.as_chunks().0) {
        *to = u64::from_le_bytes(*from);
    }
    words
}

/// The octets of four words.
pub(crate) fn to_octets(words: [u64; 4]) -> [u8; 32] {
    let mut octets = [0; 32];
    for (to, from) in octets.as_chunks_mut().0.iter_mut().zip(words) {
        *to = from.to_le_bytes();
    }
    octets
}
