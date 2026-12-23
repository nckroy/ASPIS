// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which of the node's RAM originals the root server uses for what (C19).
//!
//! An **original** is a piece of untyped memory as the kernel gives it at
//! boot, of at most 64 MiB. They go three ways:
//!
//! 1. **the bank**, one original of at least [`BANK_MIN_BITS`]: half of it
//!    for the entries' service jobs, half for the root server's own objects
//!    and the hardware's tables;
//! 2. **the store's**, which back the pages of every job;
//! 3. **the rest**, which stay untouched, for the memory server's pool
//!    (ADR 0074, rule 2).

use crate::check::{BANK_BITS, BATCH_PAGES, FLOOR_PAGES, MIN_LOW_WATERMARK_PAGES};

/// The least size of the bank, as a power of two in octets: two halves of
/// 2^[`BANK_BITS`].
pub const BANK_MIN_BITS: u8 = BANK_BITS + 1;

/// The bits of a page.
const PAGE_BITS: u8 = 12;

/// The RAM originals nobody has yet, by their places in the startup block:
/// each one's size as a power of two, or 0.
#[derive(Clone, Debug)]
pub struct Originals<const N: usize>([u8; N]);

impl<const N: usize> Originals<N> {
    /// Those of a startup block, which gives each piece's size and whether
    /// it is device memory. No more than `N` are looked at.
    pub fn of(pieces: impl Iterator<Item = (u8, bool)>) -> Originals<N> {
        let mut all = Originals([0; N]);
        for (to, (bits, device)) in all.0.iter_mut().zip(pieces) {
            if !device {
                *to = bits;
            }
        }
        all
    }

    /// Those that nobody has: each one's place and size.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (usize, u8)> + '_ {
        let all = self.0.iter().copied().enumerate();
        all.filter(|&(_, bits)| bits != 0)
    }

    /// The size of the one at `place`, if nobody has it.
    pub fn at(&self, place: usize) -> Option<u8> {
        self.0.get(place).copied().filter(|&bits| bits != 0)
    }

    /// Leaves only the `n` largest, the first ones on a tie.
    pub fn keep_largest(&mut self, n: usize) {
        let mut kept = Originals([0; N]);
        for _ in 0..n {
            let largest = self.iter().rev().max_by_key(|&(_, b)| b);
            let Some((place, bits)) = largest else {
                break;
            };
            for (all, bits) in [(&mut *self, 0), (&mut kept, bits)] {
                if let Some(b) = all.0.get_mut(place) {
                    *b = bits;
                }
            }
        }
        *self = kept;
    }

    /// Whether some of them, each once, have `pages` pages in all. Each size
    /// divides every larger one, so what the larger ones leave is what the
    /// smaller ones must make up.
    pub fn adds_up(&self, pages: u64) -> bool {
        let left = (0..64).rev().fold(pages, |left, bits| {
            let of_size = self.iter().filter(|&(_, b)| b == bits).count() as u64;
            let one = self::pages(bits);
            let taken = left.checked_div(one).unwrap_or(0).min(of_size);
            left - taken * one
        });
        left == 0
    }

    /// The smallest of at least `bits`, the first such on a tie, and then
    /// nobody else's.
    fn take(&mut self, bits: u8) -> Option<(usize, u8)> {
        let fit = self.iter().filter(|&(_, b)| b >= bits);
        let (place, bits) = fit.min_by_key(|&(_, b)| b)?;
        if let Some(b) = self.0.get_mut(place) {
            *b = 0;
        }
        Some((place, bits))
    }

    /// Takes the bank: the smallest that is large enough.
    pub fn take_bank(&mut self) -> Option<(usize, u8)> {
        self.take(BANK_MIN_BITS)
    }

    /// Takes the next original for a store that is `pages` pages short: the
    /// smallest that covers them, or else the largest there is. So the store
    /// gets few, and the last one is no larger than it must be.
    pub fn take_for(&mut self, pages: u64) -> Option<(usize, u8)> {
        let bits = pages.max(1).checked_next_power_of_two();
        let bits = bits.map_or(u8::MAX, |p| p.trailing_zeros() as u8 + PAGE_BITS);
        let largest = self.iter().map(|(_, b)| b).max()?;
        self.take(bits.min(largest))
    }
}

/// The free pages that the root server's own lending leaves the root job (ADR
/// 0074, rule 10). `served`: whether the memory server serves, which has
/// promised [`BATCH_PAGES`] of those to each job that it knows, and to each
/// that comes later.
pub const fn floor(served: bool) -> u64 {
    if served {
        MIN_LOW_WATERMARK_PAGES as u64
    } else {
        FLOOR_PAGES
    }
}

/// The same for a job that is about to start and asks for `asked` pages. The
/// memory server's promise is for it too, so its first pages may come from
/// there.
pub fn floor_of_new(served: bool, asked: u64) -> u64 {
    let promised = if served { asked.min(BATCH_PAGES) } else { 0 };
    floor(served) - promised
}

/// The pages of an original of `2^bits` octets.
pub fn pages(bits: u8) -> u64 {
    1u64.checked_shl(u32::from(bits.saturating_sub(PAGE_BITS)))
        .unwrap_or(0)
}
