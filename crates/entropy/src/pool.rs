// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the sources gave since the last reseed, in one running SHA-512, and
//! the bits that each of them earned for it.
//!
//! The octets hashed are, in this order: [`FIRST`], or [`NEXT`] and what the
//! last pool [carries over](CARRY); and then, for each input, its [tag](Input::tag), its length in
//! eight octets, big-endian, and the input. So no two series of inputs give
//! the same octets.
//!
//! **What is carried over is not the digest itself.** The digest makes or
//! reseeds the generator, and the running hash keeps its last octets as they
//! are until more input fills a block. Whoever read that memory could work
//! out all that the generator gave since. So the next pool gets a one-way
//! value of the digest.
//!
//! Credit is kept for each source, so that an alarm takes back what this one
//! earned and no other's. The two sums are the pool's credits: the total,
//! and that of physical sources alone.

use aspis_crypto::{Zeroizing, hash::Sha512};

use crate::{
    limits::POOL_BITS,
    source::{Kind, ROWS, USED},
};

/// What the first pool of a boot begins with.
pub const FIRST: &[u8] = b"ASPIS entropy pool, version 1, first";
/// What each later one begins with. SHA-512 of [`CARRY`] and the last digest
/// follows, so that input without credit isn't lost.
pub const NEXT: &[u8] = b"ASPIS entropy pool, version 1, next";
/// What is hashed before a digest, for the pool after it.
pub const CARRY: &[u8] = b"ASPIS entropy pool, version 1, carried over";

/// An input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Source(Kind),
    /// The seed that the firmware gave.
    Firmware,
    /// The machine's new generation ID.
    Machine,
}

impl Input {
    /// The octet that stands for it in the hash.
    pub fn tag(self) -> u8 {
        match self {
            Input::Source(kind) => kind as u8,
            Input::Firmware => 0x80,
            Input::Machine => 0x81,
        }
    }
}

/// The pool.
pub struct Pool {
    hash: Sha512,
    /// What each source of [`USED`] earned, at most [`POOL_BITS`].
    credit: [u32; ROWS],
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    pub fn new() -> Self {
        let mut hash = Sha512::new();
        hash.update(FIRST);
        Self {
            hash,
            credit: [0; ROWS],
        }
    }

    /// Mixes an input in. It earns nothing by that.
    pub fn absorb(&mut self, input: Input, octets: &[u8]) {
        self.hash.update(&[input.tag()]);
        self.hash.update(&(octets.len() as u64).to_be_bytes());
        self.hash.update(octets);
    }

    /// Credits the source of `row` with `bits`.
    pub fn earn(&mut self, row: usize, bits: u32) {
        let credit = &mut self.credit[row];
        *credit = POOL_BITS.min(credit.saturating_add(bits));
    }

    /// Takes back what the source of `row` earned.
    pub fn forfeit(&mut self, row: usize) {
        self.credit[row] = 0;
    }

    /// Takes back all credit. What was mixed in stays.
    pub fn forfeit_all(&mut self) {
        self.credit = [0; ROWS];
    }

    /// What the source of `row` has earned.
    pub fn earned(&self, row: usize) -> u32 {
        self.credit[row]
    }

    /// The credited bits, at most as many as the digest has.
    pub fn total(&self) -> u32 {
        POOL_BITS.min(self.credit.iter().sum())
    }

    /// Those from physical sources.
    pub fn physical(&self) -> u32 {
        let physical = USED.iter().zip(self.credit).filter(|(k, _)| k.physical());
        POOL_BITS.min(physical.map(|(_, credit)| credit).sum())
    }

    /// Takes the digest and all credit, and begins the next pool.
    pub fn take(&mut self) -> Zeroizing<[u8; 64]> {
        let digest = Zeroizing::new(core::mem::take(&mut self.hash).finalize());
        let mut carry = Sha512::new();
        carry.update(CARRY);
        carry.update(&digest[..]);
        let carry = Zeroizing::new(carry.finalize());
        self.hash.update(NEXT);
        self.hash.update(&carry[..]);
        self.forfeit_all();
        digest
    }
}
