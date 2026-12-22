// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Argon2id, version 1.3 (RFC 9106), which turns a passphrase into 32
//! octets of key at a chosen cost (feature `argon2`).
//!
//! The caller chooses a [`Cost`], reserves the [`Memory`] it takes, and
//! derives with [`derive()`]. The cost is only checked against the least
//! that RFC 9106 allows: whoever reads a cost from outside sets its own
//! bounds, before it reserves anything (`aspis-seal` does).
//!
//! **What is left behind.** The library, built with its `zeroize` feature
//! and blake2's, clears its first hash of the passphrase and salt. It
//! doesn't clear the octets of the first blocks or the working values of its
//! long hash, which follow from that hash by a few fast ones and so let
//! somebody test guesses without paying the cost. Nor does it clear its
//! copy of the block that it worked out last. After a single pass that is
//! the memory's last block, and the key is a hash of that. All of these are
//! on the stack. [`derive()`] therefore overwrites [`STACK`] octets of the
//! stack below it each time, and the whole memory.
//! `crates/rt/tests/argon2_stack.rs` searches a used stack for them.
//!
//! One lane alone is offered. More lanes help whoever has more cores, and
//! ASPIS derives on one.

use alloc::boxed::Box;
use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::secret::{Secret, secret_newtype};
use crate::{Error, stack};

/// The salt's length in octets, which RFC 9106, section 4 recommends.
pub const SALT_LEN: usize = 16;
/// The derived key's length in octets, which RFC 9106, section 4
/// recommends.
pub const KEY_LEN: usize = 32;

/// How much stack below its own frame [`derive()`] overwrites, in octets. A
/// derivation uses about 7 KiB in the host tests' build and 9 KiB in a
/// release build, and `crates/rt/tests/argon2_stack.rs` checks that it is
/// less than half of this. A caller's stack needs this
/// much and a little more.
pub const STACK: usize = 32 << 10;

/// What a derivation costs: memory and passes over it, on one lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    memory_kib: u32,
    passes: u32,
}

impl Cost {
    /// The least memory RFC 9106 allows with one lane, in KiB (section
    /// 3.1).
    pub const LEAST_KIB: u32 = 8;

    /// `memory_kib` KiB and `passes` passes. `None` for less than
    /// [`Self::LEAST_KIB`], or no pass.
    pub const fn new(memory_kib: u32, passes: u32) -> Option<Self> {
        if memory_kib < Self::LEAST_KIB || passes == 0 {
            return None;
        }
        Some(Self { memory_kib, passes })
    }

    /// The memory in KiB.
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// The passes over the memory.
    pub const fn passes(self) -> u32 {
        self.passes
    }
}

/// Blocks that clear themselves on drop. The memory owns them, and a test
/// lends them, so that it can look at them afterwards.
struct Blocks<B: AsMut<[Block]>>(B);

impl<B: AsMut<[Block]>> Blocks<B> {
    fn clear(&mut self) {
        self.0.as_mut().iter_mut().zeroize();
    }
}

impl<B: AsMut<[Block]>> Drop for Blocks<B> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The memory of a derivation. It is cleared after each derivation and on
/// drop.
pub struct Memory(Blocks<Vec<Block>>);

impl Memory {
    /// Reserves what `cost` takes. [`Error::OutOfMemory`] if the allocator
    /// doesn't have it.
    pub fn new(cost: Cost) -> Result<Self, Error> {
        let blocks = usize::try_from(cost.memory_kib).map_err(|_| Error::OutOfMemory)?;
        Self::of_blocks(blocks)
    }

    /// Memory of `blocks` KiB.
    fn of_blocks(blocks: usize) -> Result<Self, Error> {
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| Error::OutOfMemory)?;
        memory.resize(blocks, Block::new());
        Ok(Self(Blocks(memory)))
    }
}

impl ZeroizeOnDrop for Memory {}

impl core::fmt::Debug for Memory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Memory({} KiB, ..)", self.0.0.len())
    }
}

/// The 32 octets that Argon2id gives.
///
/// It is a secret: it clears itself on drop, isn't `Clone`, and is compared
/// in constant time. It is on the heap, so that moving it leaves no copy on
/// the stack.
pub struct DerivedKey(Box<Secret<KEY_LEN>>);

impl DerivedKey {
    /// The key's octets.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }
}

impl ConstantTimeEq for Box<Secret<KEY_LEN>> {
    fn ct_eq(&self, other: &Self) -> Choice {
        (**self).ct_eq(other)
    }
}

secret_newtype!(DerivedKey);

/// Inputs that ASPIS doesn't use, and RFC 9106's vector does.
pub(crate) struct Extra<'a> {
    pub(crate) lanes: u32,
    pub(crate) secret: &'a [u8],
    pub(crate) data: &'a [u8],
}

impl Extra<'_> {
    const NONE: Self = Self {
        lanes: 1,
        secret: &[],
        data: &[],
    };
}

/// Argon2id of `passphrase` and `salt` at `cost`, in `memory`.
///
/// The salt must be unique, and needn't be secret. [`Error::OutOfMemory`] if
/// `memory` is smaller than `cost` takes, and [`Error::Length`] for a
/// passphrase of 2^32 octets or more. `memory` is cleared in every case, and
/// so is the stack that the derivation used.
pub fn derive(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    cost: Cost,
    memory: &mut Memory,
) -> Result<DerivedKey, Error> {
    derive_with(passphrase, salt, cost, &Extra::NONE, memory)
}

/// [`derive()`], with [`Extra`] inputs.
pub(crate) fn derive_with(
    passphrase: &[u8],
    salt: &[u8],
    cost: Cost,
    extra: &Extra<'_>,
    memory: &mut Memory,
) -> Result<DerivedKey, Error> {
    let mut key = DerivedKey(Box::new(Secret::new(&[0; KEY_LEN])));
    let out = key.0.as_mut_bytes();
    let done = stack::wiped::<STACK, _>(|| run(passphrase, salt, cost, extra, memory, out));
    memory.0.clear();
    done.map(|()| key)
}

/// Runs the library, which leaves the memory full.
fn run(
    passphrase: &[u8],
    salt: &[u8],
    cost: Cost,
    extra: &Extra<'_>,
    memory: &mut Memory,
    out: &mut [u8; KEY_LEN],
) -> Result<(), Error> {
    // RFC 9106's limits. A cost keeps to them, so only the lengths can fail.
    let data = AssociatedData::new(extra.data).map_err(|_| Error::Length)?;
    let params = ParamsBuilder::new()
        .m_cost(cost.memory_kib)
        .t_cost(cost.passes)
        .p_cost(extra.lanes)
        .data(data)
        .output_len(KEY_LEN)
        .build()
        .map_err(|_| Error::Length)?;
    Argon2::new_with_secret(extra.secret, Algorithm::Argon2id, Version::V0x13, params)
        .and_then(|a| a.hash_password_into_with_memory(passphrase, salt, out, &mut memory.0.0[..]))
        .map_err(|e| match e {
            argon2::Error::MemoryTooLittle => Error::OutOfMemory,
            _ => Error::Length,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cost_below_the_least_is_none() {
        assert!(Cost::new(7, 1).is_none());
        assert!(Cost::new(8, 0).is_none());
        let least = Cost::new(8, 1).unwrap();
        assert_eq!((least.memory_kib(), least.passes()), (8, 1));
        assert!(Cost::new(u32::MAX, u32::MAX).is_some());
    }

    /// Never asks for an amount that a host might grant: macOS gives out
    /// address space without memory behind it, and filling it takes the
    /// machine down.
    #[test]
    fn memory_that_cannot_be_had_is_an_error() {
        assert_eq!(
            Memory::of_blocks(usize::MAX).err(),
            Some(Error::OutOfMemory)
        );
    }

    #[test]
    fn memory_is_cleared_after_each_derivation_at_a_weak_cost() {
        let cost = Cost::new(64, 1).unwrap();
        let mut memory = Memory::new(cost).unwrap();
        // The library alone leaves it full.
        let mut key = [0; KEY_LEN];
        run(
            b"words",
            &[1; 16],
            cost,
            &Extra::NONE,
            &mut memory,
            &mut key,
        )
        .unwrap();
        assert!(memory.0.0.iter().all(used));
        let derived = derive(b"words", &[1; 16], cost, &mut memory).unwrap();
        assert_eq!(derived.as_bytes(), &key);
        assert_eq!(memory.0.0.len(), 64);
        assert!(!memory.0.0.iter().any(used));
    }

    /// Whether anything of `block` isn't zero.
    fn used(block: &Block) -> bool {
        block.as_ref().iter().any(|w| *w != 0)
    }

    /// After a derivation the memory is clear already, so this looks at the
    /// blocks beneath it.
    #[test]
    fn blocks_are_cleared_on_drop() {
        let mut full = Block::new();
        full.as_mut().fill(u64::MAX);
        let mut blocks = [full; 3];
        let lent = Blocks(&mut blocks[..]);
        assert!(lent.0.iter().all(used));
        drop(lent);
        assert!(!blocks.iter().any(used));
    }

    #[test]
    fn too_little_memory_is_refused_at_a_weak_cost() {
        let mut memory = Memory::new(Cost::new(64, 1).unwrap()).unwrap();
        let more = Cost::new(68, 1).unwrap();
        assert_eq!(
            derive(b"words", &[1; 16], more, &mut memory).err(),
            Some(Error::OutOfMemory)
        );
        // More than the cost takes changes nothing.
        let less = Cost::new(32, 1).unwrap();
        let with_more = derive(b"words", &[1; 16], less, &mut memory).unwrap();
        let mut exact = Memory::new(less).unwrap();
        assert_eq!(
            with_more,
            derive(b"words", &[1; 16], less, &mut exact).unwrap()
        );
    }
}
