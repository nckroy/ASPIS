// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What one guess of a passphrase costs, and the bounds of a stored cost.
//!
//! A cost that was read from a disk becomes a [`SealCost`] only through
//! [`SealCost::check`], and memory is reserved only for a [`SealCost`]. So a
//! hostile disk can't ask for more than 1 GiB and 10 passes.

use aspis_crypto::argon2::{Cost, Memory};

use crate::Error;

/// The least memory that is accepted, in KiB: 64 MiB.
pub const LEAST_KIB: u32 = 64 << 10;
/// The most memory that is accepted, in KiB: 1 GiB.
pub const MOST_KIB: u32 = 1 << 20;
/// The most passes that are accepted.
pub const MOST_PASSES: u32 = 10;
/// The passes of a new passphrase.
pub const NEW_PASSES: u32 = 3;
/// The memory of a new passphrase in KiB, the first that can be had: 256,
/// 128 or 64 MiB.
pub const NEW_KIB: [u32; 3] = [256 << 10, 128 << 10, 64 << 10];

/// What a program has that can take the weak cost of tests. `cargo xtask
/// check-production` looks for it in every image.
#[cfg(feature = "testing")]
pub const WEAK_COST_MARKER: &[u8; 20] = b"ASPIS-TEST-WEAK-COST";

/// Kept in a loaded section of every program that links the weak cost.
#[cfg(feature = "testing")]
#[used]
static WEAK_COST_KEPT: [u8; 20] = *WEAK_COST_MARKER;

/// A cost within the bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealCost(Cost);

impl SealCost {
    /// Judges a stored cost. It does no work and reserves nothing.
    pub fn check(memory_kib: u32, passes: u32) -> Result<Self, Error> {
        if !(LEAST_KIB..=MOST_KIB).contains(&memory_kib) || !(1..=MOST_PASSES).contains(&passes) {
            return Err(Error::Cost);
        }
        Cost::new(memory_kib, passes).map(Self).ok_or(Error::Cost)
    }

    /// 256 KiB and one pass, which stop nobody. For tests, so that a
    /// derivation takes a fraction of a millisecond.
    #[cfg(feature = "testing")]
    pub fn weak_for_tests() -> Self {
        // Whoever calls this has the marker, whatever its linker drops.
        core::hint::black_box(&WEAK_COST_KEPT);
        Self(Cost::new(256, 1).expect("at least 8 KiB and a pass"))
    }

    /// The memory in KiB.
    pub fn memory_kib(self) -> u32 {
        self.0.memory_kib()
    }

    /// The passes over the memory.
    pub fn passes(self) -> u32 {
        self.0.passes()
    }

    /// Reserves the memory. It is cleared after each derivation and on drop.
    pub fn reserve(self) -> Result<Memory, Error> {
        Ok(Memory::new(self.0)?)
    }

    pub(crate) fn argon2(self) -> Cost {
        self.0
    }
}

/// The cost of a new passphrase, with its memory: the first of [`NEW_KIB`]
/// that can be had. [`Error::OutOfMemory`] if none can.
pub fn reserve_for_new() -> Result<(SealCost, Memory), Error> {
    first_that_fits(SealCost::reserve)
}

fn first_that_fits<M>(
    mut reserve: impl FnMut(SealCost) -> Result<M, Error>,
) -> Result<(SealCost, M), Error> {
    for memory_kib in NEW_KIB {
        let cost = SealCost::check(memory_kib, NEW_PASSES)?;
        match reserve(cost) {
            Ok(memory) => return Ok((cost, memory)),
            Err(Error::OutOfMemory) => {}
            Err(e) => return Err(e),
        }
    }
    Err(Error::OutOfMemory)
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    /// With a fake in place of the allocator: a test that asked for real
    /// memory until none is left would take the machine down.
    #[test]
    fn a_new_passphrase_takes_the_most_memory_that_fits() {
        for (fits, tried) in [
            (256, &[256][..]),
            (255, &[256, 128]),
            (128, &[256, 128]),
            (127, &[256, 128, 64]),
            (64, &[256, 128, 64]),
            (63, &[256, 128, 64]),
        ] {
            let mut asked = Vec::new();
            let got = first_that_fits(|cost| {
                asked.push(cost.memory_kib() >> 10);
                assert_eq!(cost.passes(), 3);
                if cost.memory_kib() <= fits << 10 {
                    Ok(())
                } else {
                    Err(Error::OutOfMemory)
                }
            });
            assert_eq!(asked, tried, "{fits} MiB");
            match got {
                Ok((cost, ())) => assert_eq!(cost.memory_kib() >> 10, *tried.last().unwrap()),
                Err(e) => assert_eq!((e, fits), (Error::OutOfMemory, 63)),
            }
        }
    }
}
