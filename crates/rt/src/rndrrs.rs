// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The processor's random number generator, for the entropy service's
//! sampler (ADR 0076, rule 2; C21).
//!
//! It is the register RNDRRS, which reseeds before each number. Its other
//! register, RNDR, isn't here: nobody but the entropy service has a use for
//! either, since every other program gets its randomness from the service
//! (ADR 0021), and it judges what it reads as it judges any source.

use aspis_startup_block::feature;

use crate::start::Start;

/// The right to read RNDRRS: that every core has FEAT_RNG.
///
/// Without the feature the read is an undefined instruction, which would end
/// the process. So a value of this type is made only where the startup block
/// says that the feature is there.
#[derive(Clone, Copy, Debug)]
pub struct Rndrrs(());

impl Rndrrs {
    /// None on a processor without the register.
    pub fn of(start: &Start<'_>) -> Option<Rndrrs> {
        Rndrrs::with(start.cpu_features())
    }

    /// The same, from the startup block's feature word.
    fn with(features: u64) -> Option<Rndrrs> {
        (features & feature::RNG != 0).then_some(Rndrrs(()))
    }

    /// Reads 64 bits. None when the generator has none just now, as it may at
    /// any time: whoever reads tries again, a bounded number of times.
    pub fn read(self) -> Option<u64> {
        read()
    }
}

#[cfg(target_os = "none")]
fn read() -> Option<u64> {
    let (word, there): (u64, u64);
    // SAFETY: the instruction exists: the one caller has a `Rndrrs`, which is
    // only made where every core has FEAT_RNG (`Rndrrs::with`), and EL0 may
    // read the register, which nothing in the kernel traps. It reads a system
    // register, writes the two outputs and the condition flags, which the
    // compiler takes for changed, and touches no memory and no stack. It
    // isn't `pure`, since each read gives another number. On a failure it
    // sets Z and gives 0.
    unsafe {
        core::arch::asm!(
            "mrs {word}, s3_3_c2_c4_1",
            "cset {there}, ne",
            word = out(reg) word,
            there = out(reg) there,
            options(nomem, nostack),
        );
    }
    (there != 0).then_some(word)
}

/// A host's processor may have no such register, whatever a test's startup
/// block says, so it never has a number.
#[cfg(not(target_os = "none"))]
fn read() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_with_the_feature() {
        assert!(Rndrrs::with(0).is_none());
        assert!(Rndrrs::with(!feature::RNG).is_none());
        for features in [feature::RNG, !0] {
            // A host has the type, and never a number.
            assert_eq!(Rndrrs::with(features).map(Rndrrs::read), Some(None));
        }
    }
}
