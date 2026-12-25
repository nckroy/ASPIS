// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is stored of a passphrase, and what a new one is refused for (ADR
//! 0099, rule 16, proposed).
//!
//! The rules are those of the disk's passphrase, and so is their code:
//! [`aspis_seal::Phrase`]. **Only an Argon2id hash is stored,** with its salt
//! and its cost beside it. The cost is bounded as the disk's is
//! ([`SealCost`]), before any memory is reserved for it.
//!
//! **Nothing here keeps what was typed.** It is hashed where it lies, and only
//! the check of a new one copies it, into a buffer that clears itself.

use core::fmt;

use aspis_crypto::{
    Error, Zeroizing,
    argon2::{self, Cost, KEY_LEN, Memory, SALT_LEN},
};
use aspis_interfaces::aspis::login::v1::types::Weakness;
use aspis_seal::{Phrase, SealCost, phrase::Weak};
use subtle::{Choice, ConstantTimeEq};

use crate::numbers::{COST_KIB, COST_PASSES};

/// A salt, which isn't secret.
pub type Salt = [u8; SALT_LEN];

/// What a new passphrase's hash costs. None if the numbers are out of the
/// bounds of [`SealCost`], which a test excludes.
pub fn new_cost() -> Option<SealCost> {
    SealCost::check(COST_KIB, COST_PASSES).ok()
}

/// Whether this may become somebody's passphrase.
pub fn check_new(typed: &str) -> Result<(), Weakness> {
    let mut phrase = Phrase::new();
    if !typed.chars().all(|c| phrase.push(c)) {
        return Err(Weakness::CHARACTER);
    }
    phrase.check_new().map_err(|weak| match weak {
        Weak::TooShort => Weakness::TOO_SHORT,
        Weak::TooLong => Weakness::TOO_LONG,
        Weak::FewDifferent => Weakness::FEW_DIFFERENT,
        Weak::Listed => Weakness::LISTED,
    })
}

/// A passphrase's hash. It prints nothing of itself, and clears itself.
#[derive(Clone, PartialEq, Eq)]
pub struct Hashed {
    pub(crate) salt: Salt,
    pub(crate) hash: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) cost: SealCost,
}

impl Hashed {
    /// What it cost, and what a check of it costs.
    pub fn cost(&self) -> SealCost {
        self.cost
    }

    /// Whether this is the hash, in constant time.
    pub(crate) fn is(&self, hash: &[u8; KEY_LEN]) -> Choice {
        self.hash.ct_eq(hash)
    }

    /// Whether it cost less than a new one does.
    pub(crate) fn is_cheaper_than(&self, new: SealCost) -> bool {
        self.cost.memory_kib() < new.memory_kib() || self.cost.passes() < new.passes()
    }
}

impl fmt::Debug for Hashed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hashed(..)")
    }
}

/// Argon2id of what was typed, whatever it is, in `memory`, which is cleared
/// afterwards. It needs [`argon2::STACK`] octets of stack and a little more.
pub fn derive(
    typed: &[u8],
    salt: &Salt,
    cost: SealCost,
    memory: &mut Memory,
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let cost = Cost::new(cost.memory_kib(), cost.passes()).ok_or(Error::Length)?;
    let key = argon2::derive(typed, salt, cost, memory)?;
    Ok(Zeroizing::new(*key.as_bytes()))
}
