// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The keys, how each is derived, and the random values beside them.

use alloc::boxed::Box;
use core::fmt;

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_crypto::argon2::{DerivedKey, Memory, derive};
use aspis_crypto::hash::Sha3_256;
use aspis_crypto::stack;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, SealCost};

/// A key's length in octets.
pub const KEY_LEN: usize = 32;

/// How much stack below its own frame each operation with a key overwrites,
/// in octets, and [`UnlockKey::derive`] twice as much. The deepest one, the
/// cipher, uses about 4 KiB in the host tests' build and in a release build,
/// and `crates/rt/tests/seal_secrets.rs` checks that it is less than half of
/// this. A caller's stack needs this much and a little more.
pub const STACK: usize = 16 << 10;

/// Runs `work` with a key, and overwrites the stack that it used. What it
/// gives has its secrets on the heap.
pub(crate) fn wiped<T>(work: impl FnOnce() -> T) -> T {
    stack::wiped::<STACK, T>(work)
}

/// The labels. Each ends in its one zero octet, so none is the start of
/// another.
pub(crate) mod label {
    pub(crate) const WRAPPING_KEY: &[u8] = b"aspis-seal/1 wrapping key\0";
    pub(crate) const BODY_KEY: &[u8] = b"aspis-seal/1 body key\0";
    pub(crate) const MARK_KEY: &[u8] = b"aspis-seal/1 mark key\0";
    pub(crate) const MARK: &[u8] = b"aspis-seal/1 mark\0";
    pub(crate) const WRAPPED_KEY: &[u8] = b"aspis-seal/1 wrapped key\0";
    pub(crate) const BODY: &[u8] = b"aspis-seal/1 body\0";
}

/// Defines a random value that is stored in the open.
macro_rules! public_value {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        ///
        /// It isn't secret. Zeros are refused, since they mean that nobody
        /// drew it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Its length in octets.
            pub const LEN: usize = $len;

            /// The value from its octets. [`Error::Zero`] for zeros.
            pub fn new(octets: [u8; $len]) -> Result<Self, Error> {
                if octets == [0; $len] {
                    return Err(Error::Zero);
                }
                Ok(Self(octets))
            }

            /// Its octets.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }
    };
}

public_value!(
    /// What makes the unlock key of one passphrase differ between nodes. It
    /// changes only with the passphrase.
    Salt,
    16
);
public_value!(
    /// What makes the wrapping key of one envelope differ from the next.
    Step,
    16
);
public_value!(
    /// A nonce of ChaCha20-Poly1305, drawn at random for each use.
    Nonce,
    12
);

/// 32 secret octets on the heap, cleared on drop.
struct Octets(Box<[u8; KEY_LEN]>);

impl Octets {
    fn zeros() -> Self {
        Self(Box::new([0; KEY_LEN]))
    }

    /// A copy of `octets`. [`Error::Zero`] for zeros.
    fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        if bool::from(octets[..].ct_eq(&[0; KEY_LEN])) {
            return Err(Error::Zero);
        }
        let mut own = Self::zeros();
        own.0.copy_from_slice(octets);
        Ok(own)
    }
}

impl Drop for Octets {
    fn drop(&mut self) {
        self.0[..].zeroize();
    }
}

/// SHA3-256 (ADR 0003, rule 3) of the label, then `key`, then `more`, whose
/// length the label fixes. It leaves the hash's state on the stack, from which
/// `key` can be worked out: only for use inside [`wiped`].
fn derived(label: &[u8], key: &[u8; KEY_LEN], more: &[u8]) -> Octets {
    let mut hash = Sha3_256::new();
    for part in [label, key, more] {
        hash.update(part);
    }
    let mut out = Octets::zeros();
    out.0.copy_from_slice(&hash.finalize());
    out
}

/// What each secret type promises: cleared on drop, compared in constant
/// time, never printed.
macro_rules! secret {
    ($name:ident) => {
        impl ZeroizeOnDrop for $name {}

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.octets()[..].ct_eq(&other.octets()[..])
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

/// What Argon2id makes of the passphrase. It lasts from one change of the
/// passphrase to the next, and wraps nothing itself.
///
/// Its octets can't be had: only wrapping keys come out of it.
pub struct UnlockKey(DerivedKey);

impl UnlockKey {
    /// Derives it. This is the slow part: about half a second on a fast
    /// machine at the cost of a new passphrase.
    pub fn derive(
        passphrase: &[u8],
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Self, Error> {
        let key = derive(passphrase, salt.as_bytes(), cost.argon2(), memory)?;
        Ok(Self(key))
    }

    /// The wrapping key of the envelope with this step.
    pub fn wrapping_key(&self, step: &Step) -> WrappingKey {
        WrappingKey(wiped(|| {
            derived(label::WRAPPING_KEY, self.octets(), step.as_bytes())
        }))
    }

    fn octets(&self) -> &[u8; KEY_LEN] {
        self.0.as_bytes()
    }
}

secret!(UnlockKey);

/// The key that one envelope's data key is wrapped under.
pub struct WrappingKey(Octets);

impl WrappingKey {
    /// The key from its octets, as [`crate::page`] hands them on.
    /// [`Error::Zero`] for zeros.
    pub fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        Ok(Self(Octets::new(octets)?))
    }

    pub(crate) fn octets(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }

    /// Only for use inside [`wiped`].
    pub(crate) fn cipher(&self) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(self.octets())
    }
}

secret!(WrappingKey);

/// The random key of one boot's records.
pub struct DataKey(Octets);

impl DataKey {
    /// The key from 32 random octets. [`Error::Zero`] for zeros.
    pub fn new(octets: &[u8; KEY_LEN]) -> Result<Self, Error> {
        Ok(Self(Octets::new(octets)?))
    }

    /// Room for the octets that an unwrapping writes.
    pub(crate) fn unwrap_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut octets = Octets::zeros();
        fill(&mut octets.0[..])?;
        Self::new(&octets.0)
    }

    pub(crate) fn octets(&self) -> &[u8; KEY_LEN] {
        &self.0.0
    }

    /// Only for use inside [`wiped`].
    pub(crate) fn body_cipher(&self) -> ChaCha20Poly1305Key {
        ChaCha20Poly1305Key::from_bytes(&derived(label::BODY_KEY, self.octets(), &[]).0)
    }

    /// The mark of `record`. Only for use inside [`wiped`].
    pub(crate) fn mark(&self, record: &[u8]) -> [u8; Sha3_256::LEN] {
        let key = derived(label::MARK_KEY, self.octets(), &[]);
        let mut hash = Sha3_256::new();
        for part in [label::MARK, &key.0[..], record] {
            hash.update(part);
        }
        hash.finalize()
    }
}

secret!(DataKey);

#[cfg(test)]
mod tests {
    use super::label;

    #[test]
    fn no_label_starts_another() {
        let labels = [
            label::WRAPPING_KEY,
            label::BODY_KEY,
            label::MARK_KEY,
            label::MARK,
            label::WRAPPED_KEY,
            label::BODY,
        ];
        for (i, a) in labels.iter().enumerate() {
            assert_eq!(a.iter().position(|o| *o == 0), Some(a.len() - 1));
            assert!(a.is_ascii());
            for b in &labels[i + 1..] {
                assert!(!a.starts_with(b) && !b.starts_with(a));
            }
        }
    }
}
