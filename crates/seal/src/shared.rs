// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the slot's part of the crate and the disk's have in common: the
//! labels, the random values that are stored in the open, and the stack that
//! is overwritten. None of it needs a heap.

use aspis_crypto::hash::Sha3_256;
use aspis_crypto::stack;
use subtle::ConstantTimeEq;

use crate::Error;

/// A key's length in octets.
pub const KEY_LEN: usize = 32;

/// How much stack below its own frame each operation with a key overwrites,
/// in octets, and `UnlockKey::derive` twice as much. The deepest one, the
/// cipher, uses about 4 KiB in the host tests' build and in a release build,
/// and `crates/rt/tests/seal_secrets.rs` checks that it is less than half of
/// this. A caller's stack needs this much and a little more.
pub const STACK: usize = 16 << 10;

/// Runs `work` with a key, and overwrites the stack that it used. What it
/// gives has its secrets on the heap, or in a place that the caller has.
pub(crate) fn wiped<T>(work: impl FnOnce() -> T) -> T {
    stack::wiped::<STACK, T>(work)
}

/// SHA3-256 (ADR 0003, rule 3) of the parts, one after the other. Whoever
/// hashes a key begins with a label, which fixes the length of each part but
/// the last. It leaves the hash's state on the stack, from which a key can be
/// worked out: with a key only for use inside [`wiped`].
pub(crate) fn sha3(parts: &[&[u8]]) -> [u8; Sha3_256::LEN] {
    let mut hash = Sha3_256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

/// The labels. Each ends in its one zero octet, so none is the start of
/// another.
pub(crate) mod label {
    pub(crate) const DISK_WRAPPED_KEY: &[u8] = b"aspis-seal/1 disk wrapped key\0";
    pub(crate) const SLOT_IV: &[u8] = b"aspis-seal/1 slot iv\0";
    pub(crate) const SLOT_BODY_KEY: &[u8] = b"aspis-seal/1 slot body key\0";
    pub(crate) const SLOT: &[u8] = b"aspis-seal/1 slot\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const SLOT_KEY: &[u8] = b"aspis-seal/1 slot key\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const DISK_WRAPPING_KEY: &[u8] = b"aspis-seal/1 disk wrapping key\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const WRAPPING_KEY: &[u8] = b"aspis-seal/1 wrapping key\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const BODY_KEY: &[u8] = b"aspis-seal/1 body key\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const MARK_KEY: &[u8] = b"aspis-seal/1 mark key\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const MARK: &[u8] = b"aspis-seal/1 mark\0";
    #[cfg(feature = "passphrase")]
    pub(crate) const WRAPPED_KEY: &[u8] = b"aspis-seal/1 wrapped key\0";
    #[cfg(feature = "passphrase")]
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
    /// What makes the wrapping key of one envelope, or of one lock, differ
    /// from the next.
    Step,
    16
);
public_value!(
    /// A nonce of ChaCha20-Poly1305, drawn at random for each use.
    Nonce,
    12
);

/// Whether a key's octets are all zeros, in constant time.
pub(crate) fn is_zeros(octets: &[u8; KEY_LEN]) -> bool {
    octets[..].ct_eq(&[0; KEY_LEN]).into()
}

/// What a secret type promises besides clearing itself: it is compared in
/// constant time, and never printed. `octets` gives its octets.
macro_rules! unseen {
    ($name:ident $(<$life:lifetime>)?) => {
        impl subtle::ConstantTimeEq for $name $(<$life>)? {
            fn ct_eq(&self, other: &Self) -> subtle::Choice {
                self.octets()[..].ct_eq(&other.octets()[..])
            }
        }

        impl PartialEq for $name $(<$life>)? {
            fn eq(&self, other: &Self) -> bool {
                subtle::ConstantTimeEq::ct_eq(self, other).into()
            }
        }

        impl Eq for $name $(<$life>)? {}

        impl core::fmt::Debug for $name $(<$life>)? {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}
pub(crate) use unseen;

#[cfg(all(test, feature = "passphrase"))]
mod tests {
    use super::label;

    #[test]
    fn no_label_starts_another() {
        let labels = [
            label::DISK_WRAPPED_KEY,
            label::DISK_WRAPPING_KEY,
            label::SLOT_IV,
            label::SLOT_BODY_KEY,
            label::SLOT,
            label::SLOT_KEY,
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
