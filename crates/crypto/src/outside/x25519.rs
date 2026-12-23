// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! X25519 (RFC 7748) as a TLS group of its own, for servers outside the
//! realm that can't do the hybrid X25519MLKEM768.
//!
//! **It has no post-quantum half.** A TLS connection made with it is open
//! to whoever records it and has a quantum computer later. ADR 0003, rule
//! 1 admits none inside the realm.
//!
//! [`SoleX25519Key`] is a type apart from [`crate::hybrid`]'s, and takes
//! randomness of its own. The hybrid still gives out no part of its
//! secret, and nothing here takes a hybrid's key. A client that offers both
//! groups gives each its own 32 octets.

use crate::x25519::{X25519PublicKey, X25519SecretKey};
use crate::{Error, SharedSecret};

/// A key's length in octets, secret or public.
pub const KEY_LEN: usize = crate::x25519::KEY_LEN;

/// The secret half of one X25519 exchange that stands alone.
///
/// It serves once: [`Self::agree`] takes it. It clears itself on drop,
/// isn't `Clone`, has no equality, and prints `..`.
pub struct SoleX25519Key(X25519SecretKey);

impl SoleX25519Key {
    /// The key from 32 octets of the entropy service, fresh for each
    /// exchange (ADR 0069, rule 3).
    pub fn from_seed(seed: &[u8; KEY_LEN]) -> Self {
        Self(X25519SecretKey::from_seed(seed))
    }

    /// The public key, which is TLS's key share for the group (RFC 9846,
    /// section 4.2.8.2).
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.0.public_key().to_bytes()
    }

    /// The secret shared with the holder of the public key `peer`.
    ///
    /// Any length but 32 octets gives [`Error::Length`], and a secret of
    /// all zeros, which a small-order key forces,
    /// [`Error::NonContributory`] (RFC 7748, section 6.1; RFC 9846, section
    /// 7.4.2).
    pub fn agree(self, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.0.diffie_hellman(&X25519PublicKey::from_bytes(peer)?)
    }
}

impl zeroize::ZeroizeOnDrop for SoleX25519Key {}

impl core::fmt::Debug for SoleX25519Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SoleX25519Key(..)")
    }
}
