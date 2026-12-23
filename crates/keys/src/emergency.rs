// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The emergency public key of a node (ADR 0098, rule 3): copies of crashed
//! servers' memory are encrypted to it. Its private half is the
//! [`EmergencySecret`](crate::EmergencySecret) in the realm's root key file.
//!
//! It is no secret. But whoever could put another one in its place could read
//! every later copy. So `certify_node` takes no key, only the digest of one
//! that the service has: from the root key's session that ended last, or in the
//! slot. **That keeps out whoever may only certify.** Whoever also has a session
//! of `aspis.keys.root` can `open` a file of their own there. The service can't
//! tell it from the realm's, since it doesn't know the realm's root. So each
//! change of a stored key is a note for the log
//! ([`Note::OtherEmergency`](crate::world::Note::OtherEmergency)).

use alloc::vec::Vec;

use aspis_crypto::{
    hash,
    xwing::{self, XWingPublicKey},
};
use aspis_x509::RealmDomain;

/// An emergency public key's length, in octets.
pub const EMERGENCY_KEY_LEN: usize = xwing::PUBLIC_KEY_LEN;

const DIGEST_LEN: usize = 32;

/// The SHA3-256 of an emergency public key.
pub type EmergencyDigest = [u8; DIGEST_LEN];

/// An X-Wing public key, with its digest.
#[derive(Clone, PartialEq, Eq)]
pub struct EmergencyKey {
    octets: Vec<u8>,
    digest: EmergencyDigest,
}

impl EmergencyKey {
    /// The key from its octets, or None if they are no public key: their
    /// number isn't [`EMERGENCY_KEY_LEN`], or a coefficient isn't reduced.
    pub fn new(octets: &[u8]) -> Option<Self> {
        XWingPublicKey::from_bytes(octets).ok()?;
        Some(Self {
            octets: octets.to_vec(),
            digest: hash::sha3_256(octets),
        })
    }

    /// The octets, to be written into the slot and given to whoever encrypts.
    pub fn octets(&self) -> &[u8] {
        &self.octets
    }

    /// Their SHA3-256.
    pub const fn digest(&self) -> &EmergencyDigest {
        &self.digest
    }
}

/// What the slot has: a key, and the realm that it was given for. **Whoever
/// founded that realm opens what is encrypted to the key,** so a node that
/// joins another one must not keep it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Emergency {
    /// The realm.
    pub realm: RealmDomain,
    /// The key.
    pub key: EmergencyKey,
}

/// It shows the first octets of the digest.
impl core::fmt::Debug for EmergencyKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let first = self.digest.first_chunk().map(|c| u64::from_be_bytes(*c));
        write!(f, "EmergencyKey({:016x}..)", first.unwrap_or_default())
    }
}
