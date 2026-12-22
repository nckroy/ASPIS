// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm's fingerprint: what a person compares to know that a root is
//! the right realm's (C35).

use core::fmt;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_crypto::hash::Sha3_256;

use crate::{Hex, RealmDomain, TrustAnchor, write};

/// What the hash begins with, which names it and its version. A zero octet
/// ends it.
const LABEL: &[u8] = b"aspis.realm.fingerprint/1";

/// The fingerprint of a realm's domain and its root's key:
///
/// ```text
/// SHA3-256( "aspis.realm.fingerprint/1" ‖ 00 ‖ u16(length of the domain)
///           ‖ the domain ‖ the root's SubjectPublicKeyInfo in DER )
/// ```
///
/// It covers the key and not the certificate, so a root's certificate that
/// is made again with the same key has the same one. It is printed as 64
/// hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; Fingerprint::LEN]);

impl Fingerprint {
    /// The length in octets.
    pub const LEN: usize = 32;

    /// The fingerprint of the realm `domain` whose root has this key.
    pub fn new(domain: &RealmDomain, root: &CompositeVerifyingKey) -> Self {
        let domain = domain.as_str().as_bytes();
        let mut hash = Sha3_256::new();
        hash.update(LABEL);
        hash.update(&[0]);
        // A domain has at most 249 octets.
        hash.update(&(domain.len() as u16).to_be_bytes());
        hash.update(domain);
        hash.update(&write::key_info(&root.to_bytes()));
        Self(hash.finalize())
    }

    /// The fingerprint of the realm that `anchor` is the root of.
    pub fn of(anchor: &TrustAnchor) -> Self {
        Self::new(anchor.name().realm(), anchor.key())
    }

    /// The 32 octets.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hex(&self.0).fmt(f)
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}
