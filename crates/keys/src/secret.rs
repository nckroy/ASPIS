// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Octets that clear themselves on drop, and print as `..`.
//!
//! Each is on the heap, in place from the start. So moving one moves a
//! pointer, and leaves no copy on the stack.

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use aspis_crypto::{
    Zeroizing, aead,
    composite::{CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN},
};

/// `N` secret octets.
struct Secret<const N: usize>(Box<Zeroizing<[u8; N]>>);

impl<const N: usize> Secret<N> {
    fn zeros() -> Self {
        Self(Box::new(Zeroizing::new([0; N])))
    }

    fn copied(from: &[u8]) -> Option<Self> {
        let from: &[u8; N] = from.try_into().ok()?;
        let mut out = Self::zeros();
        out.0.copy_from_slice(from);
        Some(out)
    }
}

/// The octets of a composite private key: ML-DSA-65's seed, then RSA's
/// primes (ADR 0069, rule 4).
pub struct PrivateKey(Secret<PRIVATE_KEY_LEN>);

impl PrivateKey {
    /// A copy of `octets`, or None unless there are 416.
    pub fn copied(octets: &[u8]) -> Option<Self> {
        Secret::copied(octets).map(Self)
    }

    /// The octets of an open key.
    pub fn of(key: &CompositeSigningKey) -> Self {
        let mut out = Secret::zeros();
        out.0.copy_from_slice(&key.to_bytes()[..]);
        Self(out)
    }

    /// The octets, to be written into a record.
    pub fn octets(&self) -> &[u8; PRIVATE_KEY_LEN] {
        &self.0.0
    }

    pub(crate) fn zeros() -> Self {
        Self(Secret::zeros())
    }

    /// The same key again, for a slot that takes this one's place.
    pub(crate) fn again(&self) -> Self {
        let mut out = Self::zeros();
        out.octets_mut().copy_from_slice(self.octets());
        out
    }

    pub(crate) fn octets_mut(&mut self) -> &mut [u8; PRIVATE_KEY_LEN] {
        &mut self.0.0
    }

    /// Whether it is this key. It looks at every octet, wherever they differ.
    pub(crate) fn is(&self, other: &Self) -> bool {
        let pairs = self.octets().iter().zip(other.octets());
        pairs.fold(0, |all, (a, b)| all | (a ^ b)) == 0
    }

    /// The key, ready to sign, if it is the one that `public_key` belongs
    /// to. It takes about 160 KiB of heap.
    pub(crate) fn open(&self, public_key: &[u8]) -> Option<Box<CompositeSigningKey>> {
        let public_key = CompositeVerifyingKey::from_bytes(public_key).ok()?;
        CompositeSigningKey::from_bytes(self.octets(), &public_key)
            .ok()
            .map(Box::new)
    }
}

/// The key that one row's private key is encrypted under.
pub struct WrappingKey(Secret<{ aead::KEY_LEN }>);

impl WrappingKey {
    /// The key from 32 fresh octets of the entropy service. Zeros are
    /// refused, so that a buffer nobody filled can't become a key (ADR 0069,
    /// rule 3).
    pub fn new(octets: &[u8; aead::KEY_LEN]) -> Option<Self> {
        Self::copied(octets)
    }

    pub(crate) fn copied(octets: &[u8]) -> Option<Self> {
        let all = octets.iter().fold(0, |all, b| all | b);
        if all == 0 {
            return None;
        }
        Secret::copied(octets).map(Self)
    }

    /// The same key again, for a slot that keeps it.
    pub(crate) fn again(&self) -> Self {
        let mut out = Secret::zeros();
        out.0.copy_from_slice(&self.octets()[..]);
        Self(out)
    }

    pub(crate) fn octets(&self) -> &[u8; aead::KEY_LEN] {
        &self.0.0
    }

    pub(crate) fn cipher(&self) -> aead::ChaCha20Poly1305Key {
        aead::ChaCha20Poly1305Key::from_bytes(self.octets())
    }
}

/// The key that a realm's root key is saved under. It is in no file, and
/// whoever has it and the file has the root key.
pub struct RecoveryKey(WrappingKey);

impl RecoveryKey {
    /// The key from 32 octets: fresh ones of the entropy service, or those
    /// that somebody kept. Zeros are refused.
    pub fn new(octets: &[u8; aead::KEY_LEN]) -> Option<Self> {
        WrappingKey::new(octets).map(Self)
    }

    /// The octets, to be shown once.
    pub fn octets(&self) -> &[u8; aead::KEY_LEN] {
        self.0.octets()
    }

    pub(crate) fn cipher(&self) -> aead::ChaCha20Poly1305Key {
        self.0.cipher()
    }
}

/// Octets that clear themselves: a slot's, which hold every secret of the
/// node, or a saved root key's file.
pub struct Record(Zeroizing<Vec<u8>>);

impl Record {
    /// `len` zeros to write into. The buffer never grows, since a move would
    /// leave a copy.
    pub fn zeros(len: usize) -> Self {
        Self(Zeroizing::new(alloc::vec![0; len]))
    }

    /// The octets.
    pub fn octets(&self) -> &[u8] {
        &self.0
    }

    /// The octets, to be filled.
    pub fn octets_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// `Debug` that names the type and shows nothing in it.
macro_rules! prints_nothing {
    ($($name:ident),*) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )*};
}
prints_nothing!(PrivateKey, WrappingKey, RecoveryKey, Record);
