// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The signatures, apart from the service's logic, so that its models can
//! have cheap ones.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::composite::{
    CompositeSigningKey, CompositeVerifyingKey, PREHASH_LEN, RANDOMNESS_LEN, SIGNATURE_LEN,
};
use aspis_x509::{
    RealmDomain, Serial, UnixTime, Validity, genesis::verify_genesis, issue::GenesisSpec,
    request::KeyRequestSpec,
};

use crate::secret::PrivateKey;

/// The octets of a signature.
pub type Signature = [u8; SIGNATURE_LEN];

/// The longest certificate that `certify_node` returns, and the longest
/// request that `request` does (their declared maximum).
pub const MAX_CERTIFICATE: usize = 7168;

/// What the genesis key is to certify.
#[derive(Clone, Copy, Debug)]
pub struct Statement<'a> {
    /// The realm of the node's name.
    pub realm: &'a RealmDomain,
    /// The octets of the key that is certified, an operational one.
    pub key: &'a [u8],
    /// When it is issued.
    pub at: UnixTime,
    /// Its dates.
    pub validity: Validity,
    /// Fresh octets of the entropy service, for the serial number.
    pub serial: &'a [u8; Serial::LEN],
}

/// A kind of signing key.
pub trait Scheme {
    /// An open key. It clears itself on drop, and never prints itself.
    type Key;

    /// Opens a key, if the two halves are one pair.
    fn open(private: &PrivateKey, public: &[u8]) -> Option<Box<Self::Key>>;

    /// Signs the SHA-512 digest of a message. None if the octets of `random`
    /// can't be used: a part of them is zeros.
    fn sign(
        key: &Self::Key,
        digest: &[u8; PREHASH_LEN],
        context: &[u8],
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Box<Signature>>;

    /// The certificate by which `genesis` vouches for the operational key, in
    /// DER, after it was verified. None if the random octets can't be used.
    fn certify(
        genesis: &Self::Key,
        statement: &Statement<'_>,
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Vec<u8>>;

    /// A signing request by `key` for itself, in DER, after it was verified.
    /// It asks for nothing else. None if the random octets can't be used.
    fn request(key: &Self::Key, random: &[u8; RANDOMNESS_LEN]) -> Option<Vec<u8>>;
}

/// `id-MLDSA65-RSA3072-PSS-SHA512`, the scheme of every key (ADR 0069, rule
/// 1).
pub struct Composite;

impl Scheme for Composite {
    type Key = CompositeSigningKey;

    fn open(private: &PrivateKey, public: &[u8]) -> Option<Box<CompositeSigningKey>> {
        private.open(public)
    }

    fn sign(
        key: &CompositeSigningKey,
        digest: &[u8; PREHASH_LEN],
        context: &[u8],
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Box<Signature>> {
        let signature = key.sign_prehashed(digest, context, random).ok()?;
        Some(Box::new(signature.to_bytes()))
    }

    fn certify(
        genesis: &CompositeSigningKey,
        statement: &Statement<'_>,
        random: &[u8; RANDOMNESS_LEN],
    ) -> Option<Vec<u8>> {
        let key = CompositeVerifyingKey::from_bytes(statement.key).ok()?;
        let spec = GenesisSpec {
            realm: statement.realm,
            genesis_key: genesis.verifying_key(),
            key: &key,
            validity: statement.validity,
        };
        let serial = Serial::from_random(statement.serial).ok()?;
        let unsigned = spec.unsigned(serial).ok()?;
        let signature = genesis
            .sign_prehashed(&unsigned.prehash(), b"", random)
            .ok()?;
        let certificate = unsigned.finish(&signature).ok()?;
        let found = verify_genesis(
            &certificate,
            genesis.verifying_key(),
            statement.realm,
            statement.at,
        )
        .ok()?;
        let der = certificate.as_der();
        (*found.key() == key && der.len() <= MAX_CERTIFICATE).then(|| der.to_vec())
    }

    fn request(key: &CompositeSigningKey, random: &[u8; RANDOMNESS_LEN]) -> Option<Vec<u8>> {
        let spec = KeyRequestSpec {
            key: key.verifying_key(),
        };
        let unsigned = spec.unsigned().ok()?;
        // `finish` verifies the signature.
        let signature = key.sign_prehashed(&unsigned.prehash(), b"", random).ok()?;
        let request = unsigned.finish(&signature).ok()?;
        let der = request.as_der();
        (der.len() <= MAX_CERTIFICATE).then(|| der.to_vec())
    }
}
