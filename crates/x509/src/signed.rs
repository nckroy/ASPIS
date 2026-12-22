// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What certificates, requests and CRLs have in common: signed content, the
//! algorithm and a signature, and the composite key some of them carry.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use aspis_crypto::composite::{self, CompositeSignature, CompositeVerifyingKey};
use der::asn1::BitString;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::{DecodeError, KeyId, ProfileError, oid, shape};

/// The octets of a signed structure, and where its parts are.
#[derive(Clone)]
pub(crate) struct Signed {
    der: Vec<u8>,
    /// Where the signed content is in `der`.
    content: Range<usize>,
    signature: Box<[u8; composite::SIGNATURE_LEN]>,
}

impl Signed {
    /// The structure `der`, which the strict decoder has read, and its
    /// decoded algorithm and signature.
    pub fn new(
        der: &[u8],
        algorithm: &AlgorithmIdentifierOwned,
        signature: &BitString,
    ) -> Result<Self, DecodeError> {
        check_algorithm(algorithm)?;
        let signature = whole_octets(signature).ok_or(DecodeError::Signature)?;
        let outer = shape::element(der, 0, der.len())?;
        let content = shape::element(der, outer.value, outer.end)?;
        Ok(Self {
            der: der.to_vec(),
            content: content.start..content.end,
            signature,
        })
    }

    /// The whole structure.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The octets the signature covers. They are the input's own, never
    /// written again.
    pub fn content(&self) -> &[u8] {
        // `new` took the range from these octets.
        self.der.get(self.content.clone()).unwrap_or(&[])
    }

    /// Checks the composite signature over [`Self::content`] by `key`, with
    /// an empty context (RFC 10073, section 5.2).
    pub fn verify(&self, key: &CompositeVerifyingKey) -> Result<(), ProfileError> {
        let signature = CompositeSignature::from_bytes(&self.signature[..])
            .map_err(|_| ProfileError::Signature)?;
        key.verify(self.content(), b"", &signature)
            .map_err(|_| ProfileError::Signature)
    }
}

/// A public key as octets of the right length, not yet parsed: a structure
/// from a stranger stays cheap to refuse.
#[derive(Clone)]
pub(crate) struct KeyOctets(Box<[u8; composite::PUBLIC_KEY_LEN]>);

impl KeyOctets {
    /// The key that `info` holds, if it is for the realm's algorithm.
    pub fn from_decoded(info: &SubjectPublicKeyInfoOwned) -> Result<Self, DecodeError> {
        check_algorithm(&info.algorithm)?;
        whole_octets(&info.subject_public_key)
            .map(Self)
            .ok_or(DecodeError::Key)
    }

    /// The octets.
    pub fn octets(&self) -> &[u8; composite::PUBLIC_KEY_LEN] {
        &self.0
    }

    /// The key, if the octets are one (ADR 0069, rule 5).
    pub fn parse(&self) -> Result<CompositeVerifyingKey, ProfileError> {
        CompositeVerifyingKey::from_bytes(&self.0[..]).map_err(|_| ProfileError::Key)
    }

    /// The key's identifier.
    pub fn id(&self) -> KeyId {
        KeyId::of(&self.0)
    }
}

/// Refuses all but the composite's OID with no parameters, the only form
/// RFC 10073, section 5.1 allows.
pub(crate) fn check_algorithm(algorithm: &AlgorithmIdentifierOwned) -> Result<(), DecodeError> {
    if algorithm.oid != oid::COMPOSITE || algorithm.parameters.is_some() {
        return Err(DecodeError::Algorithm);
    }
    Ok(())
}

/// The `N` octets of `bits`, if it has exactly that many and no unused bits.
fn whole_octets<const N: usize>(bits: &BitString) -> Option<Box<[u8; N]>> {
    Box::<[u8]>::from(bits.as_bytes()?).try_into().ok()
}
