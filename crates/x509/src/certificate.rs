// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Certificates (RFC 5280, section 4.1; ADR 0083, rule 2).

use core::fmt;

use aspis_crypto::composite::{self, CompositeVerifyingKey};
use aspis_crypto::hash::sha3_256;
use x509_cert::Version;

use crate::ext::Extensions;
use crate::shape::Limits;
use crate::signed::{KeyOctets, Signed, check_algorithm};
use crate::strict::strict;
use crate::{DecodeError, KeyId, Name, ProfileError, SerialNumber, UnixTime, Validity};

/// A certificate that decodes strictly. That says nothing of who signed it
/// or what it is good for.
///
/// It isn't comparable, and gives no hash of the whole: one signed content
/// has many valid signatures (ADR 0069, rule 4). Name a certificate by its
/// issuer and serial number, or by [`Self::tbs_hash`].
#[derive(Clone)]
pub struct Certificate {
    signed: Signed,
    serial: SerialNumber,
    issuer: Name,
    validity: Validity,
    subject: Name,
    key: KeyOctets,
    extensions: Extensions,
}

impl Certificate {
    /// Decodes the DER octets of a certificate.
    ///
    /// It refuses all but version 3 with the realm's one algorithm (ADR
    /// 0020, rule 2), and what [`DecodeError`] lists. The public key and
    /// the signature are kept as octets of the right length, and parsed
    /// where they are used, so refusing hostile input stays cheap.
    pub fn decode(der: &[u8]) -> Result<Self, DecodeError> {
        let decoded: x509_cert::Certificate = strict(der, &Limits::CERTIFICATE)?;
        let tbs = decoded.tbs_certificate();
        if tbs.version() != Version::V3 {
            return Err(DecodeError::Version);
        }
        if tbs.issuer_unique_id().is_some() || tbs.subject_unique_id().is_some() {
            return Err(DecodeError::UniqueId);
        }
        let serial = SerialNumber::from_content(tbs.serial_number().as_bytes())?;
        check_algorithm(tbs.signature())?;
        let key = KeyOctets::from_decoded(tbs.subject_public_key_info())?;
        let signed = Signed::new(der, decoded.signature_algorithm(), decoded.signature())?;
        let issuer = Name::from_decoded(tbs.issuer())?;
        let subject = Name::from_decoded(tbs.subject())?;
        let validity = Validity::new(
            UnixTime::from_decoded(&tbs.validity().not_before)?,
            UnixTime::from_decoded(&tbs.validity().not_after)?,
        )
        .ok_or(DecodeError::Validity)?;
        let extensions = tbs.extensions().ok_or(DecodeError::Extensions)?;
        let extensions = Extensions::from_decoded(extensions)?;

        Ok(Self {
            signed,
            serial,
            issuer,
            validity,
            subject,
            key,
            extensions,
        })
    }

    /// The certificate's DER octets, the ones that were decoded.
    pub fn as_der(&self) -> &[u8] {
        self.signed.as_der()
    }

    /// The octets the signature covers, the "to be signed" (TBS) part. They
    /// are the input's own, never written again.
    pub fn tbs(&self) -> &[u8] {
        self.signed.content()
    }

    /// SHA3-256 of [`Self::tbs`], which names the certificate's content.
    pub fn tbs_hash(&self) -> [u8; 32] {
        sha3_256(self.tbs())
    }

    /// The serial number.
    pub fn serial(&self) -> &SerialNumber {
        &self.serial
    }

    /// The issuer's name.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// The period it is valid for.
    pub fn validity(&self) -> &Validity {
        &self.validity
    }

    /// The subject's name, which is empty in a leaf.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The certified key's octets, which may not be a key: see
    /// [`Self::public_key`].
    pub fn public_key_octets(&self) -> &[u8; composite::PUBLIC_KEY_LEN] {
        self.key.octets()
    }

    /// The certified key. Gives [`ProfileError::Key`] if its octets aren't
    /// one (ADR 0069, rule 5).
    pub fn public_key(&self) -> Result<CompositeVerifyingKey, ProfileError> {
        self.key.parse()
    }

    /// The identifier of the certified key, computed from its octets. The
    /// certificate's own claim is in its extensions.
    pub fn key_id(&self) -> KeyId {
        self.key.id()
    }

    /// The extensions.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Checks that `issuer` signed the certificate: the composite signature
    /// over [`Self::tbs`], with an empty context (RFC 10073, section 5.2).
    ///
    /// It checks the signature alone. Whether the certificate is good for
    /// anything is a question for the validator.
    pub fn verify(&self, issuer: &CompositeVerifyingKey) -> Result<(), ProfileError> {
        self.signed.verify(issuer)
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("serial", &self.serial)
            .field("issuer", &self.issuer)
            .field("validity", &self.validity)
            .field("subject", &self.subject)
            .field("extensions", &self.extensions)
            .finish_non_exhaustive()
    }
}
