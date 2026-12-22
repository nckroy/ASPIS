// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The issuers: a realm's root, and the CAs under it (ADR 0083, rules 1
//! and 5).

use aspis_crypto::composite::CompositeVerifyingKey;

use crate::oid::Oid;
use crate::profile::{Issuer, Profile};
use crate::{CaName, Certificate, KeyId, ProfileError, RealmDomain, RealmPolicy, Role, Validity};

/// A realm's root, which its certificates are checked against.
///
/// That a certificate is a well-formed root says nothing of whose it is.
/// The trust comes from how the caller got it: from its own store, or by a
/// fingerprint that a person compared.
#[derive(Clone, Debug)]
pub struct TrustAnchor {
    name: CaName,
    key: CompositeVerifyingKey,
    key_id: KeyId,
    validity: Validity,
}

impl TrustAnchor {
    /// The root of `realm` whose certificate this is. It must have the
    /// root's profile and its own key's signature, which finds a damaged
    /// file.
    pub fn from_root(certificate: &Certificate, realm: &RealmDomain) -> Result<Self, ProfileError> {
        let name = CaName::parse(certificate.subject()).map_err(|_| ProfileError::Subject)?;
        if name.role() != Role::Root || name.realm() != realm {
            return Err(ProfileError::Subject);
        }
        let key_id = certificate.key_id();
        Profile::root(&name, key_id).check(certificate)?;
        let key = certificate.public_key()?;
        certificate.verify(&key)?;
        Ok(Self {
            name,
            key,
            key_id,
            validity: *certificate.validity(),
        })
    }

    /// The root's name, which has its realm and generation.
    pub fn name(&self) -> &CaName {
        &self.name
    }

    /// The root's key.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }

    /// The identifier of the root's key.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The period the root's certificate is valid for.
    pub fn validity(&self) -> &Validity {
        &self.validity
    }

    pub(crate) fn as_issuer(&self) -> Issuer<'_> {
        Issuer {
            name: &self.name,
            key: self.key_id,
        }
    }
}

/// An RPC or HTTPS CA that a root has certified.
#[derive(Clone, Debug)]
pub struct CaCertificate {
    name: CaName,
    policy: Oid,
    key: CompositeVerifyingKey,
    key_id: KeyId,
    validity: Validity,
}

impl CaCertificate {
    /// The CA whose certificate this is, if `anchor` signed it. The CA may
    /// be another realm's, in a cross-certificate: see [`Self::name`].
    ///
    /// It doesn't check the dates, or whether the certificate was revoked.
    pub fn from_certificate(
        certificate: &Certificate,
        anchor: &TrustAnchor,
    ) -> Result<Self, ProfileError> {
        let found = Self::read(certificate, anchor)?;
        certificate.verify(&anchor.key)?;
        Ok(found)
    }

    /// Everything [`Self::from_certificate`] checks but the signature, for a
    /// caller that checks the signature later.
    pub(crate) fn read(
        certificate: &Certificate,
        anchor: &TrustAnchor,
    ) -> Result<Self, ProfileError> {
        let name = CaName::parse(certificate.subject()).map_err(|_| ProfileError::Subject)?;
        let policies = certificate.extensions().certificate_policies.as_ref();
        let policy = match policies.map(|e| e.value().as_slice()) {
            Some([policy]) if RealmPolicy::may_be_of(policy, name.role()) => *policy,
            _ if matches!(name.role(), Role::Root | Role::Tree) => {
                return Err(ProfileError::Subject);
            }
            _ => return Err(ProfileError::CertificatePolicies),
        };
        let key_id = certificate.key_id();
        Profile::ca(&name, &policy, key_id, anchor.as_issuer())?.check(certificate)?;
        Ok(Self {
            name,
            policy,
            key: certificate.public_key()?,
            key_id,
            validity: *certificate.validity(),
        })
    }

    /// The CA's name, which has its realm, role and generation.
    pub fn name(&self) -> &CaName {
        &self.name
    }

    /// The one policy the CA issues under.
    pub fn policy(&self) -> &Oid {
        &self.policy
    }

    /// The CA's key.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }

    /// The identifier of the CA's key.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The period this certificate of the CA is valid for.
    pub fn validity(&self) -> &Validity {
        &self.validity
    }

    pub(crate) fn as_issuer(&self) -> Issuer<'_> {
        Issuer {
            name: &self.name,
            key: self.key_id,
        }
    }
}
