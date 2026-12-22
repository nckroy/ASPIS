// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Certificate signing requests, PKCS #10 (RFC 2986; ADR 0020, rule 8; ADR
//! 0083, rule 10).
//!
//! A request proves that whoever made it held the key. It says nothing of
//! who that was: that comes from the federation statement or the caller
//! that brought it.

use alloc::vec::Vec;
use core::fmt;

use aspis_crypto::composite::CompositeVerifyingKey;
use der::Encode;
use x509_cert::ext::Extensions as DecodedExtensions;
use x509_cert::request::CertReq;

use crate::ext::Extensions;
use crate::issue::{Signable, Unsigned, sealed};
use crate::oid::{self, Oid};
use crate::profile::{self, Expected, check_extensions};
use crate::shape::Limits;
use crate::signed::{KeyOctets, Signed};
use crate::strict::strict;
use crate::write::{self, context_constructed, sequence};
use crate::{CaName, DecodeError, KeyId, Name, ProfileError, RealmDomain, RealmPolicy, WriteError};

/// A request that decodes strictly. Nothing in it is proven until
/// [`Self::verify`] or [`Self::as_ca_request`].
#[derive(Clone)]
pub struct Request {
    signed: Signed,
    subject: Name,
    key: KeyOctets,
    extensions: Option<Extensions>,
}

impl Request {
    /// Decodes the DER octets of a request: at most 16 KiB, the realm's one
    /// algorithm, and no attribute but one `extensionRequest`.
    pub fn decode(der: &[u8]) -> Result<Self, DecodeError> {
        let decoded: CertReq = strict(der, &Limits::CERTIFICATE)?;
        let info = &decoded.info;
        let key = KeyOctets::from_decoded(&info.public_key)?;
        let signed = Signed::new(der, &decoded.algorithm, &decoded.signature)?;
        let subject = Name::from_decoded(&info.subject)?;
        let extensions = match info.attributes.as_slice() {
            [] => None,
            [attribute] if attribute.oid == oid::EXTENSION_REQUEST => {
                let [value] = attribute.values.as_slice() else {
                    return Err(DecodeError::Attribute);
                };
                // The decoder kept the value's octets without looking
                // inside.
                let value = value.to_der().map_err(|_| DecodeError::Syntax)?;
                let list: DecodedExtensions = strict(&value, &Limits::EXTENSION)?;
                Some(Extensions::from_decoded(&list)?)
            }
            _ => return Err(DecodeError::Attribute),
        };
        Ok(Self {
            signed,
            subject,
            key,
            extensions,
        })
    }

    /// The request's DER octets, the ones that were decoded.
    pub fn as_der(&self) -> &[u8] {
        self.signed.as_der()
    }

    /// The subject's name, which is empty in a leaf's request.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The identifier of the requested key, computed from its octets.
    pub fn key_id(&self) -> KeyId {
        self.key.id()
    }

    /// The extensions it asks for, if it asks for any.
    pub fn extensions(&self) -> Option<&Extensions> {
        self.extensions.as_ref()
    }

    /// Checks that the request is signed by the key it names, and gives
    /// that key. For a leaf's certificate the key is all a CA takes from a
    /// request (ADR 0083, rule 10).
    pub fn verify(&self) -> Result<CompositeVerifyingKey, ProfileError> {
        let key = self.key.parse()?;
        self.signed.verify(&key)?;
        Ok(key)
    }

    /// Reads the request of a CA of `realm`, whose policies are `policy`.
    /// It must ask for exactly what [`CaRequestSpec`] writes, and be signed
    /// by its own key.
    ///
    /// The caller says which realm and policies it expects, from a source it
    /// trusts, so a request can't choose them.
    pub fn as_ca_request(
        &self,
        realm: &RealmDomain,
        policy: &RealmPolicy,
    ) -> Result<CaRequest, ProfileError> {
        let name = CaName::parse(&self.subject).map_err(|_| ProfileError::Subject)?;
        if name.realm() != realm {
            return Err(ProfileError::Subject);
        }
        let policy = *policy.of(name.role()).ok_or(ProfileError::Subject)?;
        self.check_extensions(&profile::requested(&name, &policy, self.key.id())?)?;
        Ok(CaRequest {
            name,
            policy,
            key: self.verify()?,
        })
    }

    /// Checks that it asks for exactly the extensions `expected`.
    fn check_extensions(&self, expected: &[Expected]) -> Result<(), ProfileError> {
        match &self.extensions {
            Some(found) => check_extensions(found, expected),
            None => check_extensions(&Extensions::default(), expected),
        }
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("subject", &self.subject)
            .field("key", &self.key.id())
            .field("extensions", &self.extensions)
            .finish_non_exhaustive()
    }
}

/// A CA's request that was checked: [`Request::as_ca_request`] makes it.
#[derive(Clone, Debug)]
pub struct CaRequest {
    name: CaName,
    policy: Oid,
    key: CompositeVerifyingKey,
}

impl CaRequest {
    /// The CA's name, an RPC or HTTPS CA's.
    pub fn name(&self) -> &CaName {
        &self.name
    }

    /// The one policy it asks for.
    pub fn policy(&self) -> &Oid {
        &self.policy
    }

    /// The CA's key, which signed the request.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }
}

/// What a request must be to come out of the writer.
#[derive(Clone, Debug)]
pub struct Expectation {
    subject: Name,
    extensions: Vec<Expected>,
}

impl sealed::Object for Request {
    type Expected = Expectation;

    fn read(der: &[u8]) -> Result<Self, DecodeError> {
        Self::decode(der)
    }

    fn check(&self, expected: &Expectation) -> Result<(), ProfileError> {
        if self.subject != expected.subject {
            return Err(ProfileError::Subject);
        }
        self.check_extensions(&expected.extensions)
    }

    fn check_signature(&self, key: &CompositeVerifyingKey) -> Result<(), ProfileError> {
        self.signed.verify(key)
    }
}

impl Signable for Request {}

/// The request of an RPC or HTTPS CA, which the realm's root and every
/// partner sign from (ADR 0020, rule 8).
#[derive(Clone, Copy, Debug)]
pub struct CaRequestSpec<'a> {
    /// The CA's name.
    pub name: &'a CaName,
    /// The realm's policies.
    pub policy: &'a RealmPolicy,
    /// The CA's key.
    pub key: &'a CompositeVerifyingKey,
}

impl CaRequestSpec<'_> {
    /// The request, to be signed by the CA's own key.
    pub fn unsigned(&self) -> Result<Unsigned<Request>, WriteError> {
        let policy = self.policy.of(self.name.role()).ok_or(WriteError::Role)?;
        let key_id = KeyId::of(&self.key.to_bytes());
        let extensions = profile::requested(self.name, policy, key_id)?;
        unsigned(self.name.to_name(), extensions, self.key)
    }
}

/// A leaf's request: a key, and proof that the requester holds it. The CA
/// decides everything else, so it asks for nothing.
#[derive(Clone, Copy, Debug)]
pub struct KeyRequestSpec<'a> {
    /// The key to certify.
    pub key: &'a CompositeVerifyingKey,
}

impl KeyRequestSpec<'_> {
    /// The request, to be signed by the key itself.
    pub fn unsigned(&self) -> Result<Unsigned<Request>, WriteError> {
        unsigned(Name::empty(), Vec::new(), self.key)
    }
}

/// The request with this content, for `key`.
fn unsigned(
    subject: Name,
    extensions: Vec<Expected>,
    key: &CompositeVerifyingKey,
) -> Result<Unsigned<Request>, WriteError> {
    let attributes = if extensions.is_empty() {
        Vec::new()
    } else {
        let values = write::element(write::SET, &[&profile::extensions(&extensions)]);
        sequence(&[&write::oid(&oid::EXTENSION_REQUEST), &values])
    };
    let content = sequence(&[
        // Version 1 is written as 0.
        &write::integer(0),
        subject.as_der(),
        &write::key_info(&key.to_bytes()),
        &write::element(context_constructed(0), &[&attributes]),
    ]);
    let expected = Expectation {
        subject,
        extensions,
    };
    Unsigned::new(content, key.clone(), expected)
}
