// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Issuing certificates (ADR 0083, rule 2).
//!
//! A specification says what may vary in a certificate of its kind, and the
//! profile gives the rest: there is no way to ask for another extension.
//! Signing takes two steps, because the key service signs in another
//! process:
//!
//! ```text
//! let unsigned = spec.unsigned(serial)?;
//! let signature = key.sign_prehashed(&unsigned.prehash(), b"", &random)?;
//! let certificate = unsigned.finish(&signature)?;
//! ```
//!
//! Requests ([`crate::request`]) and CRLs ([`crate::crl`]) are written the
//! same way.

use alloc::vec::Vec;

use aspis_crypto::composite::{
    self, CompositeSignature, CompositeVerifyingKey, PREHASH_LEN, SIGNATURE_LEN,
};
use aspis_object_id::{ObjectId, Uuid, authority, well_known};

use crate::ca::{CaCertificate, TrustAnchor};
use crate::profile::{self, Profile};
use crate::request::CaRequest;
use crate::write::{self, context_constructed, sequence};
use crate::{
    CaName, Certificate, DecodeError, EnterpriseNumber, Identity, KeyId, ProfileError, RealmDomain,
    Role, Serial, SerialNumber, Validity, WriteError,
};

/// The most DNS names of an HTTPS server's certificate.
pub const MAX_HOSTS: usize = 16;

/// What can be written and signed: a [`Certificate`], a
/// [`Request`](crate::request::Request) or a [`Crl`](crate::crl::Crl).
pub trait Signable: sealed::Object {}

pub(crate) mod sealed {
    use super::*;

    /// How a signed object is read back.
    pub trait Object: Sized {
        /// What the object must be.
        type Expected;

        /// Decodes the object strictly.
        fn read(der: &[u8]) -> Result<Self, DecodeError>;

        /// Checks everything about the object but its signature.
        fn check(&self, expected: &Self::Expected) -> Result<(), ProfileError>;

        /// Checks that `key` signed the object.
        fn check_signature(&self, key: &CompositeVerifyingKey) -> Result<(), ProfileError>;
    }
}

impl sealed::Object for Certificate {
    type Expected = Profile;

    fn read(der: &[u8]) -> Result<Self, DecodeError> {
        Self::decode(der)
    }

    fn check(&self, expected: &Profile) -> Result<(), ProfileError> {
        expected.check(self)
    }

    fn check_signature(&self, key: &CompositeVerifyingKey) -> Result<(), ProfileError> {
        self.verify(key)
    }
}

impl Signable for Certificate {}

/// An object that waits for its signature.
///
/// It has already been read back with a signature that isn't one, so the
/// issuer never signs octets that this library would refuse.
#[must_use = "an unsigned object is of no use until it is signed"]
pub struct Unsigned<T: Signable> {
    content: Vec<u8>,
    /// The key that must sign.
    key: CompositeVerifyingKey,
    expected: T::Expected,
}

impl<T: Signable> Unsigned<T> {
    pub(crate) fn new(
        content: Vec<u8>,
        key: CompositeVerifyingKey,
        expected: T::Expected,
    ) -> Result<Self, WriteError> {
        let unsigned = Self {
            content,
            key,
            expected,
        };
        // Decoding asks of a signature only that it has the right length.
        unsigned.read_back(&[0; SIGNATURE_LEN])?;
        Ok(unsigned)
    }

    /// The octets to sign, with an empty context.
    pub fn message(&self) -> &[u8] {
        &self.content
    }

    /// The pre-hash of [`Self::message`], for a signer in another process
    /// (`CompositeSigningKey::sign_prehashed`), with an empty context.
    pub fn prehash(&self) -> [u8; PREHASH_LEN] {
        composite::prehash(&self.content)
    }

    /// The key that must sign: the issuer's, or in a request the
    /// requester's own.
    pub fn signer(&self) -> &CompositeVerifyingKey {
        &self.key
    }

    /// The signed object. Its octets are decoded strictly and checked
    /// against the profile, and the signature is verified, so what this
    /// returns is something this library accepts.
    pub fn finish(&self, signature: &CompositeSignature) -> Result<T, WriteError> {
        let object = self.read_back(&signature.to_bytes())?;
        sealed::Object::check_signature(&object, &self.key)?;
        Ok(object)
    }

    fn read_back(&self, signature: &[u8; SIGNATURE_LEN]) -> Result<T, WriteError> {
        let object = T::read(&write::signed(&self.content, signature))?;
        object.check(&self.expected)?;
        Ok(object)
    }
}

/// The certificate with this content.
fn unsigned(
    profile: Profile,
    serial: Serial,
    validity: &Validity,
    key: &CompositeVerifyingKey,
    signer: &CompositeVerifyingKey,
) -> Result<Unsigned<Certificate>, WriteError> {
    let version = write::element(context_constructed(0), &[&write::integer(2)]);
    let serial = SerialNumber::from(serial);
    let dates = [validity.not_before(), validity.not_after()].map(write::time);
    let extensions = profile::extensions(profile.extensions());
    let content = sequence(&[
        &version,
        &write::element(write::INTEGER, &[serial.as_octets()]),
        &write::algorithm(),
        profile.issuer().as_der(),
        &sequence(&[&dates.concat()]),
        profile.subject().as_der(),
        &write::key_info(&key.to_bytes()),
        &write::element(context_constructed(3), &[&extensions]),
    ]);
    Unsigned::new(content, signer.clone(), profile)
}

/// Checks what holds between a certificate and its issuer, whose key and
/// dates these are: another key, and no longer a life.
fn check_issuer(
    key: &CompositeVerifyingKey,
    validity: &Validity,
    issuer_key: &CompositeVerifyingKey,
    issuer_validity: &Validity,
) -> Result<(), WriteError> {
    if key == issuer_key {
        return Err(WriteError::KeyReuse);
    }
    if validity.not_after() > issuer_validity.not_after() {
        return Err(WriteError::Outlives);
    }
    Ok(())
}

/// A key's identifier.
fn id(key: &CompositeVerifyingKey) -> KeyId {
    KeyId::of(&key.to_bytes())
}

/// Refuses a CA that certifies something else.
fn check_role(name: &CaName, role: Role) -> Result<(), WriteError> {
    if name.role() != role {
        return Err(WriteError::Role);
    }
    Ok(())
}

/// A realm's root, which signs its own certificate.
#[derive(Clone, Copy, Debug)]
pub struct RootSpec<'a> {
    /// The root's name.
    pub name: &'a CaName,
    /// The root's key.
    pub key: &'a CompositeVerifyingKey,
    /// Its dates: [`crate::time::life::ROOT`] is the default life.
    pub validity: Validity,
}

impl RootSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        check_role(self.name, Role::Root)?;
        Ok(Profile::root(self.name, id(self.key)))
    }

    /// The certificate, to be signed by the root's own key.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(self.profile()?, serial, &self.validity, self.key, self.key)
    }
}

/// A CA of the root's own realm, from its request.
#[derive(Clone, Copy, Debug)]
pub struct CaSpec<'a> {
    /// The root that signs.
    pub anchor: &'a TrustAnchor,
    /// The CA's request.
    pub request: &'a CaRequest,
    /// Its dates: [`crate::time::life::CA`] is the default life.
    pub validity: Validity,
}

impl CaSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        if self.request.name().realm() != self.anchor.name().realm() {
            return Err(WriteError::Realm);
        }
        subordinate(self.anchor, self.request, &self.validity)
    }

    /// The certificate, to be signed by the root.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.request.key(),
            self.anchor.key(),
        )
    }
}

/// A cross-certificate: the RPC CA of another realm, from the request in
/// that realm's federation metadata, certified by this realm's root (ADR
/// 0020, rule 10).
#[derive(Clone, Copy, Debug)]
pub struct CrossSpec<'a> {
    /// The root that signs.
    pub anchor: &'a TrustAnchor,
    /// The other realm's request.
    pub request: &'a CaRequest,
    /// Its dates: [`crate::time::life::CA`] is the default life.
    pub validity: Validity,
}

impl CrossSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        check_role(self.request.name(), Role::RpcCa)?;
        if self.request.name().realm() == self.anchor.name().realm() {
            return Err(WriteError::Realm);
        }
        subordinate(self.anchor, self.request, &self.validity)
    }

    /// The certificate, to be signed by the root.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.request.key(),
            self.anchor.key(),
        )
    }
}

/// The profile of the CA that asks with `request`, under `anchor`.
fn subordinate(
    anchor: &TrustAnchor,
    request: &CaRequest,
    validity: &Validity,
) -> Result<Profile, WriteError> {
    check_issuer(request.key(), validity, anchor.key(), anchor.validity())?;
    Ok(Profile::ca(
        request.name(),
        request.policy(),
        id(request.key()),
        anchor.as_issuer(),
    )?)
}

/// A node, certified by its realm's RPC CA.
#[derive(Clone, Copy, Debug)]
pub struct NodeSpec<'a> {
    /// The RPC CA.
    pub ca: &'a CaCertificate,
    /// The node's authority: the UUID made from its genesis key.
    pub node: Uuid,
    /// The node's operational key, never its genesis key.
    pub key: &'a CompositeVerifyingKey,
    /// Its dates: [`crate::time::life::NODE`] is the default life, and the
    /// longest.
    pub validity: Validity,
}

impl NodeSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        // The genesis key vouches for the node, and no CA certifies it (ADR
        // 0020, rule 4).
        if authority::node(&self.key.to_bytes()) == self.node {
            return Err(WriteError::KeyReuse);
        }
        let node = well_known::node_object(self.node).ok_or(WriteError::ObjectId)?;
        principal(self.ca, node, self.key, &self.validity)
    }

    /// The certificate, to be signed by the RPC CA.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.key,
            self.ca.key(),
        )
    }
}

/// A workload, certified by its realm's RPC CA.
#[derive(Clone, Copy, Debug)]
pub struct WorkloadSpec<'a> {
    /// The RPC CA.
    pub ca: &'a CaCertificate,
    /// The workload's object ID, of class `principal`.
    pub principal: ObjectId,
    /// A key the workload holds.
    pub key: &'a CompositeVerifyingKey,
    /// Its dates: [`crate::time::life::WORKLOAD`] is the default life, and
    /// 7 days the longest.
    pub validity: Validity,
}

impl WorkloadSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        if !Identity::new(self.ca.name().realm().clone(), self.principal).is_workload() {
            return Err(WriteError::ObjectId);
        }
        principal(self.ca, self.principal, self.key, &self.validity)
    }

    /// The certificate, to be signed by the RPC CA.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.key,
            self.ca.key(),
        )
    }
}

/// The profile of the node or workload `principal`.
fn principal(
    ca: &CaCertificate,
    principal: ObjectId,
    key: &CompositeVerifyingKey,
    validity: &Validity,
) -> Result<Profile, WriteError> {
    check_role(ca.name(), Role::RpcCa)?;
    check_issuer(key, validity, ca.key(), ca.validity())?;
    let identity = Identity::new(ca.name().realm().clone(), principal);
    Ok(Profile::principal(
        &identity,
        ca.policy(),
        id(key),
        ca.as_issuer(),
    ))
}

/// An HTTPS server, certified by its realm's HTTPS CA.
#[derive(Clone, Copy, Debug)]
pub struct ServerSpec<'a> {
    /// The HTTPS CA.
    pub ca: &'a CaCertificate,
    /// Its DNS names, 1 to [`MAX_HOSTS`], in the realm's domain.
    pub hosts: &'a [&'a str],
    /// The server's key.
    pub key: &'a CompositeVerifyingKey,
    /// Its dates: [`crate::time::life::NODE`] is the default life, and the
    /// longest.
    pub validity: Validity,
}

impl ServerSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        let ca = self.ca;
        check_role(ca.name(), Role::HttpsCa)?;
        check_issuer(self.key, &self.validity, ca.key(), ca.validity())?;
        let realm = ca.name().realm();
        let repeated = |i: usize, host| self.hosts.iter().take(i).any(|before| before == host);
        if !(1..=MAX_HOSTS).contains(&self.hosts.len())
            || (self.hosts.iter().enumerate())
                .any(|(i, host)| !realm.covers(host) || repeated(i, host))
        {
            return Err(WriteError::Host);
        }
        Ok(Profile::server(
            self.hosts,
            ca.policy(),
            id(self.key),
            ca.as_issuer(),
        ))
    }

    /// The certificate, to be signed by the HTTPS CA.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.key,
            self.ca.key(),
        )
    }
}

/// The key that signs the authorization tree's roots, certified by the
/// realm's root (ADR 0083, rule 7).
#[derive(Clone, Copy, Debug)]
pub struct TreeSpec<'a> {
    /// The root that signs.
    pub anchor: &'a TrustAnchor,
    /// The key's name, whose generation is over every earlier one's.
    pub name: &'a CaName,
    /// The tree-signing key.
    pub key: &'a CompositeVerifyingKey,
    /// The enterprise number that the key purpose is under.
    pub number: EnterpriseNumber,
    /// Its dates: [`crate::time::life::CA`] is the default life.
    pub validity: Validity,
}

impl TreeSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        let anchor = self.anchor;
        check_role(self.name, Role::Tree)?;
        if self.name.realm() != anchor.name().realm() {
            return Err(WriteError::Realm);
        }
        check_issuer(self.key, &self.validity, anchor.key(), anchor.validity())?;
        let purpose = self.number.tree_signing_purpose()?;
        Ok(Profile::tree(
            self.name,
            &purpose,
            id(self.key),
            anchor.as_issuer(),
        ))
    }

    /// The certificate, to be signed by the root.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.key,
            self.anchor.key(),
        )
    }
}

/// The founding node's first certificate, which its own genesis key signs
/// (ADR 0029). The node's name follows from that key.
#[derive(Clone, Copy, Debug)]
pub struct GenesisSpec<'a> {
    /// The realm the node founds.
    pub realm: &'a RealmDomain,
    /// The node's genesis key.
    pub genesis_key: &'a CompositeVerifyingKey,
    /// The node's operational key, never its genesis key.
    pub key: &'a CompositeVerifyingKey,
    /// Its dates: [`crate::time::life::NODE`] is the default life, and the
    /// longest.
    pub validity: Validity,
}

impl GenesisSpec<'_> {
    /// What the certificate must hold.
    pub fn profile(&self) -> Result<Profile, WriteError> {
        if self.key == self.genesis_key {
            return Err(WriteError::KeyReuse);
        }
        let node = authority::node(&self.genesis_key.to_bytes());
        let object = well_known::node_object(node).ok_or(WriteError::ObjectId)?;
        let identity = Identity::new(self.realm.clone(), object);
        Ok(Profile::genesis(
            node,
            &identity,
            id(self.key),
            id(self.genesis_key),
        ))
    }

    /// The certificate, to be signed by the genesis key.
    pub fn unsigned(&self, serial: Serial) -> Result<Unsigned<Certificate>, WriteError> {
        unsigned(
            self.profile()?,
            serial,
            &self.validity,
            self.key,
            self.genesis_key,
        )
    }
}
