// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The founding node's first certificate, which its own genesis key signs
//! (ADR 0029; ADR 0083, rule 3).
//!
//! No CA issues it, so it is on no path, and [`crate::path`] never accepts
//! it. Only the founding node uses it, until its first renewal.

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::{Uuid, authority, well_known};

use crate::profile::Profile;
use crate::{Certificate, Identity, KeyId, PathError, ProfileError, RealmDomain, UnixTime};

/// What a genesis key has said in a certificate: that this key is its
/// node's operational key.
///
/// It proves no more than that. Whether the node is the realm's founding
/// node, and its certificate still in force, is for the authorization tree
/// (ADR 0029, rules 3 and 5).
#[derive(Debug)]
#[must_use = "the statement says which key the node uses"]
pub struct GenesisStatement {
    node: Uuid,
    identity: Identity,
    key: CompositeVerifyingKey,
}

impl GenesisStatement {
    /// The node's authority, which is made from its genesis key.
    pub fn node(&self) -> Uuid {
        self.node
    }

    /// The node's identity in the realm.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The node's operational key.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }
}

/// Checks that `certificate` is the first certificate of the node whose
/// genesis key is `genesis_key`, in `realm`, at the time `now`.
///
/// The node's name isn't taken from the certificate: it follows from
/// `genesis_key`, and the subject, the issuer and the identity must all have
/// it. The key it certifies must be another one (ADR 0020, rule 4). The
/// signature comes last.
pub fn verify_genesis(
    certificate: &Certificate,
    genesis_key: &CompositeVerifyingKey,
    realm: &RealmDomain,
    now: UnixTime,
) -> Result<GenesisStatement, PathError> {
    verify_genesis_with(Certificate::verify, certificate, genesis_key, realm, now)
}

/// [`verify_genesis`], with `check` to say whether a key signed a
/// certificate.
pub(crate) fn verify_genesis_with(
    mut check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    certificate: &Certificate,
    genesis_key: &CompositeVerifyingKey,
    realm: &RealmDomain,
    now: UnixTime,
) -> Result<GenesisStatement, PathError> {
    let bad = PathError::Certificate;
    let genesis_octets = genesis_key.to_bytes();
    let node = authority::node(&genesis_octets);
    let object = well_known::node_object(node).ok_or(PathError::Principal)?;
    let identity = Identity::new(realm.clone(), object);
    if *certificate.public_key_octets() == genesis_octets {
        return Err(PathError::KeyReuse);
    }
    let (key, signer) = (certificate.key_id(), KeyId::of(&genesis_octets));
    Profile::genesis(node, &identity, key, signer)
        .check(certificate)
        .map_err(bad)?;
    if !certificate.validity().contains(now) {
        return Err(PathError::Dates);
    }
    let key = certificate.public_key().map_err(bad)?;
    check(certificate, genesis_key).map_err(bad)?;
    Ok(GenesisStatement {
        node,
        identity,
        key,
    })
}
