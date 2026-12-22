// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The certificate profile (ADR 0083, rules 3 and 5 to 8): for each kind of
//! certificate, the names and the exact octets of every extension.
//!
//! The writer and the checks share these octets, so nothing is evaluated:
//! a name constraint, for one, either is the expected one or isn't.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use aspis_object_id::Uuid;

use crate::ext::Extensions;
use crate::oid::{self, Oid};
use crate::write::{self, OCTET_STRING, context, context_constructed, sequence};
use crate::{CaName, Certificate, Identity, KeyId, Name, ProfileError, RealmDomain, Role};

/// An extension with its one accepted form.
#[derive(Clone, Debug)]
pub(crate) struct Expected {
    id: Oid,
    critical: bool,
    value: Vec<u8>,
}

impl Expected {
    fn new(id: Oid, critical: bool, value: Vec<u8>) -> Self {
        Self {
            id,
            critical,
            value,
        }
    }
}

/// `list` as an `Extensions`, in its order.
pub(crate) fn extensions(list: &[Expected]) -> Vec<u8> {
    let list: Vec<u8> = list
        .iter()
        .flat_map(|e| write::extension(&e.id, e.critical, &e.value))
        .collect();
    sequence(&[&list])
}

/// Checks that `found` are the extensions `expected`, in any order, and no
/// others.
pub(crate) fn check_extensions(
    found: &Extensions,
    expected: &[Expected],
) -> Result<(), ProfileError> {
    if !found.unknown.is_empty() {
        return Err(ProfileError::UnknownExtension);
    }
    for (id, found, error) in found.known() {
        match (found, expected.iter().find(|e| e.id == id)) {
            (None, None) => {}
            (Some((critical, value)), Some(e)) => {
                if value != e.value {
                    return Err(error);
                }
                if critical != e.critical {
                    return Err(ProfileError::Critical);
                }
            }
            _ => return Err(error),
        }
    }
    Ok(())
}

/// What one certificate must hold: its subject, its issuer, its key, exactly
/// these extensions, and at most so long a life.
///
/// A specification gives it out (such as [`crate::issue::NodeSpec`]), for
/// the certificate it describes.
#[derive(Clone, Debug)]
pub struct Profile {
    subject: Name,
    issuer: Name,
    /// The certified key's identifier, computed from the key.
    key: KeyId,
    extensions: Vec<Expected>,
    /// The longest life in seconds, for a leaf.
    ceiling: Option<i64>,
}

/// An issuer, as the certificates under it name it.
#[derive(Clone, Copy)]
pub(crate) struct Issuer<'a> {
    pub name: &'a CaName,
    pub key: KeyId,
}

impl Profile {
    /// Checks that `certificate` is as this profile says. It checks no
    /// signature, and no date against a clock.
    ///
    /// An extension that the profile doesn't have is refused even when it
    /// isn't critical. The order of the extensions is free.
    pub fn check(&self, certificate: &Certificate) -> Result<(), ProfileError> {
        if *certificate.subject() != self.subject {
            return Err(ProfileError::Subject);
        }
        if *certificate.issuer() != self.issuer {
            return Err(ProfileError::Issuer);
        }
        if self
            .ceiling
            .is_some_and(|most| certificate.validity().seconds() > most)
        {
            return Err(ProfileError::Lifetime);
        }
        check_extensions(certificate.extensions(), &self.extensions)?;
        // The extension only claims to be the key's identifier.
        if certificate.key_id() != self.key {
            return Err(ProfileError::SubjectKeyId);
        }
        Ok(())
    }

    pub(crate) fn subject(&self) -> &Name {
        &self.subject
    }

    pub(crate) fn issuer(&self) -> &Name {
        &self.issuer
    }

    pub(crate) fn extensions(&self) -> &[Expected] {
        &self.extensions
    }

    /// The root `name`, whose key is `key`.
    pub(crate) fn root(name: &CaName, key: KeyId) -> Self {
        Self {
            subject: name.to_name(),
            issuer: name.to_name(),
            key,
            extensions: alloc::vec![
                Expected::new(oid::BASIC_CONSTRAINTS, true, basic_constraints(true, None)),
                Expected::new(oid::KEY_USAGE, true, CA_USAGE.to_vec()),
                subject_key_id(key),
            ],
            ceiling: None,
        }
    }

    /// The CA `name`, whose key is `key`, under a root. The root may be
    /// another realm's.
    pub(crate) fn ca(
        name: &CaName,
        policy: &Oid,
        key: KeyId,
        root: Issuer<'_>,
    ) -> Result<Self, ProfileError> {
        let mut extensions = requested(name, policy, key)?;
        extensions.push(authority_key_id(root.key));
        extensions.push(crl_distribution_point(root.name));
        Ok(Self {
            subject: name.to_name(),
            issuer: root.name.to_name(),
            key,
            extensions,
            ceiling: None,
        })
    }

    /// A node or a workload.
    pub(crate) fn principal(identity: &Identity, policy: &Oid, key: KeyId, ca: Issuer<'_>) -> Self {
        let san = uri(&identity.to_string());
        Self::leaf(&[san], &TLS_BOTH, policy, key, ca)
    }

    /// An HTTPS server.
    pub(crate) fn server(hosts: &[&str], policy: &Oid, key: KeyId, ca: Issuer<'_>) -> Self {
        let names: Vec<_> = hosts.iter().map(|host| dns(host)).collect();
        Self::leaf(&names, &TLS_SERVER, policy, key, ca)
    }

    /// A certificate that a CA issues to a TLS endpoint.
    fn leaf(names: &[Vec<u8>], purposes: &[Oid], policy: &Oid, key: KeyId, ca: Issuer<'_>) -> Self {
        let mut extensions = end_entity();
        extensions.extend([
            Expected::new(oid::SUBJECT_ALT_NAME, true, sequence(&[&names.concat()])),
            key_purposes(purposes, false),
            certificate_policy(policy),
            subject_key_id(key),
            authority_key_id(ca.key),
            ca_issuers(ca.name),
            no_rev_avail(),
        ]);
        Self {
            subject: Name::empty(),
            issuer: ca.name.to_name(),
            key,
            extensions,
            ceiling: Some(crate::time::life::NODE),
        }
    }

    /// The tree-signing key `name`, good for `purpose` alone.
    pub(crate) fn tree(name: &CaName, purpose: &Oid, key: KeyId, root: Issuer<'_>) -> Self {
        let mut extensions = end_entity();
        extensions.extend([
            key_purposes(&[*purpose], true),
            subject_key_id(key),
            authority_key_id(root.key),
            crl_distribution_point(root.name),
        ]);
        Self {
            subject: name.to_name(),
            issuer: root.name.to_name(),
            key,
            extensions,
            ceiling: None,
        }
    }

    /// The founding node's first certificate, which the genesis key of the
    /// node `node` signs (ADR 0029).
    pub(crate) fn genesis(node: Uuid, identity: &Identity, key: KeyId, genesis_key: KeyId) -> Self {
        let name = Name::of(core::iter::empty(), &node.to_string());
        let mut extensions = end_entity();
        extensions.extend([
            Expected::new(
                oid::SUBJECT_ALT_NAME,
                true,
                sequence(&[&uri(&identity.to_string())]),
            ),
            key_purposes(&TLS_BOTH, false),
            subject_key_id(key),
            authority_key_id(genesis_key),
            no_rev_avail(),
        ]);
        Self {
            subject: name.clone(),
            issuer: name,
            key,
            extensions,
            ceiling: Some(crate::time::life::NODE),
        }
    }
}

/// The extensions a CA asks for in its request, and every root that signs
/// it gives it (ADR 0020, rule 8; ADR 0083, rule 10). Refuses a name that
/// isn't an RPC or HTTPS CA's.
pub(crate) fn requested(
    name: &CaName,
    policy: &Oid,
    key: KeyId,
) -> Result<Vec<Expected>, ProfileError> {
    let realm = name.realm();
    let (san, constraints, purposes) = match name.role() {
        Role::RpcCa => (
            Some(uri(&format!("{}{realm}", Identity::SCHEME))),
            name_constraints(
                &[uri(realm.as_str())],
                &[dns(""), any_address(4), any_address(16)],
            ),
            &TLS_BOTH[..],
        ),
        Role::HttpsCa => (
            None,
            name_constraints(
                &[dns(realm.as_str()), uri(RealmDomain::NONE)],
                &[any_address(4), any_address(16)],
            ),
            &TLS_SERVER[..],
        ),
        Role::Root | Role::Tree => return Err(ProfileError::Subject),
    };
    let mut list = alloc::vec![
        Expected::new(
            oid::BASIC_CONSTRAINTS,
            true,
            basic_constraints(true, Some(0)),
        ),
        Expected::new(oid::KEY_USAGE, true, CA_USAGE.to_vec()),
    ];
    list.extend(san.map(|san| Expected::new(oid::SUBJECT_ALT_NAME, false, sequence(&[&san]))));
    list.extend([
        Expected::new(oid::NAME_CONSTRAINTS, true, constraints),
        key_purposes(purposes, false),
        certificate_policy(policy),
        subject_key_id(key),
    ]);
    Ok(list)
}

/// The most DNS names of an HTTPS server's certificate.
pub const MAX_HOSTS: usize = 16;

/// Whether `hosts` may be the names of an HTTPS server of `realm`: 1 to
/// [`MAX_HOSTS`], each once, in the realm's domain and with no wildcard.
pub(crate) fn are_hosts_of(realm: &RealmDomain, hosts: &[&str]) -> bool {
    let repeated = |i: usize, host| hosts.iter().take(i).any(|before| before == host);
    (1..=MAX_HOSTS).contains(&hosts.len())
        && (hosts.iter().enumerate()).all(|(i, host)| realm.covers(host) && !repeated(i, host))
}

/// What every certificate that isn't a CA's starts with.
fn end_entity() -> Vec<Expected> {
    alloc::vec![
        Expected::new(oid::BASIC_CONSTRAINTS, true, basic_constraints(false, None)),
        Expected::new(oid::KEY_USAGE, true, LEAF_USAGE.to_vec()),
    ]
}

/// `keyCertSign` and `cRLSign`, bits 5 and 6, as a BIT STRING.
const CA_USAGE: [u8; 4] = [0x03, 0x02, 0x01, 0x06];
/// `digitalSignature`, bit 0, as a BIT STRING.
const LEAF_USAGE: [u8; 4] = [0x03, 0x02, 0x07, 0x80];
/// The purposes of a certificate for either end of a TLS connection.
const TLS_BOTH: [Oid; 2] = [oid::SERVER_AUTH, oid::CLIENT_AUTH];
/// The purpose of a server's certificate.
const TLS_SERVER: [Oid; 1] = [oid::SERVER_AUTH];

/// `BasicConstraints`. DER leaves out a `cA` that is false.
fn basic_constraints(ca: bool, path_length: Option<u8>) -> Vec<u8> {
    let ca: &[u8] = if ca { &[0x01, 0x01, 0xff] } else { &[] };
    let path_length = path_length.map_or(Vec::new(), |n| write::integer(n.into()));
    sequence(&[ca, &path_length])
}

/// The GeneralName of a URI, or a URI constraint's host.
fn uri(text: &str) -> Vec<u8> {
    write::element(context(6), &[text.as_bytes()])
}

/// The GeneralName of a DNS name. As a constraint, the empty one is every
/// DNS name.
fn dns(text: &str) -> Vec<u8> {
    write::element(context(2), &[text.as_bytes()])
}

/// The constraint on every IP address of `octets` octets: an address and a
/// mask of zeros.
fn any_address(octets: usize) -> Vec<u8> {
    write::element(context(7), &[&alloc::vec![0; 2 * octets]])
}

/// `NameConstraints`, with neither a minimum nor a maximum.
fn name_constraints(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let subtrees = |number: u8, bases: &[Vec<u8>]| {
        let list: Vec<u8> = bases.iter().flat_map(|base| sequence(&[base])).collect();
        write::element(context_constructed(number), &[&list])
    };
    sequence(&[&subtrees(0, permitted), &subtrees(1, excluded)])
}

/// `extKeyUsage`.
fn key_purposes(purposes: &[Oid], critical: bool) -> Expected {
    let list: Vec<u8> = purposes.iter().flat_map(write::oid).collect();
    Expected::new(oid::EXTENDED_KEY_USAGE, critical, sequence(&[&list]))
}

/// `certificatePolicies`, with the one policy.
fn certificate_policy(policy: &Oid) -> Expected {
    let policy = sequence(&[&write::oid(policy)]);
    Expected::new(oid::CERTIFICATE_POLICIES, false, sequence(&[&policy]))
}

/// `subjectKeyIdentifier`.
fn subject_key_id(key: KeyId) -> Expected {
    let value = write::element(OCTET_STRING, &[key.as_octets()]);
    Expected::new(oid::SUBJECT_KEY_IDENTIFIER, false, value)
}

/// `authorityKeyIdentifier`, with the key identifier alone.
fn authority_key_id(key: KeyId) -> Expected {
    Expected::new(oid::AUTHORITY_KEY_IDENTIFIER, false, key_id_only(key))
}

/// An `AuthorityKeyIdentifier` with the key identifier alone.
pub(crate) fn key_id_only(key: KeyId) -> Vec<u8> {
    sequence(&[&write::element(context(0), &[key.as_octets()])])
}

/// `authorityInfoAccess`, with the URL of the CA's bundle.
fn ca_issuers(ca: &CaName) -> Expected {
    let access = sequence(&[&write::oid(&oid::CA_ISSUERS), &uri(&url(ca))]);
    Expected::new(oid::AUTHORITY_INFO_ACCESS, false, sequence(&[&access]))
}

/// `cRLDistributionPoints`, with the URL of the root's CRL.
fn crl_distribution_point(root: &CaName) -> Expected {
    let names = write::element(context_constructed(0), &[&uri(&url(root))]);
    let point = sequence(&[&write::element(context_constructed(0), &[&names])]);
    Expected::new(oid::CRL_DISTRIBUTION_POINTS, false, sequence(&[&point]))
}

/// `noRevAvail`, whose value is NULL.
fn no_rev_avail() -> Expected {
    Expected::new(oid::NO_REV_AVAIL, false, alloc::vec![0x05, 0x00])
}

/// Where a realm serves what this CA publishes (ADR 0083, rule 5): the
/// root's CRL, or another CA's bundle. ASPIS never fetches it (rule 11).
fn url(ca: &CaName) -> String {
    let (file, suffix) = match ca.role() {
        Role::Root => ("root", "crl"),
        Role::RpcCa => ("rpc", "p7c"),
        Role::HttpsCa => ("https", "p7c"),
        // It publishes nothing, and no certificate names it as an issuer.
        Role::Tree => ("tree", "p7c"),
    };
    let (realm, generation) = (ca.realm(), ca.generation());
    format!("http://pki.{realm}/{file}-g{generation}.{suffix}")
}
