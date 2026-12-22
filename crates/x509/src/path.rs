// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The path validator (ADR 0083, rules 1, 5, 6 and 7).
//!
//! Every path has one shape: a leaf, one CA certificate, the root. So there
//! is no path building. [`validate`] takes the leaf, the CA certificates
//! the peer sent, and what the caller expects: its own root, the realm the
//! peer should be in, a purpose and the time. [`validate_tree_signer`] is
//! for the tree-signing key, which the root certifies itself.
//!
//! Neither says "trusted". The answer is a [`NeedsTree`] or a [`NeedsCrl`],
//! which holds the peer's key back until the caller has asked the
//! authorization tree, or the root's revocation list, about the certificate
//! (ADR 0020, rule 7). A path has two certificates that can be revoked, the
//! CA's and the leaf's, so a [`NeedsTree`] takes what the tree says of each.
//! The answer can't be copied:
//!
//! ```compile_fail,E0599
//! fn twice(answer: aspis_x509::path::NeedsTree) {
//!     let copy = answer.clone();
//! }
//! ```
//!
//! nor its key read:
//!
//! ```compile_fail,E0616
//! fn key(answer: &aspis_x509::path::NeedsTree) {
//!     let key = &answer.peer;
//! }
//! ```
//!
//! nor dropped unseen:
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! fn answer() -> aspis_x509::path::NeedsTree {
//!     loop {}
//! }
//! fn forgets() {
//!     answer();
//! }
//! ```

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::ObjectId;

use crate::ext::GeneralName;
use crate::oid::Oid;
use crate::profile::{self, Issuer, Profile};
use crate::{
    CaCertificate, CaName, Certificate, EnterpriseNumber, Identity, KeyId, PathError, ProfileError,
    RealmDomain, RealmPolicy, Role, SerialNumber, TrustAnchor, UnixTime, VerifiedCrl,
};

/// The most candidate CA certificates of one path. With the leaf's own
/// signature, a path costs at most one verification more than this.
pub const MAX_CANDIDATES: usize = 8;

/// What a peer's certificate must be good for. A certificate for one
/// purpose never passes for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose<'a> {
    /// A node, at either end of an RPC connection.
    RpcNode,
    /// A workload.
    Workload,
    /// An HTTPS server of the realm.
    HttpsServer {
        /// The host that was asked for, in lowercase and without a final
        /// dot, as the certificate has it.
        host: &'a str,
    },
}

impl Purpose<'_> {
    /// The role of the CA that certifies for the purpose.
    fn issuer(self) -> Role {
        match self {
            Self::RpcNode | Self::Workload => Role::RpcCa,
            Self::HttpsServer { .. } => Role::HttpsCa,
        }
    }
}

/// Checks that `leaf` is a certificate for `purpose` of a peer in
/// `peer_realm`, at the time `now`, on a path to `anchor` through one of
/// `candidates`: the DER octets of the CA certificates the peer sent, in any
/// order, at most [`MAX_CANDIDATES`].
///
/// `peer_realm` is the realm the caller meant to reach, never one read from
/// the certificate. It may be another realm than the anchor's: then the
/// anchor must have cross-certified that realm's RPC CA (ADR 0020, rule 10).
///
/// The cheap checks come first, and signatures last: at most one for each
/// candidate, and one for the leaf. A candidate that isn't the leaf's issuer
/// is skipped, even if it doesn't decode.
pub fn validate(
    leaf: &Certificate,
    candidates: &[&[u8]],
    anchor: &TrustAnchor,
    peer_realm: &RealmDomain,
    purpose: Purpose<'_>,
    now: UnixTime,
) -> Result<NeedsTree, PathError> {
    let check = Certificate::verify;
    validate_with(check, leaf, candidates, anchor, peer_realm, purpose, now)
}

/// [`validate`], with `check` to say whether a key signed a certificate.
pub(crate) fn validate_with(
    mut check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    leaf: &Certificate,
    candidates: &[&[u8]],
    anchor: &TrustAnchor,
    peer_realm: &RealmDomain,
    purpose: Purpose<'_>,
    now: UnixTime,
) -> Result<NeedsTree, PathError> {
    if candidates.len() > MAX_CANDIDATES {
        return Err(PathError::TooManyCandidates);
    }
    check_anchor(anchor, now)?;
    let claim = Claim::read(leaf, anchor, peer_realm, purpose, now)?;

    // Everything about the candidates but their signatures.
    let mut furthest = PathError::NoIssuer;
    let mut issuers = Vec::new();
    for (i, der) in candidates.iter().enumerate() {
        if candidates.iter().take(i).any(|before| before == der) {
            continue;
        }
        let Ok(certificate) = Certificate::decode(der) else {
            continue;
        };
        if !claim.is_issued_by(leaf, &certificate) {
            continue;
        }
        match claim.check_issuer(&certificate, anchor, now) {
            Ok(ca) => issuers.push((certificate, ca)),
            Err(error) => furthest = furthest.further(error),
        }
    }
    if issuers.is_empty() {
        return Err(furthest);
    }
    let key = leaf.public_key().map_err(PathError::Certificate)?;

    for (certificate, ca) in &issuers {
        if let Err(error) = check(certificate, anchor.key()) {
            furthest = furthest.further(PathError::Ca(error));
            continue;
        }
        // Under the key of the certificate that the root has just been found
        // to have signed. Another candidate that got here has the same key
        // identifier, and so the same key: the leaf is checked once.
        check(leaf, ca.key()).map_err(PathError::Certificate)?;
        return Ok(NeedsTree {
            ca: Listed::of(certificate, anchor.name(), anchor.key_id()),
            leaf: Listed::of(leaf, ca.name(), ca.key_id()),
            peer: Peer {
                name: claim.name,
                key,
            },
        });
    }
    Err(furthest)
}

/// What a leaf says of itself and of its issuer. It has its purpose's
/// profile, for the issuer it names. That the issuer exists is still open.
struct Claim {
    name: PeerName,
    /// The issuer's key identifier.
    issuer: KeyId,
    /// The one policy.
    policy: Oid,
}

impl Claim {
    fn read(
        leaf: &Certificate,
        anchor: &TrustAnchor,
        realm: &RealmDomain,
        purpose: Purpose<'_>,
        now: UnixTime,
    ) -> Result<Self, PathError> {
        let bad = PathError::Certificate;
        let role = purpose.issuer();
        // Only RPC CAs are cross-certified (ADR 0020, rule 10).
        if role == Role::HttpsCa && realm != anchor.name().realm() {
            return Err(PathError::Realm);
        }
        let ca = CaName::parse(leaf.issuer()).map_err(|_| bad(ProfileError::Issuer))?;
        if ca.role() != role {
            return Err(bad(ProfileError::Issuer));
        }
        if ca.realm() != realm {
            return Err(PathError::Realm);
        }

        let found = leaf.extensions();
        let claimed = found.authority_key_id.as_ref();
        let issuer = claimed
            .and_then(|e| KeyId::from_octets(e.value().key_id.as_ref()?))
            .ok_or(bad(ProfileError::AuthorityKeyId))?;
        let policies = found.certificate_policies.as_ref();
        let policy = match policies.map(|e| e.value().as_slice()) {
            Some([policy]) if RealmPolicy::may_be_of(policy, role) => *policy,
            _ => return Err(bad(ProfileError::CertificatePolicies)),
        };
        let names = found.subject_alt_name.as_ref();
        let names = names.map(|e| e.value().as_slice()).unwrap_or_default();
        let name = PeerName::read(names, realm, purpose)?;

        // The names are read above, and here every octet is compared.
        let (key, by) = (
            leaf.key_id(),
            Issuer {
                name: &ca,
                key: issuer,
            },
        );
        let profile = match &name {
            PeerName::Principal(identity) => Profile::principal(identity, &policy, key, by),
            PeerName::Server(hosts) => {
                let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
                Profile::server(&hosts, &policy, key, by)
            }
        };
        profile.check(leaf).map_err(bad)?;
        if !leaf.validity().contains(now) {
            return Err(PathError::Dates);
        }
        Ok(Self {
            name,
            issuer,
            policy,
        })
    }

    /// Whether `candidate` says it is the issuer that `leaf` names.
    fn is_issued_by(&self, leaf: &Certificate, candidate: &Certificate) -> bool {
        let key = candidate.extensions().subject_key_id.as_ref();
        candidate.subject() == leaf.issuer()
            && key.is_some_and(|e| e.value() == self.issuer.as_octets())
    }

    /// The CA whose certificate `candidate` is, if it may issue the leaf:
    /// everything but the root's signature. The CA has the leaf issuer's
    /// name, so its realm and role are the expected ones.
    fn check_issuer(
        &self,
        candidate: &Certificate,
        anchor: &TrustAnchor,
        now: UnixTime,
    ) -> Result<CaCertificate, PathError> {
        let ca = CaCertificate::read(candidate, anchor).map_err(PathError::Ca)?;
        if !ca.validity().contains(now) {
            return Err(PathError::CaDates);
        }
        if *ca.policy() != self.policy {
            return Err(PathError::Policy);
        }
        Ok(ca)
    }
}

fn check_anchor(anchor: &TrustAnchor, now: UnixTime) -> Result<(), PathError> {
    if !anchor.validity().contains(now) {
        return Err(PathError::RootDates);
    }
    Ok(())
}

/// Who a certificate is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerName {
    /// A node or a workload.
    Principal(Identity),
    /// An HTTPS server, by all the hosts it has.
    Server(Vec<String>),
}

impl PeerName {
    /// The name that a leaf with the subject alternative names `names` has,
    /// if it is one for `purpose` in `realm`.
    fn read(
        names: &[GeneralName],
        realm: &RealmDomain,
        purpose: Purpose<'_>,
    ) -> Result<Self, PathError> {
        let malformed = PathError::Certificate(ProfileError::SubjectAltName);
        let is_expected = match purpose {
            Purpose::RpcNode => Identity::is_node,
            Purpose::Workload => Identity::is_workload,
            Purpose::HttpsServer { host } => {
                let hosts = names.iter().map(|name| match name {
                    GeneralName::Dns(host) => Some(host.as_str()),
                    _ => None,
                });
                let hosts: Vec<&str> = hosts.collect::<Option<_>>().ok_or(malformed)?;
                if !profile::are_hosts_of(realm, &hosts) {
                    return Err(malformed);
                }
                if !hosts.contains(&host) {
                    return Err(PathError::Host);
                }
                return Ok(Self::Server(hosts.into_iter().map(String::from).collect()));
            }
        };
        let [GeneralName::Uri(uri)] = names else {
            return Err(malformed);
        };
        let identity = Identity::parse(uri).map_err(|_| malformed)?;
        if identity.realm() != realm {
            return Err(PathError::Realm);
        }
        if !is_expected(&identity) {
            return Err(PathError::Principal);
        }
        Ok(Self::Principal(identity))
    }
}

/// What an authorization tree says of a certificate. The tree to ask is that
/// of the realm that issued the certificate: [`Listing::realm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeStatus {
    /// The tree lists the certificate as in force.
    Listed,
    /// The tree doesn't list it.
    NotListed,
    /// The tree revokes it, or a branch above it.
    Revoked,
}

/// What the trees say of the two certificates of a path.
///
/// If the peer is in another realm, these are the words of two trees. The
/// CA's certificate is then a cross-certificate, which the anchor's own realm
/// revokes when it stops trusting the other one (ADR 0020, rule 10). The
/// other realm's tree can't say so, and may not wish to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeStatuses {
    /// Of the CA's certificate, from the tree of the anchor's own realm.
    pub ca: TreeStatus,
    /// Of the leaf, from the tree of the peer's realm.
    pub leaf: TreeStatus,
}

impl TreeStatuses {
    /// Whether both certificates are listed as in force, or else what is
    /// wrong. The CA comes first.
    ///
    /// For a path that [`NeedsTree::resolve`] has already accepted, this is
    /// what a later answer about it says.
    pub fn check(self) -> Result<(), PathError> {
        match self.ca {
            TreeStatus::Listed => {}
            TreeStatus::NotListed => return Err(PathError::CaNotListed),
            TreeStatus::Revoked => return Err(PathError::CaRevoked),
        }
        match self.leaf {
            TreeStatus::Listed => Ok(()),
            TreeStatus::NotListed => Err(PathError::NotListed),
            TreeStatus::Revoked => Err(PathError::Revoked),
        }
    }
}

/// What finds a certificate in the authorization tree.
#[derive(Clone, Copy, Debug)]
pub struct Listing<'a> {
    /// The issuer.
    pub issuer: &'a CaName,
    /// The identifier of the issuer's key.
    pub issuer_key: KeyId,
    /// The certificate's serial number.
    pub serial: &'a SerialNumber,
    /// The end of the period it is valid for.
    pub not_after: UnixTime,
    /// SHA3-256 of its signed content.
    pub tbs_hash: &'a [u8; 32],
}

impl Listing<'_> {
    /// The realm whose tree lists the certificate: its issuer's.
    pub fn realm(&self) -> &RealmDomain {
        self.issuer.realm()
    }
}

/// What to look for in the trees, for one path.
#[derive(Clone, Copy, Debug)]
pub struct Lookup<'a> {
    /// The CA's certificate, which the root issued.
    pub ca: Listing<'a>,
    /// The leaf, which the CA issued.
    pub leaf: Listing<'a>,
    /// The node or the workload, whose branch in the leaf's tree may be
    /// revoked.
    pub principal: Option<&'a ObjectId>,
    /// The hosts of an HTTPS server.
    pub hosts: &'a [String],
}

/// What a [`Listing`] borrows.
#[derive(Clone, Debug)]
struct Listed {
    issuer: CaName,
    issuer_key: KeyId,
    serial: SerialNumber,
    not_after: UnixTime,
    tbs_hash: [u8; 32],
}

impl Listed {
    fn of(certificate: &Certificate, issuer: &CaName, issuer_key: KeyId) -> Self {
        Self {
            issuer: issuer.clone(),
            issuer_key,
            serial: *certificate.serial(),
            not_after: certificate.validity().not_after(),
            tbs_hash: certificate.tbs_hash(),
        }
    }

    fn listing(&self) -> Listing<'_> {
        Listing {
            issuer: &self.issuer,
            issuer_key: self.issuer_key,
            serial: &self.serial,
            not_after: self.not_after,
            tbs_hash: &self.tbs_hash,
        }
    }
}

/// What to look for in the trees, for one path, in a copy of its own:
/// [`NeedsTree::listings`] makes it. A caller that keeps it can ask the tree
/// again later, or have another thread ask.
///
/// **It vouches for nobody.** It says what to look for and has no key, so
/// nothing here turns it into a [`Peer`].
#[derive(Clone, Debug)]
pub struct Listings {
    ca: Listed,
    leaf: Listed,
    principal: Option<ObjectId>,
    hosts: Vec<String>,
}

impl Listings {
    /// What to look for, and in whose tree.
    pub fn lookup(&self) -> Lookup<'_> {
        Lookup {
            ca: self.ca.listing(),
            leaf: self.leaf.listing(),
            principal: self.principal.as_ref(),
            hosts: &self.hosts,
        }
    }

    /// The last second in which both certificates are valid.
    pub fn not_after(&self) -> UnixTime {
        self.ca.not_after.min(self.leaf.not_after)
    }
}

/// A valid path, whose two certificates the caller must now look up in the
/// authorization tree: [`Self::resolve`] takes the answers.
#[must_use = "a valid path isn't a trusted peer: look its certificates up in the tree"]
pub struct NeedsTree {
    ca: Listed,
    leaf: Listed,
    /// Held back until the tree has been asked.
    peer: Peer,
}

impl NeedsTree {
    /// What to look for, and in whose tree. It names the peer and doesn't
    /// vouch for it.
    pub fn lookup(&self) -> Lookup<'_> {
        let (principal, hosts) = match &self.peer.name {
            PeerName::Principal(identity) => (Some(identity.id()), &[][..]),
            PeerName::Server(hosts) => (None, hosts.as_slice()),
        };
        Lookup {
            ca: self.ca.listing(),
            leaf: self.leaf.listing(),
            principal,
            hosts,
        }
    }

    /// A copy of what [`Self::lookup`] gives, to keep and to ask with again.
    pub fn listings(&self) -> Listings {
        let lookup = self.lookup();
        Listings {
            principal: lookup.principal.copied(),
            hosts: lookup.hosts.to_vec(),
            ca: self.ca.clone(),
            leaf: self.leaf.clone(),
        }
    }

    /// The peer, if the trees list both certificates as in force.
    pub fn resolve(self, statuses: TreeStatuses) -> Result<Peer, PathError> {
        statuses.check()?;
        Ok(self.peer)
    }
}

impl fmt::Debug for NeedsTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NeedsTree").field(&self.lookup()).finish()
    }
}

/// A peer whose certificate is valid and in force.
#[derive(Clone, Debug)]
pub struct Peer {
    name: PeerName,
    key: CompositeVerifyingKey,
}

impl Peer {
    /// Who the peer is, once it has proved that it holds [`Self::key`].
    pub fn name(&self) -> &PeerName {
        &self.name
    }

    /// The certified key.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }
}

/// Checks that `certificate` is that of the key which signs the
/// authorization tree of the anchor's own realm, at the time `now` (ADR
/// 0083, rule 7). `number` is the enterprise number its purpose is under.
///
/// It is the only function that accepts such a certificate, and it accepts
/// no other.
pub fn validate_tree_signer(
    certificate: &Certificate,
    anchor: &TrustAnchor,
    number: EnterpriseNumber,
    now: UnixTime,
) -> Result<NeedsCrl, PathError> {
    validate_tree_signer_with(Certificate::verify, certificate, anchor, number, now)
}

/// [`validate_tree_signer`], with `check` to say whether a key signed a
/// certificate.
pub(crate) fn validate_tree_signer_with(
    mut check: impl FnMut(&Certificate, &CompositeVerifyingKey) -> Result<(), ProfileError>,
    certificate: &Certificate,
    anchor: &TrustAnchor,
    number: EnterpriseNumber,
    now: UnixTime,
) -> Result<NeedsCrl, PathError> {
    let bad = PathError::Certificate;
    check_anchor(anchor, now)?;
    let name = CaName::parse(certificate.subject()).map_err(|_| bad(ProfileError::Subject))?;
    if name.role() != Role::Tree {
        return Err(bad(ProfileError::Subject));
    }
    if name.realm() != anchor.name().realm() {
        return Err(PathError::Realm);
    }
    let purpose = number
        .tree_signing_purpose()
        .map_err(|_| bad(ProfileError::ExtendedKeyUsage))?;
    Profile::tree(&name, &purpose, certificate.key_id(), anchor.as_issuer())
        .check(certificate)
        .map_err(bad)?;
    if !certificate.validity().contains(now) {
        return Err(PathError::Dates);
    }
    let key = certificate.public_key().map_err(bad)?;
    check(certificate, anchor.key()).map_err(bad)?;
    Ok(NeedsCrl {
        root: anchor.name().clone(),
        root_key: anchor.key_id(),
        serial: *certificate.serial(),
        signer: TreeSigner { name, key },
    })
}

/// A valid certificate of a tree-signing key, which the caller must now
/// look up in the root's revocation list: [`Self::resolve`] takes the list.
/// A tree can't revoke the key that signs it (ADR 0020, rule 7).
#[must_use = "a valid certificate may be revoked: look it up in the root's CRL"]
pub struct NeedsCrl {
    root: CaName,
    root_key: KeyId,
    serial: SerialNumber,
    /// Held back until the list has been asked.
    signer: TreeSigner,
}

impl NeedsCrl {
    /// The key, if `crl` is the list of the root that certified it and
    /// doesn't revoke it.
    ///
    /// It doesn't judge the list's age. A caller that remembers the highest
    /// [`VerifiedCrl::number`] can refuse an older list, and
    /// [`VerifiedCrl::is_expired`] says whether a newer one is due.
    pub fn resolve(self, crl: &VerifiedCrl) -> Result<TreeSigner, PathError> {
        if !crl.is_from(&self.root, self.root_key) {
            return Err(PathError::Crl);
        }
        if crl.find(&self.serial).is_some() {
            return Err(PathError::Revoked);
        }
        Ok(self.signer)
    }
}

impl fmt::Debug for NeedsCrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeedsCrl")
            .field("root", &self.root)
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}

/// The key that signs the authorization tree's roots.
#[derive(Clone, Debug)]
pub struct TreeSigner {
    name: CaName,
    key: CompositeVerifyingKey,
}

impl TreeSigner {
    /// The key.
    pub fn key(&self) -> &CompositeVerifyingKey {
        &self.key
    }

    /// The key's generation. It only grows, so a caller that remembers the
    /// highest one can refuse an older key.
    pub fn generation(&self) -> u32 {
        self.name.generation()
    }
}
