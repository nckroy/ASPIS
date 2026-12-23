// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The certificates and the revocation list (CRL) that a new realm needs.
//!
//! Each comes as aspis-x509's [`Unsigned`], for the key service to sign. Its
//! `finish` then reads back what was signed, checks it against its profile,
//! and verifies the signature. So nothing gets further than that which a
//! relying party would refuse.
//!
//! **No key has two uses** (ADR 0020, rules 1 and 4). Every function here
//! takes its keys from [`Keys`], which can't hold one key twice.

use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::ObjectId;
use aspis_x509::{
    CaName, Certificate, Crl, DecodeError, EnterpriseNumber, NameError, NumberError, PathError,
    ProfileError, RealmDomain, RealmPolicy, Request, Role, Serial, TrustAnchor, UnixTime, Validity,
    WriteError,
    crl::{CrlSpec, Revocation},
    genesis::verify_genesis,
    issue::{CaSpec, RootSpec, TreeSpec, Unsigned},
    request::CaRequestSpec,
    time::life,
};

/// How long the root's revocation list holds: 12 months, as the
/// days of a leap year.
pub const CRL_LIFE: i64 = 366 * life::DAY;

/// The generation of a new realm's certificate authorities (CAs) and of its
/// tree-signing key.
pub const FIRST: u32 = 1;

/// Why a certificate can't be made or taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// One key has two uses, or a certificate or request is another key's.
    Key,
    /// The role is neither of a node's CA nor of HTTPS's.
    Role,
    /// A request isn't one.
    Request(DecodeError),
    /// A request or certificate isn't what this realm would have, or its
    /// signature is wrong.
    Profile(ProfileError),
    /// It can't be written.
    Write(WriteError),
    /// A name can't be made.
    Name(NameError),
    /// A number or date is out of its bounds.
    Number(NumberError),
    /// The founding node's certificate isn't good.
    Node(PathError),
}

macro_rules! from {
    ($($from:ident => $to:ident),*) => {
        $(impl From<$from> for Error {
            fn from(error: $from) -> Self {
                Self::$to(error)
            }
        })*
    };
}
from!(ProfileError => Profile, WriteError => Write, NameError => Name, NumberError => Number);

/// The public keys of a new realm, each another one.
#[derive(Clone, Debug)]
pub struct Keys {
    root: CompositeVerifyingKey,
    rpc_ca: CompositeVerifyingKey,
    https_ca: CompositeVerifyingKey,
    tree: CompositeVerifyingKey,
    node: CompositeVerifyingKey,
    genesis: CompositeVerifyingKey,
}

/// Public keys, by their use. [`Keys::new`] takes them.
#[derive(Clone, Debug)]
pub struct KeySet {
    /// The root's.
    pub root: CompositeVerifyingKey,
    /// The CA's for calls between nodes.
    pub rpc_ca: CompositeVerifyingKey,
    /// The CA's for HTTPS.
    pub https_ca: CompositeVerifyingKey,
    /// The one that signs the authorization tree.
    pub tree: CompositeVerifyingKey,
    /// The founding node's operational key.
    pub node: CompositeVerifyingKey,
    /// The founding node's genesis key.
    pub genesis: CompositeVerifyingKey,
}

impl Keys {
    /// The keys, unless two of them are one.
    pub fn new(keys: KeySet) -> Result<Self, Error> {
        let KeySet {
            root,
            rpc_ca,
            https_ca,
            tree,
            node,
            genesis,
        } = keys;
        let all = [&root, &rpc_ca, &https_ca, &tree, &node, &genesis];
        for (i, key) in all.iter().enumerate() {
            if all.iter().skip(i + 1).any(|other| other == key) {
                return Err(Error::Key);
            }
        }
        Ok(Self {
            root,
            rpc_ca,
            https_ca,
            tree,
            node,
            genesis,
        })
    }

    /// The founding node's genesis key.
    pub fn genesis(&self) -> &CompositeVerifyingKey {
        &self.genesis
    }

    fn of_ca(&self, role: Role) -> Result<&CompositeVerifyingKey, Error> {
        match role {
            Role::RpcCa => Ok(&self.rpc_ca),
            Role::HttpsCa => Ok(&self.https_ca),
            _ => Err(Error::Role),
        }
    }
}

/// A realm that is being founded.
#[derive(Clone, Debug)]
pub struct Realm {
    domain: RealmDomain,
    number: EnterpriseNumber,
    policy: RealmPolicy,
    keys: Keys,
}

impl Realm {
    /// The realm `id`, called `domain`, whose policy numbers are under
    /// `number`.
    pub fn new(
        domain: RealmDomain,
        id: &ObjectId,
        number: EnterpriseNumber,
        keys: Keys,
    ) -> Result<Self, Error> {
        Ok(Self {
            domain,
            number,
            policy: RealmPolicy::derive(number, id)?,
            keys,
        })
    }

    /// The keys.
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// Its name.
    pub const fn domain(&self) -> &RealmDomain {
        &self.domain
    }

    fn name(&self, role: Role) -> Result<CaName, Error> {
        Ok(CaName::new(self.domain.clone(), role, FIRST)?)
    }

    /// The root's certificate, for the root's key to sign.
    pub fn root(&self, serial: Serial, now: UnixTime) -> Result<Unsigned<Certificate>, Error> {
        Ok(RootSpec {
            name: &self.name(Role::Root)?,
            key: &self.keys.root,
            validity: Validity::issued(now, life::ROOT)?,
        }
        .unsigned(serial)?)
    }

    /// What the realm trusts, from its root's certificate.
    pub fn anchor(&self, root: &Certificate) -> Result<TrustAnchor, Error> {
        let anchor = TrustAnchor::from_root(root, &self.domain)?;
        self.is_ours(&anchor)?;
        Ok(anchor)
    }

    fn is_ours(&self, anchor: &TrustAnchor) -> Result<(), Error> {
        if *anchor.key() == self.keys.root {
            Ok(())
        } else {
            Err(Error::Key)
        }
    }

    /// A CA's request (CSR), for the CA's own key to sign.
    pub fn request(&self, role: Role) -> Result<Unsigned<Request>, Error> {
        Ok(CaRequestSpec {
            name: &self.name(role)?,
            policy: &self.policy,
            key: self.keys.of_ca(role)?,
        }
        .unsigned()?)
    }

    /// A CA's certificate, for the root to sign, **from the octets of its
    /// request**. The request must be this realm's, for `role`, for the
    /// first generation and for the CA's key, and that key must have signed
    /// it.
    pub fn ca(
        &self,
        role: Role,
        request: &[u8],
        anchor: &TrustAnchor,
        serial: Serial,
        now: UnixTime,
    ) -> Result<Unsigned<Certificate>, Error> {
        self.is_ours(anchor)?;
        let key = self.keys.of_ca(role)?;
        let request = Request::decode(request).map_err(Error::Request)?;
        let request = request.as_ca_request(&self.domain, &self.policy)?;
        if request.name().role() != role || request.name().generation() != FIRST {
            return Err(Error::Profile(ProfileError::Subject));
        }
        if request.key() != key {
            return Err(Error::Key);
        }
        Ok(CaSpec {
            anchor,
            request: &request,
            validity: Validity::issued(now, life::CA)?,
        }
        .unsigned(serial)?)
    }

    /// The certificate of the key that signs the authorization tree, for the
    /// root to sign.
    pub fn tree(
        &self,
        anchor: &TrustAnchor,
        serial: Serial,
        now: UnixTime,
    ) -> Result<Unsigned<Certificate>, Error> {
        self.is_ours(anchor)?;
        Ok(TreeSpec {
            anchor,
            name: &self.name(Role::Tree)?,
            key: &self.keys.tree,
            number: self.number,
            validity: Validity::issued(now, life::CA)?,
        }
        .unsigned(serial)?)
    }

    /// The root's revocation list, for the root to sign: its number, and
    /// everything that is revoked. The first has number 1 and is empty.
    pub fn crl(
        &self,
        anchor: &TrustAnchor,
        number: u64,
        revocations: &[Revocation],
        now: UnixTime,
    ) -> Result<Unsigned<Crl>, Error> {
        self.is_ours(anchor)?;
        Ok(CrlSpec {
            anchor,
            number,
            updates: Validity::issued(now, CRL_LIFE)?,
            revocations,
        }
        .unsigned()?)
    }

    /// Checks the founding node's certificate, which its own genesis key
    /// signed: it is this realm's, for this node and for its operational
    /// key.
    pub fn check_node(&self, certificate: &Certificate, now: UnixTime) -> Result<(), Error> {
        let found = verify_genesis(certificate, &self.keys.genesis, &self.domain, now)
            .map_err(Error::Node)?;
        if *found.key() == self.keys.node {
            Ok(())
        } else {
            Err(Error::Key)
        }
    }
}
