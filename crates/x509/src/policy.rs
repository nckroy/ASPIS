// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Policy numbers and ASPIS's own key purpose (ADR 0083, rules 7 and 9).
//!
//! They stand under one enterprise number, which ASPIS doesn't have yet:
//! whether to register one is an open question for the project owner. Until
//! then only tests can make an [`EnterpriseNumber`], from 32473, the number
//! RFC 5612 reserves for documentation.

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::{Class, ObjectId};
use der::oid::Arc;

use crate::oid::{ANY_POLICY, Oid};
use crate::{NumberError, Role};

/// The arcs above every enterprise number, 1.3.6.1.4.1.
const ENTERPRISES: [Arc; 6] = [1, 3, 6, 1, 4, 1];

/// The enterprise number for documentation (RFC 5612). Its place in an OID
/// is compared as a number: the octets it is written with are what `cargo
/// xtask check-production` looks for in an image, so they must not be in
/// this crate without its feature `example-number`.
const DOCUMENTATION: Arc = 32473;

/// The arc under the enterprise number that holds the realms' policies.
const POLICIES: Arc = 1;
/// The arc of the key purposes, and the tree-signing key's under it.
const PURPOSES: [Arc; 2] = [2, 1];

/// Under a realm's arc, the policy of nodes and workloads.
const NODES: Arc = 1;
/// Under a realm's arc, the policy of HTTPS servers.
const SERVERS: Arc = 2;

/// The frame's tag, which names the derivation of a realm's arc and its
/// version.
const TAG: &str = "aspis.policy/1";

/// A private enterprise number, from IANA (the Internet Assigned Numbers
/// Authority).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnterpriseNumber(Arc);

impl EnterpriseNumber {
    /// The enterprise number `number`. 0 is reserved, and 32473 is for
    /// documentation.
    pub const fn new(number: u32) -> Result<Self, NumberError> {
        match number {
            0 => Err(NumberError::Reserved),
            DOCUMENTATION => Err(NumberError::Example),
            _ => Ok(Self(number)),
        }
    }

    /// 32473, for tests. It is read from the octets of 1.3.6.1.4.1.32473 as
    /// a certificate has them, so an image that links it holds those octets,
    /// and `cargo xtask check-production` can refuse it.
    #[cfg(feature = "example-number")]
    pub fn example() -> Self {
        static OCTETS: [u8; 8] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59];
        let [_, _, _, _, _, a, b, c] = *core::hint::black_box(&OCTETS);
        let bits = |o: u8| Arc::from(o & 0x7f);
        Self((bits(a) << 14) | (bits(b) << 7) | bits(c))
    }

    /// The number.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The key purpose of the tree-signing key, which alone its certificate
    /// allows (ADR 0083, rule 7).
    pub fn tree_signing_purpose(self) -> Result<Oid, NumberError> {
        oid(ENTERPRISES.into_iter().chain([self.0]).chain(PURPOSES))
    }
}

/// The OID of `arcs`.
fn oid(arcs: impl IntoIterator<Item = Arc>) -> Result<Oid, NumberError> {
    Oid::from_arcs(arcs).map_err(|_| NumberError::PolicyArc)
}

/// The two certificate policies of a realm: one for nodes and workloads,
/// one for HTTPS servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmPolicy {
    nodes: Oid,
    servers: Oid,
}

impl RealmPolicy {
    /// The most octets of a policy's OID. `const-oid` holds 39.
    pub const MAX_LEN: usize = 32;

    /// The policies of the realm whose object ID is `realm`:
    /// `1.3.6.1.4.1.<number>.1.<a>.<b>.<c>.<d>.<e>`, then 1 or 2. The five
    /// arcs are the first 140 bits of
    ///
    /// ```text
    /// SHA3-256( text("aspis.policy/1") ‖ octets(realm) )
    /// ```
    ///
    /// 28 bits each, big-endian, so each fits the 32 bits an OID library
    /// gives an arc.
    pub fn derive(number: EnterpriseNumber, realm: &ObjectId) -> Result<Self, NumberError> {
        if realm.class() != Class::REALM {
            return Err(NumberError::NotRealm);
        }
        let mut hash = Sha3_256::new();
        for field in [TAG.as_bytes(), realm.as_octets()] {
            // Both fields are far shorter than 2^32 octets.
            hash.update(&(field.len() as u32).to_be_bytes());
            hash.update(field);
        }
        let digest = hash.finalize();
        // Seven groups of 4 bits to an arc.
        let mut arcs = [0; 5];
        let nibbles = digest.iter().flat_map(|o| [o >> 4, o & 0x0f]);
        for (i, nibble) in nibbles.take(5 * 7).enumerate() {
            if let Some(arc) = arcs.get_mut(i / 7) {
                *arc = (*arc << 4) | Arc::from(nibble);
            }
        }
        let base = || {
            let number = [number.0, POLICIES];
            ENTERPRISES.into_iter().chain(number).chain(arcs)
        };
        Ok(Self {
            nodes: oid(base().chain([NODES]))?,
            servers: oid(base().chain([SERVERS]))?,
        })
    }

    /// The policies under `base`, for a realm with an arc of its own. An
    /// OID under the enterprise number for documentation is refused, and so
    /// is one under `anyPolicy`, one of fewer than 3 arcs, or one so long
    /// that a policy would pass [`Self::MAX_LEN`].
    pub fn from_base(base: &Oid) -> Result<Self, NumberError> {
        if base
            .arcs()
            .take(7)
            .eq(ENTERPRISES.into_iter().chain([DOCUMENTATION]))
        {
            return Err(NumberError::Example);
        }
        let any = ANY_POLICY.arcs().count();
        if base.arcs().count() < 3
            || base.as_bytes().len() >= Self::MAX_LEN
            || base.arcs().take(any).eq(ANY_POLICY.arcs())
        {
            return Err(NumberError::PolicyArc);
        }
        Ok(Self {
            nodes: oid(base.arcs().chain([NODES]))?,
            servers: oid(base.arcs().chain([SERVERS]))?,
        })
    }

    /// The policy of nodes, workloads and the RPC CA.
    pub const fn nodes(&self) -> &Oid {
        &self.nodes
    }

    /// The policy of HTTPS servers and the HTTPS CA.
    pub const fn servers(&self) -> &Oid {
        &self.servers
    }

    /// The policy in the certificate of a CA with this role. The root and
    /// the tree-signing key have none.
    pub const fn of(&self, role: Role) -> Option<&Oid> {
        match role {
            Role::RpcCa => Some(&self.nodes),
            Role::HttpsCa => Some(&self.servers),
            Role::Root | Role::Tree => None,
        }
    }

    /// Whether `policy` may be the one a CA with this role has, in a realm
    /// whose policies aren't known: its last arc is the role's.
    pub(crate) fn may_be_of(policy: &Oid, role: Role) -> bool {
        let last = match role {
            Role::RpcCa => NODES,
            Role::HttpsCa => SERVERS,
            Role::Root | Role::Tree => return false,
        };
        policy.arcs().last() == Some(last)
    }
}
