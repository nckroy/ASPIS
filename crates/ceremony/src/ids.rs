// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The object IDs that a new realm needs. All of them are made under the
//! founding node's authority.

use aspis_object_id::{Block, Class, ObjectId, Random, Uuid, well_known};

/// The sequence numbers that the ceremony reserves. It uses [`IDS`], and an
/// unused one is a gap.
pub const RESERVED: u32 = 32;
/// How many IDs it makes.
pub const IDS: usize = 6;

/// The IDs of a new realm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ids {
    /// The realm.
    pub realm: ObjectId,
    /// The realm's certificate authority (CA) for calls between nodes.
    pub rpc_ca: ObjectId,
    /// Its CA for HTTPS.
    pub https_ca: ObjectId,
    /// The first administrator.
    pub administrator: ObjectId,
    /// The administrators' group.
    pub administrators: ObjectId,
    /// The authorization service, as a principal.
    pub service: ObjectId,
    /// The founding node's own object.
    pub node: ObjectId,
}

impl Ids {
    /// Makes the IDs of a realm that `node` founds, from the next numbers of
    /// `block` and fresh output of the entropy service. None if the numbers
    /// don't suffice, if `node` isn't a node's authority, or if a random
    /// part is zeros: nobody filled that one, or it is one of 2^40, and the
    /// caller draws again.
    pub fn make(node: Uuid, block: &mut Block, random: &[[u8; Random::LEN]; IDS]) -> Option<Self> {
        let mut parts = random.iter();
        let mut next = |class| {
            let part = parts.next().filter(|part| **part != [0; Random::LEN])?;
            ObjectId::mint(node, block, class, Random::from_octets(*part))
        };
        Some(Self {
            realm: next(Class::REALM)?,
            // No class of its own fits a CA yet. C36 may give it one.
            rpc_ca: next(Class::GENERAL)?,
            https_ca: next(Class::GENERAL)?,
            administrator: next(Class::PRINCIPAL)?,
            administrators: next(Class::GROUP)?,
            service: next(Class::PRINCIPAL)?,
            node: well_known::node_object(node)?,
        })
    }

    /// Whether these four come from one founding, by the places of their
    /// sequence numbers. The storage server gives no number twice, so nobody
    /// who came to the realm later can have the first administrator's.
    pub fn are_of_one_founding(
        realm: &ObjectId,
        administrator: &ObjectId,
        administrators: &ObjectId,
        service: &ObjectId,
    ) -> bool {
        // The places in which `make` uses the numbers.
        let first = |id: &ObjectId, place| (id.authority(), id.sequence().checked_sub(place));
        let of_realm = first(realm, 0);
        [(administrator, 3), (administrators, 4), (service, 5)]
            .into_iter()
            .all(|(id, place)| first(id, place) == of_realm)
    }

    /// The realm's root: **it has the realm's own ID.** Every signed root of
    /// the tree names the realm, so a node that has its trust anchor has the
    /// root's ID too, and needs no other rule to find what the root issued.
    pub const fn root(&self) -> ObjectId {
        self.realm
    }
}
