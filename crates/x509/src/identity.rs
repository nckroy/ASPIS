// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The identity URI of a node or a workload (ADR 0022, rule 2; ADR 0083,
//! rule 3).

use aspis_object_id::{Class, ObjectId, well_known};
use core::fmt;

use crate::{NameError, RealmDomain};

/// The identity of a node or a workload, `spiffe://<realm>/<object ID>`,
/// which is a SPIFFE ID and a WIMSE workload identifier.
///
/// One identity has one text (`grammars/identity-uri.abnf`): there is no
/// port, user, query, fragment, second slash, uppercase letter or percent
/// sign.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Identity {
    realm: RealmDomain,
    id: ObjectId,
}

impl Identity {
    /// What every identity starts with.
    pub const SCHEME: &'static str = "spiffe://";
    /// The longest identity's length in octets.
    pub const MAX_LEN: usize = Self::SCHEME.len() + RealmDomain::MAX_LEN + 1 + ObjectId::TEXT_LEN;

    /// The identity of the principal `id` in `realm`.
    pub fn new(realm: RealmDomain, id: ObjectId) -> Self {
        Self { realm, id }
    }

    /// The identity that `uri` spells. It says nothing of what the object
    /// is: a purpose checks the ID's class.
    pub fn parse(uri: &str) -> Result<Self, NameError> {
        let rest = uri.strip_prefix(Self::SCHEME).ok_or(NameError::Scheme)?;
        let (realm, id) = rest.split_once('/').ok_or(NameError::ObjectId)?;
        Ok(Self {
            realm: RealmDomain::parse(realm)?,
            id: ObjectId::parse_text(id.as_bytes()).map_err(|_| NameError::ObjectId)?,
        })
    }

    /// The realm the principal belongs to.
    pub fn realm(&self) -> &RealmDomain {
        &self.realm
    }

    /// The principal's object ID.
    pub fn id(&self) -> &ObjectId {
        &self.id
    }

    /// Whether the principal is a node: the ID is the well-known one of a
    /// node object, under the node's authority (ADR 0083, rule 3).
    pub fn is_node(&self) -> bool {
        well_known::node_object(self.id.authority()) == Some(self.id)
    }

    /// Whether the principal is a workload: a minted ID of class
    /// `principal` (ADR 0083, rule 3).
    pub fn is_workload(&self) -> bool {
        self.id.version() == ObjectId::VERSION_1
            && self.id.authority().is_v8()
            && self.id.class() == Class::PRINCIPAL
            && !self.id.is_well_known()
    }
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}/{}", Self::SCHEME, self.realm, self.id)
    }
}
