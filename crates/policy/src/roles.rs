// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whom the policy decision point answers, and about which objects (ADR 0092,
//! proposed, rule 3).
//!
//! A manager asks about its own objects. It binds with a grant whose `role`
//! its spawner chose, and the role names a row of a table here. So what a
//! manager may ask about comes from its grant, and from no message of its own.
//!
//! **Two managers of one type can't be told apart.** Each could ask about the
//! other's objects, and say what isn't so about them. It gains no access by
//! that, since a manager enforces answers for its own objects alone, but it can
//! learn who has access.
//!
//! **What a manager says of an object's type is checked, as far as the realm's
//! tree knows it:** the head of an object's grants has the ID of its type, and
//! a row has the ID beside each name. An object of another type is denied, and
//! so is every object with a head if the row's type has no ID yet. So whoever
//! adds a row for a manager whose objects can have grants needs a number for
//! their type first (ADR 0070, rule 5).
//!
//! The table is code, and is reviewed with the boot manifest. Whoever serves
//! gets it as a parameter, so a test brings rows of its own and none of them
//! ships.

use aspis_object_id::{Class, ObjectId, well_known};

/// Types in one row.
pub const TYPES: usize = 16;

/// The largest number of a role.
pub const LAST: u32 = 65_535;

/// The policy service (C33).
pub const POLICY_SERVICE: u32 = 1;

/// The certificate authority for calls between nodes (C36), which asks before
/// it signs a node's certificate.
pub const CERTIFICATE_AUTHORITY: u32 = 2;

/// The registry (C36). One program serves it and the certificate authority,
/// with a grant for each.
pub const REGISTRY: u32 = 3;

/// The realm's provider (C38), which asks before it lists people and their
/// accounts, and before it changes what is set for the realm or for a node.
/// **So it has the nodes' type beside the node manager,** for the groups of
/// `aspis.settings` alone, which the node manager doesn't serve.
pub const PROVIDER: u32 = 4;

/// The name service (C39a), which asks before it tells a person of a directory
/// or changes one. **It says where its directories are,** and no other role that
/// ships does: a right on a node's root holds for all that is below it.
pub const NAME_SERVICE: u32 = 5;

/// The node manager (C39a), which asks before it tells a person something of
/// the node, or does it.
pub const NODE_MANAGER: u32 = 6;

/// An object type whose objects a role's holder manages.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Managed<'a> {
    /// Its name, as a question and the schema have it.
    pub name: &'a str,
    /// Its ID, as the head of an object's grants has it. **None if the type has
    /// none yet: then no object of it can have a head.**
    pub id: Option<ObjectId>,
}

/// What one role may ask.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Role<'a> {
    /// Its number, from 1 to [`LAST`], as a bind grant has it.
    pub number: u32,
    /// The object types whose objects its holder manages, at most [`TYPES`]. A
    /// question about any other is denied.
    pub types: &'a [Managed<'a>],
    /// Whether it may search for principals and for actions, too.
    pub may_search: bool,
    /// Whether it may say where directories are: its own alone, and only those
    /// whose type is in `types` ([`parents::Told`](crate::parents::Told)). **A
    /// right on a directory can hold for all that is below it,** so whoever has
    /// this has a say in who may use the objects in its directories, those of
    /// other managers too.
    pub may_place: bool,
}

impl<'a> Role<'a> {
    /// The type with this name, if the role's holder manages its objects.
    pub fn manages(&self, name: &str) -> Option<&'a Managed<'a>> {
        self.types.iter().find(|managed| managed.name == name)
    }
}

/// A table of roles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Roles<'a>(&'a [Role<'a>]);

/// The roles that ship. C39 adds the rest.
pub const SHIPPED: Roles<'static> = Roles(&[
    Role {
        number: POLICY_SERVICE,
        types: &[Managed {
            name: "aspis.policy",
            id: Some(well_known::policy_type()),
        }],
        may_search: false,
        may_place: false,
    },
    Role {
        number: CERTIFICATE_AUTHORITY,
        types: &[Managed {
            name: "aspis.ca",
            id: Some(well_known::ca_type()),
        }],
        may_search: false,
        may_place: false,
    },
    Role {
        number: REGISTRY,
        types: &[Managed {
            name: "aspis.registry",
            id: Some(well_known::registry_type()),
        }],
        may_search: false,
        may_place: false,
    },
    Role {
        number: PROVIDER,
        types: &[
            Managed {
                name: "aspis.people",
                id: Some(well_known::people_type()),
            },
            Managed {
                name: "aspis.settings",
                id: Some(well_known::settings_type()),
            },
            Managed {
                name: "aspis.node",
                id: Some(well_known::node_type()),
            },
        ],
        may_search: false,
        may_place: false,
    },
    Role {
        number: NAME_SERVICE,
        types: &[Managed {
            name: "aspis.directory",
            id: Some(well_known::directory_type()),
        }],
        may_search: false,
        may_place: true,
    },
    Role {
        number: NODE_MANAGER,
        types: &[Managed {
            name: "aspis.node",
            id: Some(well_known::node_type()),
        }],
        may_search: false,
        may_place: false,
    },
]);

impl<'a> Roles<'a> {
    /// A table with these rows. None if a number is 0, too large or there
    /// twice, if a row has no type, too many, or one twice, by its name or its
    /// ID, or if an ID isn't a type's.
    pub fn new(rows: &'a [Role<'a>]) -> Option<Self> {
        let mut before: &[Role<'_>] = &[];
        for (n, row) in rows.iter().enumerate() {
            let known = before.iter().any(|b| b.number == row.number);
            let types = row.types;
            let twice = types.iter().enumerate().any(|(n, one)| {
                let same = |other: &Managed<'_>| {
                    other.name == one.name || one.id.is_some() && other.id == one.id
                };
                types.iter().skip(n + 1).any(same)
            });
            let is_type = |one: &Managed<'_>| one.id.is_none_or(|id| id.class() == Class::TYPE);
            if row.number == 0
                || row.number > LAST
                || known
                || types.is_empty()
                || types.len() > TYPES
                || twice
                || !types.iter().all(is_type)
            {
                return None;
            }
            before = rows.get(..=n)?;
        }
        Some(Self(rows))
    }

    /// The row of a grant's role. **None if the grant has no role, or one that
    /// isn't there: then nothing may be bound with it.**
    pub fn get(&self, role: Option<u32>) -> Option<&'a Role<'a>> {
        let role = role?;
        self.0.iter().find(|row| row.number == role)
    }

    /// All rows.
    pub const fn rows(&self) -> &'a [Role<'a>] {
        self.0
    }
}
