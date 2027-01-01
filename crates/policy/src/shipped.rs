// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The static policies that ship with ASPIS.
//!
//! Their texts are files in `crates/ceremony/policies/`, so they are written
//! once. The realm's ceremony puts them into the first tree (C35), the policy
//! service takes no other text under their names (C33), and here
//! [`ADMINISTRATORS_CHANGE`] says which group the administrators are.

use alloc::string::{String, ToString};

use aspis_object_id::{Class, ObjectId, well_known};

/// What a shipped text may name, one row each: its placeholder, where
/// [`Names`] has its ID, and which IDs it can be. **Only an object ID ever
/// takes a placeholder's place.**
const PLACEHOLDERS: [Placeholder; 2] = [
    Placeholder {
        text: "{{administrators}}",
        of: |names| names.administrators,
        put: |same, id| same.administrators.replace(id),
        can_be: |id| id.class() == Class::GROUP,
    },
    Placeholder {
        text: "{{root_directory}}",
        of: |names| names.root_directory,
        put: |same, id| same.root_directory.replace(id),
        can_be: |id| well_known::root_directory(id.authority()) == Some(*id),
    },
];

struct Placeholder {
    text: &'static str,
    of: fn(&Names) -> ObjectId,
    put: fn(&mut Same, ObjectId) -> Option<ObjectId>,
    can_be: fn(&ObjectId) -> bool,
}

/// The objects of one realm that its shipped policies name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Names {
    /// The administrators' group.
    pub administrators: ObjectId,
    /// The root directory of the node that founded the realm.
    pub root_directory: ObjectId,
}

/// Whether a policy that ships may be taken away. **Under its name there is
/// never another text than the one that ships,** whichever of the two it is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kept {
    /// Never. Only the emergency way can.
    Protected,
    /// By somebody who says that the realm needs it, and wants it gone all the
    /// same.
    Needed,
}

/// A policy that ships.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shipped {
    /// Its name in the tree.
    pub name: &'static str,
    /// Its text, with a placeholder where it names an object.
    text: &'static str,
    /// Whether it may be taken away.
    pub kept: Kept,
}

/// Holds a token to its scopes (ADR 0085, rule 9).
pub const TOKEN_CEILING: Shipped = Shipped {
    name: "token-ceiling",
    text: include_str!("../../ceremony/policies/token-ceiling.cedar"),
    kept: Kept::Protected,
};

/// Says that principals of other realms may do nothing.
pub const EXTERNAL_PRINCIPALS: Shipped = Shipped {
    name: "external-principals",
    text: include_str!("../../ceremony/policies/external-principals.cedar"),
    kept: Kept::Protected,
};

/// Lets administrators ask the policy decision point.
pub const ADMINISTRATORS_ASK: Shipped = Shipped {
    name: "administrators-ask",
    text: include_str!("../../ceremony/policies/administrators-ask.cedar"),
    kept: Kept::Protected,
};

/// Lets administrators change policies and grants.
pub const ADMINISTRATORS_CHANGE: Shipped = Shipped {
    name: "administrators-change",
    text: include_str!("../../ceremony/policies/administrators-change.cedar"),
    kept: Kept::Protected,
};

/// Lets every node ask the certificate authority for its own certificate (ADR
/// 0095). A realm that wants no node to come back by itself takes it away.
pub const NODES_CERTIFY: Shipped = Shipped {
    name: "nodes-certify",
    text: include_str!("../../ceremony/policies/nodes-certify.cedar"),
    kept: Kept::Needed,
};

/// Lets administrators operate the realm's nodes (C39a). A realm that wants to
/// share that out among others takes it away.
pub const ADMINISTRATORS_OPERATE: Shipped = Shipped {
    name: "administrators-operate",
    text: include_str!("../../ceremony/policies/administrators-operate.cedar"),
    kept: Kept::Needed,
};

/// Lets every person of the realm see how a node does (C39a). A realm whose
/// people shouldn't takes it away.
pub const PEOPLE_LOOK: Shipped = Shipped {
    name: "people-look",
    text: include_str!("../../ceremony/policies/people-look.cedar"),
    kept: Kept::Needed,
};

/// Lets administrators find, read and change the founding node's root
/// directory and what is below it. After a restore the node's directories
/// have other IDs, and this one lets nobody at them until somebody writes it
/// again. A realm that wants to share that out among others takes it away.
pub const ADMINISTRATORS_DIRECTORIES: Shipped = Shipped {
    name: "administrators-directories",
    text: include_str!("../../ceremony/policies/administrators-directories.cedar"),
    kept: Kept::Needed,
};

/// Lets administrators see the realm's people and who is logged in.
pub const ADMINISTRATORS_PEOPLE: Shipped = Shipped {
    name: "administrators-people",
    text: include_str!("../../ceremony/policies/administrators-people.cedar"),
    kept: Kept::Needed,
};

/// Lets every person of the realm ask about themselves.
pub const PEOPLE_ME: Shipped = Shipped {
    name: "people-me",
    text: include_str!("../../ceremony/policies/people-me.cedar"),
    kept: Kept::Needed,
};

/// Lets administrators change what is set for the realm and for its nodes (ADR
/// 0112, proposed).
pub const ADMINISTRATORS_SETTINGS: Shipped = Shipped {
    name: "administrators-settings",
    text: include_str!("../../ceremony/policies/administrators-settings.cedar"),
    kept: Kept::Needed,
};

/// Lets every person of the realm read that, and choose a shorter time until
/// their own screen locks.
pub const PEOPLE_SETTINGS: Shipped = Shipped {
    name: "people-settings",
    text: include_str!("../../ceremony/policies/people-settings.cedar"),
    kept: Kept::Needed,
};

/// All of them, in the order of the ceremony's list (`POLICIES` in
/// `crates/ceremony/src/genesis.rs`).
pub const SHIPPED: [Shipped; 12] = [
    TOKEN_CEILING,
    EXTERNAL_PRINCIPALS,
    ADMINISTRATORS_ASK,
    ADMINISTRATORS_CHANGE,
    NODES_CERTIFY,
    ADMINISTRATORS_OPERATE,
    PEOPLE_LOOK,
    ADMINISTRATORS_DIRECTORIES,
    ADMINISTRATORS_PEOPLE,
    PEOPLE_ME,
    ADMINISTRATORS_SETTINGS,
    PEOPLE_SETTINGS,
];

/// Whom and what a text names that is the one that ships. Nothing is in it if
/// the text names nobody.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Same {
    /// The group that it names as the administrators.
    pub administrators: Option<ObjectId>,
    /// The node's root directory that it names.
    pub root_directory: Option<ObjectId>,
}

impl Shipped {
    /// One that isn't in [`SHIPPED`], for the tests of the policy service. The
    /// text may name what [`Names`] has, each by its placeholder, such as
    /// `{{administrators}}`.
    pub const fn new(name: &'static str, text: &'static str, kept: Kept) -> Self {
        Self { name, text, kept }
    }

    /// The policy with this name.
    pub fn named(name: &str) -> Option<Self> {
        SHIPPED.into_iter().find(|shipped| shipped.name == name)
    }

    /// Its text as it is written, with any placeholders. That is all of one
    /// that names nobody.
    pub const fn written(&self) -> &'static str {
        self.text
    }

    /// Its text in a realm with these objects.
    pub fn text(&self, names: &Names) -> String {
        PLACEHOLDERS
            .iter()
            .fold(String::from(self.text), |text, placeholder| {
                text.replace(placeholder.text, &(placeholder.of)(names).to_string())
            })
    }

    /// Whether `text` is its text, octet for octet, and which objects it
    /// names. Each ID is in its one written form, and is one of the kind that
    /// belongs there: a group, or a node's root directory. An object that is
    /// named twice is the same one both times.
    pub fn same(&self, text: &str) -> Option<Same> {
        let (mut own, mut rest) = (self.text, text);
        let mut same = Same::default();
        while let Some((before, placeholder)) = next(own) {
            let id = rest.strip_prefix(before)?.get(..ObjectId::TEXT_LEN)?;
            let object = ObjectId::parse_text(id.as_bytes()).ok()?;
            if !(placeholder.can_be)(&object) {
                return None;
            }
            let other = (placeholder.put)(&mut same, object);
            if other.is_some_and(|other| other != object) {
                return None;
            }
            own = own.strip_prefix(before)?.strip_prefix(placeholder.text)?;
            rest = rest.strip_prefix(before)?.strip_prefix(id)?;
        }
        (own == rest).then_some(same)
    }
}

/// The first placeholder in a text, and what is before it.
fn next(text: &'static str) -> Option<(&'static str, &'static Placeholder)> {
    PLACEHOLDERS
        .iter()
        .filter_map(|placeholder| Some((text.split_once(placeholder.text)?.0, placeholder)))
        .min_by_key(|(before, _)| before.len())
}
