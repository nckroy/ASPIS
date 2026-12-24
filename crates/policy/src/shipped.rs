// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The static policies that ship with ASPIS.
//!
//! Their texts are files in `crates/ceremony/policies/`, so they are written
//! once. The realm's ceremony puts them into the first tree (C35), the policy
//! service takes no other text under their names (C33), and here
//! [`ADMINISTRATORS_CHANGE`] says which group the administrators are.

use alloc::string::{String, ToString};

use aspis_object_id::{Class, ObjectId};

/// Where a text names the administrators' group.
const PLACEHOLDER: &str = "{{administrators}}";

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
    /// Its text, with a placeholder where it names the administrators.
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

/// All of them.
pub const SHIPPED: [Shipped; 5] = [
    TOKEN_CEILING,
    EXTERNAL_PRINCIPALS,
    ADMINISTRATORS_ASK,
    ADMINISTRATORS_CHANGE,
    NODES_CERTIFY,
];

/// What a text is that is the one that ships.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Same {
    /// It names nobody.
    Alone,
    /// It names this group as the administrators.
    For(ObjectId),
}

impl Shipped {
    /// One that isn't in [`SHIPPED`], for the tests of the policy service. The
    /// text may name the administrators once, as `{{administrators}}`.
    pub const fn new(name: &'static str, text: &'static str, kept: Kept) -> Self {
        Self { name, text, kept }
    }

    /// The policy with this name.
    pub fn named(name: &str) -> Option<Self> {
        SHIPPED.into_iter().find(|shipped| shipped.name == name)
    }

    /// Its text in a realm with these administrators.
    pub fn text(&self, administrators: &ObjectId) -> String {
        self.text.replace(PLACEHOLDER, &administrators.to_string())
    }

    /// Whether `text` is its text, octet for octet, and for which group. The
    /// group's ID is in its one written form, and is a group's.
    pub fn same(&self, text: &str) -> Option<Same> {
        let Some((before, after)) = self.text.split_once(PLACEHOLDER) else {
            return (text == self.text).then_some(Same::Alone);
        };
        let id = text.strip_prefix(before)?.strip_suffix(after)?;
        let id = ObjectId::parse_text(id.as_bytes()).ok()?;
        // The placeholder is there once. A test holds that.
        (id.class() == Class::GROUP).then_some(Same::For(id))
    }
}
