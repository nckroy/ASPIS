// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the policy decision point (PDP, C32), the policy service (C33) and
//! the registry (C36) share, without the policy engine (ADR 0092, proposed).
//!
//! Everything here reads the realm's authorization tree and says what is
//! there. Whether something is allowed is Cedar's to say, in
//! `aspis-policy-load`, which the two policy programs alone may use.
//!
//! - [`records`]: reading a tree, a node's copy or one that a set of changes
//!   would leave ([`After`]);
//! - [`principals`]: who may ask, and the groups of a principal;
//! - [`grants`]: the grants on an object that count for a principal, and how
//!   many an object has;
//! - [`parents`]: the objects above an object;
//! - [`shipped`]: the policies that ship with ASPIS;
//! - [`administrators`]: who may change the rules, and whether somebody is
//!   left who may;
//! - [`request`]: the strict reader of what a manager asks;
//! - [`roles`]: which manager may ask about which objects;
//! - [`limits`]: every bound.
//!
//! **It fails closed.** A question has an answer or a [`No`], and every `No`
//! means that nothing is allowed. It is `no_std`, forbids `unsafe`, and never
//! panics on its input.

#![no_std]
// Requests come from other processes, and the tree from another node (ADR
// 0068, rule 4): nothing here may index out of bounds or panic.
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    missing_docs
)]

extern crate alloc;

pub mod administrators;
pub mod grants;
pub mod limits;
pub mod parents;
pub mod principals;
pub mod records;
pub mod request;
pub mod roles;
pub mod shipped;

use aspis_tree_replica::Damaged;

pub use administrators::keeps_an_administrator;
pub use principals::{Depends, People, may_ask, may_be_an_owner, may_be_named};
pub use records::{After, Change, Records};

/// Why there is no answer. Each one means no.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum No {
    /// The tree, or what a manager says, gives a denial.
    Denied(Denial),
    /// A bound of [`limits`] was passed. The call fails with `bad_request`
    /// and its fault `limit`: an answer is never shortened.
    Limit,
    /// The tree in memory isn't what it was. Nothing may be decided from it.
    Damaged,
}

/// Why a question is denied before any policy is asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Denial {
    /// A principal or a group that isn't in the tree.
    Missing,
    /// One that was revoked.
    Revoked,
    /// A principal that isn't active, or of a kind or a state that this
    /// version doesn't know. An attribute may name one that is suspended.
    NotActive,
    /// The ID of a principal is a group's, or the other way round.
    NotThat,
    /// A record that can't be read, or that belongs somewhere else.
    Unreadable,
    /// An object above this one that isn't in the table of [`parents`], or is
    /// there with another type.
    Parent,
    /// The object's type doesn't have the action.
    Action,
    /// What a manager says of its object doesn't fit the object's type: an
    /// attribute is missing, isn't one of the type's or isn't of its own type,
    /// or it is a number or a string that the policy engine can't take.
    Object,
    /// Nobody can say which group the administrators are.
    Administrators,
    /// A set of changes that the tree wouldn't take.
    Changes,
}

impl From<Damaged> for No {
    fn from(_: Damaged) -> Self {
        Self::Damaged
    }
}

impl From<Denial> for No {
    fn from(why: Denial) -> Self {
        Self::Denied(why)
    }
}
