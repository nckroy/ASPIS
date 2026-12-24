// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of this library. A request's own are `aspis-authzen`'s, which
//! writes requests by them, and [`request`](crate::request) reads by them.

use aspis_authzen::{MAX_DEPENDS, MAX_NESTING};

/// Levels of groups above a principal, or above a group that an attribute
/// names. A group's level is that of the shortest way to it.
pub const GROUP_LEVELS: usize = 8;

/// Records of the tree that one answer may rest on: an answer's `depends`
/// holds no more (ADR 0085, rule 6).
pub const DEPENDS: usize = MAX_DEPENDS;

/// Memberships that one question may bring: for each principal in it, and each
/// group that an attribute names, every group above it. The policy engine
/// keeps each of them, and one record of the tree can be above many others.
pub const MEMBERSHIPS: usize = 8_192;

/// Levels of objects above an object.
pub const PARENT_LEVELS: usize = 64;

/// Grants and markers of revoked grants on one object, in one generation. The
/// policy service writes no more, so that the policy decision point can read
/// what was written.
pub const OBJECT_GRANTS: usize = 1_024;

/// How many of these may be passed on, so that room for an administrator's
/// own grants is left.
pub const PASSED_ON: usize = 768;

/// How many may be beneath one first grant, so that nobody who may pass on
/// uses up an object for others.
pub const BENEATH_ONE: usize = 64;

/// Levels of objects and lists in one attribute of a request: structs and
/// sequences nest [`MAX_NESTING`] deep, and the innermost may hold an entity,
/// which is an object too, or flags, which are a list.
pub const ATTRIBUTE_LEVELS: usize = MAX_NESTING + 1;
