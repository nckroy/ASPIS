// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a model of the source, and papers of a forger.
//!
//! Records, sets of changes, keys and the real root's papers come from
//! aspis-authz's tests, whose service the seeded test reads from.
#![allow(dead_code)] // Each test file uses its own part of it.

#[path = "../../../authz/tests/common/mod.rs"]
pub mod authz;
pub mod model;
pub mod papers;

use aspis_tree_replica::{Bounds, Next, Problem, Replica, Roots, Time, World};

pub const SECOND: u64 = 1_000_000_000;
pub const MS: u64 = SECOND / 1_000;

/// More than any test's tree, but for those about the bounds.
pub const BOUNDS: Bounds = Bounds {
    nodes: 32_768,
    octets: 8 << 20,
};

pub const fn at(seconds: u64) -> Time {
    Time(seconds * SECOND)
}

/// Steps until nothing is left to do at this time. Gives how many steps that
/// took.
#[track_caller]
pub fn settle<W: World>(replica: &mut Replica<W>, now: Time) -> u32 {
    let mut steps = 0;
    while replica.next(now) == Next::Now || replica.next(now) <= Next::At(now) {
        assert!(steps < 20_000, "it never comes to rest");
        replica.step(now);
        steps += 1;
    }
    steps
}

/// The same, for roots alone.
#[track_caller]
pub fn rest<W: World>(roots: &mut Roots<W>, now: Time) -> Option<Problem> {
    let mut steps = 0;
    while roots.next() <= Next::At(now) {
        assert!(steps < 100, "it never comes to rest");
        roots.step(now);
        steps += 1;
    }
    roots.problem()
}
