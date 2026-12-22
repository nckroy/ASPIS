// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which slot of the driver's own CNode holds what.
//!
//! **Why a CNode.** Eight functions with six BARs each need more
//! capabilities than a process's root CNode has room for beside a server.
//! The root of a spawned process resolves all 64 bits of an address, so a
//! capability in this CNode has no address and can't be invoked. It can be
//! copied, revoked and deleted, and those are what the driver does with what
//! it keeps. It makes each object in its root, uses it there, and moves it
//! here.
//!
//! **What stays in the root:** each unit's two pieces of untyped memory,
//! which every `open` names, and what the server needs.

use crate::{BARS, UNITS, VECTORS};

/// The CNode has `2^RADIX` slots.
pub const RADIX: u8 = 7;
/// What each unit has of them.
pub const UNIT_SLOTS: usize = 2 + VECTORS + BARS;
/// What all units have together.
pub const SLOTS: usize = UNITS * UNIT_SLOTS;
const _: () = assert!(SLOTS == 88 && SLOTS <= 1 << RADIX);

/// A capability that the driver keeps for a unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    Device,
    /// The interrupt translation object, where interrupts go through the ITS
    /// (Interrupt Translation Service).
    Translation,
    /// The handler of this vector, from 0.
    Handler(u8),
    /// The memory of this BAR, from 0.
    Bar(u8),
}

/// Its slot. `None` where there is no such unit, vector or BAR.
pub fn slot(unit: usize, what: Kept) -> Option<u64> {
    if unit >= UNITS {
        return None;
    }
    let within = |i: u8, most: usize| (usize::from(i) < most).then_some(usize::from(i));
    let place = match what {
        Kept::Device => 0,
        Kept::Translation => 1,
        Kept::Handler(i) => 2 + within(i, VECTORS)?,
        Kept::Bar(i) => 2 + VECTORS + within(i, BARS)?,
    };
    Some((unit * UNIT_SLOTS + place) as u64)
}
