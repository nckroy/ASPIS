// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What both nodes of a test between nodes run (C29): a manager, [`Shop`],
//! and its client, [`Client`]. In the boot test one node is ASPIS in QEMU,
//! whose processes are `programs/test-rpc`, and the other is
//! `tools/rpc-peer` on the host. Each has a manager, and a client of the other
//! one's. With one code for both, a count that is right at one end only is a
//! fault of what is between them.
//!
//! **A client that finds something wrong panics.** In a test that is the
//! end, and the message says what.

#![no_std]
#![forbid(unsafe_code)]

mod client;
mod round;
mod shop;

/// The bindings of the crate's own interface. It has no `alloc` feature,
/// which they name.
#[allow(dead_code, unexpected_cfgs)]
mod interfaces {
    include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
}

use aspis_call::limits::{Bound, Limits, Served, Table};
pub use interfaces::org::example::rpc_trial::v1;

pub use client::{BUF, Client, Refused, Times};
pub use round::{Pace, Round, Went, all_runs};
pub use shop::Shop;

/// The longest body, either way: 64 KiB.
pub const BODY: usize = 64 << 10;

pub static SERVED: [Served; 1] = [Served {
    meta: &v1::META,
    highest_minor: v1::MINOR,
}];

/// The grants for other nodes, one for each place that the network server
/// has for them, and as many for this node's programs.
pub const GRANTS: usize = 16;
pub const ACCOUNTS: usize = GRANTS + 1;
const BADGES: usize = 8;
pub const CELLS: usize = 128;
/// The most answers that one grant's client has the server keep: so many
/// calls that aren't `[readonly]` it can make, binds among them, for each time
/// that an answer is kept.
pub const KEPT: usize = 16;

/// What a manager that other nodes may call declares (ADR 0093, proposed).
/// Nobody in between knows which methods' answers are kept, so only these
/// limits stop one node from taking what the others count on.
pub const LIMITS: Limits = Limits {
    slots: 200,
    runtime_slots: 16,
    grants: GRANTS as u8,
    issued: 0,
    badges: Bound {
        floor: 2,
        max: BADGES as u8,
    },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 4,
        max: KEPT as u8,
    },
    marks: Table {
        total: ACCOUNTS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: 4,
    cells_per_badge: KEPT as u8,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The buffers for long answers, each of [`BODY`] octets: one kept for each
/// grant, and four for all to share.
pub const BUFFERS: Table = Table {
    total: 20,
    floor: 1,
    max: 4,
};

/// The tables that [`LIMITS`] needs.
pub type Tables<'s, K> = aspis_session::Server<
    's,
    K,
    aspis_call::authorize::Bootstrap,
    GRANTS,
    ACCOUNTS,
    { ACCOUNTS * BADGES },
    0,
    CELLS,
    ACCOUNTS,
>;
