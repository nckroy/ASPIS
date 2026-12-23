// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the server of [`Worker`](crate::Worker) starts with: its limits, the
//! tables that they need, and the one interface that it serves.

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table},
    session::Object,
};
use aspis_interfaces::aspis::net::udp::v1 as udp;
use aspis_session::Server;

/// The endpoint that it serves on, as the boot manifest names it.
pub const ENDPOINT: &str = "udp";

/// The entry's share in the manifest, for both of its threads: 3.4% of core
/// 3, modulo the cores online. The program divides it.
pub const CORE: u16 = 3;
/// See [`CORE`].
pub const BUDGET_US: u32 = 1_200;
/// See [`CORE`].
pub const PERIOD_US: u32 = 35_000;
/// Above every client, and below the driver, which it calls (ADR 0051, rule
/// 3).
pub const PRIORITY: u8 = 140;

/// Clients, each with a grant of its own. A production build has one flow, or
/// three with `time-flows`. The tests' have two more, and never open more than
/// four.
pub const GRANTS: usize = 4;
/// One for each, and the server's own.
const ACCOUNTS: usize = GRANTS + 1;
/// The most sessions that one client has at once: a client that was started
/// again may bind before its old session is gone.
const BADGES: usize = 4;
const CELLS: usize = 4 * ACCOUNTS;
const MARKS: usize = ACCOUNTS;

/// The server's limits: no streams, no long messages, and one badge for each
/// session. So a badge is a session's name, and none comes twice in a run.
///
/// An `open` answers with two capabilities, and that answer is kept until it
/// is confirmed. So an account has room for one always, and for a second if
/// others need none.
pub const LIMITS: Limits = Limits {
    slots: 44,
    runtime_slots: 16,
    grants: GRANTS as u8,
    issued: 0,
    badges: Bound {
        floor: 2,
        max: BADGES as u8,
    },
    held: Bound { floor: 2, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: 1,
    cells_per_badge: 6,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
pub type Tables<'s, K> =
    Server<'s, K, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, MARKS>;

/// What it serves.
pub static SERVED: [Served; 1] = [Served {
    meta: &udp::META,
    highest_minor: udp::MINOR,
}];

/// The server is one object, which has no ID.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}
