// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's threads, with their shares and priorities, and the limits of
//! its server of `aspis.rpc.peers/1`. The boot manifest's row is made from
//! the same constants.

use aspis_call::{
    authorize::Bootstrap,
    limits::{Bound, Limits, Table},
};
use aspis_session::Server;

/// The endpoint that the main thread serves on, as the boot manifest names
/// it.
pub const ENDPOINT: &str = "peers";

/// The core of every thread, modulo the cores online: never the IP server's
/// (3), but with one core.
pub const CORE: u16 = 2;

/// A thread's budget and period, in microseconds, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub budget_us: u32,
    pub period_us: u32,
    pub priority: u8,
}

const fn share(budget_us: u32, period_us: u32, priority: u8) -> Share {
    Share {
        budget_us,
        period_us,
        priority,
    }
}

// The shares were tried in QEMU on a laptop, with the calls of the boot test
// `rpc-call`. A handshake takes the engine 60 to 90 ms of its time, so at
// least 0.6 to 0.9 s with this share, and four at once under 4 s of their
// 60. With 4 ms in place of the engine's 5, and twice as much for the network
// thread or for each worker, no call was clearly faster: an ordinary one
// takes one round trip, and most of that is the IP server's. What hardware
// needs isn't known (MH).

/// The main thread, which serves this node's programs.
pub const MAIN: Share = share(1_000, 100_000, 126);
/// The engine.
pub const ENGINE: Share = share(5_000, 50_000, 126);
/// The one that calls the IP server, whose clients are at 127 or below.
pub const NET: Share = share(1_000, 50_000, 126);
/// Each worker. An answer of 64 KiB takes one some 10 ms of its time, and so 2 s.
/// Four of them have as much as one other thread or two: with one
/// core there is no more left beside the rest of M3.
pub const WORKER: Share = share(1_000, 200_000, 124);
/// The one that may wait for the entropy service, the time service and the
/// key service, which serves at 120.
pub const ASKER: Share = share(1_000, 100_000, 118);

/// The asker of a test build whose node has an identity. It signs by itself,
/// which takes far more of the core than to ask the key service.
pub const TEST_ASKER: Share = share(10_000, 100_000, 118);

/// The workers: `aspis_rpc::calls::limits::WORKERS`, which this crate can't
/// see. The program checks that they are the same.
pub const WORKERS: usize = 4;

/// The entry's share, for all of its threads, in this period.
pub const PERIOD_US: u32 = 200_000;
/// See [`PERIOD_US`].
pub const BUDGET_US: u32 = budget_us(ASKER);
/// The same with [`TEST_ASKER`].
pub const TEST_BUDGET_US: u32 = budget_us(TEST_ASKER);

const fn budget_us(asker: Share) -> u32 {
    let rest = WORKERS as u32 * part(WORKER);
    part(MAIN) + part(ENGINE) + part(NET) + rest + part(asker)
}

const fn part(s: Share) -> u32 {
    assert!(PERIOD_US.is_multiple_of(s.period_us));
    s.budget_us * (PERIOD_US / s.period_us)
}

/// Clients of `aspis.rpc.peers/1`, each with a grant of its own.
pub const GRANTS: usize = 8;
const ACCOUNTS: usize = GRANTS + 1;
/// The most sessions that one client has at once.
const BADGES: usize = 4;
const CELLS: usize = 4 * ACCOUNTS;
const MARKS: usize = ACCOUNTS;

/// The server's limits: no streams, and no memory for long messages, since
/// every request and answer fits in one. Its answers may each give a
/// capability, and such an answer is kept until it is confirmed.
pub const LIMITS: Limits = Limits {
    slots: 76,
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
    badges_per_session: 2,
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
