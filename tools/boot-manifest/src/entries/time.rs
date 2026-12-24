// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the time service (ADR 0088; C34a).
//!
//! It says the date, and how sure the node is of it, and is ready before it
//! knows one. **Its share is 1% of core 0,** 1 ms in 100 ms: a call of `now`
//! costs a small part of that. It runs above its clients, and below the
//! drivers. If it ends it starts again. The node goes on without a date then,
//! until somebody vouches for one.
//!
//! **No production image has it yet.** The next steps of C34a add the driver
//! of the hardware clock, and then [`entries`] to production's list.
//!
//! **It keeps nothing over a restart of the node,** since [`time`] gives it
//! no grant on storage. C34a's last step adds a second function here, which
//! takes this row and adds the grant `store`, and the thread that keeps the
//! record with its share. Whether production has that one is for
//! [`entries`] to say, and for nothing else.

use crate::table::{Entry, Resource, Thread};

/// The entry, its executable, and the endpoint that serves both of its
/// interfaces.
pub const TIME: &str = "time";
pub const TIME_SERVICE: &str = "time-service";

/// Above every client, and below the drivers.
const SERVES_AT: u8 = 130;

pub fn entries() -> Vec<Entry> {
    vec![time()]
}

/// The time service, without a place for its record.
pub fn time() -> Entry {
    Entry::server(TIME, TIME_SERVICE)
        .thread(Thread::on(0).priority(SERVES_AT).budget_us(1_000, 100_000))
        .ready_within_ms(20_000)
        .may_be_late()
        .serves(aspis_time::service::ENDPOINT, SERVES_AT)
        .route("log", Resource::LogWrite)
}
