// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the time service, and of the driver of the hardware clock
//! (ADR 0088; C34a).
//!
//! **The service** says the date, and how sure the node is of it, and is ready before it
//! knows one. **Its share is 1% of core 0,** 1 ms in 100 ms: a call of `now`
//! costs a small part of that. It runs above its clients, and below the
//! drivers. If it ends it starts again. The node goes on without a date then,
//! until somebody vouches for one.
//!
//! **The driver** calls the service, and starts on request: a machine without
//! the clock has a time service all the same. It gets 0.5% of core 0, 1 ms in
//! 200 ms, below the service that it calls, since it does a little every 10 s.
//! Its grant's role says that it is a clock ([`Source::HARDWARE_CLOCK`]). If
//! it ends it starts again, and nothing is lost. In a shutdown it stops with
//! the servers, just before the service, and not with the other drivers: an
//! entry never stops after one that it uses.
//!
//! **It keeps nothing over a restart of the node,** since [`time`] gives it
//! no grant on storage. C34a's last step adds a second function here, which
//! takes this row and adds the grant `store`, and the thread that keeps the
//! record with its share. Whether production has that one is for
//! [`entries`] to say, and for nothing else.

use aspis_devices::entries::PL031;
use aspis_interfaces::aspis::time::control::v1 as control;
use aspis_time::clock::Source;

use crate::table::{Entry, Resource, Thread, allows};

/// The entry, its executable, and the endpoint that serves both of its
/// interfaces.
pub const TIME: &str = "time";
pub const TIME_SERVICE: &str = "time-service";

/// Above every client, and below the drivers.
const SERVES_AT: u8 = 130;
/// The driver's priority. It serves nobody.
const READS_AT: u8 = 100;

/// The two, for a node that keeps no date.
pub fn entries() -> Vec<Entry> {
    vec![time(), pl031()]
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

/// The driver of the hardware clock, which the device manager asks for. It
/// comes after the service, which its grant needs.
pub fn pl031() -> Entry {
    Entry::server(PL031, PL031)
        .on_request()
        .thread(Thread::on(0).priority(READS_AT).budget_us(1_000, 200_000))
        .ready_within_ms(20_000)
        .may_be_late()
        .grant(
            "source",
            TIME,
            aspis_time::service::ENDPOINT,
            Some(Source::HARDWARE_CLOCK.0),
            vec![allows(control::ID, control::META.major, Some(&["source"]))],
        )
        .route("log", Resource::LogWrite)
}
