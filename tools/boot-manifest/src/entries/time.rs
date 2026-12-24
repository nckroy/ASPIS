// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the time service, and of the driver of the hardware clock
//! (ADR 0088; C34a).
//!
//! **The service** says the date, and how sure the node is of it, and is ready
//! before it knows one. **Its share is 1% of core 0,** 1 ms in 100 ms: a call of `now`
//! costs a small part of that. It runs above its clients, and below the
//! drivers. If it ends it starts again. The node goes on without a date then,
//! until somebody vouches for one.
//!
//! **The driver** calls the service, and starts on request: a machine without
//! the clock has a time service all the same. It gets 0.5% of core 0, 1 ms in
//! 200 ms, below the service that it calls, since it does a little every 10 s.
//! Its grant's role says that it is a clock ([`Source::HARDWARE_CLOCK`]). If
//! it ends it starts again, and nothing is lost. The root server doesn't ask it
//! whether it hangs: it serves nobody. In a shutdown it stops with
//! the servers, just before the service, and not with the other drivers: an
//! entry never stops after one that it uses.
//!
//! **It keeps nothing over a restart of the node,** since [`time`] gives it
//! no grant on storage. A production image has a storage server
//! ([`super::storage`]), but the record names the node's UUID, which no node
//! has before the key service makes it (C25). [`kept`] is the same row with that
//! grant. Whether production has that one is for [`entries`] to say, and for
//! nothing else.

use aspis_devices::entries::PL031;
use aspis_interfaces::aspis::{store::v1 as store, time::control::v1 as control};
use aspis_object_id::well_known;
use aspis_time::clock::Source;

use super::storage::{STORAGE, STORE};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The entry, its executable, and the endpoint that serves both of its
/// interfaces.
pub const TIME: &str = "time";
pub const TIME_SERVICE: &str = "time-service";

/// Above every client, and below the drivers.
const SERVES_AT: u8 = 130;
/// The driver's priority. It serves nobody.
const READS_AT: u8 = 100;
/// In how long the service must answer that it still takes calls (ADR 0082,
/// rule 7), more than twice its longest turn but the last: a report to the root
/// server, for 2 s.
const LIVENESS_MS: u32 = 20_000;
/// How long it may take over the `stop` of a shutdown: it writes its record
/// (`aspis_time::service::LAST`), after the turn that it is in. Without a place
/// for the record it answers at once.
const STOPS_MS: u32 = 5_000;
const _: () = assert!(aspis_time::service::LAST < STOPS_MS as u64 * 1_000_000);

/// The two, for a node that keeps no date. **Once the node has a UUID, [`kept`]
/// belongs here instead of [`time`].** These entries come after the storage
/// server's already. But a node without a store wouldn't start [`kept`], since
/// the server of its grant never gets ready there.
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
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}

/// The same with a place for its record, on the storage server, whose entry
/// comes before this one. The role is the number under which the server knows
/// whose the object is. The service then makes the keeper's thread, which
/// takes 1 ms in 500 ms (`programs/time-service/src/keeping.rs`), so the
/// entry's share is 1.2%: exactly what its two threads have.
///
/// At the boot it starts once storage is ready, as every entry with a grant
/// waits for the one that serves it. From then on it needs storage for nothing but
/// the record. The server has room for four grants
/// (`aspis_storage::wire::LIMITS`), and this is one.
pub fn kept() -> Entry {
    time().share(0, 1_200, 100_000).grant(
        STORE,
        STORAGE,
        STORE,
        Some(well_known::TIME.into()),
        vec![allows(store::ID, store::META.major, None)],
    )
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
