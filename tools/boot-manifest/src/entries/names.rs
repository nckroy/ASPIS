// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the name service (C23; ADR 0078).
//!
//! In production it comes after storage in the order (ADR 0073, rule 4), and
//! needs nothing of it: its names aren't stored yet (ADR 0078, rule 11).
//! Once they are (C23b), the entry waits for storage too.

use crate::entries::entropy;
use crate::table::{Entry, Resource, StopPhase, Thread, condition, role};

/// The name service's entry. The arguments `root.names.` are its own.
pub const NAMES: &str = "names";
/// Its executable's name.
pub const PROGRAM: &str = "name-service";
/// Its endpoint (`programs/name-service/src/main.rs`).
pub const ENDPOINT: &str = "names";
/// Its priority: above its clients'.
pub const NAMES_AT: u8 = 130;
/// Its core.
pub const CORE: u16 = 2;

/// In how long it must answer that it still takes calls (ADR 0082, rule 7), more
/// than twice its longest turn: a run's first grant, 6 ms of processor time, which
/// takes 0.6 s with this share, and some 2 s on a slow machine.
const LIVENESS_MS: u32 = 20_000;
/// How long it may take over the `stop` of a shutdown: up to 318 ms in QEMU on a
/// laptop, with its share of a core.
const STOPS_MS: u32 = 2_000;

/// The name service, once the entropy gate is open: no process presents an ID
/// before that, and this one describes its own (ADR 0073, rule 4). On a
/// machine whose gate never opens neither storage nor this one is started, nor
/// the IP server after it, so the boot is never complete there. The root server
/// says every 30 s what it waits for.
pub fn entries() -> Vec<Entry> {
    vec![server().waits_for(condition(entropy::GATE))]
}

/// The name service, as the boot test's tables have it, which have no gate to
/// wait for.
///
/// - **1% of core 2,** 1 ms in every 100 ms. A start takes some 20 ms of
///   processor time in QEMU, where each piece of code is slow the first time
///   that it runs. With 1 ms in 500 ms it wasn't ready in 10 s.
/// - **10 s to be ready, and no more.** The root server's calls for the
///   grants of one client's start have that time together
///   (`aspis_boot::plan`), and when it is over the service is ended for not
///   answering. The boot goes on without it. The start and six such calls,
///   which is what a client may need, each take less than a third of it on a
///   fast machine.
/// - **A larger share before a program of a production image names anything
///   through it.** One client can use all of this one, and then every other
///   waits.
/// - **At most 8 grants on it in a manifest,** which is what it has room for
///   (`aspis_names::server::LIMITS`). The checks would let it have 16, and the
///   ninth would be refused at the boot. A test holds production's table and
///   the boot test's to it. A client that reaches `/`, `//` and the service
///   itself has three.
/// - It answers a shutdown at once, since it has nothing to save (ADR 0081,
///   rule 4).
pub fn server() -> Entry {
    Entry::server(NAMES, PROGRAM)
        .role(role::NAMES)
        .thread(
            Thread::on(CORE)
                .priority(NAMES_AT)
                .budget_us(1_000, 100_000),
        )
        .serves(ENDPOINT, NAMES_AT)
        .route("log", Resource::LogWrite)
        .ready_within_ms(10_000)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
