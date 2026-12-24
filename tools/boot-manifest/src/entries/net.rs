// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the IP server, which owns the node's network card (ADR
//! 0089, proposed; C75).
//!
//! **It comes after everything that needs no network.** It waits for the
//! PCIe driver, since the device manager has asked for the card's driver by
//! then, or there is no card. The grant `net` then has it wait for that
//! driver. On a node with no card, or whose driver is late or ends, the root
//! server doesn't start it, and the boot goes on.
//!
//! **It is ready without a network,** and reports the detail 1 once it can
//! be used.

use aspis_devices::entries::PCIE;
use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_interfaces::aspis::net::link::v1 as link;
use aspis_ip_server::serving::{BUDGET_US, CORE, ENDPOINT, PERIOD_US, PRIORITY};

use super::devices::{LINK, VIRTIO_NET};
use super::entropy::{ENTROPY, GATE, MAIN};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, condition, ready};

/// The entry's name, and its executable's.
pub const IP_SERVER: &str = "ip-server";

/// The pages that a run may use. It never borrows, since the servers that
/// lend may need a network one day (ADR 0058, rule 7). In the boot test it
/// used 208 with two clients, and has 64 more than this from the root server.
/// Each client is 33.
const PAGES: u32 = 256;

/// More than the 5 s that its first random octets may take.
const READY_WITHIN_MS: u32 = 10_000;

/// In how long it must answer that it still takes calls (ADR 0082, rule 7),
/// more than twice its longest turn: 3 s for a driver that hangs, 4 s for a
/// draw of random octets, 2 s for a report to the root server, and once 5 s
/// more for a driver that never stops.
const LIVENESS_MS: u32 = 30_000;
/// How long it may take over the `stop` of a shutdown, which it answers at
/// once, but after the turn that it is in. That took up to 910 ms, on a laptop
/// whose cores had many times more to do than they could.
const STOPS_MS: u32 = 5_000;

pub fn entries() -> Vec<Entry> {
    vec![ip_server()]
}

/// The IP server. When it ends, it is started again, and its keep page gives
/// the next run the same addresses. It isn't critical: a node with no network
/// goes on (ADR 0082, rule 2). A shutdown has nothing to wait for, since the
/// page is written at each change.
pub fn ip_server() -> Entry {
    let thread = Thread::on(CORE).priority(PRIORITY);
    Entry::server(IP_SERVER, IP_SERVER)
        .waits_for(ready(PCIE))
        .waits_for(condition(GATE))
        .thread(thread.budget_us(BUDGET_US, PERIOD_US))
        .serves_on_another_thread(ENDPOINT, PRIORITY)
        .grant(
            "net",
            VIRTIO_NET,
            LINK,
            None,
            vec![allows(link::ID, link::META.major, None)],
        )
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(entropy::ID, entropy::META.major, Some(&["draw"]))],
        )
        .route("log", Resource::LogWrite)
        .pages(PAGES, PAGES)
        .keep_pages(1)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
