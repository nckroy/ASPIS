// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries that need a network: the IP server, which owns the node's
//! network card (ADR 0089, proposed; C75), `network-time`, which asks public
//! time servers for the time (ADR 0088, rule 11, proposed; C34c), and the
//! network server, which carries calls between nodes (ADR 0093, proposed;
//! C29).
//!
//! **The IP server comes after everything that needs no network.** It waits for the
//! PCIe driver, since the device manager has asked for the card's driver by
//! then, or there is no card. The grant `net` then has it wait for that
//! driver. On a node with no card, or whose driver is late or ends, the root
//! server doesn't start it, and the boot goes on.
//!
//! **It is ready without a network,** and reports the detail 1 once it can
//! be used.
//!
//! **`network-time` comes after it,** and after the time service, since it has
//! grants of both. It is ready before it has asked anybody, so no boot waits
//! for the internet. It ends no boot either: a node without a network, or
//! without an answer, goes on without a date.
//!
//! **The network server comes last,** since it does nothing without a date, and
//! isn't started without the IP server.
//! A node with one core leaves it out: the full system needs two cores or
//! more. It is ready without an identity, a date or a peer, and does nothing until
//! it has them. No manager is given to other nodes yet: whoever adds a grant
//! for them marks it [`remote`](Entry::remote).

use aspis_devices::entries::PCIE;
use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_interfaces::aspis::net::{link::v1 as link, udp::v1 as udp};
use aspis_interfaces::aspis::time::{control::v1 as control, v1 as time};
use aspis_ip_server::serving::{BUDGET_US, CORE, ENDPOINT, PERIOD_US, PRIORITY};
use aspis_net::policy;
use aspis_network_server::serving as peers;

use super::devices::{LINK, VIRTIO_NET};
use super::entropy::{ENTROPY, GATE, MAIN};
use super::time::TIME;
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
/// The network server writes to every page of its memory before it is ready,
/// at a tenth of a core.
const PEERS_READY_WITHIN_MS: u32 = 30_000;

pub fn entries() -> Vec<Entry> {
    vec![ip_server(), network_time(), network_server()]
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

/// The program that asks public time servers, and its executable's name.
pub const NETWORK_TIME: &str = "network-time";

/// Its flows, by the IP server's roles (`aspis_net::policy`, whose rows
/// `TIME_DATAGRAMS` and `TIME_SEGMENTS` a build has with `time-flows`. This tool
/// builds without that feature, so a test compares the numbers).
const DATAGRAMS: u32 = 4;
const SEGMENTS: u32 = 5;

/// The pages that a run may use. It never borrows. In the boot test it used
/// 215 for a round. This is for all that it could ever touch: 508 of its
/// image, 256 of which are the heap, 128 of its worker's stack, and the
/// memory that it shares with the IP server.
const TIME_PAGES: u32 = 768;

/// In how long it must answer that it still takes calls, more than twice its
/// longest turn: 15 s in the library, 5 s more for a draw of random octets, a
/// second to come round, and 13 s for its own cryptography with its share of
/// a core. The longest turn in the boot test took 5.8 s, waits included, on 1
/// core of a busy development Mac.
const TIME_LIVENESS_MS: u32 = 80_000;
/// How long it may take over a `stop`. It has nothing to save. If the `stop`
/// comes in the middle of a longer turn, the root server ends it then, and
/// nothing is lost.
const TIME_STOPS_MS: u32 = 2_000;

/// The program that asks public time servers. **It has 2% of core 3, below all
/// that it calls,** so its cryptography takes nothing from them. When it ends
/// it is started again, and asks from the beginning. The node goes on without
/// it.
///
/// The time service knows by the grant's group that what it says comes from
/// public servers, and it may say nothing else.
pub fn network_time() -> Entry {
    let flow = |e: Entry, name: &str, role: u32| {
        let all = vec![allows(udp::ID, udp::META.major, Some(&["use"]))];
        e.grant(name, IP_SERVER, ENDPOINT, Some(role), all)
    };
    let clock = |e: Entry, name: &str, allowed| {
        let endpoint = aspis_time::service::ENDPOINT;
        e.grant(name, TIME, endpoint, None, vec![allowed])
    };
    let thread = Thread::on(3).priority(100).budget_us(2_000, 100_000);
    let e = Entry::server(NETWORK_TIME, NETWORK_TIME)
        .waits_for(condition(GATE))
        .thread(thread)
        .serves_on_another_thread("lifecycle", 100);
    let e = flow(flow(e, "datagrams", DATAGRAMS), "segments", SEGMENTS);
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let network = allows(control::ID, control::META.major, Some(&["network"]));
    clock(clock(e, "time", read), "control", network)
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(entropy::ID, entropy::META.major, Some(&["draw"]))],
        )
        .route("log", Resource::LogWrite)
        .pages(TIME_PAGES, TIME_PAGES)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(TIME_LIVENESS_MS)
        .stop_within_ms(TIME_STOPS_MS)
        .stops(StopPhase::Server)
}

/// The network server's entry, and its executable.
pub const NETWORK_SERVER: &str = "network-server";

/// The pages that a run may use. It never borrows either, and every page that
/// it has is there before it is ready. The engine's heap takes 2,816 of them,
/// and the bodies of long messages, on their way from memory to memory, 384.
/// In all it had 3,608 when it was ready (measured in QEMU).
pub const PEERS_PAGES: u32 = 3_840;

/// The network server. A crash ends the calls to other nodes and every
/// session with them, and it is started again.
///
/// It is never dumped: its memory holds the keys of its connections.
///
/// **A node with one core leaves it out.** Beside the other servers, one core
/// has no room for it, and nobody on the node needs it to work.
pub fn network_server() -> Entry {
    network_server_of(peers::BUDGET_US)
}

/// The same with this share for all of its threads, in microseconds for each
/// [`peers::PERIOD_US`]: a test build has more.
pub fn network_server_of(budget_us: u32) -> Entry {
    let main = peers::MAIN;
    let thread = Thread::on(peers::CORE).priority(main.priority);
    Entry::server(NETWORK_SERVER, NETWORK_SERVER)
        .fewest_cores(2)
        .waits_for(condition(GATE))
        .thread(thread.budget_us(main.budget_us, main.period_us))
        .share(peers::CORE, budget_us, peers::PERIOD_US)
        .serves(peers::ENDPOINT, main.priority)
        .grant(
            "net",
            IP_SERVER,
            ENDPOINT,
            Some(policy::NETWORK_SERVER.role),
            vec![allows(udp::ID, udp::META.major, None)],
        )
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(entropy::ID, entropy::META.major, Some(&["draw"]))],
        )
        .grant(
            "time",
            TIME,
            aspis_time::service::ENDPOINT,
            None,
            vec![allows(time::ID, time::META.major, Some(&["read"]))],
        )
        .route("log", Resource::LogWrite)
        .table_bits(10)
        .pages(PEERS_PAGES, PEERS_PAGES)
        .pieces(20, 19)
        .ready_within_ms(PEERS_READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
}
