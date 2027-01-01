// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the node manager (C39a), which people's programs ask for the
//! time, the network, the servers, the log, the clock and a shutdown.
//!
//! **No production table has it yet.** It needs the policy decision point with
//! the node's copy of the authorization tree, and somebody who tells it which
//! node this is (`programs/node-manager/src/identity.rs`). Until production has
//! those, only the boot test's table does ([`crate::test_node`]).

use aspis_interfaces::aspis::{
    entropy::v1 as randomness,
    font::v1 as font,
    net::udp::v1 as udp,
    pdp::v1 as decisions,
    time::{control::v1 as control, v1 as time},
};

use super::{
    entropy::{self, ENTROPY},
    fonts::FONTS,
    net::IP_SERVER,
    pdp::PDP,
    time::TIME,
};
use crate::table::{Entry, Resource, StopPhase, Thread, allows, condition};

/// The entry's name. The log has it before each line that says who shut the
/// node down or set its clock.
pub const NODE: &str = "node";
/// Its executable's name.
pub const PROGRAM: &str = "node-manager";
/// The endpoint that it serves people on.
pub const ENDPOINT: &str = "node";
/// The role of its grant on the policy decision point, whose questions are
/// about `aspis.node` alone (`aspis_policy::roles::NODE_MANAGER`; a test compares
/// the two).
pub const ROLE: u32 = 6;

/// Below all that it calls, and not below a client. The process manager, which it
/// asks for its programs, serves no higher, and neither does dm, which that one
/// calls.
const SERVES_AT: u8 = aspis_process_manager::shares::FIRST.priority;
/// In how long it must answer that it still takes calls, more than twice its
/// longest turn. By its limits that is some 18 s, for a use of a session: the
/// policy decision point's answer, and 10 s for all its calls to other servers
/// together (`aspis_node_manager::serve`, whose value a test compares with this
/// one).
pub const LIVENESS_MS: u32 = 60_000;
/// How long it may take over the `stop` of a shutdown. It has nothing to save,
/// and answers once the turn that it is in is over.
const STOPS_MS: u32 = 2_000;
/// The pages that are reserved, and the most that it may have: 256 for its
/// heap, 128 for its stack, 9 for each of the buffers of its long answers, and
/// its program.
const PAGES: (u32, u32) = (512, 768);

/// The node manager, with a budget of `budget_us` in every `period_us` of core
/// 1.
///
/// - **It has what no person ever gets:** the sessions of the root server's that
///   shut the node down and say which servers run, the time service's group
///   that sets the clock, and the kernel's log ring to read. So it may not be
///   debugged.
/// - It ends no boot: a node goes on without it, and the power key and the boot
///   monitor still shut the node down.
pub fn node_manager(budget_us: u32, period_us: u32) -> Entry {
    let clock = aspis_time::service::ENDPOINT;
    let one = |id, major, groups: &[&str]| vec![allows(id, major, Some(groups))];
    let share = Thread::on(1).priority(SERVES_AT);
    Entry::server(NODE, PROGRAM)
        .never_debug()
        .thread(share.budget_us(budget_us, period_us))
        .pages(PAGES.0, PAGES.1)
        .waits_for(condition(entropy::GATE))
        .ready_within_ms(20_000)
        .may_be_late()
        .serves(ENDPOINT, SERVES_AT)
        .grant(
            "pdp",
            PDP,
            PDP,
            Some(ROLE),
            one(decisions::ID, decisions::META.major, &["decide", "follow"]),
        )
        .grant(
            "time",
            TIME,
            clock,
            None,
            one(time::ID, time::META.major, &["read"]),
        )
        .grant(
            "control",
            TIME,
            clock,
            None,
            one(control::ID, control::META.major, &["confirm"]),
        )
        .grant(
            "network",
            IP_SERVER,
            aspis_ip_server::serving::ENDPOINT,
            None,
            one(udp::ID, udp::META.major, &["observe"]),
        )
        .grant(
            "entropy",
            ENTROPY,
            entropy::MAIN,
            None,
            one(randomness::ID, randomness::META.major, &["draw"]),
        )
        .route("root", Resource::RootInterface)
        .route("status", Resource::Status)
        .route("ring", Resource::LogRead)
        .route("log", Resource::LogWrite)
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}

/// The same on a node where people load fonts. **Its grant on the font service is
/// the only one that changes anything there.** It is without letters' outlines and
/// without waiting: the node manager starts first if it must.
pub fn with_fonts(node: Entry) -> Entry {
    let groups = Some(&["read", "change"][..]);
    node.grant(
        "fonts",
        FONTS,
        aspis_fonts::service::ENDPOINT,
        None,
        vec![allows(font::ID, font::META.major, groups)],
    )
    .start_without()
}
