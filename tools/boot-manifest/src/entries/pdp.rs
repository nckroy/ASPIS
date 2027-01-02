// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the policy decision point (ADR 0092; C32). The boot
//! test's tables have it: with the real authorization service
//! (`crate::test_chain`), with that and the provider (`crate::test_login`), and
//! with a stand-in for it (`crate::test_pdp`).
//!
//! **It isn't in production's table yet.** No production image has the
//! authorization service, since none has the key service (`super::authz`,
//! `super::keys`), and ASPIS has no enterprise number to check a realm's
//! certificates with. Once both are there, the entry is
//! `pdp(AUTHZ, ENDPOINT)` after that service's, with `fewest_cores`: 3 by
//! `crate::test_chain`, and 4 for all that a login needs
//! (`docs/design/node-components.md`, section 5). It is critical once logins
//! need it (ADR 0082, rule 2), as in `crate::test_login`, on every node that has
//! the cores to start it.
//!
//! It draws the secret key of its hash maps from the entropy service, so it
//! waits for that service's gate. It is ready before it has a tree, and answers
//! `tree_too_stale` until then. Its grants need the time service and the
//! authorization service to have started, as every grant does, and nothing of
//! what they know.
//!
//! **Its share is 8 ms in 20 ms, 40% of its core.** The longest that anybody
//! waits for it goes by that. It runs at the priority of the node's other
//! servers, so that they can ask it.
//!
//! **If it ends, it starts again,** and nothing is lost: all that it has it
//! reads again. After a restore of the machine it ends by itself, and such an
//! end doesn't count toward its bound (ADR 0082, rule 1). By this row it isn't
//! critical: the node goes on without decisions, and every bind that needs one
//! is refused.
//!
//! **Its memory:** the heap has 48 MiB and the stack 1 MiB, and each page is
//! taken when it is first touched. The limit has room for all of both, for the
//! program, and for the buffers of its long answers.

use aspis_interfaces::aspis::{
    authz::v1::types::Role, entropy::v1 as randomness, time::v1 as time, tree::v1 as tree,
};

use super::{entropy, time as dates};
use crate::table::{Entry, Resource, Thread, allows, condition};

/// The entry, its executable, and the endpoint that serves it.
pub const PDP: &str = "pdp";

const SERVES_AT: u8 = 130;
/// In how long it must answer that it still takes calls. That has to be more
/// than twice its longest turn (ADR 0082, rule 7), and is over three times it on
/// CI's runners, which are 1.6 times slower than the development Mac. A turn is
/// a call and a step of its own. By its limits and the longest pieces that were
/// measured on that Mac on QEMU (C32) it takes 7.6 s beside much other work: 4 s
/// for the question, 1.6 s for the piece in which its time is up, and 2.0 s for
/// the step. On the Mac alone it is 5.8 s. The longest one seen took 5.0 s, and
/// 6.2 beside much other work.
const LIVENESS_MS: u32 = 40_000;
/// The pages that are reserved, and the most that it may have. With everything
/// at its limits it had 45.0 MB of its heap of 50.3 (C32).
const PAGES: (u32, u32) = (1_024, 14_336);

/// The policy decision point, with the node's copy of the tree from this entry,
/// at this endpoint of it.
pub fn pdp(tree_by: &str, endpoint: &str) -> Entry {
    let draw = allows(randomness::ID, randomness::META.major, Some(&["draw"]));
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let copy = allows(tree::ID, tree::META.major, None);
    Entry::server(PDP, PDP)
        .thread(Thread::on(2).priority(SERVES_AT).budget_us(8_000, 20_000))
        .pages(PAGES.0, PAGES.1)
        // The key alone may take 30 s.
        .ready_within_ms(60_000)
        .may_be_late()
        .waits_for(condition(entropy::GATE))
        .serves(PDP, SERVES_AT)
        .grant("entropy", entropy::ENTROPY, entropy::MAIN, None, vec![draw])
        .grant(
            "time",
            dates::TIME,
            aspis_time::service::ENDPOINT,
            None,
            vec![read],
        )
        .grant("tree", tree_by, endpoint, Some(Role::REPLICA.0), vec![copy])
        .route("log", Resource::LogWrite)
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
}
