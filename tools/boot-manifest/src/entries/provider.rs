// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the realm's provider (ADR 0099; C38): who has an
//! account, how a person logs in, and the tokens that they get.
//!
//! **A production image has none yet** (`super::pdp` says why, and `cargo xtask
//! check-production` holds it to that). Only the boot test's tables of a login
//! have the entry: `login` (`crate::test_login`), and `login-window` and
//! `login-hostile` (`crate::test_login_window`).
//!
//! **A check of a passphrase takes its thread for seconds,** by its cost and
//! this share together. Whoever else calls waits meanwhile.
//!
//! **It is critical** (ADR 0082, rule 2): without it nobody can log in. So all
//! that it can't start without has to be critical too, and that is the table's
//! to say: the storage server, the key service, the authorization service, the
//! policy decision point, the time service and the entropy service. A node
//! with fewer than four cores leaves it out, and goes on (check 39 of
//! `aspis-boot`).

use aspis_interfaces::aspis::{
    authz::v1::{self as authz, types::Role},
    entropy::v1 as entropy,
    keys::{manage::v1 as manage, record::v1::types::Purpose, v1 as keys},
    pdp::v1 as pdp,
    sequence::v1 as sequence,
    store::v1 as store,
    time::{control::v1 as control, v1 as time},
    tree::v1 as tree,
};
use aspis_policy::roles::PROVIDER as ASKS_AS;
use aspis_provider::{Program, rows::MANAGER};

use super::authz::{AUTHZ, AUTHZ_AT, ENDPOINT as AUTHZ_ENDPOINT};
use super::entropy::{ENTROPY, GATE, MAIN};
use super::keys::{ENDPOINT as KEYS_ENDPOINT, KEYS};
use super::names::SEQUENCE;
use super::pdp::PDP;
use super::storage::{STORAGE, STORE};
use super::time::TIME;
use crate::table::{Entry, Resource, StopPhase, Thread, allows, condition};

/// The entry, its executable, and its endpoint
/// (`programs/provider/src/serve.rs`).
pub const PROVIDER: &str = "provider";
/// The variable with the programs that may act for a person.
const PROGRAMS: &str = "PROGRAMS";

/// The fewest cores of a node on which somebody can log in: what a login needs
/// besides (`docs/design/node-components.md`, section 5).
pub const CORES: u8 = 4;
/// Where it serves, and calls: below the authorization service and the policy
/// decision point, and above the programs that log people in.
pub const SERVES_AT: u8 = 129;
const _: () = assert!(SERVES_AT < AUTHZ_AT);
const CORE: u16 = 1;
/// What it gets of its core in each [`PERIOD_US`], in microseconds: 10%.
const BUDGET_US: u32 = 10_000;
const PERIOD_US: u32 = 100_000;

/// The pages for the hash of a passphrase, and for the tables that map them.
const HASH: u32 = 16_384 + 66;
/// The pages that are reserved: the hash's, so that nobody is turned away for
/// want of memory, and those of a provider in a small realm.
const RESERVED: u32 = HASH + 2_048;
/// The most that it may have: its heap of 36 MiB besides, for the largest
/// realm's tree (`programs/provider/src/main.rs`).
const LIMIT: u32 = HASH + 10_240;

/// How long it may take to be ready. It takes some random octets before, and
/// the root server may take a while to hand out the grants.
const READY_WITHIN_MS: u32 = 60_000;
/// How long it may leave the question whether it hangs without an answer: more
/// than twice its longest turn (ADR 0082, rule 7), and below the 120 s after
/// which a watchdog resets the node.
const LIVENESS_MS: u32 = 110_000;
/// How long it may take over the `stop` of a shutdown. It has nothing to
/// finish: a try is stored before it is checked, and a login that nobody heard
/// of is none. So a check of a passphrase that is under way ends with the
/// process. The servers' phase of a table that has it grows by this
/// ([`crate::table::phases_of`]).
const STOPS_MS: u32 = 2_000;

/// The provider, for these programs. Each has a grant on it with its role.
///
/// - **It starts again with the storage server** (`restart_with`), whose object
///   it maps and whose session for numbers can't be bound again. It binds all
///   others again by itself.
/// - **Its grants are the narrowest there are:** it signs with the key for
///   tokens alone and may replace that one, and it writes people and token keys
///   into the tree.
/// - **The date may be missing.** Then people log in, and get no tokens until
///   an administrator among them confirms one.
pub fn provider(programs: &[Program]) -> Entry {
    let one = |id, major| vec![allows(id, major, None)];
    let some = |id, major, groups: &[&'static str]| vec![allows(id, major, Some(groups))];
    let programs: Vec<_> = programs.iter().map(Program::to_string).collect();
    let tree_and_people = vec![
        allows(authz::ID, authz::META.major, None),
        allows(tree::ID, tree::META.major, None),
    ];
    let key = vec![
        allows(keys::ID, keys::META.major, None),
        allows(manage::ID, manage::META.major, Some(&["watch", "replace"])),
    ];
    let time_at = aspis_time::service::ENDPOINT;
    Entry::server(PROVIDER, PROVIDER)
        .thread(
            Thread::on(CORE)
                .priority(SERVES_AT)
                .budget_us(BUDGET_US, PERIOD_US),
        )
        .pages(RESERVED, LIMIT)
        // Its objects are some 150, of which 20 are buffers.
        .table_bits(9)
        .fewest_cores(CORES)
        .serves(PROVIDER, SERVES_AT)
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(MANAGER),
            one(store::ID, store::META.major),
        )
        .restart_with()
        .offered(
            "numbers",
            STORAGE,
            SEQUENCE,
            sequence::ID,
            sequence::META.major,
        )
        .grant(
            "tree",
            AUTHZ,
            AUTHZ_ENDPOINT,
            Some(Role::PROVIDER.0 | Role::REPLICA.0),
            tree_and_people,
        )
        .grant(
            "keys",
            KEYS,
            KEYS_ENDPOINT,
            Some(Purpose::TOKEN.0.into()),
            key,
        )
        .grant(
            "pdp",
            PDP,
            PDP,
            Some(ASKS_AS),
            some(pdp::ID, pdp::META.major, &["decide", "follow"]),
        )
        .grant(
            "time",
            TIME,
            time_at,
            None,
            some(time::ID, time::META.major, &["read"]),
        )
        .grant(
            "control",
            TIME,
            time_at,
            None,
            some(control::ID, control::META.major, &["confirm"]),
        )
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            some(entropy::ID, entropy::META.major, &["draw"]),
        )
        .route("log", Resource::LogWrite)
        .env(PROGRAMS, programs.join(" "))
        .waits_for(condition(GATE))
        .never_debug()
        .critical()
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
