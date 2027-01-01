// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the authorization service (C30a; ADR 0016; ADR 0091, rule 13).
//!
//! **A production image has none yet,** for two reasons. The service can't
//! start its work without the key service, whose slot on the disk is sealed,
//! but whose entry doesn't fit a real node yet: one without a store, one with
//! a single core, and one with all its clients (`super::keys`; ADR 0073,
//! Consequences). And ASPIS has no enterprise number (ADR 0083, rule 9),
//! without which no realm can be founded. So only the boot test's tables call
//! [`server`] (`crate::test_authz`).
//!
//! **Nothing waits for a realm.** The entry is ready once it takes calls, and
//! its `status` says what the service is doing.

use aspis_authz::limits::LONGEST_TURN_MS;
use aspis_interfaces::aspis::{
    entropy::v1 as entropy,
    keys::{manage::v1 as manage, record::v1::types::Purpose, v1 as keys},
    sequence::v1 as sequence,
    store::v1 as store,
    time::v1 as time,
};
use aspis_object_id::well_known;

use super::entropy::{ENTROPY, MAIN};
use super::keys::{ENDPOINT as KEYS_ENDPOINT, KEYS, KEYS_AT};
use super::names::SEQUENCE;
use super::storage::{STORAGE, STORE};
use super::time::TIME;
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The authorization service's entry.
pub const AUTHZ: &str = "authz";
/// Its executable's name.
pub const PROGRAM: &str = "authz-server";
/// Its endpoint (`programs/authz-server/src/serve.rs`).
pub const ENDPOINT: &str = "authz";
/// Where it serves, and calls: no lower than the policy decision point, which
/// asks it, and no higher than the key service, which it asks.
pub const AUTHZ_AT: u8 = 130;
const _: () = assert!(AUTHZ_AT <= KEYS_AT);

const CORE: u16 = 2;
/// What it gets of its core in each [`PERIOD_US`], in microseconds: 10%.
const BUDGET_US: u32 = 5_000;
const PERIOD_US: u32 = 50_000;

/// The role of its grant on storage: the number of the objects' manager.
const MANAGER: u32 = well_known::AUTHZ as u32;

/// The memory of a run: the heap and the stack are 512 KiB each, the buffers
/// for long answers 168 KiB, and the room for a genesis 172 KiB. In QEMU a run
/// had 370 pages at the most, after the largest sets that a full tree takes
/// (the boot test's `authz-full`), with what a test build measures. With every
/// octet of the program and of its stack touched it would have some 535, and its
/// job has 576: these and the 64 that the root server adds for the spawn.
const PAGES: u32 = 512;
/// How long it may take to be ready. It asks nobody for anything before. A
/// `mint` for a client may wait for the turn under way, and has as long.
const READY_WITHIN_MS: u32 = 60_000;
const _: () = assert!(LONGEST_TURN_MS < READY_WITHIN_MS as u64);
/// How long it may leave the question whether it hangs without an answer: more
/// than two of its longest turns (ADR 0082, rule 7), and below the 120 s after
/// which a watchdog resets the node.
const LIVENESS_MS: u32 = 110_000;
const _: () = assert!(2 * LONGEST_TURN_MS < LIVENESS_MS as u64);
/// How long it may take over the `stop` of a shutdown. It has nothing to
/// finish. Its answer waits for the turn under way, and if that is a long one
/// the process is ended in it, which loses nothing: a set that no client heard
/// of is there whole or not at all.
const STOPS_MS: u32 = 5_000;

/// None yet (module docs).
pub fn entries() -> Vec<Entry> {
    Vec::new()
}

/// The authorization service.
///
/// - **It starts again with the storage server** (`restart_with`), whose
///   objects it has mapped.
/// - **It isn't critical:** the node goes on without it. Whoever has a copy of
///   the tree decides from that, for as long as the realm allows.
/// - **The date may be missing.** Its grant on the time service waits for that
///   server to be there, not for a date.
/// - **At most 6 grants on it in a manifest,** which is what it has room for
///   (`aspis_authz_sessions::wire::LIMITS`). A test holds the tables to it.
pub fn server() -> Entry {
    let one = |id, major| vec![allows(id, major, None)];
    Entry::server(AUTHZ, PROGRAM)
        .thread(
            Thread::on(CORE)
                .priority(AUTHZ_AT)
                .budget_us(BUDGET_US, PERIOD_US),
        )
        .pages(PAGES, PAGES)
        .serves(ENDPOINT, AUTHZ_AT)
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
            "tree_key",
            KEYS,
            KEYS_ENDPOINT,
            Some(Purpose::TREE.0.into()),
            one(keys::ID, keys::META.major),
        )
        .grant(
            "key_status",
            KEYS,
            KEYS_ENDPOINT,
            None,
            vec![allows(manage::ID, manage::META.major, Some(&["watch"]))],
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
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
