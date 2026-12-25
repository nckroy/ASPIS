// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the key service (C25; ADR 0086).
//!
//! **A production image has none yet,** since nothing seals the genesis slot,
//! which lies open on the disk (ADR 0086, rule 6). So only the boot test's
//! tables call [`server`] (`crate::test_keys`).
//!
//! **Nothing waits for a key.** The entry is ready once it takes calls, and a
//! client is ready before it has its key: a search for one may take minutes,
//! and an entry that waits for it would hold back every later one.

use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_interfaces::aspis::sequence::v1 as sequence;
use aspis_interfaces::aspis::store::{genesis::v1 as genesis, v1 as store};
use aspis_object_id::well_known;

use super::entropy::{ENTROPY, MAIN};
use super::storage::{STORAGE, STORE};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The key service's entry. The arguments `root.keys.` are its own.
pub const KEYS: &str = "keys";
/// Its executable's name.
pub const PROGRAM: &str = aspis_boot::check::SLOT_KEY_PROGRAM;
/// Its endpoint (`programs/key-service/src/server.rs`).
pub const ENDPOINT: &str = "keys";
/// The variable of the storage server's entry that has it offer
/// `aspis.sequence`, and the offer's number
/// (`programs/storage-server/src/main.rs`).
pub const SEQUENCE: &str = "SEQUENCE";
/// The route of the page with the genesis slot's key (the manifest's check
/// 40). The program doesn't use it yet. A test build looks which page it got
/// (`programs/key-service/src/test_page.rs`).
pub const SLOT_KEY: &str = "slot_key";
const SEQUENCE_OFFER: u16 = 1;

/// Where it serves: above its clients, and below the servers that it calls.
pub const KEYS_AT: u8 = 130;
/// Where it searches for a key's primes, whenever nobody else wants the core.
const SEARCH_AT: u8 = 40;
/// The core of its sessions, and that of its search, on which no untrusted
/// program gets a share ([`Entry::trusts`]).
const CORE: u16 = 2;
const SEARCH_CORE: u16 = 3;

/// What the storage server asks of a grant on the genesis slot
/// (`aspis_storage::genesis::ROLE`): the number of `aspis.keys`.
pub const ROLE: u32 = well_known::KEY_INTERFACE as u32;

/// What its sessions get of [`CORE`] in each [`PERIOD_US`], in microseconds:
/// 4%. The variable says it to the program, which gives it to the thread.
const SERVER_US: u32 = 2_000;
const PERIOD_US: u32 = 50_000;
const VARIABLE: &str = "SERVER_US";

/// The memory of a run: its heaps are 1.875 MiB and 256 KiB
/// (`aspis_keys::SERVER_HEAP` and `SEARCH_HEAP`), its stacks 640 KiB and 512
/// KiB, and its buffers for long answers 240 KiB (`SHARES` and `BUFFER` of
/// `aspis_key_sessions::wire`). 1,056 KiB are for all else. A test adds them up.
const PAGES: u32 = 1_156;
/// How long it may take to be ready. It asks nobody for anything before.
const READY_WITHIN_MS: u32 = 60_000;
/// How long it may leave the question whether it hangs without an answer. A
/// turn's calls take 45 s at the most (`aspis_keys::world::TURN_LIMIT`), and
/// the limit has to be more than twice that (ADR 0082, rule 7), and below the
/// 120 s after which a watchdog resets the node.
const LIVENESS_MS: u32 = 110_000;
/// How long it may take over the `stop` of a shutdown. Forgetting the keys
/// takes no time. But if this machine was noticed to be a copy and the slot
/// isn't marked yet, `stop` changes the slot once (`Keys::clear`): some 15
/// small calls to the storage server, and one with two checkpoints. That
/// server's longest turn in the boot tests took 0.8 s on a busy laptop, and
/// CI is up to 4 times slower.
///
/// **It isn't enough for a storage server that answers late.** A turn that
/// waits for one ends first, which takes up to 45 s, and then the mark is lost
/// (ADR 0087, rule 7). All servers' stops have to fit into their phase
/// ([`crate::table::PHASES_MS`]).
const STOPS_MS: u32 = 6_000;

/// None until something seals the genesis slot (module docs).
pub fn entries() -> Vec<Entry> {
    Vec::new()
}

/// The key service, with the share that production is to give it.
pub fn server() -> Entry {
    server_with(SERVER_US)
}

/// The same with so many microseconds for its sessions.
///
/// - **It starts again with the storage server** (`restart_with`), whose
///   objects it has mapped.
/// - **It is critical** (ADR 0082, rule 2): without it the node can't say who
///   it is.
/// - **It alone reaches the genesis slot.** Its grant's role is what the
///   storage server asks for ([`ROLE`]).
/// - **It gets the page with the slot's key** in each run ([`SLOT_KEY`]), and
///   nobody else does. A boot without a store has neither the page nor the
///   service, by its grant on the storage server.
/// - Its sessions run at [`KEYS_AT`], on a thread that isn't the main one.
pub fn server_with(server_us: u32) -> Entry {
    Entry::server(KEYS, PROGRAM)
        .thread(
            Thread::on(SEARCH_CORE)
                .priority(SEARCH_AT)
                .max_priority(KEYS_AT)
                .calls_at(KEYS_AT)
                .budget_us(4_000, 100_000),
        )
        .share(CORE, server_us, PERIOD_US)
        .env(VARIABLE, server_us.to_string())
        .share(SEARCH_CORE, 4_000, 100_000)
        .trusts(SEARCH_CORE)
        .pages(PAGES, PAGES)
        .table_bits(9)
        .serves_on_another_thread(ENDPOINT, KEYS_AT)
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(ROLE),
            vec![
                allows(store::ID, store::META.major, None),
                allows(genesis::ID, genesis::META.major, None),
            ],
        )
        .restart_with()
        .offered(
            "numbers",
            STORAGE,
            SEQUENCE_OFFER,
            sequence::ID,
            sequence::META.major,
        )
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(
                entropy::ID,
                entropy::META.major,
                Some(&["draw", "keys"]),
            )],
        )
        .route("log", Resource::LogWrite)
        .route(SLOT_KEY, Resource::SlotKey)
        .route("root", Resource::RootInterface)
        .never_debug()
        .critical()
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
