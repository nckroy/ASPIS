// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables of the storage server (C22): the disk's drivers and
//! the server, as production will have them, and the server's clients, which
//! are `programs/test-entry/src/stored/`. The runs that boot them are in
//! `xtask/src/boot_test.rs`.
//!
//! **They fit on one core** beside a test build's root server, which has 34%
//! of core 0 with its monitor. The drivers and the server have 17%, so 49%
//! are left for the clients, and for the memory server's 17%.
//!
//! **The clients' grants are without `restart_with`,** so a restart of the
//! server ends none of them. One that has nothing mapped binds again and goes
//! on. `mapped` is there to show the other kind: it touches an object that
//! went with the server's run, ends by the fault, and starts again as after
//! any other end. A server of a node that maps objects should have a grant
//! with `restart_with` (ADR 0073, rule 2).
//!
//! **At most four entries have a grant on the server**
//! (`aspis_storage::wire::LIMITS`).
//!
//! **Nothing is evicted in [`clients`]'s table.** The cache job may have
//! 1,024 pages, all reserved, beside its piece. The most that is open at once
//! is `worker`'s large object, of 900 pages in the nightly runs, while the
//! other clients haven't started: 900 pages of octets, and the kernel's
//! tables for them.

use aspis_interfaces::aspis::store::v1 as store;

use crate::entries;
use crate::entries::storage::{self, STORAGE, STORE};
use crate::table::{Class, Entry, Resource, Thread, allows};
use crate::test_entries::PROGRAM;

/// Under a client's name: the grant on the server.
const OBJECTS: &str = "objects";
/// The roles of the clients, which say whose an object is.
const WORKER: u32 = 1;
const OWNER: u32 = 2;
const PAST_END: u32 = 3;
const MAPPED: u32 = 4;
/// The variable of a client that writes a large object: how many pages. A
/// run's kernel arguments may set another number, `root.worker.pages`.
const PAGES: &str = "pages";
/// The pages of the large object in a run of every change, which must be
/// short; and of one that the cache job can't hold.
const LARGE: u32 = 64;
const LARGER: u32 = 1_100;
/// How long a client may take: it does all of its work before it is ready,
/// and on one core it has a fifth of the time at the most. It is what the
/// longest runs may take in all, less 20 s (`xtask/src/boot_test.rs`).
const WITHIN_MS: u32 = 880_000;

/// The module `name` of `stored/`, with this role and so many microseconds in
/// 40 ms.
fn client(name: &'static str, role: u32, core: u16, budget_us: u32) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(core).budget_us(budget_us, 40_000))
        .grant(
            OBJECTS,
            STORAGE,
            STORE,
            Some(role),
            vec![allows(store::ID, store::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        .ready_within_ms(WITHIN_MS)
        .env("BEHAVIOR", format!("stored/{name}"))
        .env("ROLE", role.to_string());
    (name, e)
}

/// One client, whose object the next boot of the disk finds.
pub fn first() -> Vec<(&'static str, Entry)> {
    vec![client("kept", WORKER, 1, 4_000)]
}

/// Every client but that one. They start one after the other, so nothing
/// else runs while `worker` takes its times.
pub fn clients() -> Vec<(&'static str, Entry)> {
    let (worker, w) = client("worker", WORKER, 1, 8_000);
    let (owner, o) = client("owner", OWNER, 3, 1_000);
    vec![
        (worker, w.env(PAGES, LARGE.to_string())),
        (owner, o.env("OTHER", WORKER.to_string())),
        {
            // The fault that ends it is what it is there for.
            let (past_end, p) = client("past-end", PAST_END, 3, 1_000);
            (past_end, p.class(Class::Once))
        },
        client("mapped", MAPPED, 0, 1_000),
    ]
}

/// One client, with an object larger than the cache job may be.
pub fn large() -> Vec<(&'static str, Entry)> {
    let (big, e) = client("big", WORKER, 3, 8_000);
    vec![(big, e.env(PAGES, LARGER.to_string()))]
}

/// The drivers and the server, before its clients. All that its cache job may
/// have is reserved.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let server = storage::server().cache(1_024, 1_024, storage::CACHE_PIECE_BITS);
    behind(Vec::new(), server, clients)
}

/// The same with the memory server first, as in a production image, and with
/// a cache job that borrows most of its pages.
pub fn with_memory(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(entries::memory::entries(), storage::server(), clients)
}

fn behind(first: Vec<Entry>, server: Entry, clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let mut all = first;
    all.extend(storage::needs());
    all.push(server);
    all.extend(clients.into_iter().map(|(_, e)| e));
    all
}
