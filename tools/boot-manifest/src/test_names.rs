// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables of the name service with stored directories (C23b;
//! ADR 0078, rule 11): the servers that it calls, itself, and its clients,
//! which are `kept` and `lives` of `programs/test-entry/src/names/`. The runs
//! that boot them are in `xtask/src/boot_test.rs`.
//!
//! **They are production's own rows,** but for what a test has to add: the
//! storage server offers its counters ([`SEQUENCE`](names::SEQUENCE)), which
//! production's doesn't yet, and the node's authority comes from the kernel
//! argument `root.names.test-node`. The storage server draws from the entropy
//! service, as production's does.
//!
//! **They fit on one core** beside a test build's root server, which has 34%
//! of core 0 with its monitor. The entropy service has 4%, the drivers have
//! 10%, storage 10% and the name service 1 or 5%, so 37% are left for the
//! clients.
//!
//! **The two clients differ in `restart_with`.** `kept` has it, as an entry
//! should whose work needs the names, so each restart of the service gives a
//! new run of it. `lives` doesn't, and binds again by itself.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::directory::v1 as directory;

use crate::entries::{devices, entropy, names, storage};
use crate::table::{Entry, Resource, Thread, allows};
use crate::test_entries::PROGRAM;

/// How long a client may take until it is ready: it waits for the start of the
/// service, and on a slow machine that waits for storage.
const WITHIN_MS: u32 = 120_000;
/// How many changes a run of `kept` makes. A run's kernel arguments may say
/// another number, `root.kept.changes`.
const CHANGES: u32 = 45;

/// The module `name` of `names/`, with `/` in its namespace.
fn client(name: &'static str, core: u16, restarts: bool) -> (&'static str, Entry) {
    let groups = &["lookup", "list", "change"][..];
    let allowed = allows(directory::ID, directory::META.major, Some(groups));
    let mut e = Entry::server(name, PROGRAM)
        .thread(Thread::on(core).budget_us(4_000, 40_000))
        .grant("tree", names::NAMES, names::ENDPOINT, None, vec![allowed]);
    if restarts {
        e = e.restart_with();
    }
    e = e
        .namespace("/", "tree")
        .route("log", Resource::LogWrite)
        .ready_within_ms(WITHIN_MS)
        .env("BEHAVIOR", format!("names/{name}"));
    (name, e)
}

/// The two clients (module docs).
pub fn kept() -> Vec<(&'static str, Entry)> {
    let (kept, e) = client("kept", 1, true);
    vec![
        (kept, e.env("changes", CHANGES.to_string())),
        client("lives", 3, false),
    ]
}

/// The servers, with 1 ms in every `period_us` for the name service, and then
/// the clients.
pub fn table(period_us: u32, clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let mut all = vec![
        entropy::entropy(),
        devices::device_manager(),
        devices::pcie(),
    ];
    all.extend(entropy::sources());
    all.extend([
        devices::virtio_blk(devices::VIRTIO_BLK, role::BLK).critical(),
        storage::drawing(storage::server().env("SEQUENCE", "1")),
        names::stored(1_000, period_us),
    ]);
    all.extend(clients.into_iter().map(|(_, e)| e));
    all
}
