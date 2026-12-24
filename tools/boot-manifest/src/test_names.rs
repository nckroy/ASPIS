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
//! **[`kept`]'s two clients differ in `restart_with`.** `kept` has it, as an
//! entry should whose work needs the names, so each restart of the service
//! gives a new run of it. `lives` doesn't, and binds again by itself.
//!
//! **[`full`] and [`late`] have a client that also is a manager of the store,**
//! with a number of its own.

use aspis_boot::check::NETWORK_ROLE;
use aspis_devices::roles::role;
use aspis_interfaces::aspis::{base::v1 as base, directory::v1 as directory, store::v1 as store};

use crate::entries::{
    devices, entropy, names,
    storage::{self, STORAGE, STORE},
};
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

/// The number of [`full`]'s and [`late`]'s client as a manager of the store.
const ROLE: u32 = 1;
/// The pages of the object that `full` commits in one piece. That took storage
/// 5.2 s on the development Mac, and so some 21 s on a machine 4 times as slow.
/// The name service gives a change 50 s, and `kept` gives it longer
/// (`names::change_opts` of `programs/test-entry`). They fit in what its cache
/// job has from the start, beside which nobody lends any here.
const PAGES: u32 = 200;

/// The module `name`, which has a grant on the store too, and is given the
/// time for all of that before it is ready.
fn manager(name: &'static str) -> (&'static str, Entry) {
    let (name, e) = client(name, 3, false);
    let allowed = allows(store::ID, store::META.major, None);
    let e = e
        .grant("objects", STORAGE, STORE, Some(ROLE), vec![allowed])
        .env("ROLE", ROLE.to_string());
    (name, e)
}

/// The client that takes the store's room and time, and `kept`, which the
/// harness starts after the first, and which changes names without an end.
pub fn full() -> Vec<(&'static str, Entry)> {
    let (full, f) = manager("full");
    let (kept, k) = client("kept", 1, true);
    vec![
        (full, f.env("pages", PAGES.to_string())),
        (kept, k.on_request().env("changes", "0")),
    ]
}

/// The client that calls before the node has an authority. It asks what the ID
/// of `/` is, and reaches `//` too.
pub fn late() -> Vec<(&'static str, Entry)> {
    let (before, e) = manager("before");
    let groups = &["lookup", "list"][..];
    let network = allows(directory::ID, directory::META.major, Some(groups));
    let describes = allows(base::ID, base::META.major, None);
    let role = Some(NETWORK_ROLE);
    let (of, at) = (names::NAMES, names::ENDPOINT);
    let e = e
        .grant("network", of, at, role, vec![network])
        .grant("service", of, at, None, vec![describes])
        .namespace("//", "network");
    vec![(before, e)]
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
