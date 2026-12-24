// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables `time`, `clock` and `time-kept` (C34a).
//!
//! **`time`** has the time service as production does, with no hardware clock,
//! and its clients, which are `programs/test-entry`. One client after the other: each starts once the one before it is ready.
//! `t-wait` is ready before there is a time, and `t-read` before `t-flood`
//! calls as fast as it can, so both see what comes after them.
//!
//! **`clock`** has the service with the driver of the hardware clock, and the
//! device manager that asks for it, all three as production does. Its one
//! client reads the date, and in one run it is the person who puts the clock
//! right.
//!
//! **`time-kept`** has a storage server too, on which the service keeps its
//! record, as production will once the node has a UUID (C25). Its one client
//! confirms the date in the first boot of a disk, and nobody does in the others.
//!
//! The runs that boot them are in `xtask/src/boot_test.rs`.

use aspis_devices::roles::role;
use aspis_interfaces::aspis::time::{control::v1 as control, v1 as time};
use aspis_time::clock::Source;

use crate::entries::{devices, storage, time as service};
use crate::table::{Allowed, Entry, Resource, Thread, allows};
use crate::test_entries::PROGRAM;

/// The clients, by the names of their modules in `timed/`.
pub fn clients() -> Vec<(&'static str, Entry)> {
    let clock = Some(Source::HARDWARE_CLOCK.0);
    vec![
        client("t-wait", reads),
        client("t-no-role", |e| controls(e, None, &["source"])),
        // It has two minutes, for the run in which the clock falls silent.
        client("t-admin", |e| {
            controls(reads(e), clock, &["source", "confirm", "network"]).ready_within_ms(120_000)
        }),
        client("t-network", |e| controls(reads(e), None, &["network"])),
        client("t-read", reads),
        client("t-flood", |e| {
            let thread = Thread::on(1).budget_us(4_000, 40_000);
            reads(e.thread(thread)).ready_within_ms(120_000)
        }),
    ]
}

/// The whole table.
pub fn table() -> Vec<Entry> {
    let clients = clients().into_iter().map(|(_, e)| e);
    [service::time()].into_iter().chain(clients).collect()
}

/// The client of the table `clock`.
pub fn clock_client() -> Vec<(&'static str, Entry)> {
    vec![client("t-clock", |e| {
        controls(reads(e), None, &["confirm"])
    })]
}

/// The whole table `clock`.
pub fn clock_table() -> Vec<Entry> {
    let client = clock_client().into_iter().map(|(_, e)| e);
    [devices::device_manager()]
        .into_iter()
        .chain(service::entries())
        .chain(client)
        .collect()
}

/// The client of the table `time-kept`. It is ready once the record is on
/// the disk, which takes two readings of the clock and two commits.
pub fn kept_client() -> Vec<(&'static str, Entry)> {
    vec![client("t-kept", |e| {
        controls(reads(e), None, &["confirm"]).ready_within_ms(300_000)
    })]
}

/// The whole table `time-kept`.
pub fn kept_table() -> Vec<Entry> {
    // All that its cache job may have is reserved: there is no memory server.
    let server = storage::server().cache(1_024, 1_024, storage::CACHE_PIECE_BITS);
    let client = kept_client().into_iter().map(|(_, e)| e);
    [
        devices::device_manager(),
        devices::pcie(),
        devices::virtio_blk(devices::VIRTIO_BLK, role::BLK).critical(),
        server,
        service::kept(),
        service::pl031(),
    ]
    .into_iter()
    .chain(client)
    .collect()
}

/// May ask what the date is.
fn reads(e: Entry) -> Entry {
    let all = vec![allows(time::ID, time::META.major, Some(&["read"]))];
    grant(e, "time", None, all)
}

/// May call what these groups of the control interface have.
fn controls(e: Entry, role: Option<u32>, groups: &[&str]) -> Entry {
    let all = vec![allows(control::ID, control::META.major, Some(groups))];
    grant(e, "control", role, all)
}

fn grant(e: Entry, name: &str, role: Option<u32>, all: Vec<Allowed<'static>>) -> Entry {
    e.grant(
        name,
        service::TIME,
        aspis_time::service::ENDPOINT,
        role,
        all,
    )
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(1).budget_us(1_000, 40_000))
        .route("log", Resource::LogWrite)
        .ready_within_ms(60_000)
        .env("BEHAVIOR", format!("timed/{name}"));
    (name, with(e))
}
