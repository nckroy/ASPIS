// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `time` (C34a): the time service as production will
//! have it, with no hardware clock, and its clients, which are
//! `programs/test-entry`. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! One client after the other: each starts once the one before it is ready.
//! `t-wait` is ready before there is a time, and `t-read` before `t-flood`
//! calls as fast as it can, so both see what comes after them.

use aspis_interfaces::aspis::time::{control::v1 as control, v1 as time};
use aspis_time::clock::Source;

use crate::entries::time as service;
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
