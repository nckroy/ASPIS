// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables `pdp-serves`, `pdp-sizes`, `pdp-restore` and
//! `pdp-production` (C32): the policy decision point as its own row has it
//! (`crate::entries::pdp`), the entropy service and the time service as
//! production does, the stand-in for the authorization service
//! (`programs/test-tree`), and clients, which are `programs/test-entry`.
//!
//! **On a machine with one core they share it.** The root server has 34%, the
//! decision point 40%, the entropy service 4% and the time service 1%. So the
//! stand-in and the clients of a table have less than 21% together.
//!
//! The runs that boot them are in `xtask/src/boot_test.rs`.

use aspis_interfaces::aspis::{
    pdp::v1 as pdp,
    time::{control::v1 as control, v1 as time},
};

use crate::{
    entries::{entropy, pdp as decides, time as dates},
    table::{Entry, Resource, Thread, allows},
    test_entries::{PROGRAM, id},
};

/// The stand-in: its entry and the endpoint, and its executable.
const TREE: &str = "tree";
const TEST_TREE: &str = "test-tree";
/// Its interface `org.example.orders`.
pub const ORDERS_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca4-01-0006-ca11ca11ca";

/// The roles of the clients' grants. `programs/test-tree/src/who.rs` has the
/// first three, and the test build of the decision point knows the first two.
/// The last is the policy service's, the one that ships.
pub const MAY_SEARCH: u32 = 60_001;
pub const MAY_NOT_SEARCH: u32 = 60_002;
pub const UNKNOWN_ROLE: u32 = 60_009;
const POLICY_SERVICE: u32 = 1;

/// The most pages of the stand-in with the largest tree, whose heap has 10,240.
const LARGE_PAGES: u32 = 11_264;

/// How long the decision point of `pdp-sizes` may take for one question, in
/// milliseconds: five times what it takes on a quiet machine. On a node it is 4 s
/// (`aspis_pdp::cost::QUESTION`), and on a busy or slow machine the largest one
/// would end there, before it has taken all of the heap that it needs.
const QUESTION_MS: &str = "20000";

/// How often the root server asks the decision point of `pdp-production`
/// whether it still takes calls.
const LIVENESS_MS: u32 = 4_000;

/// The client of `pdp-serves`, which asks every kind of question.
pub fn serves_clients() -> Vec<(&'static str, Entry)> {
    vec![client("p-asks", |e| {
        let e = asks(e, "searcher", MAY_SEARCH);
        let e = asks(e, "plain", MAY_NOT_SEARCH);
        orders(asks(e, "stranger", UNKNOWN_ROLE))
    })]
}

/// That of `pdp-sizes`, which asks the largest question.
pub fn sizes_clients() -> Vec<(&'static str, Entry)> {
    vec![client("p-sizes", |e| {
        orders(asks(e, "searcher", MAY_SEARCH)).thread(Thread::on(0).budget_us(1_000, 50_000))
    })]
}

/// Those of `pdp-restore`: one that says that the machine was restored, with a
/// second thread, and one that ends as if it had been.
pub fn restore_clients() -> Vec<(&'static str, Entry)> {
    vec![
        client("p-restores", |e| {
            orders(asks(e, "searcher", MAY_SEARCH))
                .share(0, 1_500, 20_000)
                .route("restore", Resource::RestoreSignal)
        }),
        client("restored", |e| {
            e.thread(Thread::on(0).budget_us(1_000, 80_000))
        }),
    ]
}

/// That of `pdp-production`, with the one role that ships.
pub fn production_clients() -> Vec<(&'static str, Entry)> {
    vec![client("p-alive", |e| {
        orders(asks(e, "policies", POLICY_SERVICE))
    })]
}

pub fn serves() -> Vec<Entry> {
    with(stand_in(), decides::pdp(TREE, TREE), serves_clients())
}

/// The stand-in has the largest tree. Of the decision point nothing differs but
/// how long a question may take.
pub fn sizes() -> Vec<Entry> {
    // All that is left of a machine with one core: it hashes 16,384 records.
    let share = Thread::on(1).priority(130).budget_us(3_600, 20_000);
    let large = stand_in().thread(share).pages(512, LARGE_PAGES);
    // It takes 20 s, and has taken more than 60 on a busy machine.
    let large = large.ready_within_ms(180_000).env("REALM", "full");
    let pdp = decides::pdp(TREE, TREE).env("QUESTION_MS", QUESTION_MS);
    with(large, pdp, sizes_clients())
}

pub fn restore() -> Vec<Entry> {
    with(stand_in(), decides::pdp(TREE, TREE), restore_clients())
}

pub fn production() -> Vec<Entry> {
    let pdp = decides::pdp(TREE, TREE).liveness_ms(LIVENESS_MS);
    with(stand_in(), pdp, production_clients())
}

/// The whole table.
fn with(tree: Entry, pdp: Entry, clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    [entropy::entropy(), dates::time(), tree, pdp]
        .into_iter()
        .chain(clients.into_iter().map(|(_, e)| e))
        .collect()
}

/// The stand-in for the authorization service. Until the first question it
/// makes some signatures, each with a key of RSA too.
fn stand_in() -> Entry {
    let read = allows(time::ID, time::META.major, Some(&["read"]));
    let confirm = allows(control::ID, control::META.major, Some(&["confirm"]));
    let endpoint = aspis_time::service::ENDPOINT;
    Entry::server(TREE, TEST_TREE)
        .thread(Thread::on(1).priority(130).budget_us(2_400, 20_000))
        .pages(512, 2_048)
        .ready_within_ms(60_000)
        .serves(TREE, 130)
        .grant("time", dates::TIME, endpoint, None, vec![read])
        .grant("control", dates::TIME, endpoint, None, vec![confirm])
        .route("log", Resource::LogWrite)
}

/// May ask the decision point, as a manager with this role.
fn asks(e: Entry, name: &str, role: u32) -> Entry {
    let all = vec![allows(pdp::ID, pdp::META.major, None)];
    e.grant(name, decides::PDP, decides::PDP, Some(role), all)
}

/// May say what the stand-in serves.
fn orders(e: Entry) -> Entry {
    let all = vec![allows(id(ORDERS_ID), 1, None)];
    e.grant("orders", TREE, TREE, None, all)
}

fn client(name: &'static str, with: impl FnOnce(Entry) -> Entry) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(0).budget_us(1_000, 20_000))
        .route("log", Resource::LogWrite)
        .ready_within_ms(60_000)
        .env("BEHAVIOR", format!("pdp/{name}"));
    (name, with(e))
}
