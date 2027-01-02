// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `login` (C38; ADR 0099): the realm's
//! provider with **every real server that a login needs**, each with the share
//! that production is to give it. The key service alone has the 12% of the boot
//! tests, and 4% in its row for production, so what it signs comes sooner here.
//! The servers are those of
//! [`crate::test_authz`], then the policy decision point and the provider as
//! their own rows have them, and three clients, which are
//! `programs/test-entry`:
//!
//! - `founder` stands in for the realm's ceremony, whose program needs a second
//!   disk and a person: it founds the realm with the ceremony's library, has the
//!   key service make the provider's key and the client's, and stores the
//!   provider's first contents with a fixed code. Then it changes the tree when
//!   `user` asks for it.
//! - `c-shop` is an object's manager, the one of [`crate::test_chain`]. It
//!   checks the tokens that the provider gives.
//! - `user` is a program that logs people in, and binds things for them. The
//!   key service has its key, and it is the name service to the decision point.
//!
//! **The provider, the decision point, the authorization service and the time
//! service are critical here,** and in the other tables of a login
//! ([`crate::test_login_window`]) alone. The provider is, since without it nobody
//! can log in, and it can't start without the others (check 32 of
//! `aspis-boot`).
//!
//! **All that a login needs takes four cores** ([`CORES`]). A node with fewer
//! starts the founder and the servers of a realm, says in its log what it left
//! out, and goes on.
//!
//! The runs that boot it are in `xtask/src/boot_test.rs`.

use aspis_interfaces::aspis::{
    keys::{record::v1::types::Purpose, v1 as keys},
    login::v1 as login,
    people::v1 as people,
    store::v1 as store,
};
use aspis_provider::{Program, rows::MANAGER};

use crate::{
    entries::{
        authz::{AUTHZ, ENDPOINT},
        dm, keys as key_service,
        pdp::{PDP, pdp},
        provider::{CORES, PROVIDER, provider},
        storage::{STORAGE, STORE},
        time::TIME,
    },
    table::{Entry, Resource, Thread, allows},
    test_authz,
    test_chain::{self, FOUNDER, SHOP},
    test_entries::{PROGRAM, id},
    test_pdp::SHELF_ID,
};

/// The program that logs people in: its entry.
pub const USER: &str = "user";
/// Its grant's role at the provider, and where its principal is among the
/// realm's objects (`programs/test-entry/src/login/mod.rs`): the window
/// manager's.
pub const PAD: Program = dm::PROGRAM;

/// The restarts of the provider: at most so many in a minute. `login-killed`
/// ends it four times, and by the usual bound that is a node that can't go on.
const RESTARTS: u32 = 8;
const WITHIN_MS: u32 = 60_000;
const BACKOFF_MS: u32 = 100;

pub fn clients() -> Vec<(&'static str, Entry)> {
    let shop = test_chain::shop();
    vec![
        (FOUNDER, founder()),
        (shop.0, shop.1.fewest_cores(CORES)),
        user(),
    ]
}

/// The whole table. The clients of the decision point and of the provider come
/// after both.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let mut clients = clients.into_iter();
    let founder = clients.next();
    let provider = provider(&[PAD]).restart_bound(RESTARTS, WITHIN_MS, BACKOFF_MS);
    let servers = [
        (PDP, pdp(AUTHZ, ENDPOINT).fewest_cores(CORES).critical()),
        (PROVIDER, provider),
    ];
    let behind = founder.into_iter().chain(servers);
    let all = test_authz::table(behind.chain(clients).collect());
    let critical = |e: Entry| match e.is(AUTHZ) || e.is(TIME) {
        true => e.critical(),
        false => e,
    };
    all.into_iter().map(critical).collect()
}

/// It also stores the provider's first contents, as the ceremony does: its
/// grant on storage has the provider's role, since a manager can't open the
/// object of another.
fn founder() -> Entry {
    let object = vec![allows(store::ID, store::META.major, None)];
    test_chain::founder()
        .grant("objects", STORAGE, STORE, Some(MANAGER), object)
        .env("ROLE", MANAGER.to_string())
}

/// It logs people in with the one grant, and shows the tokens that it gets with
/// the other, as a shell does.
fn user() -> (&'static str, Entry) {
    let shelf = vec![allows(id(SHELF_ID), 1, None)];
    let signs = vec![allows(keys::ID, keys::META.major, None)];
    let signs_with = Some(Purpose::SESSION.0.into());
    let logs_in = vec![allows(login::ID, login::META.major, None)];
    let sees_people = vec![allows(people::ID, people::META.major, None)];
    let e = Entry::server(USER, PROGRAM)
        .thread(Thread::on(1).budget_us(2_000, 20_000))
        .pages(1_024, 1_024)
        .fewest_cores(CORES)
        .route("log", Resource::LogWrite)
        .ready_within_ms(60_000)
        .env("BEHAVIOR", "login/user");
    let e = test_chain::knows_the_realm(test_chain::knows_dates(e));
    let e = test_chain::asks(e, "names", &["follow", "place"])
        .grant("shop", SHOP, "shop", None, shelf)
        .grant("pad", PROVIDER, PROVIDER, Some(PAD.role), logs_in)
        .grant("people", PROVIDER, PROVIDER, None, sees_people)
        .grant(
            "key",
            key_service::KEYS,
            key_service::ENDPOINT,
            signs_with,
            signs,
        );
    (USER, e)
}
