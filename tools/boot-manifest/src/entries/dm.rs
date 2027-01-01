// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of dm, the display manager (C46a, step dm 6; ADRs 0011 and 0103),
//! on whose pads people log in (C38; ADR 0099).
//!
//! **No production table has it yet:** none has the realm's provider, without
//! which nobody can log in. Two of the boot test's have it: [`dm`] is in
//! `crate::test_login_window`, and [`of_trial`] in `crate::test_dm`.

use aspis_dm::shares::{self, CORE, ENDPOINT, LIVENESS_MS, Share, WAKER, WORKER};
use aspis_interfaces::aspis::{
    base::v1 as base,
    collection::v1 as collection,
    directory::v1 as directory,
    keys::{record::v1::types::Purpose, v1 as keys},
    login::v1 as login,
    node::v1 as node,
    people::v1 as people,
    screen::v1 as screen,
    time::v1 as time,
};
use aspis_provider::Program;

use super::{
    display_svg::DISPLAY_SVG,
    keys::{ENDPOINT as KEYS_ENDPOINT, KEYS},
    names::{self, NAMES},
    node::{self as nodes, NODE},
    provider::PROVIDER,
    time::TIME,
};
use crate::table::{Allowed, Entry, Resource, StopPhase, Thread, allows};

/// Its grant's role at the provider, and where its principal is among the
/// objects of the realm's first node (`aspis_ceremony::genesis`).
pub const PROGRAM: Program = Program { role: 1, place: 7 };

/// The entry, and its executable's name.
pub const DM: &str = "dm";

/// The pages that a run has from the start, 4 MiB: its program, the heap of an
/// empty screen, the stacks, and the rooms for long messages.
const PAGES: u32 = 1_024;
/// The most that it may use: both arenas ([`shares::HEAP`]), and 4 MiB for all
/// else: the program, the stacks and the rooms for long messages. Beside a full
/// node everybody who may not be debugged has 160 MiB together
/// (`aspis_boot::check::MAX_CLEARED_PAGES`).
const LIMIT: u32 = ((shares::HEAP[0] + shares::HEAP[1]) >> 12) as u32 + 1_024;

/// It is started again this often within a minute, and then stays stopped, and
/// the screen says so (ADR 0082, rule 1).
const RESTARTS: u32 = 3;
const WINDOW_MS: u32 = 60_000;
const BACKOFF_MS: u32 = 100;

/// It has nothing to save.
const STOPS_MS: u32 = 2_000;
const READY_WITHIN_MS: u32 = 60_000;

/// dm, whose core is a node's third. When it ends, all windows are gone, and the
/// shells start again with it.
///
/// **What it holds:**
///
/// - the screen, as the window manager, and the time, to read;
/// - `login`, on the realm's provider, as the program [`PROGRAM`], with which it
///   has a person's passphrase checked and gets tokens for them;
/// - `key`, on the key service, whose key for sessions signs for it. It has no key
///   of its own;
/// - three grants, on the node manager, on the name service and on the provider,
///   which can bind and nothing else. Whoever binds there shows the tokens of the
///   person who is logged in, and dm has no right of its own at any of them.
///
/// **It waits for none of those five.** So its pad is there early, and says what
/// it waits for, and a node on which one of them never comes has a screen that
/// says so.
///
/// All that is typed goes through it, passphrases too. So nobody may debug it.
pub fn dm() -> Entry {
    let own = |id, major| vec![allows(id, major, None)];
    let signs_with = Some(Purpose::SESSION.0.into());
    with_screen(shares::BINDER)
        .grant(
            "login",
            PROVIDER,
            PROVIDER,
            Some(PROGRAM.role),
            own(login::ID, login::META.major),
        )
        .start_without()
        .grant(
            "key",
            KEYS,
            KEYS_ENDPOINT,
            signs_with,
            own(keys::ID, keys::META.major),
        )
        .start_without()
        .grant("names", NAMES, names::ENDPOINT, None, of_names())
        .shows_without()
        .grant("node", NODE, nodes::ENDPOINT, None, of_node())
        .shows_without()
        .grant(
            "people",
            PROVIDER,
            PROVIDER,
            None,
            own(people::ID, people::META.major),
        )
        .shows_without()
}

/// The same for the program's build in which nobody logs in, and whoever sits at
/// the screen is the administrator of a test realm
/// (`programs/dm/src/test_person.rs`). It signs that person's tokens itself, for
/// which it has a larger share.
pub fn of_trial() -> Entry {
    with_screen(shares::BINDER_OF_TRIAL)
        .grant("names", NAMES, names::ENDPOINT, None, of_names())
        .grant("node", NODE, nodes::ENDPOINT, None, of_node())
}

fn of_names() -> Vec<Allowed<'static>> {
    vec![
        allows(directory::ID, directory::META.major, None),
        allows(collection::ID, collection::META.major, None),
        allows(base::ID, base::META.major, None),
    ]
}

fn of_node() -> Vec<Allowed<'static>> {
    vec![allows(node::ID, node::META.major, None)]
}

fn with_screen(binder: Share) -> Entry {
    let thread = Thread::on(CORE).priority(WORKER.priority);
    const { assert!(WAKER.priority <= WORKER.priority) };
    Entry::server(DM, DM)
        .fewest_cores(aspis_display_svg::shares::FEWEST_CORES as u8)
        .thread(thread.budget_us(shares::whole_us(binder), shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, WORKER.priority)
        .grant(
            "screen",
            DISPLAY_SVG,
            aspis_display_svg::shares::ENDPOINT,
            None,
            vec![allows(screen::ID, screen::META.major, None)],
        )
        .grant(
            "time",
            TIME,
            aspis_time::service::ENDPOINT,
            None,
            vec![allows(time::ID, time::META.major, Some(&["read"]))],
        )
        .route("log", Resource::LogWrite)
        .table_bits(10)
        .pages(PAGES, LIMIT)
        .restart_bound(RESTARTS, WINDOW_MS, BACKOFF_MS)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Workload)
}
