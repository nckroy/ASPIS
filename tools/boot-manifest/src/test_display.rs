// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's display tables (C24): the driver `bootfb`, as production
//! has it but for its waits and its share, and its clients, which are all one
//! program, `programs/test-display`. Only [`tree`]'s is another one,
//! `programs/test-picture`. The runs that boot them are in
//! `xtask/src/boot_test.rs`. The program that shows which keys arrive has the
//! driver as these clients do (`crate::test_input`; C86).
//!
//! **The shares.** Production gives the driver 1% for each of its threads, and
//! its first frame then takes seconds. Here it gets [`QUICK`], 30%, so that one
//! takes 0.1 s on a laptop. The clients of [`display`] have a driver with a
//! slower copier, [`CAUGHT`]. On one core 30% is what a test build's root
//! server leaves, and those clients have 30% together, though they run one
//! after the other.

use aspis_interfaces::aspis::display::v1 as api;

use crate::entries::bootfb::{BOOTFB, DISPLAY, Parts, bootfb, bootfb_with};
use crate::table::{Allowed, Class, Entry, Resource, Thread, allows};

/// The clients' program.
pub const PROGRAM: &str = "test-display";

/// The client that draws an SVG document (C44a).
pub const PICTURE: &str = "test-picture";

/// The client on a machine without a framebuffer.
pub fn none() -> Vec<(&'static str, Entry)> {
    vec![client("none", Thread::on(0).budget_us(1_000, 50_000))]
}

/// Three clients, each of which has the output for itself, and ends before
/// the next one starts. The last ends as the kernel's argument
/// `root.end.with=` says.
pub fn display() -> Vec<(&'static str, Entry)> {
    vec![
        task("draw", Thread::on(2).budget_us(1_000, 10_000), |e| {
            // `rival` is a second grant of everything, and `look` may only
            // list the outputs.
            e.grant("rival", BOOTFB, DISPLAY, None, all()).grant(
                "look",
                BOOTFB,
                DISPLAY,
                None,
                groups(Some(&["read"])),
            )
        }),
        // Both have a second thread. The first one's looks at the screen each
        // millisecond, and must not be out of time when it sees what it waits
        // for.
        task("revoke", Thread::on(2).budget_us(1_000, 20_000), |e| {
            e.share(2, 3_000, 20_000)
        }),
        task("end", Thread::on(2).budget_us(1_000, 40_000), |e| {
            e.share(2, 2_000, 40_000).env("with", "pass")
        }),
    ]
}

/// One client, which draws while the boot monitor starts the driver again,
/// and then the client.
pub fn hold() -> Vec<(&'static str, Entry)> {
    let (name, e) = client("hold", Thread::on(2).budget_us(1_000, 10_000));
    vec![(name, sees(e))]
}

/// One client that presents whole frames without a pause, and one that starts
/// meanwhile and wants the output too. The boot monitor stops the first.
pub fn busy() -> Vec<(&'static str, Entry)> {
    let (name, e) = client("busy", Thread::on(2).budget_us(1_000, 10_000));
    let visit = client("visit", Thread::on(2).budget_us(1_000, 20_000));
    vec![(name, sees(e)), visit]
}

/// One client, which draws an SVG document and its changes, and measures what
/// that takes (C44a). It has a program of its own, since its heap of 8 MiB is a
/// part of the program: 2,048 pages, beside 768 for a buffer of 1024x768.
pub fn tree() -> Vec<(&'static str, Entry)> {
    let (name, e) = task(
        "picture",
        Thread::on(2).budget_us(3_000, 10_000),
        std::convert::identity,
    );
    vec![(name, e.executable(PICTURE).pages(3_200, 3_600))]
}

/// One client that measures how fast the driver copies. The row has a screen
/// of 1024x768, whose buffer takes 768 pages.
pub fn speed() -> Vec<(&'static str, Entry)> {
    let thread = Thread::on(2).budget_us(3_000, 10_000);
    vec![task("speed", thread, |e| e.pages(1_000, 1_400))]
}

/// The driver of these clients, and then they.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(bootfb(), clients)
}

/// The same with a driver that copies at a speed that a test can wait for.
pub fn quick(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(bootfb_with(QUICK), clients)
}

/// The same with one that a client can catch in the middle of a copy.
pub fn caught(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    behind(bootfb_with(CAUGHT), clients)
}

/// A whole screen takes the copier 1.5 to 5 ms, and the main thread 2 ms.
const QUICK: Parts = Parts {
    main: 1_000,
    copier: 2_000,
    period: 10_000,
};

/// The copier works 1 ms in 20, and stands still for the rest, wherever it is.
/// The first copy of a whole buffer takes it 15 ms and more
/// (`programs/test-display/src/revoke.rs`).
const CAUGHT: Parts = Parts {
    main: 2_000,
    copier: 1_000,
    period: 20_000,
};

fn behind(driver: Entry, clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let clients = clients.into_iter().map(|(_, e)| e);
    [driver].into_iter().chain(clients).collect()
}

fn groups(names: Option<&[&str]>) -> Vec<Allowed<'static>> {
    vec![allows(api::ID, api::META.major, names)]
}

fn all() -> Vec<Allowed<'static>> {
    groups(None)
}

/// An entry that does what the module of its name does, and has a grant on
/// the driver.
fn client(name: &'static str, thread: Thread) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(thread)
        .route("log", Resource::LogWrite)
        .grant("display", BOOTFB, DISPLAY, None, all())
        .ready_within_ms(20_000)
        .env("BEHAVIOR", name);
    (name, e)
}

/// One that is done once it has ended, and that the next one waits for. Each
/// takes a few seconds on a laptop.
fn task(
    name: &'static str,
    thread: Thread,
    with: impl FnOnce(Entry) -> Entry,
) -> (&'static str, Entry) {
    let (name, e) = client(name, thread);
    let e = sees(e).class(Class::Once).ready_within_ms(60_000);
    (name, with(e))
}

/// This entry with a grant on the driver, and with what a buffer of the
/// screen's size takes and says.
pub fn draws(e: Entry) -> Entry {
    sees(e.grant("display", BOOTFB, DISPLAY, None, all()))
}

/// Compares the screen with what it drew: it has the framebuffer's memory,
/// and its kernel object, which says how the pixels lie there. A whole buffer
/// takes 469 pages at 800x600.
fn sees(e: Entry) -> Entry {
    e.route("framebuffer", Resource::Framebuffer)
        .route("boot_framebuffer", Resource::BootFramebuffer)
        .pages(700, 1_024)
}
