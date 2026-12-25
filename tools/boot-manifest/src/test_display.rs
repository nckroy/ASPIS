// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's display tables (C24): the driver `bootfb`, as production
//! has it but for its waits and its share, and its clients, which are all one
//! program, `programs/test-display`. Only [`tree`]'s is another one,
//! `programs/test-picture`. The runs that boot them are in
//! `xtask/src/boot_test.rs`.
//!
//! **The shares.** Production gives the driver 1%, and a whole screen of
//! 800x600 then takes some 30 s. Here it gets 30%, so that one takes 0.8 s on
//! a laptop. On one core that is 30% beside a test build's root server, and
//! the clients of [`display`] have 25% together, though they run one after
//! the other.

use aspis_interfaces::aspis::display::v1 as api;

use crate::entries::bootfb::{BOOTFB, DISPLAY, bootfb};
use crate::entries::devices::DRIVERS_AT;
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
        // Both have a second thread, of the same share as the first.
        task("revoke", Thread::on(2).budget_us(1_000, 20_000), |e| {
            e.share(2, 2_000, 20_000)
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

/// The driver of these clients, and then they.
pub fn table(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let clients = clients.into_iter().map(|(_, e)| e);
    [bootfb()].into_iter().chain(clients).collect()
}

/// The same with a driver that copies at a speed that a test can wait for.
pub fn quick(clients: Vec<(&'static str, Entry)>) -> Vec<Entry> {
    let mut all = table(clients);
    let thread = Thread::on(1).priority(DRIVERS_AT).budget_us(3_000, 10_000);
    let driver = all.remove(0).thread(thread);
    all.insert(0, driver);
    all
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

/// Compares the screen with what it drew: it has the framebuffer's memory,
/// and its kernel object, which says how the pixels lie there. A whole buffer
/// takes 469 pages at 800x600.
fn sees(e: Entry) -> Entry {
    e.route("framebuffer", Resource::Framebuffer)
        .route("boot_framebuffer", Resource::BootFramebuffer)
        .pages(700, 1_024)
}
