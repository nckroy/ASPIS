// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's tables (C19): entries that are all one program,
//! `programs/test-entry`, whose environment says what each does. The runs
//! that boot them, and what each run looks for, are in
//! `xtask/src/boot_test.rs`.
//!
//! - [`Table::Main`]: what works, and an entry that crashes, one that is
//!   late and one that takes too much, none of which stops the boot.
//! - [`Table::Failures`]: entries that harm the root server as they can. The
//!   boot must still reach the last one.
//! - [`Table::Hold`]: a critical entry that is never ready, which holds it.
//!   Before it, one that asks for memory past its limit again and again.
//! - [`Table::Devices`]: the device manager, its drivers and their clients,
//!   which are another program's (`crate::test_devices`);
//! - [`Table::Faults`]: the same with other clients, which never stop.

use aspis_boot::check::KEEP_ORIGINAL;
use aspis_object_id::ObjectId;
use idl_rt::wire::Id;

use crate::table::{Entry, Resource, Thread, allows, condition};
use crate::test_devices;

/// The program's name in the image.
pub const PROGRAM: &str = "test-entry";
/// A copy of it, one octet of whose recorded digest the harness flips.
pub const FORGED: &str = "test-entry-forged";

/// The interfaces that `programs/test-entry` serves, under its `interfaces/`.
pub const STORE_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca2-01-0006-ca11ca11ca";
pub const COUNTER_ID: &str =
    "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010ca3-01-0006-ca11ca11ca";

/// What `client-a` is to `store`, in the numbers of the test.
const ROLE_OF_A: u32 = 7;

/// What `store` must have heard, and from whom, before `done` says that the
/// test passed: the numbers are those of the clients' own files.
const DONE: &[(&str, u32)] = &[("client-a", 1), ("client-a", 2), ("client-b", 1)];

/// A table of the boot test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Main,
    Failures,
    Hold,
    Devices,
    Faults,
}

impl Table {
    pub const ALL: [Table; 5] = [
        Table::Main,
        Table::Failures,
        Table::Hold,
        Table::Devices,
        Table::Faults,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Table::Main => "main",
            Table::Failures => "failures",
            Table::Hold => "hold",
            Table::Devices => "devices",
            Table::Faults => "faults",
        }
    }

    /// Every entry of it that `programs/test-entry` or `programs/test-device`
    /// is, by its name.
    pub fn whole(self) -> Vec<(&'static str, Entry)> {
        match self {
            Table::Main => main(),
            Table::Failures => failures(),
            Table::Hold => hold(),
            Table::Devices => test_devices::clients(),
            Table::Faults => test_devices::load(),
        }
    }

    /// The entries that go into an image.
    pub fn entries(self) -> Vec<Entry> {
        match self {
            Table::Devices => test_devices::table(),
            Table::Faults => test_devices::faults(),
            _ => self.whole().into_iter().map(|(_, e)| e).collect(),
        }
    }

    /// Whether the tool's rule 8, that an entry reserves what its spawn
    /// writes, is left out for the entry `name`: it is there to be too small.
    pub fn may_be_short(self, name: &str) -> bool {
        self == Table::Failures && name == "short"
    }
}

fn id(text: &str) -> Id {
    match text.parse::<ObjectId>() {
        Ok(id) => id.octets(),
        Err(e) => panic!("{text}: {e:?}"),
    }
}

/// An entry that does what the module of its name does, on `core`, with
/// 1 ms in 40 ms, and that may write to the log.
fn entry(name: &'static str, core: u16) -> (&'static str, Entry) {
    let e = Entry::server(name, PROGRAM)
        .thread(Thread::on(core).budget_us(1_000, 40_000))
        .route("log", Resource::LogWrite)
        .env("BEHAVIOR", name);
    (name, e)
}

/// Changes the entry of a pair.
trait With {
    fn with(self, f: impl FnOnce(Entry) -> Entry) -> Self;
}

impl With for (&'static str, Entry) {
    fn with(self, f: impl FnOnce(Entry) -> Entry) -> Self {
        (self.0, f(self.1))
    }
}

fn main() -> Vec<(&'static str, Entry)> {
    let store = |groups: &[&str]| vec![allows(id(STORE_ID), 1, Some(groups))];
    let expected: Vec<String> = DONE
        .iter()
        .map(|(who, what)| format!("{who}:{what}"))
        .collect();
    vec![
        entry("store", 0).with(|e| {
            // It answers its first `mint` 2 s late, on machines that may be
            // slow.
            e.thread(Thread::on(0).budget_us(1_000, 25_000))
                .serves("store", 127)
                .ready_within_ms(20_000)
        }),
        entry("offer", 1).with(|e| {
            e.thread(Thread::on(1).budget_us(1_000, 25_000))
                .serves("offer", 127)
                .keep_slots(5)
                .keep_pages(4)
                .env(KEEP_ORIGINAL, "1")
        }),
        entry("client-a", 1).with(|e| {
            e.grant("store", "store", "store", Some(ROLE_OF_A), {
                store(&["read", "write"])
            })
            .offered("counter", "offer", 1, id(COUNTER_ID), 1)
            .env("ROLE", ROLE_OF_A.to_string())
        }),
        entry("client-b", 2).with(|e| e.grant("store", "store", "store", None, store(&["write"]))),
        entry("gate", 2).with(|e| e.condition("gate-open", 1)),
        entry("after-gate", 3).with(|e| e.waits_for(condition("gate-open"))),
        entry("driver", 3).with(|e| e.on_request().env("note", "from the manifest")),
        // It touches 400 pages of its 512, and all of them would be past
        // its limit.
        entry("hungry", 2).with(|e| e.pages(256, 512).env("BORROW", "400").env("OBJECT", "600")),
        entry("threads", 0).with(|e| e.share(0, 2_000, 40_000)),
        // Not one of them is there on every machine.
        entry("objects", 1).with(|e| {
            e.route("seed", Resource::Seed)
                .route("tree", Resource::DeviceTree)
                .route("information", Resource::BootInformation)
                .route("screen", Resource::Framebuffer)
        }),
        entry("late", 3).with(|e| e.may_be_late().ready_within_ms(500)),
        entry("crash", 1),
        entry("done", 0).with(|e| {
            e.env("EXPECT", expected.join(",")).grant(
                "store",
                "store",
                "store",
                None,
                store(&["read"]),
            )
        }),
    ]
}

fn failures() -> Vec<(&'static str, Entry)> {
    vec![
        // The root server lends down to its floor, and then refuses. The
        // limit is past all there is.
        entry("greedy", 3).with(|e| {
            e.thread(Thread::on(3).budget_us(8_000, 40_000))
                .pages(256, 60_000)
                .env("BORROW", "3000")
                .env("OBJECT", "50000")
                .env("HOLD_MS", "1000")
        }),
        // Its reservation is there for it, whatever `greedy` has.
        entry("big", 2).with(|e| {
            e.thread(Thread::on(2).budget_us(4_000, 40_000))
                .pages(3_000, 3_000)
                .env("OBJECT", "2800")
        }),
        entry("short", 1).with(|e| e.pages(16, 16)),
        entry("forged", 1).with(|e| e.executable(FORGED)),
        entry("panics", 2),
        // While it runs, the next one starts, and it is over before `deaf`.
        // The root server first ends `greedy`, which takes it 2 s or more, so
        // the flood lasts longer than that on a slow host too.
        entry("flood", 3).with(|e| {
            e.thread(Thread::on(3).budget_us(2_000, 40_000))
                .pages(1_200, 2_048)
                .env("PAGES", "1024")
                .env("FOR_MS", "5000")
        }),
        entry("crowd", 1).with(|e| {
            // Its threads are on three cores, so that many fault before the
            // first fault has stopped them all.
            e.share(1, 2_000, 40_000)
                .share(2, 1_000, 40_000)
                .share(3, 1_000, 40_000)
                .sched_control("control_0", 1)
                .sched_control("control_1", 2)
                .sched_control("control_2", 3)
                .env("THREADS", "20")
                .env("AFTER_MS", "2000")
        }),
        entry("lender", 2).with(|e| {
            e.thread(Thread::on(2).budget_us(2_000, 40_000))
                .pages(256, 4_096)
                .ready_within_ms(20_000)
                .env("OBJECT", "1000")
                .env("STEP", "8")
                // `greedy` is over by then.
                .env("AFTER_MS", "1000")
                .env("EVERY_MS", "25")
        }),
        entry("deaf", 2).with(|e| e.serves("deaf", 127).ready_within_ms(1_000)),
        entry("deaf-client", 1).with(|e| {
            e.grant("deaf", "deaf", "deaf", None, {
                vec![allows(id(STORE_ID), 1, None)]
            })
        }),
        entry("last", 0),
    ]
}

fn hold() -> Vec<(&'static str, Entry)> {
    vec![
        // It handles its own thread's faults, so no refusal ends it.
        entry("asker", 1).with(|e| {
            e.share(1, 2_000, 40_000)
                .pages(512, 512)
                .ready_within_ms(20_000)
                .env("OBJECT", "600")
                .env("TIMES", "300")
        }),
        entry("never", 1).with(|e| e.critical().ready_within_ms(500)),
        // The harness refuses to see it start.
        entry("last", 0),
    ]
}
