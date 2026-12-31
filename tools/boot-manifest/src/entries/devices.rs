// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the device manager and the drivers it starts on request
//! (ADR 0075; C20b).
//!
//! The device manager starts in its turn. A driver's entry has no wait: the
//! device manager asks for it, with the registers and interrupts that the
//! device tree gives it, once it is ready itself. A machine without the
//! device never starts it.
//!
//! **A shutdown** stops the drivers of the watchdog and of the power key last
//! of all: the watchdog guards the shutdown too, and a second press of the key
//! turns the power off while the shutdown runs. The others stop with the
//! devices.

use aspis_boot::check::Flavor;
use aspis_devices::entries::{EMMC2, PCIE, POWER_KEY, RNG200, USB_CONSOLE, WATCHDOG};
use aspis_devices::roles::role;
use aspis_driver::{blk, input as keyboard, net};
use aspis_interfaces::aspis::{
    devices::v1 as devices,
    entropy::{source::v1 as source, v1::types::SourceKind},
    input::source::v1 as input,
    pci::v1 as pci,
};

use crate::table::{Entry, Resource, StopPhase, Thread, allows};

/// The device manager's entry, and its executable's name.
pub const DEVICE_MANAGER: &str = "device-manager";
/// Its endpoint, and the PCIe driver's.
pub const DEVICES: &str = "devices";
pub const PCI: &str = "pci";
/// The executable of the driver of a virtio random number generator.
pub const VIRTIO_RNG: &str = "virtio-rng";
/// That of a virtio disk's, which is also the entry of the boot disk's. The
/// device manager asks for it by that name (`aspis_devices::roles`).
pub const VIRTIO_BLK: &str = "virtio-blk";
/// Its endpoint, which serves `aspis.block`.
pub const BLOCK: &str = "block";
/// The entry and the executable of a virtio network device's driver.
pub const VIRTIO_NET: &str = "virtio-net";
/// Its endpoint, which serves `aspis.net.link`.
pub const LINK: &str = "link";

/// The executable of the driver of a virtio keyboard, mouse or tablet.
pub const VIRTIO_INPUT: &str = "virtio-input";

/// The priorities: each above its callers'.
const MANAGER_AT: u8 = 170;
const PCIE_AT: u8 = 160;
pub const DRIVERS_AT: u8 = 150;

/// The entries without the root server's watch over the node, for the boot
/// tests whose clients arm the watchdog themselves.
pub fn entries() -> Vec<Entry> {
    all(watchdog())
}

/// Those of a production image. The watchdog is critical in it: a node that
/// restarts itself mustn't lose the one thing that restarts it when all else
/// hangs. A machine without one never starts the driver.
pub fn watched() -> Vec<Entry> {
    all(watchdog().critical().watches(WATCHDOG_MS))
}

/// How long the root server may leave the watchdog alone before it warns. As
/// long again, and it resets the node (ADR 0082, rule 7). It is as long as the
/// root server's longest wait in one step, which is a `mint` at an entry that
/// may take a minute to get ready, and a reset takes twice as long.
const WATCHDOG_MS: u32 = 60_000;

fn all(watchdog: Entry) -> Vec<Entry> {
    vec![
        device_manager(),
        pcie(),
        // The node can't go on without its boot disk.
        virtio_blk(VIRTIO_BLK, role::BLK).critical(),
        virtio_net(VIRTIO_NET, role::NET),
        watchdog,
        power_key(),
    ]
}

/// The device manager. Critical entries depend on it, so it is critical too: a
/// node whose device manager is given up starts again (ADR 0082, rule 1). It
/// may be late, and the boot goes on meanwhile.
pub fn device_manager() -> Entry {
    Entry::server(DEVICE_MANAGER, DEVICE_MANAGER)
        .thread(Thread::on(0).priority(MANAGER_AT).budget_us(1_000, 50_000))
        .serves(DEVICES, MANAGER_AT)
        .critical()
        .route("log", Resource::LogWrite)
        .route("device_tree", Resource::DeviceTree)
        .route("device_authority", Resource::DeviceAuthority)
        .stops(StopPhase::Device)
        .ready_within_ms(MANAGER_WITHIN_MS)
        .may_be_late()
}

/// How long the device manager has to get ready. Its start waits for nobody.
/// It needs processor time alone, with 2% of core 0, while the root server
/// checks and starts others there. Of 169 starts on a hosted runner half took
/// 2 s at most, one in twelve over 3 s, and three missed the 5 s that they
/// had: one was ready 40 ms later. That was with 8 cores of a node on the
/// runner's 4, which has no processor time to give then.
///
/// This is four times that, as long as a driver has. One that hangs is still
/// told late, and is ended after four times as long (`GIVE_UP_TIMES` in
/// `aspis_boot::plan`), which restarts the node.
const MANAGER_WITHIN_MS: u32 = DRIVER_WITHIN_MS;

/// The PCIe driver, which serves `aspis.pci` to the functions' drivers. It
/// gets 2% of core 0.
///
/// Its instance piece holds, besides the process, 68 KiB for each of the
/// eight functions that may have a role. The kept page tells its next run
/// that a function may still be in a reset.
///
/// An entry that waits for it on a machine without a PCIe bridge, where
/// nobody asks for it, goes on once [`PCIE_WITHIN_MS`] have passed.
pub fn pcie() -> Entry {
    Entry::server(PCIE, PCIE)
        .on_request()
        .pieces(21, 20)
        .keep_pages(1)
        .thread(Thread::on(0).priority(PCIE_AT).budget_us(1_000, 50_000))
        .serves(PCI, PCIE_AT)
        .critical()
        .lifecycle()
        .liveness_ms(PCIE_LIVENESS_MS)
        .stop_within_ms(PCIE_STOPS_MS)
        .grant(
            DEVICES,
            DEVICE_MANAGER,
            DEVICES,
            None,
            vec![allows(devices::ID, devices::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        .route("device_control", Resource::DeviceControl)
        .stops(StopPhase::Device)
        .ready_within_ms(PCIE_WITHIN_MS)
        .may_be_late()
}

/// How long the PCIe driver has to get ready. It starts first of the drivers,
/// scans the bus and reports, while the root server checks and starts the
/// others on the same core: that took 8.4 seconds once here, and a hosted
/// runner is 2 to 3 times slower. A new run also waits for 1.1 s before it
/// looks at the functions. Its functions' drivers wait for it however late
/// it is, but what waits for them doesn't.
const PCIE_WITHIN_MS: u32 = 30_000;

/// In how long the PCIe driver must answer that it still takes calls, more than
/// twice its longest turn: a function's reset, for some 1.1 s.
const PCIE_LIVENESS_MS: u32 = 20_000;

/// How long the PCIe driver and the boot disk's may take over their `stop` in a
/// shutdown. The devices' phase has 5 s for all who are asked in it. In QEMU on a
/// laptop the first took up to 327 ms, to turn 6 functions off, and the second
/// up to 57, though it has nothing to do.
const PCIE_STOPS_MS: u32 = 3_000;
const BLK_STOPS_MS: u32 = 1_000;

/// The driver of the PCIe function with the role `role`
/// (`aspis_devices::roles`), whose entry is `name`, as that table has it. All
/// memory that its device reaches is its keep memory, of `pages` pages.
///
/// It comes after [`pcie`] in the table, and after what it calls: of one
/// phase, the later entry is stopped first.
pub fn function_driver(name: &str, role: u32, pages: u32) -> Entry {
    driver(name)
        .keep_pages(pages)
        .grant(
            PCI,
            PCIE,
            PCI,
            Some(role),
            vec![allows(pci::ID, pci::META.major, None)],
        )
        .stops(StopPhase::Device)
}

/// How long a driver has to get ready, and to answer the root server when
/// that mints a grant at its endpoint. A driver's share is small, and it takes
/// its first pages and calls the PCIe driver on a core that others keep busy:
/// `virtio-rng`, with 1% of core 0, took more than 5 seconds once here, and a
/// hosted runner is 2 to 3 times slower.
const DRIVER_WITHIN_MS: u32 = 20_000;
/// A call's deadline, where its caller sets none (ADR 0071, rule 7).
const CALL_MS: u64 = 30_000;

// A flush that takes too long, and the reset after it, are the driver's
// longest call. It neither makes the driver look late nor outlasts the
// deadline of a client that waits for it, which so hears what happened.
const _: () = assert!(blk::LONGEST_MS < DRIVER_WITHIN_MS as u64);
const _: () = assert!((DRIVER_WITHIN_MS as u64) < CALL_MS);

/// In how long a disk's driver must answer that it still takes calls.
const BLK_LIVENESS_MS: u32 = 40_000;
// Its longest turn is that flush and that reset, and an answer that takes more
// than half of the time is a warning in the log.
const _: () = assert!(2 * blk::LONGEST_MS < BLK_LIVENESS_MS as u64);

/// The driver of the virtio disk of this role, which serves `aspis.block`.
/// It gets 5% of core 0.
///
/// A client's entry has a grant on it, with the group `read`, or `read` and
/// `write`, and waits for it (`ready(VIRTIO_BLK)`): it comes on request. One
/// client has the disk at a time, so one entry should use it. A node
/// without its disk can't go on, so an entry that waits holds the boot, and
/// the root server says so.
pub fn virtio_blk(name: &str, role: u32) -> Entry {
    disk(function_driver(name, role, blk::PAGES as u32)).executable(VIRTIO_BLK)
}

/// The driver of the Raspberry Pi 4's SD card, which serves `aspis.block` as
/// [`virtio_blk`] does, but to two clients (ADR 0111). It calls no other driver, and
/// its device reaches no memory. The second client's buffer is on top of what every
/// server has.
pub fn emmc2() -> Entry {
    disk(driver(EMMC2))
        .pages(256 + BUFFER_PAGES, 1_024)
        .stops(StopPhase::Device)
}

const BUFFER_PAGES: u32 = (blk::BUFFER / 4_096) as u32;

/// The role of a grant for the store on the disk that the entry `disk` drives. Only
/// the SD card's driver has places, and gives nothing to a grant that names none.
pub fn store_role(disk: &str) -> Option<u32> {
    (disk == EMMC2).then_some(blk::STORE)
}

/// The endpoint of the console's driver (`programs/usb-console/src/main.rs`).
pub const CONSOLE: &str = "console";

/// The driver of the Raspberry Pi 4's USB-C port, which serves `aspis.console`
/// with 2% of core 1. A client's entry has a grant on it, whose role says what the
/// console calls it (`aspis_driver::console::name_of`). What is typed there may be a
/// passphrase, so nobody may read the driver's memory.
///
/// **A test build's shows the log too,** and takes the boot monitor's commands.
/// Only such a build may have an entry that does either.
pub fn usb_console(flavor: Flavor) -> Entry {
    let e = driver(USB_CONSOLE)
        .thread(Thread::on(1).priority(DRIVERS_AT).budget_us(1_000, 50_000))
        .serves_on_another_thread(CONSOLE, DRIVERS_AT)
        .never_debug()
        .stops(StopPhase::Device);
    if matches!(flavor, Flavor::Test) {
        e.route("records", Resource::LogRead)
            .route("typed", Resource::MonitorInput)
    } else {
        e
    }
}

/// What every disk's driver has: it serves `aspis.block`, with 5% of core 0.
fn disk(driver: Entry) -> Entry {
    driver
        .thread(Thread::on(0).priority(DRIVERS_AT).budget_us(1_000, 20_000))
        .serves(BLOCK, DRIVERS_AT)
        .must_be_ready()
        .lifecycle()
        .liveness_ms(BLK_LIVENESS_MS)
        .stop_within_ms(BLK_STOPS_MS)
}

/// The driver of the virtio network device of this role, which serves
/// `aspis.net.link`. It gets 2% of core 0, nearly all for a worker
/// (`aspis_driver::worker`), which is the thread that serves.
///
/// A client's entry has a grant on it, with the groups `receive` and `send`.
/// A node without a network goes on. A client whose driver is late isn't
/// started.
pub fn virtio_net(name: &str, role: u32) -> Entry {
    let whole = net::SHARE.whole;
    let main = Thread::on(net::SHARE.core)
        .priority(net::PRIORITY)
        .budget_us(whole.budget_us as u32, whole.period_us as u32);
    function_driver(name, role, net::PAGES as u32)
        .executable(VIRTIO_NET)
        .thread(main)
        .serves_on_another_thread(LINK, net::PRIORITY)
}

const _: () = assert!(net::PRIORITY == DRIVERS_AT);

/// The driver of the random number generator of this role, a source of the
/// entropy service: the entry `service`, at its endpoint `endpoint`, which
/// must run at the drivers' priority or above. The role of its grant there
/// says what kind of source it is (ADR 0076, rule 3).
///
/// Production's is [`crate::entries::entropy::virtio_rng`].
pub fn virtio_rng(name: &str, role: u32, service: &str, endpoint: &str) -> Entry {
    function_driver(name, role, 2).executable(VIRTIO_RNG).grant(
        "source",
        service,
        endpoint,
        Some(SourceKind::VIRTIO_RNG.0.into()),
        vec![allows(source::ID, source::META.major, None)],
    )
}

/// The driver of the Raspberry Pi 4's random number generator, a source of the
/// entropy service as [`virtio_rng`] is one. It calls no other driver.
///
/// Production's is [`crate::entries::entropy::rng200`].
pub fn rng200(service: &str, endpoint: &str) -> Entry {
    driver(RNG200)
        .grant(
            "source",
            service,
            endpoint,
            Some(SourceKind::PI4_RNG.0.into()),
            vec![allows(source::ID, source::META.major, None)],
        )
        .stops(StopPhase::Device)
}

/// The driver of the virtio input device of this role: a client of the entry
/// `service`, which serves `aspis.input.source` at its endpoint `endpoint` and
/// must run at the drivers' priority or above (C86). It gets 5% of core 0, so
/// that a key waits for some milliseconds at most.
///
/// What is typed goes through it, passphrases too, so nobody may read its
/// memory. The server comes before it in the table: of one phase, the later
/// entry is stopped first.
///
/// **No production table has it yet.** A grant needs its server in the same
/// table, and nothing in production serves the interface before Display SVG
/// does. That step adds the entries `virtio-input-0` and `virtio-input-1`.
pub fn virtio_input(name: &str, role: u32, service: &str, endpoint: &str) -> Entry {
    function_driver(name, role, keyboard::PAGES as u32)
        .executable(VIRTIO_INPUT)
        .thread(Thread::on(0).priority(DRIVERS_AT).budget_us(1_000, 20_000))
        .grant(
            "source",
            service,
            endpoint,
            None,
            vec![allows(input::ID, input::META.major, None)],
        )
        .never_debug()
}

/// The watchdog's driver, which serves `aspis.watchdog`. A production image's
/// also gives the root server a session of it ([`watched`]).
pub fn watchdog() -> Entry {
    driver(WATCHDOG)
        .serves(WATCHDOG, DRIVERS_AT)
        .stops(StopPhase::Last)
}

/// The power key's driver, which tells the root server of each press (ADR
/// 0081, rule 3). It runs until the power goes, since a second press while a
/// shutdown runs turns the power off at once.
pub fn power_key() -> Entry {
    driver(POWER_KEY)
        .route("power", Resource::PowerKey)
        .stops(StopPhase::Last)
}

/// A driver, which the device manager asks for: it gets 1% of core 0.
fn driver(name: &str) -> Entry {
    Entry::server(name, name)
        .on_request()
        .thread(Thread::on(0).priority(DRIVERS_AT).budget_us(1_000, 100_000))
        .route("log", Resource::LogWrite)
        .ready_within_ms(DRIVER_WITHIN_MS)
        .may_be_late()
}
