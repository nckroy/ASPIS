// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The production manifest's entries, in start order. Each file belongs
//! to the chunk that builds its servers, so two chunks don't edit one
//! table.

pub mod bootfb;
pub mod devices;
pub mod entropy;
pub mod keys;
pub mod memory;
pub mod names;
pub mod net;
pub mod pdp;
pub mod storage;
pub mod time;
pub mod unlock;
pub mod update;

use aspis_boot::check::{Cores, Flavor};

use crate::table::{Entry, condition};

/// Every entry of a production image, in M3's order (ADR 0073, rule 3), then
/// the clock, and then what needs a network.
pub fn production() -> Vec<Entry> {
    production_on(devices::VIRTIO_BLK, Vec::new())
}

/// The same for a Raspberry Pi 4, whose disk is its SD card, and whose USB-C port
/// has a console. There the unlock service asks for the disk's passphrase (ADR
/// 0110), and storage comes last, so that only it waits for the person. The update
/// program comes right before it, and storage doesn't wait for that one (ADR 0111).
///
/// **It is for the time being.** Every node of a release is to start the same
/// image (ADR 0037, rule 6), so production's table has to serve this board too.
/// But an entry names the one driver whose disk it uses, and the storage server
/// can't yet have the disk of whichever driver the machine has.
///
/// **It has nothing that a Raspberry Pi 4 can't start** ([`NOT_ON_A_RASPBERRY_PI_4`]).
/// The root server doesn't know that a device will never come: whoever waits for
/// its driver waits as long as that one may take. That was 50 s of a start.
///
/// A test build's console driver shows the log too.
///
/// **It is for four cores,** which every such board has ([`RASPBERRY_PI_4_CORES`]):
/// the unlock service's share is nearly all of one, and a node with fewer cores
/// hasn't so much left.
pub fn raspberry_pi_4(flavor: Flavor) -> Vec<Entry> {
    // As the boot disk's, both are critical: the storage server is.
    let drivers = vec![
        devices::emmc2().critical(),
        devices::usb_console(flavor).critical(),
    ];
    let (disk, console) = (
        aspis_devices::entries::EMMC2,
        aspis_devices::entries::USB_CONSOLE,
    );
    // It is ready at once and asks as soon as it can.
    let absent = NOT_ON_A_RASPBERRY_PI_4;
    let mut all = production_on(disk, drivers);
    all.retain(|e| !absent.iter().any(|name| e.is(name)));
    let no_wait = |e: Entry| absent.iter().fold(e, |e, name| e.without_wait_for(name));
    let mut all: Vec<_> = all.into_iter().map(no_wait).collect();
    let store = all.iter().position(|e| e.is(storage::STORAGE));
    let store = store.map(|at| all.remove(at));
    let after = all.iter().position(|e| e.is(console));
    let after = after.map_or(all.len(), |at| at + 1);
    all.insert(after, unlock::unlock(disk, console));
    // Storage waits for what it needs, and for no entry only because it came before.
    all.push(update::update(disk));
    let last = |e: Entry| e.without_previous().waits_for(condition(unlock::UNLOCKED));
    all.extend(store.map(last));
    all
}

/// Production's entries whose device a Raspberry Pi 4 doesn't have, or has without a
/// driver, and those that do nothing without a network.
pub const NOT_ON_A_RASPBERRY_PI_4: [&str; 9] = [
    aspis_devices::entries::PCIE,
    devices::VIRTIO_BLK,
    devices::VIRTIO_NET,
    devices::VIRTIO_RNG,
    aspis_devices::entries::POWER_KEY,
    aspis_devices::entries::PL031,
    net::IP_SERVER,
    net::NETWORK_TIME,
    net::NETWORK_SERVER,
];

/// The cores that [`raspberry_pi_4`] is for.
pub const RASPBERRY_PI_4_CORES: Cores = Cores::Online(4);

fn production_on(disk: &str, drivers: Vec<Entry>) -> Vec<Entry> {
    [
        entropy::entries(),
        memory::entries(),
        devices::watched(),
        entropy::sources(),
        vec![entropy::rng200()],
        drivers,
        bootfb::entries(),
        storage::entries(disk),
        keys::entries(),
        names::entries(),
        time::entries(),
        net::entries(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
