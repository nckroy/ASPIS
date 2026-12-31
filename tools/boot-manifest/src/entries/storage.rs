// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the storage server (C22).
//!
//! **A node that stores something needs a person at each start,** since an image
//! with [`PROGRAM`] has the boot stub ask for the disk's passphrase (ADR 0097).
//!
//! **A machine with no place for a store starts without one.** The stub has
//! looked at every disk before, asked nobody and handed over no page. The entry
//! is critical, and still such a boot goes on without it (`aspis_boot::plan`):
//!
//! - Without a disk nobody asks for the driver that this entry waits for. That
//!   wait ends when the driver's own time to be ready is over, and what comes
//!   after this entry starts that much later. Such a machine is rare.
//! - On a disk without a partition for it the server ends with exit status 3.
//!
//! A disk with a store that can't be opened is no such machine, and there each
//! end of the server is a failure.
//!
//! **The disk's key comes in a page** that the boot stub hands over exactly
//! when the image has [`PROGRAM`] ([`DISK_KEY`]; the manifest's check 37).
//! Every run gets it, so a restart needs nobody. The entry has `never_debug`:
//! no debugger and no crash dump reads what the server derives from it, and a
//! shutdown clears the server's memory, then the page.

use aspis_driver::storage::{PRIORITY, SHARE};
use aspis_interfaces::aspis::block::v1 as block;
use aspis_interfaces::aspis::entropy::{
    source::v1 as source,
    v1::{self as randomness, types::SourceKind},
};

use super::devices::{BLOCK, VIRTIO_BLK, store_role};
use super::entropy;
use crate::table::{Entry, Resource, StopPhase, Thread, allows, condition, ready};

/// The storage server's entry. The arguments `root.storage.` are its own.
pub const STORAGE: &str = "storage";
/// Its executable's name.
pub const PROGRAM: &str = aspis_boot::check::DISK_KEY_PROGRAM;
/// Its endpoint, and the name of its grant on the disk
/// (`programs/storage-server/src/main.rs`).
pub const STORE: &str = "store";
pub const DISK: &str = "disk";
/// The name of its grant on the entropy service.
pub const RANDOM: &str = "entropy";
/// The name of the page with the disk's key, among its capabilities.
pub const DISK_KEY: &str = "disk_key";

/// Its priority: above its clients', and below the disk's driver.
const STORAGE_AT: u8 = PRIORITY;
/// The memory of a run, all of which the server takes at its start.
const PAGES: u32 = 1_024;
/// The pages of the job that pays for the open objects, reserved and at the
/// most. Past the first the memory server lends, and has the storage server
/// give pages back. So this entry comes after the memory server's.
const CACHE_PAGES: u32 = 256;
const CACHE_LIMIT_PAGES: u32 = 1_024;
/// That job's piece, a power of two in octets: 4 KiB for each object that may
/// be open.
pub const CACHE_PIECE_BITS: u8 = aspis_boot::check::MIN_CACHE_PIECE_BITS;
/// How long it may take to get ready, and to finish: a mount replays the log
/// of the last run, and the end is one of its longest turns, the seed and
/// the checkpoint (ADR 0081, rule 4).
const WITHIN_MS: u32 = 60_000;
/// How long it may leave the question whether it hangs without an answer. The
/// question waits for the turn under way, which takes 45 s at the most, and
/// the limit has to be more than twice that (ADR 0082, rule 7).
const LIVENESS_MS: u32 = 100_000;

/// The server where there is an entropy service, which it draws from:
/// production's, and the boot test's with that service.
///
/// - **It starts once the gate is open** (ADR 0076). So a new volume's key
///   never waits in the server for the first seed, and the server's time to be
///   ready isn't spent on that. A machine whose gate never opens has no
///   storage, and the root server says every 30 s what it waits for.
/// - **One grant is for both of the service's interfaces,** in the role of a
///   seed that the last run kept. It is without `restart_with`: a node whose
///   entropy service ends restarts.
pub fn drawing(server: Entry) -> Entry {
    server.waits_for(condition(entropy::GATE)).grant(
        RANDOM,
        entropy::ENTROPY,
        entropy::MAIN,
        Some(SourceKind::PERSISTED_SEED.0.into()),
        vec![
            allows(
                randomness::ID,
                randomness::META.major,
                Some(&["draw", "keys"]),
            ),
            allows(source::ID, source::META.major, None),
        ],
    )
}

/// The server, as a production image has it, on the disk that the entry `disk`
/// drives.
pub fn entries(disk: &str) -> Vec<Entry> {
    vec![drawing(server_on(disk))]
}

/// The storage server on the boot disk, for a table without an entropy
/// service: one of the boot test's, where it draws a test's numbers. It gets
/// 10% of core 2: 8% for the server, which is a worker
/// (`aspis_driver::worker`), and 2% for the main thread, which hears the memory
/// server meanwhile. Nothing that needs the store can go on without it, so the
/// boot waits for it. A start that fails is tried again within the entry's
/// bound, and then the boot stops.
///
/// **It is critical** (ADR 0082, rule 2), and so is what it can't start
/// without: the device manager, the PCIe driver and the boot disk's, which
/// [`super::devices`] marks (rule 1; the manifest's check 32).
pub fn server() -> Entry {
    server_on(VIRTIO_BLK)
}

/// The same on the disk that the entry `disk` drives.
pub fn server_on(disk: &str) -> Entry {
    let whole = SHARE.whole;
    let main = Thread::on(SHARE.core)
        .priority(STORAGE_AT)
        .budget_us(whole.budget_us as u32, whole.period_us as u32);
    Entry::server(STORAGE, PROGRAM)
        .thread(main)
        .pages(PAGES, PAGES)
        .cache(CACHE_PAGES, CACHE_LIMIT_PAGES, CACHE_PIECE_BITS)
        .table_bits(9)
        .serves_on_another_thread(STORE, STORAGE_AT)
        .waits_for(ready(disk))
        .grant(
            DISK,
            disk,
            BLOCK,
            store_role(disk),
            vec![allows(
                block::ID,
                block::META.major,
                Some(&["read", "write"]),
            )],
        )
        .route("log", Resource::LogWrite)
        .route(DISK_KEY, Resource::DiskKey)
        .never_debug()
        .ready_within_ms(WITHIN_MS)
        .must_be_ready()
        .critical()
        .stops(StopPhase::Storage)
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(WITHIN_MS)
}
