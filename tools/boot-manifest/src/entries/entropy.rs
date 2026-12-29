// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the entropy service, which gets the seed, and those of the
//! drivers that are its sources (ADR 0076; C21).
//!
//! The service is the first, since everybody needs randomness, and the node starts
//! again when it ends. It gives the condition `gate` once its generator has
//! its first full seed.
//!
//! **Its share, 4% of core 0:** the guardian's 1 ms in 100 ms, which is the
//! main thread's, the spare's 1 ms in 50 ms and the sampler's 5 ms in 500 ms
//! (`programs/entropy-service/src/setup.rs`). The main thread starts with
//! 3 ms, and goes down to its 1 ms once it has set everything up, before the
//! other two get theirs. The server's own thread runs on its callers' time.
//!
//! **A shutdown** ends it with whoever holds secrets, after the storage
//! server, which may still ask it for something as it finishes. It has nothing
//! to save itself.

use aspis_devices::roles::role as device;

use super::devices;
use crate::table::{Class, Entry, Resource, StopPhase, Thread, role};

/// The entry, its executable, and the endpoint that serves both of its
/// interfaces.
pub const ENTROPY: &str = "entropy";
pub const ENTROPY_SERVICE: &str = "entropy-service";
pub const MAIN: &str = "main";

/// The condition that the gate is open, which is the report of detail 1.
pub const GATE: &str = "gate";

/// The guardian's priority, and the server's, which is at or above every
/// client's.
const GUARDIAN_AT: u8 = 160;
const SERVES_AT: u8 = 151;

/// It uses 176, all of them from its start on: 128 are the server's stack
/// (the monitor's `jobs`, less the 64 of what the spawn engine makes).
const PAGES: u32 = 224;

/// It takes 3 s to be ready on a laptop, and three times as long on a slow
/// machine with other work.
const READY_WITHIN_MS: u32 = 20_000;

/// In how long it must answer that it still takes calls. Its longest turn, a
/// reseed, takes some milliseconds.
const LIVENESS_MS: u32 = 20_000;

/// How long it may take over its `stop`, of the 2 s that the secrets' phase of a
/// shutdown has. It took 318 ms at the most in QEMU on a laptop, and mostly none.
const STOPS_MS: u32 = 1_600;

pub fn entries() -> Vec<Entry> {
    vec![entropy()]
}

/// The service's sources that are drivers, on QEMU's machines. They come after
/// the device manager and the PCIe driver, which they call, so not with
/// [`entries`]. Production has [`rng200`] too.
pub fn sources() -> Vec<Entry> {
    vec![virtio_rng()]
}

/// The share of a source: 1% of core 0, as every driver, in one piece of 5 ms.
/// A submission runs on its budget, and one that is cut has to be sent again.
fn share() -> Thread {
    let thread = Thread::on(0).priority(devices::DRIVERS_AT);
    thread.budget_us(5_000, 500_000)
}

/// The driver of the first virtio random number generator. The device
/// manager asks for it, and a machine without the device never starts it.
///
/// On a virtual machine whose processor lacks the register RNDRRS it is the one
/// source that can open the gate, or end the pause after a restore.
pub fn virtio_rng() -> Entry {
    devices::virtio_rng(devices::VIRTIO_RNG, device::RNG, ENTROPY, MAIN).thread(share())
}

/// The driver of the Raspberry Pi 4's random number generator, which is that
/// board's one source that can open the gate. The device manager asks for it,
/// and no other machine starts it.
pub fn rng200() -> Entry {
    devices::rng200(ENTROPY, MAIN).thread(share())
}

/// The entropy service.
pub fn entropy() -> Entry {
    Entry::server(ENTROPY, ENTROPY_SERVICE)
        .role(role::ENTROPY)
        .class(Class::Reboot)
        .never_debug()
        .thread(
            Thread::on(0)
                .priority(GUARDIAN_AT)
                .budget_us(3_000, 100_000),
        )
        .ready_within_ms(READY_WITHIN_MS)
        .share(0, 4_000, 100_000)
        .pages(PAGES, PAGES)
        .serves_passively(MAIN, SERVES_AT)
        .route("seed", Resource::Seed)
        .route("restore", Resource::RestoreSignal)
        .route("log", Resource::LogWrite)
        .condition(GATE, 1)
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Secrets)
}
