// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the display driver of the firmware's framebuffer (ADR 0080,
//! rules 5 to 7; C24).

use crate::entries::devices::{DRIVERS_AT, VIRTIO_RNG};
use crate::table::{Entry, Resource, StopPhase, Thread, ready};
use aspis_devices::entries::PCIE;

/// The entry, and its executable's name.
pub const BOOTFB: &str = "bootfb";
/// Its endpoint, which serves `aspis.display`.
pub const DISPLAY: &str = "main";

/// The driver, after the PCIe driver and the random number generator's (ADR
/// 0073, rules 3 and 4). Those start on request, so the wait for the entry
/// before doesn't cover them. On a machine without one of them nobody asks
/// for it, and this goes on once that one's time has passed: 30 s for the
/// PCIe driver, and 20 s for the other.
pub fn entries() -> Vec<Entry> {
    vec![bootfb().waits_for(ready(PCIE)).waits_for(ready(VIRTIO_RNG))]
}

/// In how long it must answer that it still takes calls (ADR 0082, rule 7), more
/// than its longest turn on a host that is 3 times slower than the laptop on
/// which that took 28 s, in QEMU with production's share. The turn is the worst
/// that a client can ask for: the first frame of the driver's life, of 1024x768
/// in 16 strips, from an object with a page missing. An ordinary first frame
/// took 13 s.
const LIVENESS_MS: u32 = 100_000;
/// How long it may take over the `stop` of a shutdown, which it answers at once,
/// since it has nothing to save. A copy under way is finished first, and the
/// shutdown doesn't wait for that. The answer took up to 519 ms in QEMU on a
/// laptop, with 1% of a core.
const STOPS_MS: u32 = 3_000;

/// The driver's two parts of core 1, in microseconds of each `period`. The
/// kernel holds each thread to its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts {
    /// The main thread's, which answers the calls.
    pub main: u32,
    /// The copier's, which moves the pixels (`programs/bootfb/src/copier.rs`).
    pub copier: u32,
    pub period: u32,
}

/// The core of both threads.
const CORE: u16 = 1;
/// The variable that tells the driver the copier's part.
const COPIER: &str = "COPIER";

/// The driver without those waits, as the boot test's tables have it. Each of
/// its two threads gets 1% of core 1 until somebody draws in production (C45).
/// It is ready 3 s after its start then, in QEMU on a laptop. With less, that
/// could take longer than `ready_within_ms` on a slow host.
///
/// **Whoever adds a client that draws must give it more.** A login needs 1 ms
/// of 10 for the main thread and 2 ms for the copier, 30% of the core. In QEMU
/// on a laptop, a line of text then takes about 1 ms at 1024x768, a scrolled
/// pad of 1024x700 30 to 55 ms, and the first frame of a new buffer 0.2 to
/// 0.5 s. With 1 ms of 20 for each, 10%, the pad took 44 ms and the first
/// frame 1.2 s, with nothing to spare for a slower host.
///
/// It answers nothing while it copies. The root server's `mint` for a client
/// that starts then waits too, and once this row's `ready_within_ms` has
/// passed, the root server ends the driver, and the client that draws loses
/// the output. Its `end_sessions` waits [`END_CALL_MS`] and is asked again
/// [`OWED_RETRY_MS`] later. A client that means harm gets a frame of 28 s here,
/// and one of 1.4 s with a login's share.
///
/// [`END_CALL_MS`]: aspis_boot::plan::END_CALL_MS
/// [`OWED_RETRY_MS`]: aspis_boot::plan::OWED_RETRY_MS
///
/// On a machine without a framebuffer its two routes are absent (ADR 0073,
/// rule 5), and it serves no output. The boot goes on without it: the
/// kernel's console stays on the screen.
pub fn bootfb() -> Entry {
    bootfb_with(Parts {
        main: 1_000,
        copier: 1_000,
        period: 100_000,
    })
}

/// The same with this share.
pub fn bootfb_with(parts: Parts) -> Entry {
    let Parts {
        main,
        copier,
        period,
    } = parts;
    let thread = Thread::on(CORE).priority(DRIVERS_AT);
    Entry::server(BOOTFB, BOOTFB)
        .thread(thread.budget_us(main, period))
        .share(CORE, main + copier, period)
        .env(COPIER, format!("{copier}/{period}"))
        .serves(DISPLAY, DRIVERS_AT)
        .route("log", Resource::LogWrite)
        .route("framebuffer", Resource::Framebuffer)
        .route("boot_framebuffer", Resource::BootFramebuffer)
        .stops(StopPhase::Server)
        .ready_within_ms(20_000)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
}
