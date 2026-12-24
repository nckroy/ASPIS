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
/// than twice its longest turn: a copy of 800x600 with its 1%, which takes up to
/// 40 s.
const LIVENESS_MS: u32 = 100_000;
/// How long it may take over the `stop` of a shutdown, which it answers at once,
/// since it has nothing to save. A copy under way is finished first, and the
/// shutdown doesn't wait for that. The answer took up to 519 ms in QEMU on a
/// laptop, with 1% of a core.
const STOPS_MS: u32 = 3_000;

/// The driver without those waits, as the boot test's tables have it. It
/// gets 1% of core 1, the least there is, until somebody draws in production
/// (C45).
///
/// **Whoever adds a client that draws must give it more.** It has one thread,
/// and answers nothing while it copies. The root server's `mint` for a client
/// that starts then waits too, and once this row's `ready_within_ms` has
/// passed, the root server ends the driver, and the client that draws loses
/// the output. Its `end_sessions` waits [`END_CALL_MS`] and is asked again
/// [`OWED_RETRY_MS`] later. With 1%, a copy of 800x600 takes some 30 s.
///
/// [`END_CALL_MS`]: aspis_boot::plan::END_CALL_MS
/// [`OWED_RETRY_MS`]: aspis_boot::plan::OWED_RETRY_MS
///
/// On a machine without a framebuffer its two routes are absent (ADR 0073,
/// rule 5), and it serves no output. The boot goes on without it: the
/// kernel's console stays on the screen.
pub fn bootfb() -> Entry {
    Entry::server(BOOTFB, BOOTFB)
        .thread(Thread::on(1).priority(DRIVERS_AT).budget_us(1_000, 100_000))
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
