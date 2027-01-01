// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of Display SVG, the display server (C45a, step D3; ADR 0010; ADR
//! 0103, proposed).
//!
//! **No production table has it yet.** Nobody would open a surface there, and
//! the display's driver has 1% of a core for each of its threads until somebody
//! draws. It comes with the window manager, whose row the project owner sees
//! first.
//!
//! **What it adds to core 3** is [`shares::WHOLE_US`] of [`shares::PERIOD_US`],
//! 49.5%. The key service's search is there too: whoever puts this into
//! production checks the sum.

use aspis_display_svg::shares::{self, CORE, ENDPOINT, FEWEST_CORES, KEYS, LIVENESS_MS};
use aspis_interfaces::aspis::display::v1 as display;

use crate::entries::{bootfb, virtio_gpu};
use crate::table::{Allowed, Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name.
pub const DISPLAY_SVG: &str = "display-svg";

/// The pages that a run has from the start, 8 MiB: its program, the heap of the
/// thread that takes keys, the screen's buffer, the stacks and the tables.
const PAGES: u32 = 2_048;
/// The most that it may use, 96 MiB, of which it borrows what is over
/// [`PAGES`]. At 1024x768 with every limit reached its heap needs up to 75 MiB,
/// nearly all for the pictures of the surfaces (`aspis_display_svg::limits`),
/// and that thread writes to a page only when it is needed. The boot test
/// `screen-full` reaches every limit: the run has 21,000 pages then, 82 MiB, and
/// a shutdown clears them in 2.2 to 4.0 s.
const LIMIT: u32 = 24_576;
/// The same where the screen may be as large as a virtio GPU's driver has it, up
/// to 1920x1200: 138 MiB. The heap needs up to 109 MiB there, 34 more than at
/// 1024x768 for the pictures of the root, the pad and the console, and the
/// screen's own buffer 6 more. The tables that `cargo xtask run --window` boots have
/// it. **Together with every other server that holds secrets it is more than
/// production's shutdown may have to clear** (`MAX_CLEARED_PAGES`).
const LARGE_LIMIT: u32 = 35_328;

/// How long it may take over the `stop` of a shutdown: at most 2 s for the
/// frame that is on its way. It has nothing to save.
const STOPS_MS: u32 = 3_000;
const READY_WITHIN_MS: u32 = 20_000;

/// What it may do at a display's driver.
fn draws() -> Vec<Allowed<'static>> {
    vec![allows(
        display::ID,
        display::META.major,
        Some(&["read", "draw"]),
    )]
}

/// The same entry in a table that has the driver of a virtio GPU too. It takes
/// that one where the machine has the device, and the firmware's framebuffer
/// elsewhere (`programs/display-svg/src/keys.rs`).
pub fn with_gpu(display_svg: Entry) -> Entry {
    let (driver, endpoint) = (virtio_gpu::VIRTIO_GPU, virtio_gpu::DISPLAY);
    display_svg.grant("display", driver, endpoint, None, draws())
}

/// The same with memory for a screen of up to 1920x1200.
pub fn with_large_screen(display_svg: Entry) -> Entry {
    display_svg.pages(PAGES, LARGE_LIMIT)
}

/// Display SVG. When it ends it is started again, and every surface is gone,
/// but the node goes on.
///
/// **A node with fewer than four cores leaves it out,** and its console stays
/// the kernel's: a core of its own for the keys is what this is for.
///
/// It reads the kernel's log for the console's surface, and holds what is typed
/// for a moment, a passphrase's letters too. So nobody may debug it.
pub fn display_svg() -> Entry {
    let thread = Thread::on(CORE).priority(KEYS.priority);
    Entry::server(DISPLAY_SVG, DISPLAY_SVG)
        .fewest_cores(FEWEST_CORES as u8)
        .thread(thread.budget_us(shares::WHOLE_US, shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, KEYS.priority)
        .grant(
            "display_boot",
            bootfb::BOOTFB,
            bootfb::DISPLAY,
            None,
            draws(),
        )
        .route("log", Resource::LogWrite)
        .route("log_read", Resource::LogRead)
        .env("level", "info")
        .table_bits(10)
        .pages(PAGES, LIMIT)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .never_debug()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}
