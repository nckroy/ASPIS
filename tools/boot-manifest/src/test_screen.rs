// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table `screen` (C45a, step D3): the display's driver with
//! the share that a login needs, Display SVG as its own row has it, and
//! `programs/test-screen`, which is the window manager and its clients in one.
//! The runs that boot it are in `xtask/src/boot_test.rs`, and each says with
//! `root.test-screen.does=` what the stand-in does.
//!
//! The table `screen-input` ([`with_input`]; step D4) has the drivers of a
//! keyboard and of a tablet too, whose server is Display SVG. `cargo xtask run
//! --window --show-screen` boots it, and the runs that type and point. It also
//! has the driver of a virtio GPU, which Display SVG takes where the machine has
//! that device.
//!
//! **All but `screen` have the font service** (C44a), early in the order, so that
//! fonts are there soon. In `screen` text has the letters that are in Display SVG
//! itself, as on a node whose fonts are all gone.
//!
//! The table `full-screen` ([`full`]) has every server that a node has so far,
//! and all of that beside them.

use aspis_display_svg::shares::{ENDPOINT, FEWEST_CORES};
use aspis_interfaces::aspis::input::source::v1 as source;
use aspis_interfaces::aspis::screen::v1 as screen;

use crate::entries::devices::{device_manager, pcie};
use crate::entries::display_svg::{DISPLAY_SVG, display_svg, with_gpu, with_large_screen};
use crate::entries::fonts::{font_service, with_fonts};
use crate::entries::virtio_gpu::virtio_gpu;
use crate::entries::{self, bootfb, bootfb::bootfb_with};
use crate::table::{Entry, Resource, StopPhase, Thread, allows};
use crate::test_display::QUICK;
use crate::test_input::drivers;
use crate::test_keys;

/// The stand-in's entry and its program.
pub const PROGRAM: &str = "test-screen";

/// The stand-in, which does `draw` unless a run says otherwise. It needs as many
/// cores as Display SVG, whose client it is (rule 39 of `aspis-boot`'s checks).
/// Its second grant is an input device's driver's, which only a test build of
/// Display SVG takes. Neither restart ends the other. It is ready once its first
/// picture is on the screen.
pub fn stand_in() -> Vec<(&'static str, Entry)> {
    let e = window_manager("draw", 3).grant(
        "input",
        DISPLAY_SVG,
        ENDPOINT,
        None,
        vec![allows(source::ID, source::META.major, None)],
    );
    vec![(PROGRAM, e)]
}

/// The same for a person at the machine. **It has no grant for keys,** so each
/// that is typed there comes from a device.
pub fn for_a_person() -> Vec<(&'static str, Entry)> {
    let e = window_manager("type", 3).env("late-ms", "0");
    vec![(PROGRAM, e)]
}

/// `threads` is how many it may start beside the main one, of 15% each
/// (`programs/test-screen/src/threads.rs`).
fn window_manager(does: &str, threads: u32) -> Entry {
    Entry::server(PROGRAM, PROGRAM)
        .fewest_cores(FEWEST_CORES as u8)
        .thread(Thread::on(2).budget_us(3_000, 10_000))
        .share(2, 3_000 + threads * 1_500, 10_000)
        .grant(
            "screen",
            DISPLAY_SVG,
            ENDPOINT,
            None,
            vec![allows(screen::ID, screen::META.major, None)],
        )
        .route("log", Resource::LogWrite)
        .env("does", does)
        .pages(1_024, 3_072)
        .ready_within_ms(60_000)
        .may_be_late()
        .stops(StopPhase::Workload)
}

/// The same with the memory server first, as in a production image. Without it
/// the root server lends from its own store, which has too little for more than
/// a few windows of Display SVG's. And with the font service.
pub fn with_memory() -> Vec<Entry> {
    let mut all = entries::memory::entries();
    all.extend([fonts(), bootfb_with(QUICK), with_fonts(display_svg())]);
    all.extend(stand_in().into_iter().map(|(_, e)| e));
    all
}

/// The whole table `screen`, without a font.
pub fn table() -> Vec<Entry> {
    let mut all = vec![bootfb_with(QUICK), display_svg()];
    all.extend(stand_in().into_iter().map(|(_, e)| e));
    all
}

/// The font service. A run can say with `root.fonts.ends-in=` in the check of which
/// file it is to end.
fn fonts() -> Entry {
    font_service().env("ends-in", "")
}

/// Display SVG with everything that a person needs: the memory server, both
/// display drivers, those of a keyboard and of a tablet, and the stand-in of
/// [`for_a_person`].
pub fn with_input() -> Vec<Entry> {
    let mut all = on_gpu();
    all.extend(for_a_person().into_iter().map(|(_, e)| e));
    all.extend(inputs());
    all
}

/// The table `gpu-screen` (C48): Display SVG on a virtio GPU, with the stand-in of
/// [`stand_in`], which has a grant for keys. The runs that measure and that end
/// something in the middle of a frame boot it.
pub fn with_gpu_and_keys() -> Vec<Entry> {
    let mut all = on_gpu();
    all.extend(stand_in().into_iter().map(|(_, e)| e));
    all
}

/// The memory server, both display drivers and Display SVG, which may get a screen
/// as large as the GPU's driver has one.
fn on_gpu() -> Vec<Entry> {
    let mut all = entries::memory::entries();
    all.extend([device_manager(), pcie(), fonts(), gpu()]);
    all.push(bootfb_with(QUICK));
    all.push(with_fonts(with_large_screen(with_gpu(display_svg()))));
    all
}

/// The driver of a virtio GPU, for Display SVG alone: on fewer cores nobody would
/// draw there.
fn gpu() -> Entry {
    virtio_gpu().fewest_cores(FEWEST_CORES as u8)
}

/// The drivers of a keyboard and of a tablet, whose server is Display SVG. A node
/// without that has nobody who takes keys.
fn inputs() -> [Entry; 2] {
    drivers(DISPLAY_SVG, ENDPOINT).map(|e| e.fewest_cores(FEWEST_CORES as u8))
}

/// Both display drivers, the firmware's framebuffer's with the share that a login
/// needs, as a node with every server has room for them, and Display SVG.
///
/// **The drivers are left out where Display SVG is.** That one's 30% don't fit on
/// one core beside all the others. Nobody would draw there, and the kernel's
/// console stays on the screen, as without a driver. The font service is too.
pub fn display() -> [Entry; 4] {
    let firmwares = bootfb::waits(bootfb_with(QUICK));
    [
        fonts(),
        gpu(),
        firmwares.fewest_cores(FEWEST_CORES as u8),
        with_fonts(with_gpu(display_svg())),
    ]
}

/// The same for a person's screen, which may be as large as the GPU's driver has
/// one, and without the font service. The tables `dm` and `login-window` have it, and
/// those beside them.
pub fn large_display() -> [Entry; 3] {
    let [_, gpu, firmwares, _] = display();
    [gpu, firmwares, with_large_screen(with_gpu(display_svg()))]
}

/// Every server that a node has so far ([`test_keys::full`]), and the display
/// server with all that it needs: two display drivers, both input drivers,
/// and the stand-in, which reaches every limit of Display SVG unless a run says
/// otherwise. So a shutdown has the most to clear that a node can have today.
pub fn full() -> Vec<Entry> {
    let mut all = Vec::new();
    for e in test_keys::full() {
        if !e.is(bootfb::BOOTFB) {
            all.push(e);
            continue;
        }
        all.extend(display());
        all.extend(inputs());
    }
    all.push(window_manager("fill", 1));
    all
}
