// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's client of the display driver that draws an SVG document
//! (C44a, step S2): the test picture of `aspis_svg::testing`, with the
//! console's letters.
//!
//! Its table is in `tools/boot-manifest/src/test_display.rs`, and its run,
//! `display-tree`, in `xtask/src/boot_test.rs`. A check that fails here panics,
//! and the run then waits in vain for what the program says next.
//!
//! **It has a heap, so it is a program of its own.** The heap is a part of the
//! program's memory, and each entry that `programs/test-display` is would need
//! as many pages. It takes how a client has the driver and the screen from
//! there.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

#[cfg(not(aspis_test_build))]
compile_error!("test-picture is a test program: `cargo xtask boot-test` builds it");

extern crate alloc;

#[allow(dead_code, reason = "another program uses the rest")]
#[path = "../../test-display/src/display.rs"]
mod display;
mod frame;
mod meter;
mod picture;
#[allow(dead_code, reason = "another program uses the rest")]
#[path = "../../test-display/src/screen.rs"]
mod screen;

use aspis_rt::heap::{Arenas, Clearing, Counted, ThreadPointer};
use aspis_rt::start::Start;

/// The heap's octets: for a picture of 1024 x 768, what the drawing library
/// takes, a document, and as much again to measure with.
const HEAP_OCTETS: usize = 8 << 20;

/// It clears what is freed, as every ASPIS program's does, and counts. All of
/// it is zeros, which take no room in the program's file.
#[global_allocator]
static HEAP: Clearing<Counted<Arenas<ThreadPointer, HEAP_OCTETS, 0>>> =
    Clearing::new(Counted::new(Arenas::new()));

fn main(start: &mut Start<'_>) -> u64 {
    aspis_driver::with(start, "picture", picture::run)
}

aspis_rt::entry!(main);
