// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients of the display driver `bootfb` in the boot test's display runs
//! (C24): one program, which the root server starts under many names. The
//! tables that say how are in `tools/boot-manifest/src/test_display.rs`, and
//! the runs in `xtask/src/boot_test.rs`.
//!
//! **The environment says what the process does:** `BEHAVIOR` names one of
//! the modules below. A check that fails here panics, which ends the entry
//! with a status that isn't 0, and the run waits in vain for what the entry
//! says next.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-display is a test program: `cargo xtask boot-test` builds it");

mod busy;
mod display;
mod draw;
mod end;
mod hold;
mod missing;
mod none;
mod revoke;
mod screen;
mod speed;
mod thread;
mod visit;
mod wide;

use aspis_boot::env;
use aspis_driver::with;
use aspis_rt::start::Start;

fn main(start: &mut Start<'_>) -> u64 {
    let behavior = env::get(start.environment(), "BEHAVIOR").unwrap_or(&[]);
    match behavior {
        b"busy" => with(start, "busy", busy::run),
        b"draw" => with(start, "draw", draw::run),
        b"end" => with(start, "end", end::run),
        b"hold" => with(start, "hold", hold::run),
        b"none" => with(start, "none", none::run),
        b"revoke" => with(start, "revoke", revoke::run),
        b"speed" => with(start, "speed", speed::run),
        b"visit" => with(start, "visit", visit::run),
        _ => panic!("an unknown behavior"),
    }
}

aspis_rt::entry!(main);
