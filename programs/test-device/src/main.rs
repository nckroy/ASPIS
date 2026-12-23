// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the boot test's device runs (C20b) that aren't drivers, and
//! a driver that misbehaves, and the clients of the IP server (C75): one
//! program, which the root server starts under many names. The tables that say
//! how are in `tools/boot-manifest/src/test_devices.rs` and `test_net.rs`, and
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
compile_error!("test-device is a test program: `cargo xtask boot-test` builds it");

mod disk;
mod passes;
mod t_block;
mod t_block_read;
mod t_entropy;
mod t_link;
mod t_load_boot_disk;
mod t_load_disk;
mod t_load_entropy;
mod t_load_link;
mod t_load_watchdog;
mod t_no_role;
mod t_pages;
mod t_report;
mod t_restore;
mod t_udp;
mod t_udp_confined;
mod t_watchdog;
mod udp;
mod virtio_rng_1;

use aspis_boot::env;
use aspis_driver::with;
use aspis_rt::start::Start;

fn main(start: &mut Start<'_>) -> u64 {
    let behavior = env::get(start.environment(), "BEHAVIOR").unwrap_or(&[]);
    match behavior {
        b"t-block" => with(start, "t-block", t_block::run),
        b"t-block-read" => with(start, "t-block-read", t_block_read::run),
        b"t-entropy" => with(start, "t-entropy", t_entropy::run),
        b"t-link" => with(start, "t-link", t_link::run),
        b"t-load-boot-disk" => with(start, "t-load-boot-disk", t_load_boot_disk::run),
        b"t-load-disk" => with(start, "t-load-disk", t_load_disk::run),
        b"t-load-entropy" => with(start, "t-load-entropy", t_load_entropy::run),
        b"t-load-link" => with(start, "t-load-link", t_load_link::run),
        b"t-load-watchdog" => with(start, "t-load-watchdog", t_load_watchdog::run),
        b"t-no-role" => with(start, "t-no-role", t_no_role::run),
        b"t-pages" => with(start, "t-pages", t_pages::run),
        b"t-report" => with(start, "t-report", t_report::run),
        b"t-restore" => with(start, "t-restore", t_restore::run),
        b"t-udp" => with(start, "t-udp", t_udp::run),
        b"t-udp-confined" => with(start, "t-udp-confined", t_udp_confined::run),
        b"t-watchdog" => with(start, "t-watchdog", t_watchdog::run),
        b"virtio-rng-1" => with(start, "virtio-rng-1", virtio_rng_1::run),
        _ => panic!("an unknown behavior"),
    }
}

aspis_rt::entry!(main);
