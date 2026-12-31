// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio disk (ADR 0075, rule 6), which serves
//! `aspis.block` to one client at a time. How it serves is
//! [`aspis_driver::block`]'s, and what the requests do [`aspis_driver::blk`]'s.
//!
//! **The disk reaches only the entry's keep memory,** which no other process
//! ever gets: a request that is in flight when this run ends may still write
//! there. The client's buffer is an object of this run, and the driver
//! copies.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::blk::SHAPE;
use aspis_driver::pci::Function;
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, block, say, with};
use aspis_rt::start::Start;

fn run(p: &mut Process<'_, '_>) -> u64 {
    let function = Function::bind(p, "pci");
    let buffer = block::buffer(p);
    let virtio = Virtio::open(p, function, SHAPE, None);
    let behind = if virtio.translated() {
        "behind"
    } else {
        "not behind"
    };
    block::run(p, virtio, buffer, None, |p, i| {
        let writes = if i.read_only { "read-only, " } else { "" };
        say!(
            p,
            "ready: {} sectors, {writes}{} at once, {behind} an IOMMU",
            i.sectors,
            i.max_sectors
        );
    })
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "virtio-blk", run)
}

aspis_rt::entry!(main);
