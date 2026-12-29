// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The production manifest's entries, in start order. Each file belongs
//! to the chunk that builds its servers, so two chunks don't edit one
//! table.

pub mod authz;
pub mod bootfb;
pub mod ceremony;
pub mod devices;
pub mod display_svg;
pub mod dm;
pub mod entropy;
pub mod keys;
pub mod memory;
pub mod names;
pub mod net;
pub mod node;
pub mod pdp;
pub mod provider;
pub mod shell;
pub mod storage;
pub mod time;
pub mod virtio_gpu;

use crate::table::Entry;

/// Every entry of a production image, in M3's order (ADR 0073, rule 3), then
/// the clock, and then what needs a network.
pub fn production() -> Vec<Entry> {
    [
        entropy::entries(),
        memory::entries(),
        devices::watched(),
        entropy::sources(),
        vec![entropy::rng200()],
        bootfb::entries(),
        storage::entries(),
        keys::entries(),
        names::entries(),
        time::entries(),
        authz::entries(),
        net::entries(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
