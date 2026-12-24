// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The production manifest's entries, in start order. Each file belongs
//! to the chunk that builds its servers, so two chunks don't edit one
//! table.

pub mod bootfb;
pub mod devices;
pub mod entropy;
pub mod keys;
pub mod memory;
pub mod names;
pub mod net;
pub mod pdp;
pub mod storage;
pub mod time;

use crate::table::Entry;

/// Every entry of a production image, in M3's order (ADR 0073, rule 3), then
/// the clock, and then what needs a network.
pub fn production() -> Vec<Entry> {
    [
        entropy::entries(),
        memory::entries(),
        devices::watched(),
        entropy::sources(),
        bootfb::entries(),
        storage::entries(),
        keys::entries(),
        names::entries(),
        time::entries(),
        net::entries(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
