// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test's table of the storage server (C22): the disk's drivers and
//! the server, as production will have them. The runs that boot it are in
//! `xtask/src/boot_test.rs`.
//!
//! It must fit on one core beside a test build's root server, which has 34%
//! of core 0 with its monitor. The four entries have 17%, so 49% are left
//! for the clients to come.

use crate::entries::storage;
use crate::table::Entry;

/// The server alone, which nobody calls but the root server.
pub fn start() -> Vec<Entry> {
    let mut all = storage::needs();
    all.push(storage::server());
    all
}
