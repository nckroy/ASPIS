// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server's share, which its entry in the boot manifest and its
//! program both have to know (`programs/storage-server`).

use crate::worker::{Budget, Share};

/// The entry's share: 10% of core 2. The worker, which is the server, gets
/// 8% of it.
pub const SHARE: Share = Share {
    core: 2,
    whole: Budget {
        budget_us: 2_500,
        period_us: 25_000,
    },
    priority: PRIORITY,
};
/// Where both threads run: above its clients, and below the disk's driver.
pub const PRIORITY: u8 = 140;

/// The main thread's part: it hears the memory server while the worker is
/// busy (`aspis_storage::ear`). As much as the memory server's own threads
/// have that run seldom.
pub const EAR: Budget = Budget {
    budget_us: 1_000,
    period_us: 50_000,
};
