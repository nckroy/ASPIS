// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the boot framebuffer's display server (C24).

use crate::table::Entry;

/// None until that chunk adds them.
pub fn entries() -> Vec<Entry> {
    Vec::new()
}
