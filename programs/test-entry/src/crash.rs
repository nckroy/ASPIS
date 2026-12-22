// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Faults as its first act, on another core than the root server's.

pub fn run() -> ! {
    crate::fault()
}
