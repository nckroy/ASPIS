// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Never says that it is ready, and is critical: the boot holds there.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    say!(p, "runs");
    stay()
}
