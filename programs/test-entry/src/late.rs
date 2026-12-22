// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Never says that it is ready. The boot goes on without it.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    say!(p, "runs");
    stay()
}
