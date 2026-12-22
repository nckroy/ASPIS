// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has a reservation and a limit too small for its spawn. The root server
//! doesn't start it, and goes on, so this never runs.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    say!(p, "was started");
    stay()
}
