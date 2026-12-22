// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Holds a grant on `deaf`, which never mints it. So it isn't started, and
//! this never runs.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    say!(p, "was started");
    stay()
}
