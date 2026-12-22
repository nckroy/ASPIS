// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Is started on request alone, by the boot monitor's `start driver`. The
//! boot's plan never starts it.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    say!(p, "was started");
    stay()
}
