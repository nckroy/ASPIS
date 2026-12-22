// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Is the last of a table whose other entries fail: the boot reached it.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    say!(p, "boot-test: passed");
    p.ready();
    stay()
}
