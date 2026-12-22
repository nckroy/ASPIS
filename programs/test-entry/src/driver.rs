// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Is started on request alone, by the boot monitor's `start driver`. The
//! boot's plan never starts it. It says what its variable `note` holds: the
//! manifest gives it one, and a kernel argument another.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    say!(p, "was started, with the note {}", p.text("note"));
    stay()
}
