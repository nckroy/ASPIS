// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Waits for the condition that `gate` makes. It starts only once that
//! holds, though `gate` doesn't meet it any more by then. The harness reads
//! the order from the root server's lines.

use crate::{Process, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    stay()
}
