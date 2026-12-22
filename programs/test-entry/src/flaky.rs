// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Ends by a fault, `AFTER_MS` after it is ready, in every run. The boot test
//! has the root server start it again, for a shutdown to find a restart that
//! is due (C72).

use crate::{Process, fault, sleep_ms};

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    sleep_ms(p.number("AFTER_MS"));
    fault()
}
