// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Panics once it is ready. The root server reads its exit status and the
//! panic's message from it before it goes.

use crate::Process;

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    panic!("on purpose, as {}", p.name)
}
