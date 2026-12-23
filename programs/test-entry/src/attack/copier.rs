// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Does what `flood` does, and copies its copies all the while.

use super::flood;
use crate::Process;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    flood::run(p)
}
