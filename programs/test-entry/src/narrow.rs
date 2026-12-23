// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Does what `cache` does, under a service job whose limit binds before its
//! own. The memory server can't see that job. It learns of the limit from the
//! kernel, and has the job's own pager evict all the same.

use crate::{Process, cache};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    cache::run(p)
}
