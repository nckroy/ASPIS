// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has a pager that hears the memory server and does nothing. That costs the
//! job the pager's time, and then it is refused the page.

use crate::Process;
use crate::paged::{self, How};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    paged::refused(p, How::Never)
}
