// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has a pager that says it evicted all that it was asked for, and evicted
//! nothing. The memory server looks for itself, so the job is refused.

use crate::Process;
use crate::paged::{self, How};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    paged::refused(p, How::Falsely)
}
