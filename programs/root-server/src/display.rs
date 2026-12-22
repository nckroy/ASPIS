// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The framebuffers' routes (ADR 0073, rule 5). A machine without a
//! framebuffer has both [`Answer::Absent`].
//!
//! C24 owns this file.

use crate::routes::Answer;

/// The framebuffer's memory object.
pub fn framebuffer() -> Answer {
    Answer::NotYet
}

/// The boot framebuffer's kernel object.
pub fn boot_framebuffer() -> Answer {
    Answer::NotYet
}
