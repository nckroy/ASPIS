// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The framebuffers' routes (ADR 0073, rule 5). A machine without a
//! framebuffer has both [`Answer::Absent`].
//!
//! C24 owns this file.

use aspis_rt::interfaces::cnode::v1::types::Rights;

use crate::routes::{Answer, Boot};

/// The framebuffer's memory object, to read and write.
pub fn framebuffer(boot: &Boot) -> Answer {
    let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
    Answer::of(boot.framebuffer, rights)
}

/// The boot framebuffer's kernel object.
pub fn boot_framebuffer() -> Answer {
    Answer::NotYet
}
