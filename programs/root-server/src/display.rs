// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The framebuffer's two routes (ADR 0073, rule 5; ADR 0080, rule 5), which
//! the display driver `bootfb` has. A machine without a framebuffer has both
//! [`Answer::Absent`], and `bootfb` starts without them.
//!
//! Each run gets copies, and the root server keeps its own. It never draws,
//! claims or retires.

use aspis_rt::interfaces::cnode::v1::types::Rights;

use crate::routes::{Answer, Boot};

const READ_WRITE: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

/// The framebuffer's memory object, to read and write.
pub fn framebuffer(boot: &Boot) -> Answer {
    Answer::of(boot.framebuffer, READ_WRITE)
}

/// The boot framebuffer's kernel object, to ask for its shape and its state,
/// and to claim and retire it.
pub fn boot_framebuffer(boot: &Boot) -> Answer {
    Answer::of(boot.boot_framebuffer, READ_WRITE)
}
