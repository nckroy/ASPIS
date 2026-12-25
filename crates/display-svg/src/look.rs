// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How what the server itself draws looks, in one place: the console's text,
//! the pointer and the text cursor. A change of taste is a change here.
//!
//! The arrow's outer form is Apollo's, drawn anew. Its filled tip and its white
//! outline are the project owner's wish.

use aspis_raster::Color;
use klog::Level;

/// The console's ground. This and the next three are the kernel's
/// (`kernel/src/console.rs`), so the text looks the same when Display SVG takes
/// the screen over.
pub const CONSOLE_GROUND: Color = Color::rgb(0x14, 0x18, 0x1f);
/// Most of its text.
pub const CONSOLE_TEXT: Color = Color::rgb(0xd8, 0xde, 0xe9);
/// What only somebody who looks for a fault reads.
pub const CONSOLE_DIM: Color = Color::rgb(0x8a, 0x94, 0xa6);
/// Warnings, and what is worse.
pub const CONSOLE_WARNING: Color = Color::rgb(0xe8, 0xa8, 0x38);

/// The color of a record's text (`color` in `kernel/src/log.rs`).
pub const fn console(level: Level) -> Color {
    match level {
        Level::Debug => CONSOLE_DIM,
        Level::Info | Level::Notice => CONSOLE_TEXT,
        Level::Warning | Level::Error | Level::Panic => CONSOLE_WARNING,
    }
}
