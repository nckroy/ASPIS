// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How what the server itself draws looks, in one place: the console's text,
//! the pointer and the text cursor. A change of taste is a change here.
//!
//! The arrow's outer form is Apollo's, drawn anew. Its filled tip and its white
//! outline are the project owner's wish.

use aspis_raster::Color;
use klog::Level;

use crate::limits::SECOND;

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

/// What a person reads when the window manager doesn't come back
/// ([`GONE_AFTER`](crate::limits::GONE_AFTER)), alone on a black screen, in the
/// console's letters. Nothing that anybody else wrote ever stands there.
pub const GONE_SAYS: &str = "The window system has stopped. This node needs a restart.";
pub const GONE_COLOR: Color = CONSOLE_TEXT;

/// The arrow's field, in pixels, at every size of the screen. All of its picture
/// is in it.
pub const ARROW_WIDTH: u32 = 10;
pub const ARROW_HEIGHT: u32 = 18;
/// The pixel of the field that points: the one in which the tip is.
pub const ARROW_POINTS: (i32, i32) = (8, 1);
/// The corners of the outline, which is drawn first, in tenths of a pixel.
pub const ARROW_OUTLINE: [(i32, i32); 11] = [
    (86, 0),
    (100, 0),
    (100, 130),
    (86, 130),
    (72, 116),
    (36, 180),
    (0, 180),
    (0, 168),
    (34, 100),
    (0, 100),
    (0, 86),
];
pub const ARROW_OUTLINE_COLOR: Color = Color::rgb(0xff, 0xff, 0xff);
/// The corners of the arrow in it.
pub const ARROW: [(i32, i32); 7] = [
    (90, 10),
    (90, 120),
    (70, 100),
    (30, 170),
    (10, 170),
    (50, 90),
    (10, 90),
];
pub const ARROW_COLOR: Color = Color::rgb(0xff, 0, 0);
/// How long the arrow is there after the last movement, in nanoseconds.
pub const ARROW_STAYS: u64 = SECOND;

/// The text cursor's block. It hides the letter below it, and the arrow lies
/// above it: of the same red, so the arrow's white outline keeps them apart.
pub const BLOCK: Color = Color::rgb(0xff, 0, 0);
/// How long it is on and then off, in nanoseconds. It is on for longer, so that
/// a person who looks for it finds it.
pub const BLOCK_ON: u64 = SECOND;
pub const BLOCK_OFF: u64 = SECOND / 2;
