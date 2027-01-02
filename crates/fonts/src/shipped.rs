// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fonts that come with the system: their files in the initial image, and
//! the families that stand for what a program asks for in general. **They are
//! read when the font service starts,** as a font is that a person loads.

/// The files' names in the image, in the order in which they are checked. If two
/// faces fit as well, the later one is taken. `xtask` puts them there (`FONTS` in
/// `xtask/src/fonts.rs`), and a build of an image with other names fails.
pub const FILES: [&str; 4] = [
    "noto-sans-mono-regular.ttf",
    "noto-sans-mono-bold.ttf",
    "noto-sans-math-regular.ttf",
    "noto-sans-symbols-regular.ttf",
];

/// What `monospace` is.
pub const MONO: &str = "Noto Sans Mono";
/// What `sans-serif` is: no other font is shipped yet.
pub const SANS: &str = "Noto Sans Mono";
/// Where a letter comes from that no other font has, in this order.
pub const FALLBACKS: [&str; 2] = ["Noto Sans Math", "Noto Sans Symbols"];
