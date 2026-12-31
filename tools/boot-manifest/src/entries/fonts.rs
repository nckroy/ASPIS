// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The font files of the initial image (C44): what the font service will read
//! when it starts. **They are files there, as Noto's release has them.** The
//! build makes nothing from them, so a font is read when the system runs, as one
//! is that a person loads.

/// Their names in the image. `xtask` puts them there (`FONTS` in
/// `xtask/src/fonts.rs`), and a build of an image with other names fails.
pub const FONTS: [&str; 4] = [
    "noto-sans-mono-regular.ttf",
    "noto-sans-mono-bold.ttf",
    "noto-sans-math-regular.ttf",
    "noto-sans-symbols-regular.ttf",
];
