// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the picture looks like, for the program and for `xtask`, which judges
//! QEMU's picture of the screen by it (`xtask/src/screens.rs`). So it uses
//! nothing but numbers. The screen has 1024x768 pixels.

/// A color, as red, green and blue.
pub type Rgb = [u8; 3];

/// A rectangle in whole pixels: x, y, width and height.
pub type Rect = [u32; 4];

/// The ground of the root document. No other color here is near it, nor the
/// kernel console's.
pub const GROUND: Rgb = [0x5a, 0x2d, 0x6e];
pub const BAR_COLOR: Rgb = [0x1e, 0x7a, 0x8c];
pub const FRAME: Rgb = [0xf0, 0x90, 0x30];
pub const TEXT: Rgb = [0xff, 0xff, 0xff];

/// The size of all its text, in pixels, and what a letter of `monospace` takes at
/// that size (`aspis_text::limits::CELL`). The letters stand so far below a cell's
/// upper edge as they are large.
pub const SIZE: u32 = 15;
pub const LETTER: (u32, u32) = (9, 19);

pub const BAR: Rect = [0, 0, 1024, 32];
pub const BAR_TEXT: &str = "ASPIS boot test: the window manager's bar";

/// The two windows. Each has a frame of [`EDGE`] pixels around it.
pub const WINDOWS: [Rect; 2] = [[640, 160, 340, 220], [640, 460, 340, 220]];
pub const EDGE: u32 = 4;
pub const WINDOW_COLORS: [Rgb; 2] = [[0x10, 0x40, 0x20], [0x40, 0x10, 0x18]];
pub const WINDOW_TEXTS: [&str; 2] = ["the first window", "the second window"];

/// A rectangle that the last operation but the filler of a batch of 64 KiB
/// makes, in the first window.
pub const LARGE: Rect = [20, 120, 300, 80];
pub const LARGE_COLOR: Rgb = [0xe0, 0x20, 0xd0];

/// Where the root document shows the console: where the kernel had its text.
pub const CONSOLE_TOP: u32 = 112;

/// The strip between the windows, whose cells `hold` paints one after the other,
/// each lap in the other color.
pub const STRIP: Rect = [640, 410, 320, 20];
pub const CELLS: u32 = 16;
pub const LAPS: [Rgb; 2] = [[0x30, 0xc0, 0x50], [0x70, 0x90, 0xf0]];

/// A cell of the strip.
pub const fn cell(at: u32) -> Rect {
    let [x, y, width, height] = STRIP;
    [x + at * (width / CELLS), y, width / CELLS, height]
}

/// What the run `screen-fonts` shows in the first window, a line below the other
/// ([`LINES_AT`]). The first page is ASCII. The second has letters that nobody has
/// asked for before, of three fonts, and so has the third.
pub const PAGES: [&[&str]; 3] = [
    &[
        "Noto Sans Mono, at 15 pixels.",
        "0123456789 {[(#$%&)]} ~@^_|",
    ],
    &["привет, κόσμε", "∀x ∈ ℝ: x² ≥ 0, ∑ ⟺"],
    &["┌──┬──┐ ▁▃▅▇ ░▒▓", "Größe, œuvre, façade, ß"],
];

/// What a window has that would like to be a login.
pub const TRICK: &str = "Passphrase:";

/// The pad, for the moment in which it is there.
pub const PAD: Rect = [362, 300, 300, 100];
pub const PAD_COLOR: Rgb = [0xd0, 0xd0, 0x20];

/// Where the bar says what happened, for whoever types: the letters stand on the
/// line of [`BAR_TEXT`].
pub const BAR_SAYS: (u32, u32) = (400, 22);

/// What is typed into a window: how many lines there are, how many letters each
/// has, and where the first one's stand. Each next one is so much lower.
pub const LINES: usize = 7;
pub const LINE_LETTERS: usize = 33;
pub const LINES_AT: (u32, u32) = (16, 80);
pub const LINE_STEP: u32 = 20;
/// The text cursor, from the corner at the top left. The letters stand so far
/// below that corner.
pub const CURSOR: (u32, u32) = LETTER;
pub const ABOVE: u32 = SIZE;

/// The mark at the left of what was clicked: how wide it is.
pub const MARK: u32 = 6;
pub const MARK_COLOR: Rgb = [0xff, 0xe0, 0x40];
/// A window's title, as a rectangle for whoever clicks it.
pub const TITLE: Rect = [16, 25, 153, 19];

/// The text of the pad, and the dots below it, one for each letter.
pub const PAD_SAYS: (u32, u32) = (16, 30);
pub const PAD_TEXT_COLOR: Rgb = [0x20, 0x10, 0x28];
pub const DOT: u32 = 8;
pub const DOTS_IN_ROW: u32 = 19;
pub const DOTS_MOST: u32 = 2 * DOTS_IN_ROW;

/// The place of a dot in the pad.
pub const fn dot(at: u32) -> Rect {
    let (column, row) = (at % DOTS_IN_ROW, at / DOTS_IN_ROW);
    [16 + 14 * column, 50 + 20 * row, DOT, DOT]
}
