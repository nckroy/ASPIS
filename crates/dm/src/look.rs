// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How dm looks: every color and every size, each one constant or one table.
//!
//! The colors, their order and the sizes are those of Apollo's Display Manager,
//! as they were measured (dm's plan, 4.2). Its fonts, its icons and its code
//! aren't here: each shape is drawn anew. What Apollo gave no model for is a
//! default of Claude's and says so.
//!
//! All sizes are in whole pixels, the same on every screen.

use aspis_raster::{Color, Num, Point};
use aspis_svg::Segment;

/// Two colors that belong together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// The ground.
    pub pale: Color,
    /// The title, the frame, and marked text's ground.
    pub dark: Color,
}

pub const BROWN: Pair = Pair {
    pale: Color::rgb(0xf0, 0xf0, 0xaa),
    dark: Color::rgb(0x96, 0x5a, 0x00),
};
pub const GREEN: Pair = Pair {
    pale: Color::rgb(0xf0, 0xff, 0xbe),
    dark: Color::rgb(0x1e, 0x9b, 0x00),
};
pub const RED: Pair = Pair {
    pale: Color::rgb(0xff, 0xf0, 0xb4),
    dark: Color::rgb(0xd2, 0x14, 0x00),
};
pub const BLUE: Pair = Pair {
    pale: Color::rgb(0xff, 0xff, 0xe6),
    dark: Color::rgb(0x3c, 0x3c, 0xc8),
};

/// New windows take these in turn, whatever they are. Each login begins with
/// the first. dm's own windows don't count.
pub const PAIRS: [Pair; 4] = [BROWN, GREEN, RED, BLUE];

/// The bar at the top, and the login and lock pads. A default.
pub const OF_BAR: Pair = BLUE;
/// The three windows at the bottom.
pub const OF_LINE: Pair = BLUE;
pub const OF_ALARM: Pair = RED;
pub const OF_OUTPUT: Pair = GREEN;

/// Text in pads, in the bar and in the bottom row, and the mode letters.
pub const INK: Color = Color::rgb(0, 0, 0);
/// Text in a title.
pub const TITLE_INK: Color = Color::rgb(0xff, 0xff, 0xff);
/// The two lines of the hollow rectangle that follows while a window is moved
/// or sized.
pub const HOLLOW: [Color; 2] = [Color::rgb(0xff, 0xff, 0xff), Color::rgb(0, 0, 0)];

/// The letters of all text, in cells that are all as wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Letters {
    /// What the document says as its size.
    pub size: i32,
    pub width: i32,
    /// From one line's top to the next one's.
    pub line: i32,
    /// From a cell's top to the line that letters stand on.
    pub stand: i32,
}

/// The console's letters. **They are only here until there are fonts** (C44a,
/// step S3): then it is Noto Sans Mono, 15 in cells of 9 by 19. Nothing else
/// has to change with it.
pub const LETTERS: Letters = Letters {
    size: 16,
    width: 7,
    line: 19,
    stand: 14,
};

/// The bar at the top.
pub const BAR: i32 = 30;
/// The row of dm's three windows at the bottom, with their frames.
pub const BOTTOM: i32 = 30;

/// The title, from the window's corner: its place and its height. It ends as
/// far from the right side as it begins from the left. The rows above it stay
/// pale.
pub const TITLE_LEFT: i32 = 3;
pub const TITLE_TOP: i32 = 2;
pub const TITLE_HIGH: i32 = 24;
/// Where a title's words begin, and the line that they stand on. In the bar
/// and in the bottom row too, from their own tops.
pub const NAME_LEFT: i32 = 7;
pub const NAME_STAND: i32 = 20;

/// The boxes for the mode letters, from the window's right side: whether it is
/// read or typed into, whether it is held, and one that is empty.
pub const BOXES: [i32; 3] = [113, 83, 53];
pub const BOX_TOP: i32 = 5;
pub const BOX_WIDE: i32 = 19;
pub const BOX_HIGH: i32 = 18;
/// Where the letter begins in one.
pub const IN_BOX: i32 = 5;

/// The first cell of the text, from the window's corner.
pub const TEXT_LEFT: i32 = 4;
pub const TEXT_TOP: i32 = 32;
/// The line above the input, from the window's lower side, and the line that
/// the input's last row stands on, from that one.
pub const INPUT_HIGH: i32 = 30;
pub const INPUT_STAND: i32 = 21;
/// How high marked text's ground is, and how far above its cell it begins.
pub const MARK_HIGH: i32 = 18;
pub const MARK_ABOVE: i32 = 1;

/// The part of a window that its own surface has: what is inside of the frame
/// and below the title. From each side of the window.
pub const INSIDE_LEFT: i32 = 1;
pub const INSIDE_TOP: i32 = TITLE_TOP + TITLE_HIGH;
pub const INSIDE_RIGHT: i32 = 1;
pub const INSIDE_BOTTOM: i32 = 1;

/// A press becomes a drag once the pointer is so far from where it was, in one
/// of the two directions. A default, like all of these for the mouse.
pub const DRAG_FROM: i32 = 3;
/// The strip at each side of a window that a person takes hold of to give it
/// another size: so far into the window, and so far outside of it where no
/// other one lies.
pub const EDGE_IN: i32 = 4;
pub const EDGE_OUT: i32 = 4;
/// In the strip, so near to a corner it is both sides.
pub const CORNER: i32 = 16;
/// The sign in the lower right corner, inside of the frame: a square of so many
/// pixels. Whoever takes hold there changes the two sides that meet there.
pub const SIGN: i32 = 14;
/// So many cells of an input line's rows stay free, so that the sign hides no
/// letter.
pub const SIGN_COLUMNS: usize = (SIGN as usize).div_ceil(LETTERS.width as usize);

/// The text cursor's height. It is as wide as what is under it.
pub const CURSOR_HIGH: i32 = 16;

/// The login and lock pads, and dm's own after F12: the cells of their text, and
/// the room around it. A default.
pub const ENTRY_COLUMNS: i32 = 64;
pub const ENTRY_LINES: i32 = 12;
pub const ENTRY_ROOM: i32 = 14;
pub const ENTRY_WIDE: i32 = ENTRY_COLUMNS * LETTERS.width + 2 * ENTRY_ROOM;
pub const ENTRY_HIGH: i32 = ENTRY_LINES * LETTERS.line + 2 * ENTRY_ROOM;

/// The large column on the left where windows are placed: for 80 characters
/// with the fonts to come. The narrow one has the rest.
pub const LARGE: i32 = 725;
/// How far down a window begins that has to lie on another one: so that the
/// other's title can be read. A default.
pub const LOWER: i32 = INSIDE_TOP + 2;
/// The smallest window: its mode boxes and a word in the title, and three lines
/// of text. A default.
pub const LEAST_WIDE: i32 = 200;
pub const LEAST_HIGH: i32 = TEXT_TOP + INPUT_HIGH + 3 * LETTERS.line;
/// The largest one. A full page of text in it is less than what Display SVG
/// lets one document be. A default.
pub const MOST_WIDE: i32 = 2560;
pub const MOST_HIGH: i32 = 1440;

/// How the bottom row is divided: the first column of the alarm's window and
/// that of the output's on a screen that is 1024 wide, and how much further
/// right they are on a wider one, as at 1280.
pub const ALARM_LEFT: i32 = 486;
pub const ALARM_WIDE: i32 = 52;
const WIDER: (i32, i32) = (70, 256);
const AT: i32 = 1024;

/// The first column of the alarm's window. Each of the three shares the column
/// at its edge with the next one.
pub fn alarm_left(screen: i32) -> i32 {
    let left = ALARM_LEFT + (screen - AT) * WIDER.0 / WIDER.1;
    left.clamp(0, (screen - 2 * ALARM_WIDE).max(0))
}

/// The box with an `I` in the input window: from its right edge and its top,
/// its size, and its frame.
pub const LINE_BOX: (i32, i32, i32, i32, i32) = (27, 3, 25, 24, 3);

/// The first bell, from the alarm window's corner, and how much further right
/// the second one is.
pub const BELL: (i32, i32) = (10, 8);
pub const SECOND_BELL: i32 = 17;
/// Their color. No picture of Apollo's was found, so it is a guess.
pub const BELL_INK: Color = INK;

const fn at(x: i32, y: i32) -> Point {
    Point::new(Num::from_raw(x * 4096), Num::from_raw(y * 4096))
}

/// A bell, in a field of 14 by 16. Claude's drawing: no picture of Apollo's was
/// found.
pub const BELL_SHAPE: [Segment; 10] = [
    Segment::Move(at(7, 1)),
    Segment::Cubic(at(4, 1), at(3, 4), at(3, 7)),
    Segment::Cubic(at(3, 10), at(2, 11), at(1, 12)),
    Segment::Line(at(13, 12)),
    Segment::Cubic(at(12, 11), at(11, 10), at(11, 7)),
    Segment::Cubic(at(11, 4), at(10, 1), at(7, 1)),
    Segment::Close,
    Segment::Move(at(5, 13)),
    CLAPPER,
    Segment::Close,
];

const CLAPPER: Segment = Segment::Arc {
    rx: Num::from_raw(2 * 4096),
    ry: Num::from_raw(2 * 4096),
    turn: Num::ZERO,
    large: false,
    sweep: false,
    end: at(9, 13),
};

/// The sign in a field of [`SIGN`]: three short steps up to the right, whole
/// pixels each. Two are free between it and the frame. A default.
pub const SIGN_SHAPE: [Segment; 9] = [
    Segment::Move(at(0, 12)),
    Segment::Line(at(0, 8)),
    Segment::Line(at(4, 8)),
    Segment::Line(at(4, 4)),
    Segment::Line(at(8, 4)),
    Segment::Line(at(8, 0)),
    Segment::Line(at(12, 0)),
    Segment::Line(at(12, 12)),
    Segment::Close,
];

/// A window's text in cells.
pub fn columns(wide: i32) -> usize {
    cells(wide - TEXT_LEFT - 1, LETTERS.width)
}

/// The lines above the input line.
pub fn lines(high: i32) -> usize {
    cells(high - TEXT_TOP - INPUT_HIGH, LETTERS.line)
}

fn cells(pixels: i32, each: i32) -> usize {
    usize::try_from(pixels / each).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plan's numbers at both sizes that it names.
    #[test]
    fn the_bottom_row_is_divided_as_planned() {
        assert_eq!(alarm_left(1024), 486);
        assert_eq!(alarm_left(1280), 556);
        assert!(alarm_left(300) + ALARM_WIDE < 300);
    }

    #[test]
    fn a_window_has_so_many_cells() {
        // The large column has 80 characters once its cells are 9 wide.
        assert_eq!((LARGE - TEXT_LEFT - 1) / 9, 80);
        assert_eq!(columns(LARGE), 102);
        assert_eq!((lines(708), lines(LEAST_HIGH)), (34, 3));
        assert_eq!((columns(0), lines(0)), (0, 0));
    }
}
