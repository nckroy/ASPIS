// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How dm looks: every color and every size, each one constant or one table.
//!
//! The colors, their order and the sizes are those of Apollo's Display Manager,
//! as they were measured (dm's plan, 4.2). Its fonts, its icons and its code
//! aren't here: each shape is drawn anew. What Apollo gave no model for is a
//! default of Claude's and says so.
//!
//! All sizes are in whole pixels, the same on every screen. **Those that go by the
//! letters are in [`Sizes`],** which is worked out from one setting, the size of
//! the letters, and from how wide the font is. At [`SIZE`] they are what was
//! measured of Apollo's.

use aspis_raster::{Color, Num, Point};
use aspis_svg::{Segment, limits::STAND_IN};

use crate::windows::Area;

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

/// The bar at the top. A default.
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

/// The size of all letters in pixels, unless somebody asks for another one. **The
/// one setting,** and a default.
pub const SIZE: i32 = 15;
/// What can be asked for. Smaller letters can't be read, and of larger ones too few
/// fit on any screen. A default.
pub const SIZES: core::ops::RangeInclusive<i32> = 12..=40;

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

impl Letters {
    /// The letters of this size that Display SVG has before there is a font. They
    /// hold until dm has asked how wide the font's are.
    pub const fn of(size: i32) -> Self {
        Self::wide(size, (size * STAND_IN.0 + STAND_IN.1 / 2) / STAND_IN.1)
    }

    /// Letters that are so wide. A line is 19 pixels high at 15, and letters stand as
    /// far below its top as they are large. Display SVG keeps every letter to that
    /// cell (`aspis_text::CELL`). A width that no font for a pad has is brought to
    /// the nearest that one may.
    pub const fn wide(size: i32, width: i32) -> Self {
        let (least, most) = ((size + 3) / 4, size);
        let width = if width < least {
            least
        } else if width > most {
            most
        } else {
            width
        };
        Self {
            size,
            width,
            line: (size * 19 + 7) / 15,
            stand: size,
        }
    }

    /// The same letters, as small as the pad for passphrases needs them.
    const fn on_pad(self) -> Self {
        let mut size = if self.size < SIZE { self.size } else { SIZE };
        loop {
            let width = (self.width * size + self.size / 2) / self.size;
            let letters = Self::wide(size, width);
            let fits = PAD_COLUMNS * letters.width <= PAD_WIDE - PAD_EDGE - LABEL_LEFT;
            if fits || size <= 1 {
                return letters;
            }
            size -= 1;
        }
    }

    /// How high a capital letter is, about.
    const fn capital(&self) -> i32 {
        (self.size * 5 + 3) / 7
    }
}

/// The letters if nobody asks for others, and before there is a font.
pub const LETTERS: Letters = Letters::of(SIZE);

/// Every size that goes by the letters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sizes {
    pub letters: Letters,
    /// The bar at the top.
    pub bar: i32,
    /// The row of dm's three windows at the bottom, with their frames.
    pub bottom: i32,
    /// How high a title is. The rows above it stay pale.
    pub title_high: i32,
    /// The line that a title's words stand on, and those in the bar and in the
    /// bottom row, from their own tops.
    pub name_stand: i32,
    /// The boxes for the mode letters, from the window's right side: whether it is
    /// read or typed into, whether it is held, and one that is empty.
    pub boxes: [i32; 3],
    pub box_wide: i32,
    pub box_high: i32,
    /// Where a window's own surface begins, below the title, and its first row of
    /// text, both from the window's corner.
    pub inside_top: i32,
    pub text_top: i32,
    /// The line above the input, from the window's lower side, and the line that
    /// the input's last row stands on, from that one.
    pub input_high: i32,
    pub input_stand: i32,
    /// The letters on the pad for passphrases, whose places are the same at every
    /// size: those of all other text, or the largest ones at which each of its lines
    /// has room there.
    pub pad: Letters,
    /// The large column on the left where windows are placed: for 80 characters.
    /// The narrow one has the rest.
    pub large: i32,
    /// How far down a window begins that has to lie on another one: so that the
    /// other's title can be read. A default.
    pub lower: i32,
    /// The smallest window: its mode boxes and a word in the title, and three lines
    /// of text. A default.
    pub least_wide: i32,
    pub least_high: i32,
    /// The box with an `I` in the input window: from its right edge and its top,
    /// its size, and its frame.
    pub line_box: (i32, i32, i32, i32, i32),
    /// How far down in its window a bell is.
    pub bell_top: i32,
}

impl Sizes {
    pub const fn of(letters: Letters) -> Self {
        let Letters { width, line, .. } = letters;
        let bar = line + 11;
        let bottom = line + 11;
        let title_high = line + 5;
        let inside_top = TITLE_TOP + title_high;
        let text_top = inside_top + 6;
        let input_high = line + 11;
        let name_stand = (bar + letters.capital()) / 2;
        let box_wide = width + 2 * IN_BOX;
        let last = 34 + box_wide;
        let boxes = [last + 2 * (box_wide + 11), last + box_wide + 11, last];
        Self {
            letters,
            bar,
            bottom,
            title_high,
            name_stand,
            boxes,
            box_wide,
            box_high: line,
            inside_top,
            text_top,
            input_high,
            input_stand: name_stand + 1,
            pad: letters.on_pad(),
            large: 80 * width + TEXT_LEFT + 1,
            lower: inside_top + 2,
            least_wide: boxes[0] + NAME_LEFT + 8 * (width + 1),
            least_high: text_top + input_high + 3 * line,
            line_box: (width + 18, 3, width + 16, bottom - 6, 3),
            bell_top: (bottom - 14) / 2,
        }
    }

    /// Those of letters as large as asked for, or of the largest ones below at which
    /// enough of a text fits on this screen.
    pub fn on(screen: (i32, i32), asked: i32) -> Self {
        let mut size = asked.clamp(*SIZES.start(), *SIZES.end());
        loop {
            let sizes = Self::of(Letters::of(size));
            if size == *SIZES.start() || sizes.fits(screen) {
                return sizes;
            }
            size -= 1;
        }
    }

    /// Whether a person sees [`LEAST_COLUMNS`] and [`LEAST_LINES`] on this screen.
    pub const fn fits(&self, (wide, high): (i32, i32)) -> bool {
        let Letters { width, line, .. } = self.letters;
        LEAST_COLUMNS * width + 2 * ROOM <= wide && LEAST_LINES * line + 2 * ROOM <= high - self.bar
    }

    /// So many cells of an input line's rows stay free, so that the sign hides no
    /// letter.
    pub const fn sign_columns(&self) -> usize {
        (SIGN as usize).div_ceil(self.letters.width as usize)
    }

    /// A window's text in cells.
    pub fn columns(&self, wide: i32) -> usize {
        cells(wide - TEXT_LEFT - 1, self.letters.width)
    }

    /// The lines above the input line.
    pub fn lines(&self, high: i32) -> usize {
        cells(high - self.text_top - self.input_high, self.letters.line)
    }

    /// The ground of marked text of so many pixels, and of a line of dm's own, from
    /// the corner of its first cell on: all of its cells. So no part of a letter
    /// lies outside of it.
    pub const fn ground(&self, (x, y): (i32, i32), wide: i32) -> Area {
        Area::new(x, y, wide, self.letters.line)
    }

    /// The text cursor in a cell, over so many of them: a block as large as they
    /// are.
    pub fn cursor(&self, (x, y): (i32, i32), columns: usize) -> Area {
        let columns = i32::try_from(columns).unwrap_or(1).max(1);
        Area::new(x, y, columns * self.letters.width, self.letters.line)
    }
}

impl Default for Sizes {
    fn default() -> Self {
        Self::of(LETTERS)
    }
}

/// The title, from the window's corner. It ends as far from the right side as it
/// begins from the left.
pub const TITLE_LEFT: i32 = 3;
pub const TITLE_TOP: i32 = 2;
/// Where a title's words begin. In the bar and in the bottom row too.
pub const NAME_LEFT: i32 = 7;
/// The boxes for the mode letters, from the window's top, and where the letter
/// begins in one.
pub const BOX_TOP: i32 = 5;
pub const IN_BOX: i32 = 5;

/// Where the rows of the text begin, from the window's left side.
pub const TEXT_LEFT: i32 = 4;

/// The part of a window that its own surface has: what is inside of the frame
/// and below the title ([`Sizes::inside_top`]). From the other sides of the window.
pub const INSIDE_LEFT: i32 = 1;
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

// ---- The login pad, the lock's, and dm's own after F12 ---------------------
//
// One pad in relief: what is raised is light at its top and left and dark at its
// bottom and right, and what is sunk is the other way round. `relief` draws it.
// The shades, the layout and the sizes are the project owner's drawing. What
// stands here as a default isn't in it. All places are from the pad's corner.

/// The shades of one pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shades {
    /// The pad, and the faces of all that is raised from it.
    pub ground: Color,
    pub light: Color,
    pub dark: Color,
    /// The dark side of a sunk box. It has too little contrast for a text.
    pub deep: Color,
    /// The ground of a sunk box.
    pub well: Color,
}

pub const RELIEF: Shades = Shades {
    ground: Color::rgb(0xec, 0xd9, 0x8f),
    light: Color::rgb(0xff, 0xf8, 0xd8),
    dark: Color::rgb(0x94, 0x80, 0x3c),
    deep: Color::rgb(0x75, 0x63, 0x2a),
    well: Color::rgb(0xd9, 0xc4, 0x78),
};

pub const PAD_WIDE: i32 = 640;
pub const PAD_HIGH: i32 = 470;
pub const PAD_EDGE: i32 = 4;
/// No line on the pad has more letters. Its letters are so small that as many fit
/// ([`Sizes::pad`]).
pub const PAD_COLUMNS: i32 = 58;
/// On a screen without so much room below the bar, the logo and the rule stay
/// away, and all below them moves up by this. A default.
pub const PAD_LOW_BY: i32 = 186;

/// The logo's corner and how wide it is, and by how many pixels it is raised.
pub const LOGO_AT: (i32, i32) = (105, 36);
pub const LOGO_WIDE: i32 = 430;
/// How far the light and the dark copies of a part are from its face, the furthest
/// first. The drawing has one more of each at 1 pixel, everywhere. Only on a part as
/// thin as the spear can anybody see that, so only that has it: the whole pad takes
/// 3,200 units with it and about 4,600 with all, of the 4,000 that a turn has.
pub const LOGO_LIFTS: &[i32] = &[2];
pub const LOGO_THIN: (&str, &[i32]) = ("spear", &[2, 1]);
/// The groove in the shield: how wide it is in units of the logo's file, and how
/// far its two edges are from it, in 1/4096 of a pixel.
pub const LOGO_GROOVE: i32 = 5;
pub const LOGO_GROOVE_EDGE: i32 = 2867;

/// The line below the logo: a groove of two rows.
pub const RULE: Area = Area::new(40, 222, 560, 2);
pub const RULE_EDGE: i32 = 1;

/// Where the words before the boxes begin, and all lines below.
pub const LABEL_LEFT: i32 = 64;
/// The boxes begin so far behind that, or further if a word with a gap of so many
/// cells behind it is longer: that is so with letters that are 9 wide. A default.
pub const LABEL_WIDE: i32 = 120;
pub const LABEL_GAP: i32 = 2;
/// The one column in which every box ends.
pub const FIELD_RIGHT: i32 = 576;
/// A box is in the first of these places or in the second.
pub const FIELD_TOPS: [i32; 2] = [252, 304];
pub const FIELD_HIGH: i32 = 34;
pub const FIELD_EDGE: i32 = 3;
/// The line that its letters stand on, and where they begin.
pub const FIELD_STAND: i32 = 22;
pub const FIELD_ROOM: i32 = 12;
/// **The box that has the keys has a thin line around its inside,** so that not the
/// red cursor alone says it. A default.
pub const FIELD_MARK: Color = INK;

/// Where the lines begin, below no box, below one and below two. Defaults, but for
/// the last.
pub const PAGE_TOPS: [i32; 3] = [240, 310, 361];
/// The things to choose from: each is so high, and so far apart from the lines
/// above and the keys below. The chosen one is a raised plate from here on, with a
/// mark before its words. Defaults.
pub const CHOICE_HIGH: i32 = 24;
/// From its top to the line that its letters stand on.
pub const CHOICE_STAND: i32 = 18;
pub const CHOICE_GAP: i32 = 6;
pub const CHOICE_LEFT: i32 = 52;
pub const CHOICE_EDGE: i32 = 2;
pub const CHOICE_MARK: &str = ">";

/// So many cells of text are on the screen at once, whatever size the letters have:
/// larger ones are made smaller until they are. A default.
pub const LEAST_COLUMNS: i32 = 64;
pub const LEAST_LINES: i32 = 12;
const ROOM: i32 = 14;

/// The largest window. A full page of text in it is less than what Display SVG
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

/// The first bell, from the alarm window's left side, and how much further right
/// the second one is.
pub const BELL_LEFT: i32 = 10;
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
        let sizes = Sizes::default();
        assert_eq!(sizes.columns(sizes.large), 80);
        assert_eq!((sizes.lines(708), sizes.lines(sizes.least_high)), (34, 3));
        assert_eq!((sizes.columns(0), sizes.lines(0)), (0, 0));
    }

    /// What was measured of Apollo's windows, and what the plan has beside that. So a
    /// formula that is changed for another size is seen here.
    #[test]
    fn at_15_pixels_all_is_as_planned() {
        let letters = Letters {
            size: 15,
            width: 9,
            line: 19,
            stand: 15,
        };
        assert_eq!(LETTERS, letters);
        let sizes = Sizes {
            letters,
            bar: 30,
            bottom: 30,
            title_high: 24,
            name_stand: 20,
            boxes: [113, 83, 53],
            box_wide: 19,
            box_high: 19,
            inside_top: 26,
            text_top: 32,
            input_high: 30,
            input_stand: 21,
            pad: letters,
            large: 725,
            lower: 28,
            least_wide: 200,
            least_high: 119,
            line_box: (27, 3, 25, 24, 3),
            bell_top: 8,
        };
        assert_eq!(Sizes::default(), sizes);
    }

    /// At every size a letter, with all that it may reach, is inside of what it stands
    /// in.
    #[test]
    fn no_size_cuts_a_letter() {
        for size in SIZES {
            for width in 0..2 * size {
                let s = Sizes::of(Letters::wide(size, width));
                let Letters {
                    width, line, stand, ..
                } = s.letters;
                // Descenders of a font as Noto's take a quarter of the size.
                assert!(line - stand >= size / 4, "{size}");
                let cell = |stands: i32| (stands - stand, stands - stand + line);
                let (top, below) = cell(s.name_stand);
                assert!(top >= 1 && below < s.bar && below < s.bottom, "{size}");
                assert!(top >= TITLE_TOP && below <= TITLE_TOP + s.title_high);
                assert!(top >= BOX_TOP && below <= BOX_TOP + s.box_high, "{size}");
                let (top, below) = cell(s.input_stand);
                assert!(top >= 1 && below < s.input_high, "{size}");
                let [mode, hold, none] = s.boxes;
                assert!(mode > hold + s.box_wide && hold > none + s.box_wide);
                assert!(none > s.box_wide + TITLE_LEFT);
                assert!(BOX_TOP + s.box_high <= TITLE_TOP + s.title_high);
                // The word is a pad's name.
                assert!(s.least_wide - mode - NAME_LEFT >= 8 * width);
                assert!(s.line_box.2 >= width + 2 * s.line_box.4);
                // The pad's letters stand in its boxes and on its plates, and the
                // longest line fits.
                let pad = s.pad;
                assert!(pad.size <= size.min(SIZE) && PAD_COLUMNS * pad.width <= 572);
                for (stands, high) in [(FIELD_STAND, FIELD_HIGH), (CHOICE_STAND, CHOICE_HIGH)] {
                    let top = stands - pad.stand;
                    assert!(top >= 2 && top + pad.line <= high - 2, "{size}");
                }
                // The sign hides none of the input.
                assert!(s.sign_columns() * usize::try_from(width).unwrap() >= 14);
                // Display SVG has no larger cursor.
                assert!(line <= 64);
            }
        }
    }

    #[test]
    fn letters_that_dont_fit_on_the_screen_are_smaller() {
        let size = |screen, asked| Sizes::on(screen, asked).letters.size;
        for screen in [(1024, 768), (1280, 1024), (1920, 1200), (2560, 1440)] {
            for asked in SIZES {
                let sizes = Sizes::on(screen, asked);
                assert!(sizes.fits(screen) && sizes.letters.size <= asked);
                let next = Sizes::of(Letters::of(sizes.letters.size + 1));
                assert!(sizes.letters.size == asked || !next.fits(screen));
            }
            assert_eq!(size(screen, SIZE), SIZE);
        }
        assert_eq!(size((1024, 768), 40), 25);
        assert_eq!((size((9, 9), 40), size((1024, 768), -1)), (12, 12));
        assert_eq!(size((1024, 768), i32::MAX), 25);
    }
}
