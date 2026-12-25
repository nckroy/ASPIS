// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A picture for tests, for any size of screen: the look that ASPIS's display
//! manager is to have, drawn before there is one. Host tests and a test
//! program make it from the same operations.
//!
//! **It shows no real window, and its words say so.** Its colors and sizes are
//! those of Apollo's Display Manager, as far as they were found out. They
//! stand here, in one table each. The letters are the console's, in cells of 7
//! by 16 pixels, since there are no fonts yet.

mod checksums;

use core::fmt::Write;

use aspis_raster::{Color, Num, Point};

pub use checksums::{CHECKSUMS, checksum};

use crate::{
    Attribute, Batch, Handle, Ink, Kind, List, Op, ROOT, Refused, Rule, Segment, Size, Step,
    WhiteSpace,
};

/// Two colors that belong together: that of a pad, and that of its title and
/// frame. A number is a class in the style sheet.
#[derive(Clone, Copy)]
struct Pair {
    pale: u32,
    dark: u32,
}

const BROWN: Pair = Pair { pale: 1, dark: 2 };
const GREEN: Pair = Pair { pale: 3, dark: 4 };
const RED: Pair = Pair { pale: 5, dark: 6 };
const BLUE: Pair = Pair { pale: 7, dark: 8 };
/// Letters in a title, and the pointer's edge.
const WHITE: u32 = 9;
/// The pointer.
const POINTER: u32 = 10;

/// All colors, by class. What has none is black, and so is the ground.
const COLORS: [(u32, Color); 10] = [
    (BROWN.pale, Color::rgb(0xf0, 0xf0, 0xaa)),
    (BROWN.dark, Color::rgb(0x96, 0x5a, 0x00)),
    (GREEN.pale, Color::rgb(0xf0, 0xff, 0xbe)),
    (GREEN.dark, Color::rgb(0x1e, 0x9b, 0x00)),
    (RED.pale, Color::rgb(0xff, 0xf0, 0xb4)),
    (RED.dark, Color::rgb(0xd2, 0x14, 0x00)),
    (BLUE.pale, Color::rgb(0xff, 0xff, 0xe6)),
    (BLUE.dark, Color::rgb(0x3c, 0x3c, 0xc8)),
    (WHITE, Color::rgb(0xff, 0xff, 0xff)),
    (POINTER, Color::rgb(0xff, 0x00, 0x00)),
];

// Sizes in pixels.

/// The bar at the top and the row of windows at the bottom.
const BAR: i32 = 30;
/// A window's title bar: its place in the window, and its height. It ends as
/// far from the window's right side as it begins from the left.
const TITLE: (i32, i32, i32) = (3, 2, 24);
/// Where a name starts, and the line that letters in a title stand on.
const NAME: (i32, i32) = (7, 20);
/// The mode boxes: how far from the window's right side, how far from its
/// top, their size, and where the letter starts in one.
const BOXES: [i32; 4] = [113, 83, 53, 23];
const BOX: (i32, i32, i32) = (5, 19, 18);
const IN_BOX: i32 = 5;
/// The text: where the first cell is, its width, and the height of a line.
const TEXT: (i32, i32) = (4, 32);
const CELL: (i32, i32) = (7, 19);
/// The line that letters stand on, from the top of their cell.
const STAND: i32 = 14;
/// The line above the input, from the window's lower side, and the line that
/// the input's letters stand on, from that.
const DIVIDE: i32 = 30;
const INPUT: i32 = 21;
/// The box in the input window at the bottom: how far from the window's right
/// edge and from its top, its size, and its frame.
const INPUT_BOX: (i32, i32, i32, i32, i32) = (27, 3, 25, 24, 3);

/// The pointer's two shapes in tenths of a pixel, the white one below the red
/// one, and where its tip is.
const EDGE: [(i32, i32); 11] = [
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
const ARROW: [(i32, i32); 7] = [
    (90, 10),
    (90, 120),
    (70, 100),
    (30, 170),
    (10, 170),
    (50, 90),
    (10, 90),
];
const TIP: (i32, i32) = (8, 1);

// The elements' numbers.
const LOWER: Handle = 100;
const UPPER: Handle = 200;
const POINT: Handle = 1;
/// Within a window: its text's group, what is typed, and the lines of the
/// lower one.
const LINES: Handle = 50;
const TYPED: Handle = 51;
const SAYS: Handle = 60;
/// The lines of the upper window's text, from here on.
const LINE: Handle = 10_000;

const SAID: [&str; 5] = [
    "This is a test picture. It shows no real window.",
    "",
    "ASPIS's own drawing library drew it, in the colors",
    "and the sizes of Apollo's Display Manager.",
    "The letters are the console's.",
];
const TYPING: &str = "nobody types this";

/// What a batch does to the picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scene {
    /// Makes all of it, in an empty document.
    All,
    /// So many letters stand in the upper window's input.
    Typed(usize),
    /// The upper window is this far from where it was at first, to the right
    /// and down.
    Moved(i32, i32),
    /// Its text goes up by a line for the first time, for the second, and so
    /// on. No time can be left out.
    Scrolled(u32),
}

/// The picture from nothing and five changes, each on top of the one before.
/// They have names for whoever says how far a test is.
pub const SCENES: [(&str, Scene); 6] = [
    ("all", Scene::All),
    ("typed", Scene::Typed(1)),
    ("typed-more", Scene::Typed(9)),
    ("moved", Scene::Moved(-90, 25)),
    ("scrolled", Scene::Scrolled(1)),
    ("scrolled-twice", Scene::Scrolled(2)),
];

/// One batch of the picture's operations.
#[derive(Clone, Copy, Debug)]
pub struct Picture {
    pub size: Size,
    pub scene: Scene,
}

impl Batch for Picture {
    fn each(
        &self,
        take: &mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let mut pen = Pen { take, at: 0 };
        let screen = (side(self.size.width), side(self.size.height));
        let upper = Window::upper(screen);
        match self.scene {
            Scene::All => all(&mut pen, screen),
            Scene::Typed(_) if !upper.has_input() => Ok(()),
            Scene::Typed(count) => pen.op(Op::Text {
                element: UPPER + TYPED,
                text: start(TYPING, count),
            }),
            Scene::Moved(x, y) => pen.move_to(UPPER, upper.x + x, upper.y + y),
            Scene::Scrolled(times) => upper.scroll(&mut pen, times),
        }
    }

    fn end(&self) -> u32 {
        let mut count = 0;
        // Nobody refuses anything here.
        let _ = self.each(&mut |at, _| {
            count = at + 1;
            Ok(())
        });
        count
    }
}

fn side(pixels: u32) -> i32 {
    pixels.min(aspis_raster::MAX_SIDE) as i32
}

fn all(pen: &mut Pen<'_>, screen: (i32, i32)) -> Result<(), Refused> {
    let (width, height) = screen;
    let sets = COLORS.map(|(_, color)| [Attribute::Fill(Ink::Color(color))]);
    let classes = COLORS.map(|(class, _)| [class]);
    let mut rules = [Rule {
        kind: None,
        id: None,
        classes: List::EMPTY,
        sets: List::EMPTY,
    }; COLORS.len()];
    for (rule, (class, set)) in rules.iter_mut().zip(classes.iter().zip(&sets)) {
        rule.classes = List::new(class);
        rule.sets = List::new(set);
    }
    pen.op(Op::Sheet(List::new(&rules)))?;
    pen.set(ROOT, Attribute::WhiteSpace(WhiteSpace::Pre))?;
    pen.set(ROOT, Attribute::FontSize(px(16)))?;

    let lower = Window::lower(screen);
    lower.draw(pen, "test picture 1", 'R')?;
    for (line, text) in (0..lower.lines()).zip(SAID) {
        lower.line(pen, LOWER + SAYS + line as Handle, line, text)?;
    }
    let upper = Window::upper(screen);
    upper.draw(pen, "test picture 2", 'I')?;
    for line in 0..upper.lines() {
        upper.numbered(pen, line)?;
    }

    // The row at the bottom: input, alarm and output.
    let top = height - BAR;
    let input = 486 + (width - 1024) * 70 / 256;
    let alarm = input + 52;
    pen.frame(10, (0, top, input + 1, BAR), BLUE)?;
    pen.frame(20, (input, top, 53, BAR), RED)?;
    pen.frame(30, (alarm, top, width - alarm, BAR), GREEN)?;
    pen.text(40, ROOT, (TEXT.0, top + NAME.1), None, "Command:")?;
    let (right, down, wide, high, edge) = INPUT_BOX;
    let (x, y) = (input - right, top + down);
    if x > TEXT.0 + 9 * CELL.0 {
        pen.rect(41, ROOT, (x, y, wide, high), BLUE.dark)?;
        let inner = (x + edge, y + edge, wide - 2 * edge, high - 2 * edge);
        pen.rect(42, ROOT, inner, BLUE.pale)?;
        pen.text(43, ROOT, (x + 9, top + NAME.1), None, "I")?;
    }

    // The bar, which nothing but the pointer lies over.
    pen.rect(50, ROOT, (0, 0, width, BAR), BLUE.pale)?;
    let words = "ASPIS   A TEST PICTURE";
    pen.text(51, ROOT, (NAME.0, NAME.1), None, words)?;

    // Its tip on the upper window's title.
    pen.op(Op::Create {
        element: POINT,
        kind: Kind::Group,
    })?;
    let (x, y) = (upper.x + upper.width / 2, upper.y + TITLE.1 + TITLE.2 / 2);
    pen.move_to(POINT, x - TIP.0, y - TIP.1)?;
    pen.path(2, POINT, &EDGE, WHITE)?;
    pen.path(3, POINT, &ARROW, POINTER)?;
    pen.insert(POINT, ROOT)
}

/// A window, by its place on the screen.
struct Window {
    element: Handle,
    pair: Pair,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

impl Window {
    fn lower((width, height): (i32, i32)) -> Self {
        let room = height - 2 * BAR;
        Self {
            element: LOWER,
            pair: BROWN,
            x: width / 20,
            y: BAR + room / 20,
            width: width * 11 / 20,
            height: room * 3 / 4,
        }
    }

    fn upper((width, height): (i32, i32)) -> Self {
        let room = height - 2 * BAR;
        Self {
            element: UPPER,
            pair: GREEN,
            x: width * 7 / 20,
            y: BAR + room / 4,
            width: width * 3 / 5,
            height: room * 7 / 10,
        }
    }

    /// It is high enough for the strip at its lower side.
    fn has_input(&self) -> bool {
        self.height > TEXT.1 + DIVIDE
    }

    /// The lines of its text.
    fn lines(&self) -> i32 {
        ((self.height - TEXT.1 - DIVIDE) / CELL.1).max(0)
    }

    /// How many letters fit in a line.
    fn columns(&self) -> usize {
        ((self.width - 2 * TEXT.0) / CELL.0).max(0) as usize
    }

    fn draw(&self, pen: &mut Pen<'_>, name: &str, mode: char) -> Result<(), Refused> {
        let (width, height, own) = (self.width, self.height, self.element);
        let Pair { pale, dark } = self.pair;
        pen.op(Op::Create {
            element: own,
            kind: Kind::Group,
        })?;
        pen.move_to(own, self.x, self.y)?;
        pen.rect(own + 1, own, (0, 0, width, height), pale)?;
        // The frame begins below the first two rows.
        let (left, down, high) = TITLE;
        pen.rect(own + 2, own, (0, down, 1, height - down), dark)?;
        pen.rect(own + 3, own, (width - 1, down, 1, height - down), dark)?;
        pen.rect(own + 4, own, (0, height - 1, width, 1), dark)?;
        pen.rect(own + 5, own, (left, down, width - 2 * left, high), dark)?;
        let has_boxes = width > BOXES[0] + NAME.0;
        let end = if has_boxes { BOXES[0] } else { TITLE.0 };
        let room = (width - end - NAME.0) / CELL.0;
        let name = start(name, room.max(0) as usize);
        pen.text(own + 6, own, NAME, Some(WHITE), name)?;
        if has_boxes {
            for (from_right, element) in BOXES.into_iter().zip(own + 10..) {
                let (y, wide, high) = BOX;
                let x = width - from_right;
                pen.rect(element, own, (x, y, wide, high), pale)?;
            }
            let at = (width - BOXES[0] + IN_BOX, NAME.1);
            let mut letter = [0; 4];
            pen.text(own + 20, own, at, None, mode.encode_utf8(&mut letter))?;
        }
        if self.has_input() {
            let y = height - DIVIDE;
            pen.rect(own + 30, own, (0, y, width, 1), dark)?;
            pen.text(own + TYPED, own, (TEXT.0, y + INPUT), None, "")?;
        }
        let lines = own + LINES;
        pen.op(Op::Create {
            element: lines,
            kind: Kind::Group,
        })?;
        pen.insert(lines, own)?;
        pen.insert(own, ROOT)
    }

    fn line(
        &self,
        pen: &mut Pen<'_>,
        element: Handle,
        line: i32,
        text: &str,
    ) -> Result<(), Refused> {
        let at = (TEXT.0, TEXT.1 + STAND + line * CELL.1);
        let text = start(text, self.columns());
        pen.text(element, self.element + LINES, at, None, text)
    }

    /// A line that tells its number.
    fn numbered(&self, pen: &mut Pen<'_>, line: i32) -> Result<(), Refused> {
        let mut text = Few::default();
        // It has room for more than this.
        let _ = write!(text, "Line {} of a test picture", line + 1);
        self.line(pen, LINE + line as Handle, line, text.text())
    }

    /// The first line goes, the others go up, and a new one comes.
    fn scroll(&self, pen: &mut Pen<'_>, times: u32) -> Result<(), Refused> {
        let lines = self.lines();
        // No picture of a test goes on for so long.
        let times = times.clamp(1, 20_000) as i32;
        if lines == 0 {
            return Ok(());
        }
        pen.op(Op::Remove {
            element: LINE + times as Handle - 1,
        })?;
        pen.move_to(self.element + LINES, 0, -times * CELL.1)?;
        self.numbered(pen, lines + times - 1)
    }
}

/// Whoever takes the operations, and how many it has taken.
struct Pen<'t> {
    take: &'t mut dyn FnMut(u32, Op<'_>) -> Result<(), Refused>,
    at: u32,
}

impl Pen<'_> {
    fn op(&mut self, op: Op<'_>) -> Result<(), Refused> {
        (self.take)(self.at, op)?;
        self.at += 1;
        Ok(())
    }

    fn set(&mut self, element: Handle, value: Attribute<'_>) -> Result<(), Refused> {
        self.op(Op::Set { element, value })
    }

    fn insert(&mut self, element: Handle, into: Handle) -> Result<(), Refused> {
        let before = None;
        self.op(Op::Insert {
            element,
            into,
            before,
        })
    }

    fn class(&mut self, element: Handle, class: u32) -> Result<(), Refused> {
        self.set(element, Attribute::Class(List::new(&[class])))
    }

    fn move_to(&mut self, element: Handle, x: i32, y: i32) -> Result<(), Refused> {
        let to = [Step::Translate(px(x), px(y))];
        self.set(element, Attribute::Transform(List::new(&to)))
    }

    /// At a place and in a size. None at all without a size.
    fn rect(
        &mut self,
        element: Handle,
        into: Handle,
        (x, y, width, height): (i32, i32, i32, i32),
        class: u32,
    ) -> Result<(), Refused> {
        if width <= 0 || height <= 0 {
            return Ok(());
        }
        let kind = Kind::Rect;
        self.op(Op::Create { element, kind })?;
        self.set(element, Attribute::X(px(x)))?;
        self.set(element, Attribute::Y(px(y)))?;
        self.set(element, Attribute::Width(px(width)))?;
        self.set(element, Attribute::Height(px(height)))?;
        self.class(element, class)?;
        self.insert(element, into)
    }

    /// A small window: its frame, and its ground a pixel further in.
    fn frame(
        &mut self,
        element: Handle,
        (x, y, width, height): (i32, i32, i32, i32),
        pair: Pair,
    ) -> Result<(), Refused> {
        self.rect(element, ROOT, (x, y, width, height), pair.dark)?;
        let inner = (x + 1, y + 1, width - 2, height - 2);
        self.rect(element + 1, ROOT, inner, pair.pale)
    }

    fn text(
        &mut self,
        element: Handle,
        into: Handle,
        (x, y): (i32, i32),
        class: Option<u32>,
        text: &str,
    ) -> Result<(), Refused> {
        let kind = Kind::Text;
        self.op(Op::Create { element, kind })?;
        self.set(element, Attribute::X(px(x)))?;
        self.set(element, Attribute::Y(px(y)))?;
        if let Some(class) = class {
            self.class(element, class)?;
        }
        self.op(Op::Text { element, text })?;
        self.insert(element, into)
    }

    /// A closed shape, whose corners are in tenths of a pixel.
    fn path<const N: usize>(
        &mut self,
        element: Handle,
        into: Handle,
        corners: &[(i32, i32); N],
        class: u32,
    ) -> Result<(), Refused> {
        let kind = Kind::Path;
        let tenth = |v: i32| Num::from_raw((v * 4096 + 5) / 10);
        let mut first = true;
        let segments = corners.map(|(x, y)| {
            let to = Point::new(tenth(x), tenth(y));
            if core::mem::take(&mut first) {
                Segment::Move(to)
            } else {
                Segment::Line(to)
            }
        });
        self.op(Op::Create { element, kind })?;
        // A fill closes it.
        self.set(element, Attribute::Path(List::new(&segments)))?;
        self.class(element, class)?;
        self.insert(element, into)
    }
}

/// A whole number of pixels. No place here is as far as the numbers' end.
fn px(pixels: i32) -> Num {
    Num::whole(pixels).unwrap_or(Num::ZERO)
}

/// The first letters of a text.
fn start(text: &str, letters: usize) -> &str {
    let end = text.char_indices().nth(letters);
    end.map_or(text, |(end, _)| text.get(..end).unwrap_or(""))
}

/// A short text, made without the heap.
#[derive(Default)]
struct Few {
    octets: [u8; 32],
    len: usize,
}

impl Few {
    fn text(&self) -> &str {
        let octets = self.octets.get(..self.len).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }
}

impl Write for Few {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        let to = self.octets.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
