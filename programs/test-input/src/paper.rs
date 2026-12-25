// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lines of `show` on the screen, for a person at QEMU's window. The
//! kernel's console has the kernel's own records alone (ADR 0042, rule 4), so
//! the program claims the display from `bootfb` and draws them itself, with the
//! console's letters and colors.
//!
//! **Nothing scrolls:** a copy of the whole screen would take most of a second.
//! After the last row the lines go on at the top, over the oldest, and an empty
//! row follows the newest.
//!
//! The log has all of it too, so without a screen the program goes on.

use core::fmt::{self, Write};

use aspis_driver::Process;
use aspis_session::Binder;
use glyph_atlas::Atlas;

use crate::display::{Display, Rect};
use crate::screen::{Canvas, Size, pixel};

/// `cargo xtask` makes the letters from the fonts, and says where they are.
static LETTERS: &[u8] = include_bytes!(concat!(env!("ASPIS_ATLAS_DIR"), "/atlas-24.bin"));

/// The kernel console's colors (`kernel/src/console.rs`).
const GROUND: [u8; 3] = [0x14, 0x18, 0x1f];
const TEXT: [u8; 3] = [0xd8, 0xde, 0xe9];
const WARNING: [u8; 3] = [0xe8, 0xa8, 0x38];

/// What stands at the top. A screen of 800 pixels has room for 72 letters.
const HEAD: [([u8; 3], &str); 4] = [
    (TEXT, "ASPIS: which keys arrive here?"),
    (
        WARNING,
        "All that is pressed is shown and logged: type no passphrase.",
    ),
    (
        TEXT,
        "Press F1 to F12 alone, then with Shift, Control and Option.",
    ),
    (
        TEXT,
        "Hold a letter for five seconds. Close the window to end.",
    ),
];
/// The first row of the lines: one is left free under those.
const FIRST: u32 = HEAD.len() as u32 + 1;

/// The most octets of a line. The rest is cut off.
const LINE: usize = 200;

/// A row of letters is drawn by rows of so many pixels at most.
const WIDEST: usize = 2_048;

pub struct Paper<'c> {
    display: Display<'c>,
    canvas: Canvas,
    buffer: u32,
    letters: Atlas<'static>,
    /// The letters in a row, and the rows.
    columns: usize,
    rows: u32,
    /// Where the next line goes.
    next: u32,
}

impl<'c> Paper<'c> {
    /// Claims the screen and draws the head, or says why not in the log.
    pub fn open(p: &mut Process<'c, '_>) -> Option<Paper<'c>> {
        let size = Size::of(p);
        let canvas = Canvas::make(p, size);
        let mut display = Display::open(&mut Binder::new(p.caller, p.named("display")));
        if let Err(e) = display.claim() {
            aspis_driver::say!(p, "no screen: {e:?}");
            return None;
        }
        let letters = match Atlas::parse(LETTERS) {
            Ok(a) => a,
            Err(e) => panic!("the letters: {e:?}"),
        };
        let width = u32::from(letters.cell_width());
        let height = u32::from(letters.cell_height());
        let mut paper = Paper {
            buffer: canvas.import(&mut display, &canvas.memory),
            display,
            canvas,
            letters,
            columns: (size.width / width) as usize,
            rows: size.height / height,
            next: FIRST,
        };
        assert!(paper.rows > FIRST + 2, "a screen without room");
        let ground = pixel(size.format, GROUND);
        paper.canvas.draw(size.height, |_, _| ground);
        for (row, (ink, text)) in (0..).zip(HEAD) {
            paper.row(row, ink, text);
        }
        paper.shows(&[size.whole()]).then_some(paper)
    }

    /// Adds a line, on as many rows as it needs. Whether the screen still is
    /// this program's.
    pub fn add(&mut self, line: impl fmt::Display) -> bool {
        let mut text = Text {
            octets: [0; LINE],
            len: 0,
        };
        // What has no room is cut off.
        let _ = write!(text, "{line}");
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let end = rest.char_indices().nth(self.columns);
            let (now, later) = rest.split_at(end.map_or(rest.len(), |(at, _)| at));
            rest = later;
            let (row, empty) = (self.next, self.after(self.next));
            self.row(row, TEXT, now);
            self.row(empty, TEXT, "");
            self.next = empty;
            if !self.shows(&[self.place(row), self.place(empty)]) {
                return false;
            }
        }
        true
    }

    fn after(&self, row: u32) -> u32 {
        match row + 1 {
            next if next < self.rows => next,
            _ => FIRST,
        }
    }

    /// Where a row is on the screen.
    fn place(&self, row: u32) -> Rect {
        let height = u32::from(self.letters.cell_height());
        Rect {
            y: row * height,
            ..self.canvas.size.top(height)
        }
    }

    /// Draws a row, without what it had before.
    fn row(&self, row: u32, ink: [u8; 3], text: &str) {
        let (width, format) = (self.letters.cell_width().into(), self.canvas.size.format);
        let Rect { y, height, .. } = self.place(row);
        for down in 0..height {
            let mut line = [pixel(format, GROUND); WIDEST];
            for (cell, c) in line.chunks_exact_mut(width).zip(text.chars()) {
                let covers = self.letters.glyph_or_replacement(c);
                let covers = covers.chunks_exact(width).nth(down as usize);
                for (to, &part) in cell.iter_mut().zip(covers.unwrap_or(&[])) {
                    *to = pixel(format, blend(GROUND, ink, part));
                }
            }
            let line = line.get(..self.canvas.size.width as usize).unwrap_or(&[]);
            self.canvas.write(0, y + down, line.as_flattened());
        }
    }

    /// Has the driver copy these parts. False if it can't any more.
    fn shows(&mut self, damage: &[Rect]) -> bool {
        self.display.present(self.buffer, damage).is_ok()
    }
}

/// `t` parts in 255 of `to`, and the rest of `from`, as the kernel's console
/// has it.
fn blend(from: [u8; 3], to: [u8; 3], t: u8) -> [u8; 3] {
    let t = u32::from(t);
    let mix =
        |(from, to): (u8, u8)| ((u32::from(from) * (255 - t) + u32::from(to) * t) / 255) as u8;
    let ([r, g, b], [x, y, z]) = (from, to);
    [(r, x), (g, y), (b, z)].map(mix)
}

/// A line in the making.
struct Text {
    octets: [u8; LINE],
    len: usize,
}

impl Text {
    fn as_str(&self) -> &str {
        let octets = self.octets.get(..self.len).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("?")
    }
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let to = self.octets.get_mut(self.len..self.len + s.len());
        to.ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}
