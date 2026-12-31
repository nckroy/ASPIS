// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The screen of a serial console: the lines of the log, and under them the
//! line that somebody is typing.
//!
//! - **A line goes on at Enter,** whole. Until then Backspace takes back a
//!   character, and Control-U all of them.
//! - **It is shown as it is typed,** after `> `. When the log has more, the line
//!   makes room and is shown again under it. So long as nothing is typed, only
//!   the log goes out.
//! - **Only printable ASCII counts,** which is all that a command may have. What
//!   an arrow or a function key sends is dropped whole.
//! - **What is typed is always taken,** also when the computer doesn't read what
//!   is shown. Then some of that is lost, and never a line.

use aspis_boot::command::MAX_LINE;

use crate::usb_serial::Line;

/// To the line's start, and clears to its end.
const ERASE: &str = "\r\x1b[K";
const PROMPT: &str = "> ";
const BELL: &str = "\x07";
const ESCAPE: u8 = 0x1b;

/// Where in the octets of a key without a character they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Within {
    Nothing,
    /// After the escape character.
    Escape,
    /// After what begins a sequence that has an end of its own.
    Sequence,
}

/// The screen.
#[derive(Debug)]
pub struct Screen {
    /// The record that goes out, and what goes after it.
    record: Line,
    echo: Line,
    line: [u8; MAX_LINE],
    len: usize,
    within: Within,
    /// The last octet was a carriage return, whose line feed may follow.
    returned: bool,
    /// The line that is typed is the last on the screen.
    shown: bool,
}

impl Default for Screen {
    fn default() -> Self {
        Screen::new()
    }
}

impl Screen {
    pub const fn new() -> Screen {
        Screen {
            record: Line::new(),
            echo: Line::new(),
            line: [0; MAX_LINE],
            len: 0,
            within: Within::Nothing,
            returned: false,
            shown: false,
        }
    }

    /// Takes what was typed, and gives `enter` each line that it ends.
    pub fn typed(&mut self, octets: &[u8], mut enter: impl FnMut(&[u8])) {
        let mut changed = false;
        for &octet in octets {
            let returned = core::mem::take(&mut self.returned);
            match (self.within, octet) {
                (_, ESCAPE) => self.within = Within::Escape,
                (Within::Escape, b'[' | b'O') => self.within = Within::Sequence,
                (Within::Escape, _) => self.within = Within::Nothing,
                (Within::Sequence, 0x40..=0x7e) => self.within = Within::Nothing,
                // A line's end is never a part of one.
                (Within::Sequence, 0x20..=0x3f) => {}
                (_, b'\n') if returned => self.within = Within::Nothing,
                (_, b'\r' | b'\n') => {
                    self.within = Within::Nothing;
                    self.returned = octet == b'\r';
                    self.draw();
                    self.echo.push("\n");
                    enter(self.line.get(..self.len).unwrap_or(&[]));
                    (self.len, self.shown, changed) = (0, false, false);
                }
                (_, 0x08 | 0x7f) => {
                    self.len = self.len.saturating_sub(1);
                    changed = true;
                }
                // Control-U.
                (_, 0x15) => {
                    self.len = 0;
                    changed = true;
                }
                (_, b' '..=b'~') => match self.line.get_mut(self.len) {
                    Some(to) => {
                        *to = octet;
                        self.len += 1;
                        changed = true;
                    }
                    None => self.echo.push(BELL),
                },
                _ => self.within = Within::Nothing,
            }
        }
        if changed {
            self.draw();
        }
    }

    /// Nobody has the port open any more: what was typed without Enter is gone.
    pub fn closed(&mut self) {
        (self.len, self.shown) = (0, false);
        (self.within, self.returned) = (Within::Nothing, false);
        self.line.fill(0);
        self.echo.clear();
    }

    /// Whether there is something to send. `next` puts the log's next record
    /// into the line that it gets, and says whether there was one.
    pub fn more(&mut self, next: impl FnOnce(&mut Line) -> bool) -> bool {
        if !self.left().is_empty() {
            return true;
        }
        self.record.clear();
        if self.shown {
            self.record.push(ERASE);
        }
        if next(&mut self.record) {
            self.shown = false;
            return true;
        }
        self.record.clear();
        if self.len > 0 && !self.shown {
            self.draw();
        }
        !self.left().is_empty()
    }

    /// What goes out next: a record to its end before anything else.
    pub fn left(&self) -> &[u8] {
        match self.record.left() {
            [] => self.echo.left(),
            record => record,
        }
    }

    /// `n` octets of [`Screen::left`] have gone.
    pub fn went(&mut self, n: usize) {
        match self.record.left() {
            [] => self.echo.went(n),
            _ => self.record.went(n),
        }
    }

    fn draw(&mut self) {
        if self.echo.left().is_empty() {
            self.echo.clear();
        }
        let line = self.line.get(..self.len).unwrap_or(&[]);
        for part in [ERASE, PROMPT, core::str::from_utf8(line).unwrap_or("")] {
            self.echo.push(part);
        }
        self.shown = true;
    }
}
