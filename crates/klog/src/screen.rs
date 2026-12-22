// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where the kernel console's text goes, and which record each row of it
//! came from (C24; ADR 0080, rule 7; ADR 0042, rule 6). It holds no pixels:
//! `kernel/src/console.rs` draws what [`Screen::put`] says.
//!
//! **What is on the screen.** Each text row remembers the ring position of
//! the record on it and the line of that record. A line end or a wrap
//! starts the record's next line. When the kernel hands the display over,
//! [`Screen::on_screen`] says which record's which line is on the first text
//! row, and whoever draws from then on lays the same text out again from the
//! ring with [`replay`].
//!
//! **The rule that [`replay`] rests on:** from the first record on the
//! screen on, the kernel drew every record of its own at or above the
//! console's level, and nothing else. `kernel/src/log.rs`'s `log` keeps it:
//! a server's record never shows on the screen (ADR 0042, rule 4), and only
//! tests push a record without drawing it.
//!
//! **Nothing here panics, whatever the fields hold.** A panic can interrupt
//! a draw at any point, and the panic path then draws with the same
//! [`Screen`]; a second panic there would leave no picture. So nothing is
//! indexed without `get`, sums saturate, and the panic path puts the whole
//! state back with [`Screen::reset`] before it writes. The fields are public
//! because no code relies on what they hold.

use crate::{HEADER, Level, MAX_SIZE, USER_TAG};

/// The records that the largest ring can hold: the most that [`replay`]
/// reads, whatever its reader gives it.
pub const MAX_RECORDS: usize = MAX_SIZE / HEADER;

/// The size of a console in characters, and its cursor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub columns: u32,
    pub rows: u32,
    /// The first text row. The rows above it hold the title and the logo,
    /// and never scroll.
    pub top: u32,
    pub column: u32,
    pub row: u32,
}

/// What one character does ([`Layout::put`]), in the order it is done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Put {
    /// The line ended before the character: a line end, or a wrap.
    pub line_end: bool,
    /// The text rows move up by one, and the last becomes empty.
    pub scroll: bool,
    /// The column and the row to draw the character at, if it is drawn.
    pub at: Option<(u32, u32)>,
}

impl Layout {
    /// An empty console of this size. The last row is always a text row.
    pub fn new(columns: u32, rows: u32, top: u32) -> Self {
        let top = top.min(rows.saturating_sub(1));
        Layout {
            columns,
            rows,
            top,
            column: 0,
            row: top,
        }
    }

    /// Moves to the next line's start, and returns whether the text has to
    /// scroll for it.
    fn end_line(&mut self) -> bool {
        self.column = 0;
        let next = self.row.saturating_add(1);
        if next < self.rows {
            self.row = next;
            return false;
        }
        true
    }

    /// Takes the next character of the text.
    pub fn put(&mut self, c: char) -> Put {
        let mut put = Put::default();
        match c {
            '\n' => {
                put.line_end = true;
                put.scroll = self.end_line();
            }
            '\r' => self.column = 0,
            _ => {
                if self.column >= self.columns {
                    put.line_end = true;
                    put.scroll = self.end_line();
                }
                put.at = Some((self.column, self.row));
                self.column = self.column.saturating_add(1);
            }
        }
        put
    }
}

/// The record that a text row's first character belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowStart {
    /// The record's ring position.
    pub at: u64,
    /// The line in it, from 0, as the console broke it into lines.
    pub line: u32,
    /// Whether a record has reached the row.
    pub used: bool,
}

impl RowStart {
    /// A row that no record has reached.
    pub const UNUSED: RowStart = RowStart {
        at: 0,
        line: 0,
        used: false,
    };

    /// The row after this one, in the same record.
    fn next_line(self) -> RowStart {
        RowStart {
            line: self.line.saturating_add(1),
            ..self
        }
    }
}

/// What is on the screen when the kernel stops drawing
/// ([`Screen::on_screen`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnScreen {
    /// The ring position of the record on the first text row; the head's
    /// when nothing has been drawn.
    pub position: u64,
    /// The line of it that is on that row. It is one past the record's last
    /// line when the row holds only the empty line after it.
    pub line: u32,
    pub columns: u32,
    pub rows: u32,
    /// The first text row ([`Layout::top`]).
    pub first_row: u32,
    pub cursor_column: u32,
    pub cursor_row: u32,
}

/// The console's layout, and where each of its text rows came from (module
/// docs).
pub struct Screen<'a> {
    pub layout: Layout,
    /// The place in `starts` of the first text row. A scroll moves it by
    /// one, so nothing is copied.
    pub first: usize,
    /// A place for each text row, and at least one for each row.
    pub starts: &'a mut [RowStart],
}

impl<'a> Screen<'a> {
    /// An empty console of this size, with at most as many rows as `starts`
    /// has places.
    pub fn new(columns: u32, rows: u32, top: u32, starts: &'a mut [RowStart]) -> Self {
        let mut s = Screen {
            layout: Layout::default(),
            first: 0,
            starts,
        };
        s.reset(columns, rows, top);
        s
    }

    /// Puts everything back to an empty console of this size, whatever was
    /// there: nothing of the old state is read.
    pub fn reset(&mut self, columns: u32, rows: u32, top: u32) {
        let places = u32::try_from(self.starts.len()).unwrap_or(u32::MAX);
        self.layout = Layout::new(columns, rows.min(places), top);
        self.first = 0;
        self.starts.fill(RowStart::UNUSED);
    }

    /// The place in `starts` of row `row`.
    fn place(&self, row: u32) -> Option<usize> {
        let rows = self.layout.rows.checked_sub(self.layout.top)? as usize;
        let first = self.first.checked_rem(rows)?;
        let below = row.checked_sub(self.layout.top)? as usize;
        first
            .checked_add(below.checked_rem(rows)?)?
            .checked_rem(rows)
    }

    /// Where row `row`'s text came from.
    fn start(&self, row: u32) -> RowStart {
        self.place(row)
            .and_then(|i| self.starts.get(i).copied())
            .unwrap_or(RowStart::UNUSED)
    }

    fn set_start(&mut self, row: u32, start: RowStart) {
        if let Some(place) = self.place(row).and_then(|i| self.starts.get_mut(i)) {
            *place = start;
        }
    }

    /// The text from here on is that of the record at ring position `at`,
    /// from its first line. The record before it ended with a line end, so
    /// the cursor is at a row's start.
    pub fn record(&mut self, at: u64) {
        let start = RowStart {
            at,
            line: 0,
            used: true,
        };
        self.set_start(self.layout.row, start);
    }

    /// Takes the next character of the record's text, and says what to draw.
    /// Text with no record, as the panic path's, is laid out the same.
    pub fn put(&mut self, c: char) -> Put {
        let row = self.layout.row;
        let put = self.layout.put(c);
        if put.line_end {
            let start = self.start(row);
            if put.scroll {
                self.first = self
                    .first
                    .saturating_add(1)
                    .checked_rem(self.layout.rows.saturating_sub(self.layout.top) as usize)
                    .unwrap_or(0);
            }
            if start.used {
                self.set_start(self.layout.row, start.next_line());
            }
        }
        put
    }

    /// Text rows below the cursor's: how many more lines fit before the
    /// console scrolls.
    pub fn rows_left(&self) -> u32 {
        let next = self.layout.row.saturating_add(1);
        self.layout.rows.saturating_sub(next)
    }

    /// What is on the screen, between two records. `head` is the ring's
    /// head, where the next record goes: with nothing drawn yet, that is the
    /// first record to lay out.
    pub fn on_screen(&self, head: u64) -> OnScreen {
        let l = self.layout;
        let start = self.start(l.top);
        let (position, line) = if start.used {
            (start.at, start.line)
        } else {
            (head, 0)
        };
        OnScreen {
            position,
            line,
            columns: l.columns,
            rows: l.rows,
            first_row: l.top,
            cursor_column: l.column,
            cursor_row: l.row,
        }
    }
}

/// A record as [`replay`] reads it, from `log_ring/read` or from the ring
/// itself ([`crate::Ring::next`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item<G, T> {
    pub level: Level,
    pub tag: G,
    pub text: T,
    /// The record's end, the position to read from next.
    pub position: u64,
    /// Whether records before it, from the position asked for, were lost.
    pub lost: bool,
}

/// Where [`replay`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// The position of the next record, not yet read.
    pub position: u64,
    /// The console after the last one.
    pub layout: Layout,
}

/// Lays the ring's text out again as the kernel drew it, from the first
/// record on the screen to the ring's head, records written since the
/// hand-over included (module docs). It starts with every text row empty.
///
/// `level` is the console's: a record below it was never drawn. `next(p)`
/// reads the record at `p`, or the oldest if the ring has dropped it, and
/// gives none at the head. `draw(put, c)` draws one character.
///
/// When the ring has dropped the first record, because servers' records
/// filled it, the text starts at the oldest that is left: it lacks what was
/// at the top, and is right below that.
///
/// It reads at most [`MAX_RECORDS`] records, and stops at one that doesn't
/// move on.
pub fn replay<G: AsRef<str>, T: AsRef<str>>(
    screen: &OnScreen,
    level: Level,
    mut next: impl FnMut(u64) -> Option<Item<G, T>>,
    mut draw: impl FnMut(Put, char),
) -> End {
    let mut layout = Layout::new(screen.columns, screen.rows, screen.first_row);
    let mut position = screen.position;
    let mut skip = screen.line;
    for _ in 0..MAX_RECORDS {
        let Some(item) = next(position) else { break };
        if item.position <= position {
            break;
        }
        position = item.position;
        // The lines that had scrolled away are the first record's only.
        let mut skipped = if item.lost { 0 } else { skip };
        skip = 0;
        if item.level < level || item.tag.as_ref().starts_with(USER_TAG) {
            continue;
        }
        // Those lines end where the console would end them, on a row of
        // their own that nobody draws.
        let mut above = Layout::new(screen.columns, 1, 0);
        for c in item.text.as_ref().chars().chain(['\n']) {
            if skipped > 0 {
                let put = above.put(c);
                skipped -= u32::from(put.line_end);
                // A character that wrapped is the next line's first.
                if skipped > 0 || put.at.is_none() {
                    continue;
                }
            }
            draw(layout.put(c), c);
        }
    }
    End { position, layout }
}
