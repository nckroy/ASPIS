// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The input line of a pad: a text of as many lines as somebody needs, a
//! prompt before it, the lines that wait for the program, and earlier ones to
//! bring back.
//!
//! **Only [`Input::enter`] hands anything over.** A line end that was pasted
//! never does, nor does anything that puts text here for a person:
//! [`paste`](Input::paste), [`bring`](Input::bring), [`again`](Input::again).
//!
//! There is no way to hide what is typed. A program can't ask for a
//! passphrase, and dm asks for one with a
//! [`SecretLine`](crate::secret::SecretLine). Since people type passphrases
//! into the wrong line, all of this is wiped when it ends.

use alloc::{collections::VecDeque, vec::Vec};
use core::{fmt, ops::Range};

use crate::{
    NoMemory, Refused,
    clean::{LineEnds, cleaned, one_line},
    cluster,
    edit::{Edit, Motion},
    limits::{self, PROMPT},
    rows::Layout,
    transcript::Transcript,
    wiped::Wiped,
};

/// Lines, the oldest first, and how many octets they have together.
struct Lines {
    all: VecDeque<Wiped>,
    octets: usize,
}

impl Lines {
    fn new(most: usize) -> Result<Self, NoMemory> {
        let mut all = VecDeque::new();
        all.try_reserve_exact(most.saturating_add(1))?;
        Ok(Self { all, octets: 0 })
    }

    fn memory(&self) -> usize {
        let lines: usize = self.all.iter().map(Wiped::memory).sum();
        self.all.capacity() * size_of::<Wiped>() + lines
    }

    /// There is room: no more than one past `most` are ever here.
    fn push(&mut self, line: Wiped) {
        self.octets += line.len();
        self.all.push_back(line);
    }

    fn pop(&mut self) -> Option<Wiped> {
        let line = self.all.pop_front()?;
        self.octets -= line.len();
        Some(line)
    }
}

/// See the [module](self).
pub struct Input {
    edit: Edit,
    prompt: Wiped,
    waiting: Lines,
    earlier: Lines,
    /// Which earlier line was brought back last, if the person is among them.
    among: Option<usize>,
    /// The text that was begun before that.
    begun: Wiped,
    room: limits::Input,
    /// Cells at the right that no row of it has.
    free: usize,
    /// How often the prompt or what waits changed.
    changes: u64,
}

impl Input {
    pub fn new(room: limits::Input) -> Result<Self, NoMemory> {
        Ok(Self {
            edit: Edit::new(&room)?,
            prompt: Wiped::new(),
            waiting: Lines::new(room.waiting)?,
            earlier: Lines::new(room.earlier)?,
            among: None,
            begun: Wiped::new(),
            room,
            free: 0,
            changes: 0,
        })
    }

    /// The text, its cursor and what a key would remove.
    pub fn edit(&self) -> &Edit {
        &self.edit
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        self.edit.memory()
            + self.prompt.memory()
            + self.waiting.memory()
            + self.earlier.memory()
            + self.begun.memory()
    }

    /// Most octets of the text.
    pub fn most(&self) -> usize {
        self.room.text
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    /// Sets what stands before the text: one line of at most [`PROMPT`]
    /// octets.
    pub fn set_prompt(&mut self, prompt: &[u8]) -> Result<(), Refused> {
        let line = one_line(prompt, PROMPT)?;
        if line.cut {
            return Err(Refused::TooLong);
        }
        self.prompt = line.text.into();
        self.changes += 1;
        Ok(())
    }

    /// How often anything changed that can be seen: the prompt, the text or
    /// what waits. The cursor isn't part of it.
    pub fn changes(&self) -> u64 {
        self.changes.wrapping_add(self.edit.changes())
    }

    /// So many cells at the right of its rows stay free, for what whoever draws
    /// it has there. Whether that is another number than before.
    pub(crate) fn leave_free(&mut self, columns: usize) -> bool {
        core::mem::replace(&mut self.free, columns) != columns
    }

    /// How the text is laid out behind its prompt, in a window of so many
    /// `columns`. `wraps` is [`INPUT_WRAPS`](crate::taste::INPUT_WRAPS) in a pad.
    pub fn layout(&self, columns: usize, wraps: bool) -> Layout {
        let columns = columns.saturating_sub(self.free);
        Layout::new(columns, cluster::width(&self.prompt, 0), wraps)
    }

    /// What a letter's key types.
    pub fn type_text(&mut self, text: &str) -> Result<(), Refused> {
        let text = Wiped::cleaned(text.as_bytes(), LineEnds::Marked, self.room.text)?;
        self.edit.insert_typed(&text)
    }

    /// A line end inside the text.
    pub fn new_line(&mut self) -> Result<(), Refused> {
        self.edit.insert("\n")
    }

    /// Puts a text in at the cursor, with its line ends. One that has no room
    /// is refused whole.
    pub fn paste(&mut self, text: &str) -> Result<(), Refused> {
        let text = Wiped::cleaned(text.as_bytes(), LineEnds::Kept, self.room.text)?;
        self.edit.insert(&text)
    }

    /// Puts a line of the transcript, or what a part of one names, in at the
    /// cursor. It is one line, whatever is in it.
    pub fn bring(&mut self, text: &str) -> Result<(), Refused> {
        let text = Wiped::cleaned(text.as_bytes(), LineEnds::Marked, self.room.text)?;
        self.edit.insert(&text)
    }

    /// Puts the newest earlier line in at the cursor, and says whether there is
    /// one.
    pub fn again(&mut self) -> Result<bool, Refused> {
        let Some(line) = self.earlier.all.back() else {
            return Ok(false);
        };
        self.edit.insert(line)?;
        Ok(true)
    }

    /// Removes whole characters. See [`Edit::reach`].
    pub fn remove(&mut self, range: Range<usize>) -> Result<(), Refused> {
        self.edit.remove(range)
    }

    /// Puts what completes a word in the place of `range`, and the cursor at
    /// `cursor` in it, as one change to take back. False, and nothing changed,
    /// if either isn't between two characters, or if `text` isn't one clean
    /// line: a mark in it would be something else than what was meant.
    pub fn complete(
        &mut self,
        range: Range<usize>,
        text: &str,
        cursor: usize,
    ) -> Result<bool, Refused> {
        let now = self.edit.text();
        let is_place = |at| cluster::is_boundary(now, at);
        if range.start > range.end
            || !is_place(range.start)
            || !is_place(range.end)
            || !text.is_char_boundary(cursor)
            || !cleaned(text.as_bytes(), LineEnds::Marked).eq(text.chars())
        {
            return Ok(false);
        }
        self.edit.exchange(range, text, cursor)?;
        Ok(true)
    }

    pub fn undo(&mut self) -> Result<bool, NoMemory> {
        let undone = self.edit.undo()?;
        if undone && self.edit.text() == self.begun.as_str() {
            // The text that was begun is back.
            self.begun.clear();
            self.among = None;
        }
        Ok(undone)
    }

    pub fn go(&mut self, motion: Motion) {
        self.edit.go(motion);
    }

    pub fn go_to(&mut self, at: usize) {
        self.edit.go_to(at);
    }

    /// To the row above, and from the first one to the earlier line. It says
    /// whether anything moved.
    pub fn up(&mut self, layout: Layout) -> Result<bool, Refused> {
        if self.edit.go_row(layout, false) {
            return Ok(true);
        }
        let older = self.among.unwrap_or(self.earlier.all.len()).checked_sub(1);
        let Some(line) = older.and_then(|nth| self.earlier.all.get(nth)) else {
            return Ok(false);
        };
        let begun = match self.among {
            None => Some(Wiped::of(self.edit.text())?),
            Some(_) => None,
        };
        self.edit.replace(line)?;
        if let Some(begun) = begun {
            self.begun = begun;
        }
        self.among = older;
        Ok(true)
    }

    /// To the row below, and from the last one to the next later line. Below
    /// the newest is the text that was begun.
    pub fn down(&mut self, layout: Layout) -> Result<bool, Refused> {
        if self.edit.go_row(layout, true) {
            return Ok(true);
        }
        let Some(among) = self.among else {
            return Ok(false);
        };
        match self.earlier.all.get(among + 1) {
            Some(line) => {
                self.edit.replace(line)?;
                self.among = Some(among + 1);
            }
            None => {
                self.edit.replace(&self.begun)?;
                self.begun.clear();
                self.among = None;
            }
        }
        Ok(true)
    }

    /// Hands over each line of the text, in order, and empties it. A line end
    /// at the very end begins no further line. If they can't all wait, none
    /// does, and the text stays.
    pub fn enter(&mut self) -> Result<(), Refused> {
        let text = self.edit.text();
        let text = text.strip_suffix('\n').unwrap_or(text);
        let count = text.split('\n').count();
        let octets = text.len() - (count - 1);
        if self.waiting.all.len() + count > self.room.waiting
            || self.waiting.octets + octets > self.room.waiting_octets
        {
            return Err(Refused::TooManyWait);
        }
        // All the memory first. There are few lines, or they were refused.
        let mut lines = Vec::new();
        lines.try_reserve_exact(count)?;
        for line in text.split('\n') {
            lines.push((Wiped::of(line)?, Wiped::of(line)?));
        }
        for (line, copy) in lines {
            self.waiting.push(line);
            self.remember(copy);
        }
        self.changes += 1;
        self.clear();
        Ok(())
    }

    /// Wipes the text that is being typed, with its way back. It isn't kept
    /// among the earlier lines, and those stay.
    pub fn clear(&mut self) {
        self.edit.clear();
        self.begun.clear();
        self.among = None;
    }

    /// Keeps an earlier line, unless it is empty or the newest one again.
    fn remember(&mut self, line: Wiped) {
        let newest = self.earlier.all.back().map_or("", |l| l.as_str());
        if line.is_empty() || newest == line.as_str() {
            return;
        }
        self.earlier.push(line);
        while self.earlier.all.len() > self.room.earlier
            || self.earlier.octets > self.room.earlier_octets
        {
            if self.earlier.pop().is_none() {
                break;
            }
        }
    }

    /// The lines that no program has taken yet, the oldest first.
    pub fn waiting(&self) -> impl DoubleEndedIterator<Item = &str> + ExactSizeIterator {
        self.waiting.all.iter().map(Wiped::as_str)
    }

    /// The program takes the next line that waits. Only now does it go into the
    /// transcript, behind the prompt, so that what the command before it wrote
    /// stays in one piece.
    pub fn read(&mut self, transcript: &mut Transcript) -> Option<Wiped> {
        let line = self.waiting.pop()?;
        self.changes += 1;
        transcript.enter(&self.prompt, &line);
        Some(line)
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Input")
            .field("edit", &self.edit)
            .field("waiting", &self.waiting.all.len())
            .field("earlier", &self.earlier.all.len())
            .finish()
    }
}
