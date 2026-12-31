// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pad and the window on it: a transcript, an input line below it, a cursor
//! that is in one of them, and all that a person does with them.
//!
//! A pad without an input line is only read, as the console's window is. Its
//! text cursor is nowhere until somebody moves it into the transcript.
//!
//! **What a person does** is an [`Action`], from the table of keys, a function
//! key of dm's or a command on dm's line, or it is a text that is typed.
//! **What a program does** is [`write`](Pad::write), [`replace`](Pad::replace),
//! [`read`](Pad::read) and [`set_prompt`](Pad::set_prompt). It moves no cursor,
//! takes nothing out of the input line but a line that was entered, and copies
//! nothing. It can complete that line ([`complete`](Pad::complete)). Whoever
//! holds the pad lets it do so only after a person has asked, and dm does.

use core::fmt;

use crate::{
    NoMemory, Refused,
    copied::{Copied, text_of, whole_end},
    edit::Reach,
    input::Input,
    limits,
    picture::{Area, Picture},
    search::{Direction, Search, Sought},
    taste::{Action, COPY_ENDS_MARK, is_copied, page},
    transcript::{NotReplaced, Place, Span, Transcript},
    view::{At, Marked, Size, View, Wraps},
    wiped::Wiped,
};

/// What came of something that a person did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// There was nothing to do, such as at the end of a text.
    Nothing,
    /// The picture can be another one.
    Changed,
    /// Lines were entered, and wait for the program.
    Entered,
    /// A search begins: [`Pad::search_on`].
    Searches,
    /// For dm: complete the word before the cursor.
    Complete,
    /// For dm: stop what the program does.
    Stop,
}

impl From<bool> for Done {
    fn from(moved: bool) -> Self {
        if moved { Done::Changed } else { Done::Nothing }
    }
}

/// See the [module](self).
pub struct Pad {
    transcript: Transcript,
    input: Option<Input>,
    view: View,
    search: Option<Search>,
}

impl Pad {
    /// Without a room for the input it is only read. `wraps` is [`Wraps::PAD`]
    /// in a pad of dm's.
    pub fn new(
        transcript: limits::Transcript,
        input: Option<limits::Input>,
        size: Size,
        wraps: Wraps,
    ) -> Result<Self, NoMemory> {
        let mut pad = Self {
            transcript: Transcript::new(transcript)?,
            input: input.map(Input::new).transpose()?,
            view: View::new(size, wraps),
            search: None,
        };
        pad.fit();
        Ok(pad)
    }

    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    pub fn input(&self) -> Option<&Input> {
        self.input.as_ref()
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    /// How much memory it has beside itself.
    pub fn memory(&self) -> usize {
        self.transcript.memory()
            + self.input.as_ref().map_or(0, Input::memory)
            + self.search.as_ref().map_or(0, Search::memory)
    }

    /// What the window shows. For [`Shown`](crate::shown::Shown).
    pub fn picture(&self) -> Result<Picture<'_>, NoMemory> {
        Picture::new(&self.transcript, self.input.as_ref(), &self.view)
    }

    pub fn resize(&mut self, size: Size) {
        self.view
            .resize(size, &self.transcript, self.input.as_ref());
    }

    /// So many cells at the right of the input's rows stay free, whatever is
    /// typed, for what whoever draws the pad has there. The transcript isn't
    /// changed. Whether that is another number than before.
    pub fn leave_free(&mut self, columns: usize) -> bool {
        let input = self.input.as_mut();
        let is_other = input.is_some_and(|input| input.leave_free(columns));
        if is_other {
            self.fit();
        }
        is_other
    }

    fn fit(&mut self) {
        self.view.fit(&self.transcript, self.input.as_ref());
    }

    // What programs and dm do.

    /// Something is written, and the view is told.
    fn output<T>(&mut self, change: impl FnOnce(&mut Transcript, &mut Option<Input>) -> T) -> T {
        let before = self.view.before(&self.transcript);
        let result = change(&mut self.transcript, &mut self.input);
        self.view.after(&self.transcript, before);
        result
    }

    /// See [`Transcript::write`].
    pub fn write(&mut self, spans: &[Span<'_>]) -> u64 {
        self.output(|transcript, _| transcript.write(spans))
    }

    /// See [`Transcript::replace`]. What is marked there is marked no longer.
    pub fn replace(&mut self, from: u64, lines: &[&[Span<'_>]]) -> Result<(), NotReplaced> {
        let before = self.view.before(&self.transcript);
        self.transcript.replace(from, lines)?;
        self.view.replaced(from);
        self.view.after(&self.transcript, before);
        Ok(())
    }

    /// See [`Transcript::from_dm`]: for dm alone.
    pub fn from_dm(&mut self, spans: &[Span<'_>]) -> u64 {
        self.output(|transcript, _| transcript.from_dm(spans))
    }

    /// The program takes the next line that waits. See [`Input::read`].
    pub fn read(&mut self) -> Option<Wiped> {
        self.input.as_ref()?.waiting().next()?;
        let line = self.output(|transcript, input| input.as_mut()?.read(transcript));
        self.fit();
        line
    }

    /// See [`Input::set_prompt`].
    pub fn set_prompt(&mut self, prompt: &[u8]) -> Result<(), Refused> {
        let input = self.input.as_mut().ok_or(Refused::OnlyRead)?;
        input.set_prompt(prompt)?;
        self.fit();
        Ok(())
    }

    /// The program completes what is being typed. See [`Input::complete`]. False
    /// as well if the person has gone into the transcript, since no program
    /// moves the cursor out of there.
    pub fn complete(
        &mut self,
        range: core::ops::Range<usize>,
        text: &str,
        cursor: usize,
    ) -> Result<bool, Refused> {
        match self.view.at() {
            At::Transcript(_) => Ok(false),
            At::Input => self.change(|input| input.complete(range, text, cursor)),
        }
    }

    // What a person does.

    /// A change of the input line. The cursor goes there. If it is refused,
    /// nothing changed.
    fn change<T>(
        &mut self,
        change: impl FnOnce(&mut Input) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        let input = self.input.as_mut().ok_or(Refused::OnlyRead)?;
        let before = input.changes();
        let done = change(input)?;
        let changed = input.changes() != before;
        self.view.leave_transcript();
        if changed {
            self.view.clear_mark();
        }
        self.fit();
        Ok(done)
    }

    /// What a letter's key types goes into the input line, wherever the cursor
    /// was. A search that is running ends.
    pub fn type_text(&mut self, text: &str) -> Result<(), Refused> {
        self.stop_search();
        self.change(|input| input.type_text(text))
    }

    /// Wipes what is typed in the input line, and nobody can undo that. The
    /// cursor goes there. For dm, when a person leaves its own line.
    pub fn clear_input(&mut self) {
        // Nothing here is ever refused, but where there is no input line.
        let _ = self.change(|input| {
            input.clear();
            Ok(())
        });
    }

    /// Puts what the text under the cursor names into the input line, and does
    /// nothing with it. In the input line, or where nothing is named, it does
    /// nothing. A search that is running ends.
    pub fn choose(&mut self) -> Result<Done, Refused> {
        self.stop_search();
        let input = self.input.as_mut().ok_or(Refused::OnlyRead)?;
        let Some(named) = named(&self.transcript, &self.view) else {
            return Ok(Done::Nothing);
        };
        input.bring(named)?;
        self.change(|_| Ok(Done::Changed))
    }

    /// What the text under the cursor names, in the transcript.
    pub fn named(&self) -> Option<&str> {
        named(&self.transcript, &self.view)
    }

    /// Puts the cursor to a cell of the window, or to the nearest place. The
    /// row counts from the first that this part of the window shows.
    pub fn point(&mut self, area: Area, row: usize, column: usize) -> Done {
        self.stop_search();
        match (area, &mut self.input) {
            (Area::Input, Some(input)) => {
                input.go_to(self.view.input_place_in(input, row, column));
                self.view.leave_transcript();
                self.fit();
                Done::Changed
            }
            (Area::Input, None) => Done::Nothing,
            (Area::Transcript, _) => {
                let place = self.view.place_in(&self.transcript, row, column);
                self.view.go_to(&self.transcript, place).into()
            }
        }
    }

    /// Does what a key or a command says. `copied` is dm's, for all its pads.
    /// A search that is running ends.
    pub fn act(&mut self, action: Action, copied: &mut Copied) -> Result<Done, Refused> {
        let searched = self.stop_search();
        let of_transcript = matches!(self.view.at(), At::Transcript(_));
        let scroll = |n: i32, rows: usize| i64::from(n).saturating_mul(rows as i64);
        Ok(match action {
            // It runs nothing that the person didn't look at.
            Action::Enter if of_transcript => return self.leave(),
            Action::Enter => {
                self.change(Input::enter)?;
                Done::Entered
            }
            Action::NewLine => {
                self.change(Input::new_line)?;
                Done::Changed
            }
            Action::Go(motion) if of_transcript => self.view.go(&self.transcript, motion).into(),
            Action::Go(motion) => match &mut self.input {
                Some(input) => {
                    let before = input.edit().cursor();
                    input.go(motion);
                    let moved = input.edit().cursor() != before;
                    self.fit();
                    moved.into()
                }
                None => Done::Nothing,
            },
            Action::Up if of_transcript => self.view.go_row(&self.transcript, false).into(),
            Action::Down if of_transcript => {
                if !self.view.go_row(&self.transcript, true) {
                    self.view.leave_transcript();
                }
                Done::Changed
            }
            Action::Up if self.input.is_none() => {
                self.view.enter_transcript(&self.transcript).into()
            }
            Action::Down if self.input.is_none() => Done::Nothing,
            Action::Up | Action::Down => {
                let (columns, wraps) = (self.view.size().columns, self.view.wraps().input);
                self.change(|input| {
                    let layout = input.layout(columns, wraps);
                    if action == Action::Up {
                        input.up(layout)
                    } else {
                        input.down(layout)
                    }
                })?
                .into()
            }
            Action::Remove(_) | Action::Cut if of_transcript => return Err(Refused::OnlyRead),
            Action::Remove(reach) => {
                let input = self.input.as_ref().ok_or(Refused::OnlyRead)?;
                let range = input.edit().reach(reach);
                self.remove(range, is_copied(reach).then_some(copied))?
            }
            Action::Cut => {
                let input = self.input.as_ref().ok_or(Refused::OnlyRead)?;
                let range = match self.view.marked(Some(input)) {
                    Some(Marked::Input(range)) => range,
                    _ => input.edit().reach(Reach::ToLineEnd),
                };
                let done = self.remove(range, Some(copied))?;
                self.end_mark();
                done
            }
            // Without a mark it would take something else than was marked.
            Action::Copy if self.view.is_mark_lost() => {
                self.view.clear_mark();
                return Err(Refused::MarkLost);
            }
            Action::Copy => {
                let done = self.copy(copied)?;
                self.end_mark();
                done.into()
            }
            Action::Paste if copied.is_empty() => Done::Nothing,
            Action::Paste => {
                self.change(|input| input.paste(copied.text()))?;
                Done::Changed
            }
            Action::Undo => {
                let undone = self.change(|input| Ok(input.undo()?))?;
                (undone || of_transcript).into()
            }
            Action::Again => self.again()?,
            Action::Pages(n) => {
                let rows = scroll(n, page(self.view.height()));
                self.view.scroll(&self.transcript, rows).into()
            }
            Action::Lines(n) => self.view.scroll(&self.transcript, n.into()).into(),
            Action::Columns(n) => self.view.scroll_sideways(&self.transcript, n.into()).into(),
            Action::Top => {
                self.view.to_top(&self.transcript);
                Done::Changed
            }
            Action::Bottom => {
                self.view.to_bottom();
                Done::Changed
            }
            Action::First => {
                self.view.to_top(&self.transcript);
                let first = Place {
                    line: self.transcript.gone(),
                    at: 0,
                };
                self.view.go_to(&self.transcript, first).into()
            }
            Action::Last => {
                self.view.to_bottom();
                let last = Place {
                    line: self.transcript.end(),
                    at: 0,
                };
                self.view.go_to(&self.transcript, last).into()
            }
            Action::IntoTranscript if of_transcript => Done::Nothing,
            Action::IntoTranscript => self.view.enter_transcript(&self.transcript).into(),
            Action::IntoInput if of_transcript => return self.leave(),
            Action::IntoInput => Done::Nothing,
            Action::Mark if of_transcript || self.input.is_some() => {
                self.view.set_mark(self.input.as_ref());
                Done::Changed
            }
            Action::Mark => Done::Nothing,
            Action::Hold => {
                self.view.hold(!self.view.is_held());
                Done::Changed
            }
            Action::SearchForward => self.start_search(Direction::Forward),
            Action::SearchBackward => self.start_search(Direction::Backward),
            Action::Cancel => (self.view.clear_mark() || searched).into(),
            Action::Back if self.view.clear_mark() => Done::Changed,
            Action::Back if of_transcript => return self.leave(),
            Action::Back => Done::Nothing,
            Action::Complete if of_transcript || self.input.is_none() => Done::Nothing,
            Action::Complete => Done::Complete,
            Action::Stop => Done::Stop,
        })
    }

    fn leave(&mut self) -> Result<Done, Refused> {
        self.view.leave_transcript();
        Ok(Done::Changed)
    }

    fn end_mark(&mut self) {
        if COPY_ENDS_MARK {
            self.view.clear_mark();
        }
    }

    /// Removes a part of the input. If it is to be copied and can't be, it
    /// stays.
    fn remove(
        &mut self,
        range: core::ops::Range<usize>,
        copied: Option<&mut Copied>,
    ) -> Result<Done, Refused> {
        if range.is_empty() {
            return Ok(Done::Nothing);
        }
        self.change(|input| {
            if let Some(copied) = copied {
                let text = input.edit().text().get(range.clone()).unwrap_or("");
                copied.take([text].into_iter())?;
            }
            input.remove(range)
        })?;
        Ok(Done::Changed)
    }

    /// Copies what is marked, or without a mark what is from the cursor to its
    /// line's end.
    fn copy(&self, copied: &mut Copied) -> Result<bool, Refused> {
        let marked = self.view.marked(self.input.as_ref());
        let range = match (marked, self.view.at(), &self.input) {
            (Some(range), ..) => range,
            (None, At::Transcript(at), _) => {
                Marked::Transcript(at..whole_end(&self.transcript, at))
            }
            (None, At::Input, Some(input)) => Marked::Input(input.edit().reach(Reach::ToLineEnd)),
            (None, At::Input, None) => return Ok(false),
        };
        match (range, &self.input) {
            (Marked::Transcript(range), _) => copied.take(text_of(&self.transcript, range)),
            (Marked::Input(range), Some(input)) => {
                let text = input.edit().text().get(range).unwrap_or("");
                copied.take([text].into_iter())
            }
            (Marked::Input(_), None) => Ok(false),
        }
    }

    /// Puts the line under the cursor into the input, whole and without its
    /// prompt. If its beginning is gone, it is refused. In the input it is the
    /// last line that was entered.
    fn again(&mut self) -> Result<Done, Refused> {
        let At::Transcript(place) = self.view.at() else {
            return Ok(self.change(Input::again)?.into());
        };
        let input = self.input.as_mut().ok_or(Refused::OnlyRead)?;
        let mut first = place.line;
        while self.transcript.line(first).is_some_and(|l| l.continues())
            && self.transcript.line(first.wrapping_sub(1)).is_some()
        {
            first -= 1;
        }
        if self.transcript.line(first).is_some_and(|l| l.continues()) {
            return Err(Refused::NotWhole);
        }
        let end = whole_end(&self.transcript, place).line;
        let parts = || {
            (first..=end)
                .filter_map(|line| self.transcript.line(line))
                .map(|line| line.entered())
        };
        let long = parts().map(str::len).sum();
        if long == 0 {
            return Ok(Done::Nothing);
        }
        if long > input.most() {
            return Err(Refused::TooLong);
        }
        let mut line = Wiped::new();
        line.reserve(long)?;
        for part in parts() {
            let end = line.len();
            line.splice(end..end, part);
        }
        self.change(|input| input.bring(&line))?;
        Ok(Done::Changed)
    }

    // Searches.

    /// Begins to look for a text from the cursor on, and keeps it for the
    /// actions that search once more. From the input line it goes through the
    /// whole transcript. `exact` makes capitals count. For a text that somebody
    /// typed, see [`search::plain`](crate::search::plain).
    pub fn search(
        &mut self,
        text: &str,
        direction: Direction,
        exact: bool,
    ) -> Result<Done, Refused> {
        self.search = Some(Search::new(text, exact)?);
        Ok(self.start_search(direction))
    }

    fn start_search(&mut self, direction: Direction) -> Done {
        let from = match self.view.at() {
            At::Transcript(place) => Some(place),
            At::Input => None,
        };
        let Some(search) = &mut self.search else {
            return Done::Nothing;
        };
        search.start(&self.transcript, from, direction);
        Done::Searches
    }

    /// Looks on for a bounded time. Between two calls dm can take keys. If the
    /// text is found, the cursor goes to its beginning. If not, it stays.
    pub fn search_on(&mut self) -> Sought {
        let Some(search) = &mut self.search else {
            return Sought::Nothing;
        };
        let sought = search.step(&self.transcript);
        if let Sought::Found(range) = &sought {
            self.view.go_to_range(&self.transcript, range.clone());
        }
        sought
    }

    fn stop_search(&mut self) -> bool {
        let running = self.search.as_ref().is_some_and(Search::is_running);
        if let Some(search) = &mut self.search {
            search.stop();
        }
        running
    }
}

fn named<'a>(transcript: &'a Transcript, view: &View) -> Option<&'a str> {
    let At::Transcript(place) = view.at() else {
        return None;
    };
    transcript
        .line(place.line)?
        .parts()
        .find(|part| (part.at..part.at + part.text.len()).contains(&place.at))?
        .names
}

/// Says how much there is, and not what.
impl fmt::Debug for Pad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pad")
            .field("transcript", &self.transcript)
            .field("input", &self.input)
            .field("view", &self.view)
            .field("search", &self.search)
            .finish()
    }
}
