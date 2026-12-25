// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The transcript: what programs wrote, what a person entered and what dm
//! says, one line after another.
//!
//! **It grows only at its end.** A program may rewrite its own last lines, for
//! progress ([`Transcript::replace`]). Nothing else ever changes a line. The
//! oldest lines go when a new one needs room.
//!
//! **Who wrote a line is part of it** ([`Who`]). A program can write any words,
//! also dm's own. So dm draws its lines in a way that no program can ask for,
//! and asks here whose a line is. Each writer has a function of its own, and
//! only [`Transcript::write`] and [`Transcript::replace`] are for programs.
//!
//! **Memory.** All lines are in one block, taken when the transcript is made,
//! and so is what a write needs meanwhile. A write allocates nothing and can't
//! fail. The block is wiped when the transcript ends.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::{fmt, ops::Range};

use zeroize::Zeroize;

use crate::{
    NoMemory,
    clean::{LineEnds, clean, cleaned},
    cluster,
    limits::{self, LINE_NAMES, LINE_SPANS, LINE_TEXT, NAME},
};

/// Who wrote a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// The program that runs in the pad.
    Program,
    /// The person, by Enter.
    Person,
    /// dm itself.
    Dm,
}

/// What a part of a line means. How it looks is dm's to choose, so no program
/// can choose a color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Dim,
    Strong,
    Heading,
    Warning,
    Error,
    Command,
    Path,
    Object,
}

const KINDS: [Kind; 9] = [
    Kind::Plain,
    Kind::Dim,
    Kind::Strong,
    Kind::Heading,
    Kind::Warning,
    Kind::Error,
    Kind::Command,
    Kind::Path,
    Kind::Object,
];

/// A part of a line as its writer gives it: any octets.
#[derive(Clone, Copy)]
pub struct Span<'a> {
    pub text: &'a [u8],
    pub kind: Kind,
    /// What it names: the text that choosing it puts into the input line, such
    /// as a path, an object's ID or a command. The text stays and names
    /// nothing if this is empty, longer than [`NAME`], or not clean: a name
    /// with a mark in it would be another one's.
    pub names: Option<&'a [u8]>,
}

impl<'a> Span<'a> {
    pub fn plain(text: &'a [u8]) -> Self {
        Self {
            text,
            kind: Kind::Plain,
            names: None,
        }
    }
}

/// Says how long it is, and not what it says.
impl fmt::Debug for Span<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Span")
            .field("octets", &self.text.len())
            .field("kind", &self.kind)
            .field("names", &self.names.map(<[u8]>::len))
            .finish()
    }
}

/// A place in a transcript: before a character of a line, or at its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub line: u64,
    /// The octet in the line's text, at a boundary of characters.
    pub at: usize,
}

/// Why lines weren't replaced. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotReplaced {
    /// The first of them is no longer kept.
    Gone,
    /// There is no such line yet.
    NotThere,
    /// One of them is a person's or dm's.
    NotIts,
    /// It isn't the beginning of a line that was written, but a later part of
    /// a long one.
    Middle,
}

/// A stored line is these octets, then its text, its marks and its names, one
/// after another:
///
/// | Octets | What |
/// |---|---|
/// | 8 | [`Line::key`] |
/// | 2, 2 | How long the text is, and all names |
/// | 2 | How much of the text is the prompt |
/// | 1 | How many marks |
/// | 1 | Who, and the two flags |
const HEAD: usize = 16;
/// A mark is where a span begins and ends in the text and where its name ends
/// among the names, 2 octets each, and its kind.
const MARK_LEN: usize = 7;
/// The largest stored line.
pub const LARGEST: usize = HEAD + LINE_TEXT + LINE_SPANS * MARK_LEN + LINE_NAMES;

const WHO: u8 = 3;
const GOES_ON: u8 = 4;
const CONTINUES: u8 = 8;

/// A line, as it is stored.
#[derive(Clone, Copy)]
pub struct Line<'a> {
    key: u64,
    flags: u8,
    prompt: usize,
    text: &'a str,
    marks: &'a [u8],
    names: &'a str,
}

impl<'a> Line<'a> {
    fn read(from: &'a [u8]) -> Option<Self> {
        let (key, from) = from.split_first_chunk::<8>()?;
        let (text, from) = split_u16(from)?;
        let (names, from) = split_u16(from)?;
        let (prompt, from) = split_u16(from)?;
        let ([marks, flags], from) = from.split_first_chunk::<2>()?;
        let (text, from) = from.split_at_checked(text)?;
        let (marks, from) = from.split_at_checked(usize::from(*marks) * MARK_LEN)?;
        let names = from.get(..names)?;
        Some(Self {
            key: u64::from_le_bytes(*key),
            flags: *flags,
            prompt,
            // Text was stored, so these never fail.
            text: core::str::from_utf8(text).ok()?,
            marks,
            names: core::str::from_utf8(names).ok()?,
        })
    }

    pub fn who(&self) -> Who {
        match self.flags & WHO {
            0 => Who::Program,
            1 => Who::Person,
            _ => Who::Dm,
        }
    }

    pub fn text(&self) -> &'a str {
        self.text
    }

    /// Whether the text goes on in the next line without a line end.
    pub fn goes_on(&self) -> bool {
        self.flags & GOES_ON != 0
    }

    /// Whether it goes on from the line before, which may be gone.
    pub fn continues(&self) -> bool {
        self.flags & CONTINUES != 0
    }

    /// What a person entered, without the prompt before it. The whole text of
    /// anybody else's line.
    pub fn entered(&self) -> &'a str {
        self.text.get(self.prompt..).unwrap_or("")
    }

    /// A number that no other line of this transcript ever has, also not one
    /// that takes its place in [`Transcript::replace`].
    pub fn key(&self) -> u64 {
        self.key
    }

    /// How much of the transcript's room it takes.
    pub fn octets(&self) -> usize {
        HEAD + self.text.len() + self.marks.len() + self.names.len()
    }

    /// Its text in parts, each with one meaning. Together they are all of it.
    pub fn parts(&self) -> Parts<'a> {
        Parts {
            text: self.text,
            marks: self.marks,
            names: self.names,
            at: 0,
            name: 0,
        }
    }
}

impl fmt::Debug for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Line")
            .field("key", &self.key)
            .field("who", &self.who())
            .field("octets", &self.octets())
            .finish()
    }
}

/// A part of a stored line. It begins and ends between two characters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Part<'a> {
    /// Its first octet in the line's text.
    pub at: usize,
    pub text: &'a str,
    pub kind: Kind,
    pub names: Option<&'a str>,
}

impl fmt::Debug for Part<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Part")
            .field("at", &self.at)
            .field("octets", &self.text.len())
            .field("kind", &self.kind)
            .field("names", &self.names.map(str::len))
            .finish()
    }
}

/// See [`Line::parts`].
#[derive(Clone)]
pub struct Parts<'a> {
    text: &'a str,
    marks: &'a [u8],
    names: &'a str,
    /// Where the next part begins, and the next name.
    at: usize,
    name: usize,
}

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        let at = self.at;
        let mark = read_mark(self.marks);
        // Up to the next mark the text is plain, and also behind the last.
        let until = mark.map_or(self.text.len(), |(range, ..)| range.start);
        if at < until {
            self.at = until;
            return Some(Part {
                at,
                text: self.text.get(at..until)?,
                kind: Kind::Plain,
                names: None,
            });
        }
        let (range, name_end, kind, rest) = read_mark(self.marks)?;
        let name = self.names.get(self.name..name_end)?;
        self.marks = rest;
        self.at = range.end;
        self.name = name_end;
        Some(Part {
            at,
            text: self.text.get(range)?,
            kind,
            names: (!name.is_empty()).then_some(name),
        })
    }
}

fn read_mark(from: &[u8]) -> Option<(Range<usize>, usize, Kind, &[u8])> {
    let (start, from) = split_u16(from)?;
    let (end, from) = split_u16(from)?;
    let (name_end, from) = split_u16(from)?;
    let (kind, from) = from.split_first()?;
    let kind = *KINDS.get(usize::from(*kind))?;
    Some((start..end, name_end, kind, from))
}

fn split_u16(from: &[u8]) -> Option<(usize, &[u8])> {
    let (number, rest) = from.split_first_chunk::<2>()?;
    Some((u16::from_le_bytes(*number).into(), rest))
}

/// `number` is at most [`LARGEST`].
fn u16_octets(number: usize) -> [u8; 2] {
    (number as u16).to_le_bytes()
}

/// A line that is being put together. All its room is taken once.
struct Draft {
    /// At most one code point longer than [`LINE_TEXT`].
    text: String,
    /// Spans that aren't plain, in order. At most [`LINE_SPANS`].
    marks: Vec<Mark>,
    /// Their names, one after another.
    names: String,
    prompt: usize,
}

/// A span that isn't plain, or that names something.
struct Mark {
    /// Where it begins and ends in the text. [`OPEN`] while it goes on.
    text: Range<usize>,
    /// Where its name ends. It begins where the one before ends.
    name_end: usize,
    kind: Kind,
}

const OPEN: usize = usize::MAX;

const _: () = assert!(LARGEST <= u16::MAX as usize && LINE_SPANS <= u8::MAX as usize);

impl Draft {
    fn new() -> Result<Self, NoMemory> {
        let mut draft = Draft {
            text: String::new(),
            marks: Vec::new(),
            names: String::new(),
            prompt: 0,
        };
        draft.text.try_reserve_exact(LINE_TEXT + 4)?;
        draft.marks.try_reserve_exact(LINE_SPANS)?;
        draft.names.try_reserve_exact(LINE_NAMES)?;
        Ok(draft)
    }

    /// Text from octet `from` on has this meaning, until `close`. Plain text
    /// needs no mark, and there are only so many.
    fn open(&mut self, from: usize, kind: Kind, name: &str) {
        if kind == Kind::Plain && name.is_empty() || self.marks.len() >= LINE_SPANS {
            return;
        }
        if self.names.len() + name.len() <= LINE_NAMES {
            self.names.push_str(name);
        }
        self.marks.push(Mark {
            text: from..OPEN,
            name_end: self.names.len(),
            kind,
        });
    }

    fn is_open(&self) -> bool {
        self.marks.last().is_some_and(|m| m.text.end == OPEN)
    }

    fn close(&mut self) {
        let end = self.text.len();
        // One without text is none.
        if self
            .marks
            .pop_if(|m| m.text.end == OPEN && m.text.start >= end)
            .is_some()
        {
            self.names
                .truncate(self.marks.last().map_or(0, |m| m.name_end));
        }
        if let Some(mark) = self.marks.last_mut() {
            mark.text.end = mark.text.end.min(end);
        }
    }

    /// Moves the marks to boundaries of characters. A character belongs to the
    /// span that it begins in. One walk for all of them.
    fn settle(&mut self) {
        let mut ends = cluster::ends(&self.text);
        let mut boundary = 0;
        for edge in self
            .marks
            .iter_mut()
            .flat_map(|m| [&mut m.text.start, &mut m.text.end])
        {
            if *edge == OPEN {
                break;
            }
            while boundary < *edge {
                boundary = ends.next().unwrap_or(*edge);
            }
            *edge = boundary;
        }
    }

    /// Takes away the first `octets` of the text, which are stored, and what
    /// belongs to them alone.
    fn go_on(&mut self, octets: usize) {
        self.text.drain(..octets.min(self.text.len()));
        self.prompt = self.prompt.saturating_sub(octets);
        let done = self.marks.partition_point(|m| m.text.end <= octets);
        let names = done
            .checked_sub(1)
            .and_then(|last| self.marks.get(last))
            .map_or(0, |m| m.name_end);
        self.marks.drain(..done);
        self.names.drain(..names.min(self.names.len()));
        for mark in &mut self.marks {
            mark.text.start = mark.text.start.saturating_sub(octets);
            if mark.text.end != OPEN {
                mark.text.end = mark.text.end.saturating_sub(octets);
            }
            mark.name_end = mark.name_end.saturating_sub(names);
        }
    }

    fn clear(&mut self) {
        self.text.clear();
        self.marks.clear();
        self.names.clear();
        self.prompt = 0;
    }
}

/// See the [module](self).
pub struct Transcript {
    block: Vec<u8>,
    /// Where each line that is kept begins, the oldest first.
    index: VecDeque<u32>,
    /// Most lines.
    lines: usize,
    /// The octet after the newest line.
    end: usize,
    /// How many lines were dropped.
    gone: u64,
    /// How many lines were ever stored.
    stored: u64,
    /// The first line after the last one that isn't a program's.
    open: u64,
    draft: Draft,
}

impl Transcript {
    /// Takes the memory for `room`, at least for one line of [`LARGEST`].
    pub fn new(room: limits::Transcript) -> Result<Self, NoMemory> {
        let octets = room.octets.clamp(LARGEST, u32::MAX as usize);
        let lines = room.lines.max(1);
        let mut block = Vec::new();
        block.try_reserve_exact(octets)?;
        block.resize(octets, 0);
        let mut index = VecDeque::new();
        index.try_reserve_exact(lines)?;
        Ok(Self {
            block,
            index,
            lines,
            end: 0,
            gone: 0,
            stored: 0,
            open: 0,
            draft: Draft::new()?,
        })
    }

    /// How much memory it has beside itself. It is the same as long as the
    /// transcript is there.
    pub fn memory(&self) -> usize {
        self.block.capacity()
            + self.index.capacity() * size_of::<u32>()
            + self.draft.text.capacity()
            + self.draft.marks.capacity() * size_of::<Mark>()
            + self.draft.names.capacity()
    }

    /// How many lines were dropped, which is also the number of the oldest
    /// line that is kept. Lines count from 0 when the pad was made, a long one
    /// as often as it was cut.
    pub fn gone(&self) -> u64 {
        self.gone
    }

    /// The number that the next line gets.
    pub fn end(&self) -> u64 {
        self.gone.saturating_add(self.index.len() as u64)
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The line of this number, if it is kept.
    pub fn line(&self, number: u64) -> Option<Line<'_>> {
        let nth = usize::try_from(number.checked_sub(self.gone)?).ok()?;
        let at = *self.index.get(nth)? as usize;
        Line::read(self.block.get(at..)?)
    }

    /// The nearest place that there is: the first one if its line is gone, the
    /// last one if there is no such line yet, and the beginning of a character
    /// if it is inside one.
    pub fn settle(&self, place: Place) -> Place {
        if place.line < self.gone || self.is_empty() {
            return Place {
                line: self.gone,
                at: 0,
            };
        }
        let last = self.end().saturating_sub(1);
        let line = place.line.min(last);
        let text = self.line(line).map_or("", |l| l.text());
        let at = if place.line > last {
            text.len()
        } else {
            cluster::floor(text, place.at)
        };
        Place { line, at }
    }

    /// A line of the program's. It gives the number of the line, for
    /// [`replace`](Self::replace). One longer than [`LINE_TEXT`] goes on in the
    /// next.
    pub fn write(&mut self, spans: &[Span<'_>]) -> u64 {
        self.append(Who::Program, 0, spans)
    }

    /// A line of dm's own. **Never for a text that a program chose,** other
    /// than its name between dm's words.
    pub fn say(&mut self, spans: &[Span<'_>]) -> u64 {
        self.append(Who::Dm, 0, spans)
    }

    /// A line that a person entered, behind the prompt that it answers. For
    /// [`Input::read`](crate::input::Input::read), once a program takes it.
    pub fn enter(&mut self, prompt: &str, line: &str) -> u64 {
        let spans = [prompt, line].map(|t| Span::plain(t.as_bytes()));
        self.append(Who::Person, 1, &spans)
    }

    /// Puts `lines` in the place of the program's own lines from number `from`
    /// on, whatever their number.
    pub fn replace(&mut self, from: u64, lines: &[&[Span<'_>]]) -> Result<(), NotReplaced> {
        if from < self.gone {
            return Err(NotReplaced::Gone);
        }
        if from > self.end() {
            return Err(NotReplaced::NotThere);
        }
        if from < self.open {
            return Err(NotReplaced::NotIts);
        }
        if self.line(from).is_some_and(|line| line.continues()) {
            return Err(NotReplaced::Middle);
        }
        // Below the length of the index, since `from` isn't past the end.
        let kept = (from - self.gone) as usize;
        if let Some(first) = self.index.get(kept) {
            self.end = *first as usize;
        }
        self.index.truncate(kept);
        for spans in lines {
            self.write(spans);
        }
        Ok(())
    }

    /// The first `prompt` spans are the prompt.
    fn append(&mut self, who: Who, prompt: usize, spans: &[Span<'_>]) -> u64 {
        let number = self.end();
        let who = match who {
            Who::Program => 0,
            Who::Person => 1,
            Who::Dm => 2,
        };
        let mut flags = who;
        self.draft.clear();
        for (nth, span) in spans.iter().enumerate() {
            let name = name(span.names);
            let mut from = self.draft.text.len();
            self.draft.open(from, span.kind, name);
            for c in cleaned(span.text, LineEnds::Marked) {
                self.draft.text.push(c);
                if self.draft.text.len() <= LINE_TEXT {
                    continue;
                }
                if nth < prompt {
                    self.draft.prompt = self.draft.text.len();
                }
                // One code point past the end is enough to know the last
                // boundary before it.
                let cut = cluster::floor(&self.draft.text, LINE_TEXT);
                self.store(cut, flags | GOES_ON);
                self.draft.go_on(cut);
                flags = who | CONTINUES;
                from = from.saturating_sub(cut);
                if !self.draft.is_open() {
                    // There was no room for its mark. Now there is.
                    self.draft.open(from, span.kind, name);
                }
            }
            self.draft.close();
            if nth < prompt {
                self.draft.prompt = self.draft.text.len();
            }
        }
        self.store(self.draft.text.len(), flags);
        self.draft.clear();
        if who != 0 {
            self.open = self.end();
        }
        number
    }

    /// Stores the first `long` octets of the draft as a line.
    fn store(&mut self, long: usize, flags: u8) {
        self.draft.settle();
        let draft = &self.draft;
        // A mark may end behind the cut, and one that begins there isn't this
        // line's. Nor is one whose text was all part of the character before.
        let marks = || {
            let mut name_at = 0;
            draft.marks.iter().filter_map(move |mark| {
                let name = name_at..mark.name_end;
                name_at = mark.name_end;
                let text = mark.text.start..mark.text.end.min(long);
                (!text.is_empty()).then_some((text, name, mark.kind))
            })
        };
        let count = marks().count();
        let names: usize = marks().map(|(_, name, _)| name.len()).sum();
        let octets = HEAD + long + count * MARK_LEN + names;
        let at = room_for(
            octets,
            self.block.len(),
            self.end,
            self.lines,
            &mut self.index,
            &mut self.gone,
        );
        let mut to = self.block.get_mut(at..).unwrap_or(&mut []);
        put(&mut to, &self.stored.to_le_bytes());
        put(&mut to, &u16_octets(long));
        put(&mut to, &u16_octets(names));
        put(&mut to, &u16_octets(draft.prompt.min(long)));
        put(&mut to, &[count as u8, flags]);
        put(&mut to, draft.text.as_bytes().get(..long).unwrap_or(&[]));
        let mut name_end = 0;
        for (text, name, kind) in marks() {
            name_end += name.len();
            put(&mut to, &u16_octets(text.start));
            put(&mut to, &u16_octets(text.end));
            put(&mut to, &u16_octets(name_end));
            put(&mut to, &[kind as u8]);
        }
        for (_, name, _) in marks() {
            put(&mut to, draft.names.as_bytes().get(name).unwrap_or(&[]));
        }
        self.index.push_back(at as u32);
        self.end = at + octets;
        self.stored = self.stored.saturating_add(1);
    }
}

/// Copies `what` to the beginning of `to`, and moves that on. There is always
/// room: `room_for` found it.
fn put(to: &mut &mut [u8], what: &[u8]) {
    if let Some((here, rest)) = core::mem::take(to).split_at_mut_checked(what.len()) {
        here.copy_from_slice(what);
        *to = rest;
    }
}

/// Drops the oldest lines until one of `octets` has room, and says where. A
/// line is never split at the block's end, so what is left there stays unused
/// until the lines around it are gone.
fn room_for(
    octets: usize,
    size: usize,
    end: usize,
    lines: usize,
    index: &mut VecDeque<u32>,
    gone: &mut u64,
) -> usize {
    loop {
        // Without lines it is the block's beginning. A line fits there.
        let Some(oldest) = index.front().map(|at| *at as usize) else {
            return 0;
        };
        if index.len() < lines {
            // The lines are in one piece, or they go on at the beginning.
            let until = if end > oldest { size } else { oldest };
            if until - end >= octets {
                return end;
            }
            if end > oldest && oldest >= octets {
                return 0;
            }
        }
        index.pop_front();
        *gone = gone.saturating_add(1);
    }
}

/// What a span names, if it may.
fn name(names: Option<&[u8]>) -> &str {
    names
        .filter(|name| name.len() <= NAME)
        .and_then(|name| core::str::from_utf8(name).ok())
        .filter(|name| name.chars().all(|c| clean(c) == c))
        .unwrap_or("")
}

impl Drop for Transcript {
    fn drop(&mut self) {
        self.block.zeroize();
        self.draft.text.zeroize();
        self.draft.names.zeroize();
    }
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript")
            .field("gone", &self.gone)
            .field("lines", &self.index.len())
            .finish()
    }
}
