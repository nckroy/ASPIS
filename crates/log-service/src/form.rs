// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The form of the node's log object, `0xf004` under the node's authority.
//!
//! | Pages | What |
//! |---|---|
//! | 0 | The form: its version and its sizes, with the number of stretches. Written again only when the log grows |
//! | 1 | The last 64 boots ([`crate::boots`]) |
//! | 2 | The names of the 36 places; the mark of an orderly end; what is known of older boots; the logs of earlier authorities; the days; where each writer was when the newest stretch began ([`crate::names`]) |
//! | 2 times 32, or 512 | The kernel's newest lines, and the root server's |
//! | 36 times 8, or 128 | The newest lines of each other server, by name |
//! | 16 times 4 | Crash and boot records ([`crate::crash`]) |
//! | 4 | Who read ([`crate::who`]) |
//! | 1 to 366 times 440, or 1,760 | **The stretches,** each with the first lines of 10 days |
//!
//! So the least log has 863 pages, or 7,463 on a volume of 1 GiB or more.
//! Which of the two sizes it has is chosen once, when the object is made. The
//! number of its stretches grows.
//!
//! **A writer's lines lie in two halves.** The day's half takes them until the
//! day's allowance is used up. The recent one takes the rest and the
//! counters.
//!
//! - **The recent half is a ring.** Its pages are numbered from the ring's
//!   length on, and page n lies at n modulo the length.
//! - **The day's half lies in the stretches.** A day is one of the node's
//!   running time, over all boots. Stretch s is for the days 10 s to
//!   10 s + 9, and has room for the allowance of every writer on each of them:
//!   the kernel's pages first, then the root server's, then the others'. If a
//!   writer has c pages in a stretch, those in stretch s have the numbers from
//!   (s + 1) c on. So a page's number says which stretch it belongs to.
//!
//! **A stretch is found by its days and never by its place.** Its first page,
//! the kernel's first, says them: it is written, with no lines yet, before
//! anything else of the stretch. A page that belongs to other days than its
//! stretch does is left from before, and counts as blank.
//!
//! **More days mean more stretches at the end, and nothing that is there
//! moves.** If no stretch may be added, the one with the oldest days is used
//! again. So its lines go by room. All others go by age alone.
//!
//! **Lines about refused tries have no place and no number of days of their
//! own.** They stay as long as all other lines do. That is the project
//! owner's decision.
//!
//! **A page of lines** begins with a head of [`HEAD`] octets:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–3 | `ALOG` |
//! | 4–7 | A check over octets 8 to 39 and the page's place in the object |
//! | 8–15 | The page's number, u64 |
//! | 16–19 | The day of running time in which it was begun, u32 |
//! | 20–23 | 0 |
//! | 24–39 | Up to which record its lines were erased: the boot, u32, 4 zeros, and the record's number, u64 |
//!
//! The head says on which day a page was begun, so what a writer has used of
//! its day follows from its pages, and no commit has to write a count.
//!
//! Then come frames, and zeros after the last:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–1 | The body's length, u16 |
//! | 2 | The kind: 1 a line, 2 how often the line before was repeated |
//! | 3 | 0 |
//! | 4–7 | A check over octets 0 to 3, the body, the page's number and its place, and where in the page the frame is |
//! | 8– | The body |
//!
//! A line's body is its boot (u32), its number (u64), when it was read (u64),
//! how many were lost before it (u32), and `aspis.log/1`'s `written`. That of
//! a repetition is how often (u32), and the last one's number (u64) and time
//! (u64). Integers are big-endian.
//!
//! **A page counts up to its last whole frame.** A frame's check also covers
//! where it is. So what a write left half done, or what lies there
//! from the page's last round, ends the page and is never taken for a line.
//! The checks find accidents. Against changes made on purpose the store
//! encrypts and authenticates every block.

use aspis_interfaces::aspis::log::v1::{MINOR, types::Written};
use idl_rt::wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer, decode_all, is_text};

use crate::limits;

/// A page's length in octets.
pub const PAGE: usize = 4096;
/// A page.
pub type Page = [u8; PAGE];

/// The form's version. An object of another one isn't read. Nothing was ever
/// stored in version 1, whose days' half was a ring.
pub const VERSION: u16 = 2;

/// The days of a stretch.
pub const STRETCH_DAYS: u32 = 10;
/// The most stretches: for [`limits::MOST_DAYS`], and one more.
pub const STRETCHES: usize = stretches_for(limits::MOST_DAYS) as usize;
const _: () = assert!(STRETCHES == 366);

/// How many stretches it takes to have room for so many days: one more than
/// they fill, since the one that is used again loses all of its lines at
/// once.
pub const fn stretches_for(days: u32) -> u32 {
    days.div_ceil(STRETCH_DAYS) + 1
}

/// The kernel's and the root server's places, which come first.
pub const KERNEL: usize = 0;
pub const ROOT: usize = 1;
/// The big places, and those of the other servers.
pub const BIG: usize = 2;
pub const PLACES: usize = 36;
/// All writers.
pub const WRITERS: usize = BIG + PLACES;
/// The names of the first two.
pub const KERNEL_NAME: &str = "kernel";
pub const ROOT_NAME: &str = "root";

/// How many times the allowance of another server the first two have.
const BIG_DAYS: u32 = 4;

/// Crash and boot records.
pub const RECORDS: usize = 16;
pub const RECORD_PAGES: usize = 4;
/// The pages that say who read.
pub const WHO_PAGES: usize = 4;

/// The pages before the first place.
pub const FORM_PAGE: u32 = 0;
pub const BOOTS_PAGE: u32 = 1;
pub const NAMES_PAGE: u32 = 2;
pub(crate) const FIRST: u32 = 3;

/// A page's head.
pub const HEAD: usize = 40;
/// A frame before its body, and a line's fields before what the server wrote.
const FRAME: usize = 8;
const LINE: usize = 4 + 8 + 8 + 4;
const REPEAT: usize = 4 + 8 + 8;
/// What a line takes besides what the server wrote.
pub const LINE_BESIDE: usize = FRAME + LINE;
/// What a repetition takes.
pub const REPEATED: usize = FRAME + REPEAT;

const LINE_KIND: u8 = 1;
const REPEAT_KIND: u8 = 2;
const MAGIC: [u8; 4] = *b"ALOG";
const OBJECT_MAGIC: [u8; 8] = *b"ASPISLOG";

/// A check over octets, 32 bits, which finds what a cut or a mixture leaves
/// (FNV-1a over 64 bits, folded). It is no signature.
pub(crate) fn check(seed: u64, parts: &[&[u8]]) -> u32 {
    let mut h = 0xcbf2_9ce4_8422_2325 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for part in parts {
        for o in *part {
            h = (h ^ u64::from(*o)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    (h ^ h >> 32) as u32
}

/// Writes an entry that checks itself: a check, then what `fill` writes, then
/// zeros. `place` says where it lies, so that no entry counts elsewhere.
pub(crate) fn put_entry(
    to: &mut [u8],
    place: u64,
    fill: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) {
    to.fill(0);
    let Some((sum, body)) = to.split_first_chunk_mut::<4>() else {
        return;
    };
    if fill(&mut Writer::new(body)).is_ok() {
        *sum = check(place, &[body]).to_be_bytes();
    }
}

/// An entry's body, if it is whole. `None` for one of zeros too.
pub(crate) fn entry(from: &[u8], place: u64) -> Option<Reader<'_>> {
    let (sum, body) = from.split_first_chunk::<4>()?;
    let whole = check(place, &[body]) == u32::from_be_bytes(*sum);
    (whole && body.iter().any(|o| *o != 0)).then(|| Reader::new(body))
}

/// A string of the wire, borrowed. `None` if the wire has no such string, so
/// whatever is read here can also be sent.
pub(crate) fn text<'a>(r: &mut Reader<'a>, most: usize) -> Option<&'a str> {
    let length = usize::try_from(r.u32().ok()?).ok()?;
    let octets = r.take(length).ok().filter(|o| o.len() <= most)?;
    core::str::from_utf8(octets).ok().filter(|s| is_text(s))
}

/// Which half of a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    /// By the day.
    Day = 0,
    /// The newest.
    Recent = 1,
}

impl Half {
    pub const ALL: [Half; 2] = [Half::Day, Half::Recent];

    pub(crate) const fn at(self) -> usize {
        self as usize
    }
}

/// Some pages of a half: all of a ring, or those of one stretch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub first: u32,
    pub count: u32,
    /// The stretch, or `None` for a ring.
    pub stretch: Option<u32>,
}

impl Span {
    /// Where the page of this number lies in the object.
    pub fn page(&self, number: u64) -> u32 {
        self.first + number.checked_rem(u64::from(self.count)).unwrap_or(0) as u32
    }

    /// The lowest number that a page can have here.
    pub fn lowest(&self) -> u64 {
        let before = self.stretch.map_or(0, u64::from);
        (before + 1) * u64::from(self.count)
    }

    /// Whether the page of this number belongs here.
    pub fn has(&self, number: u64) -> bool {
        number >= self.lowest()
            && (self.stretch.is_none() || number - self.lowest() < u64::from(self.count))
    }
}

/// The sizes of the object. All but the number of stretches are chosen when
/// it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The pages of a server's recent half.
    recent: u32,
    /// The pages of the kernel's and of the root server's.
    big: u32,
    /// The pages that a writer may fill in a day.
    day: u32,
    stretches: u32,
}

impl Layout {
    /// For a volume below [`Layout::LARGE_FROM`]: 423 pages, and 440 for each
    /// stretch. With one stretch.
    pub const SMALL: Layout = Layout {
        recent: 8,
        big: 32,
        day: 1,
        stretches: 1,
    };
    /// For a larger one: 5,703 pages, and 1,760 for each stretch.
    pub const LARGE: Layout = Layout {
        recent: 128,
        big: 512,
        day: 4,
        stretches: 1,
    };
    /// The octets of a volume that gets the large one.
    pub const LARGE_FROM: u64 = 1 << 30;

    /// The one for a volume of so many octets, with one stretch.
    pub const fn of(volume: u64) -> Layout {
        if volume >= Layout::LARGE_FROM {
            Layout::LARGE
        } else {
            Layout::SMALL
        }
    }

    /// The same with so many stretches, or the nearest number that there may
    /// be.
    #[must_use]
    pub const fn with(self, stretches: u32) -> Layout {
        let stretches = match stretches {
            0 => 1,
            n if n > STRETCHES as u32 => STRETCHES as u32,
            n => n,
        };
        Layout { stretches, ..self }
    }

    /// The same with as many stretches as so many days want, but no more than
    /// fit into the log's part of the volume, a quarter, beside what the logs
    /// of earlier authorities have set aside there.
    ///
    /// **One stretch there always is,** even where that is more than a
    /// quarter: on a volume below 32 MiB.
    #[must_use]
    pub fn fitting(self, volume: u64, beside: u64, days: u32) -> Layout {
        let fits = |n: &u32| self.with(*n).is_within(volume, beside);
        let want = self.with(stretches_for(days)).stretches;
        self.with((1..=want).rev().find(fits).unwrap_or(1))
    }

    /// Whether the log's part of the volume has room for it beside so many
    /// octets.
    pub const fn is_within(&self, volume: u64, beside: u64) -> bool {
        let all = limits::set_aside(self.pages()).saturating_add(beside);
        all <= volume / limits::PART_OF_VOLUME
    }

    /// The same with as many of its stretches as an object of so many pages
    /// has, or `None` if that has none.
    pub fn of_pages(self, pages: u32) -> Option<Layout> {
        let has = pages.checked_sub(self.front())? / self.stretch_pages();
        (has > 0).then(|| self.with(has.min(self.stretches)))
    }

    /// How many stretches there are.
    pub const fn stretches(&self) -> u32 {
        self.stretches
    }

    /// For how many days there is room for certain. With one stretch there is
    /// none: its lines go all at once every 10 days, and what stays is the
    /// recent half.
    pub const fn room(&self) -> u32 {
        (self.stretches - 1) * STRETCH_DAYS
    }

    /// The object's pages.
    pub const fn pages(&self) -> u32 {
        self.front() + self.stretches * self.stretch_pages()
    }

    /// The pages before the first stretch.
    const fn front(&self) -> u32 {
        self.who() + WHO_PAGES as u32
    }

    /// The pages of a stretch.
    pub const fn stretch_pages(&self) -> u32 {
        (BIG * BIG_DAYS as usize + PLACES) as u32 * self.day * STRETCH_DAYS
    }

    /// The pages of a writer's recent half.
    pub const fn recent(&self, writer: usize) -> Span {
        let (first, count) = if writer < BIG {
            (FIRST + writer as u32 * self.big, self.big)
        } else {
            let before = (writer - BIG) as u32 * self.recent;
            (FIRST + BIG as u32 * self.big + before, self.recent)
        };
        Span {
            first,
            count,
            stretch: None,
        }
    }

    /// A writer's pages in the stretch at this place. Which stretch lies
    /// there, the caller says.
    pub const fn day(&self, writer: usize, place: usize, stretch: Option<u32>) -> Span {
        let count = self.allowance(writer) * STRETCH_DAYS;
        let before = if writer < BIG {
            writer as u32 * count
        } else {
            BIG as u32 * self.allowance(0) * STRETCH_DAYS + (writer - BIG) as u32 * count
        };
        Span {
            first: self.front() + place as u32 * self.stretch_pages() + before,
            count,
            stretch,
        }
    }

    /// The pages that this writer may fill in a day.
    pub const fn allowance(&self, writer: usize) -> u32 {
        if writer < BIG {
            self.day * BIG_DAYS
        } else {
            self.day
        }
    }

    /// The first page of a crash or boot record.
    pub const fn record(&self, slot: usize) -> u32 {
        FIRST + BIG as u32 * self.big + PLACES as u32 * self.recent + (slot * RECORD_PAGES) as u32
    }

    /// The first page of who read.
    pub const fn who(&self) -> u32 {
        self.record(RECORDS)
    }

    /// Writes the object's first page.
    pub fn write(&self, page: &mut Page) {
        put_entry(page, 0, |w| {
            w.put(&OBJECT_MAGIC)?;
            w.u16(VERSION)?;
            w.u32(self.recent)?;
            w.u32(self.big)?;
            w.u32(self.day)?;
            w.u32(self.stretches)
        });
    }

    /// Reads the object's first page. `None` if it is damaged, of another
    /// version, or of sizes that this code doesn't know.
    pub fn read(page: &Page) -> Option<Layout> {
        let mut r = entry(page, 0)?;
        let magic = r.take(OBJECT_MAGIC.len()).ok()? == OBJECT_MAGIC;
        let version = r.u16().ok()?;
        let layout = Layout {
            recent: r.u32().ok()?,
            big: r.u32().ok()?,
            day: r.u32().ok()?,
            stretches: r.u32().ok()?,
        };
        let n = layout.stretches;
        let known = [Layout::SMALL.with(n), Layout::LARGE.with(n)].contains(&layout);
        (magic && version == VERSION && known).then_some(layout)
    }
}

// The sizes of ADR 0096: for so many days the large form has so many
// stretches and so many MiB, and the store sets aside so many.
const _: () = {
    assert!(Layout::SMALL.stretch_pages() == 440 && Layout::LARGE.stretch_pages() == 1_760);
    assert!(Layout::SMALL.pages() == 863 && Layout::LARGE.pages() == 7_463);
    assert!(Layout::SMALL.with(STRETCHES as u32).pages() == 161_463);
    assert!(Layout::LARGE.with(STRETCHES as u32).pages() == 649_863);
    assert!(sizes(30, 4, 50, 110));
    assert!(sizes(90, 10, 91, 202));
    assert!(sizes(365, 38, 284, 628));
};
const fn sizes(days: u32, stretches: u32, mib: u64, aside: u64) -> bool {
    let n = stretches_for(days);
    let pages = Layout::LARGE.with(n).pages();
    let blocks = mib_of(limits::set_aside(pages));
    n == stretches && mib_of(pages as u64 * PAGE as u64) == mib && blocks == aside
}
const fn mib_of(octets: u64) -> u64 {
    (octets + (1 << 19)) >> 20
}

/// Which days each stretch has, by its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stretches {
    /// The stretch's number and 1, or 0 for a place without one.
    list: [u32; STRETCHES],
}

impl Default for Stretches {
    fn default() -> Stretches {
        Stretches::new()
    }
}

impl Stretches {
    pub const fn new() -> Stretches {
        Stretches {
            list: [0; STRETCHES],
        }
    }

    /// All stretches, by place.
    fn iter(&self) -> impl Iterator<Item = (usize, u32)> {
        let list = self.list.iter().enumerate();
        list.filter_map(|(place, s)| Some((place, s.checked_sub(1)?)))
    }

    /// Puts a stretch at a place. One that is somewhere else already, which
    /// only damage can claim, isn't put there.
    pub fn put(&mut self, place: usize, stretch: u32) {
        if let (None, Some(to)) = (self.find(stretch), self.list.get_mut(place)) {
            *to = stretch.saturating_add(1);
        }
    }

    /// Puts a new stretch at a place, whatever was there.
    pub fn replace(&mut self, place: usize, stretch: u32) {
        if let Some(to) = self.list.get_mut(place) {
            *to = stretch.saturating_add(1);
        }
    }

    /// The place of a stretch.
    pub fn find(&self, stretch: u32) -> Option<usize> {
        self.iter().find(|(_, s)| *s == stretch).map(|(p, _)| p)
    }

    /// The stretch at a place.
    pub fn at(&self, place: usize) -> Option<u32> {
        self.list.get(place)?.checked_sub(1)
    }

    /// The one with the newest days, and its place.
    pub fn newest(&self) -> Option<(usize, u32)> {
        self.iter().max_by_key(|(_, s)| *s)
    }

    /// The newest of those before this one.
    pub fn before(&self, stretch: u32) -> Option<u32> {
        self.iter().map(|(_, s)| s).filter(|s| *s < stretch).max()
    }

    /// This one, or else the oldest of those after it.
    pub fn from(&self, stretch: u32) -> Option<u32> {
        self.iter().map(|(_, s)| s).filter(|s| *s >= stretch).min()
    }

    /// The place for a new stretch, if there are so many places: one that was
    /// never used, or else the one with the oldest days.
    pub fn choose(&self, places: u32) -> usize {
        let places = self.list.iter().take(places as usize).enumerate();
        places
            .min_by_key(|(_, s)| **s)
            .map_or(0, |(place, _)| place)
    }
}

/// Where the pages of a half lie, by their numbers.
#[derive(Clone, Copy, Debug)]
pub enum Rows<'a> {
    Recent(Span),
    Day {
        layout: Layout,
        writer: usize,
        stretches: &'a Stretches,
    },
}

impl<'a> Rows<'a> {
    /// Both halves of a writer, as [`Half`] numbers them.
    pub const fn both(layout: Layout, writer: usize, stretches: &'a Stretches) -> [Rows<'a>; 2] {
        let day = Rows::Day {
            layout,
            writer,
            stretches,
        };
        [day, Rows::Recent(layout.recent(writer))]
    }

    /// The pages of a writer in a stretch, if that is there.
    pub fn stretch(&self, stretch: u32) -> Option<Span> {
        match self {
            Rows::Recent(_) => None,
            Rows::Day {
                layout,
                writer,
                stretches,
            } => {
                let place = stretches.find(stretch)?;
                Some(layout.day(*writer, place, Some(stretch)))
            }
        }
    }

    /// To which stretch the page of this number belongs, if there can be one.
    pub fn stretch_of(&self, number: u64) -> Option<u32> {
        match self {
            Rows::Recent(_) => None,
            Rows::Day { layout, writer, .. } => {
                let count = u64::from(layout.day(*writer, 0, None).count);
                u32::try_from((number / count).checked_sub(1)?).ok()
            }
        }
    }

    /// The pages among which the page of this number lies. `None` if its
    /// stretch was used again.
    pub fn span(&self, number: u64) -> Option<Span> {
        match self {
            Rows::Recent(span) => Some(*span),
            Rows::Day { .. } => self.stretch(self.stretch_of(number)?),
        }
    }

    /// This number, or else the first after it of a stretch that is there.
    pub fn from(&self, number: u64) -> Option<u64> {
        let Rows::Day { stretches, .. } = self else {
            return Some(number);
        };
        let stretch = match self.stretch_of(number) {
            Some(stretch) => stretch,
            // Before the first one, or after the last.
            None if number <= u64::from(u32::MAX) => 0,
            None => return None,
        };
        let span = self.stretch(stretches.from(stretch)?)?;
        Some(number.max(span.lowest()))
    }

    /// Where to go on if the page of this number was never written. In a ring
    /// that is the next one. In a stretch nothing follows it.
    pub fn past(&self, number: u64) -> Option<u64> {
        match self.span(number).filter(|s| s.stretch.is_some()) {
            Some(span) => self.from(span.lowest() + u64::from(span.count)),
            None => self.from(number.checked_add(1)?),
        }
    }
}

/// Where a record stands among those of its writer. Each comes after the one
/// before: a boot has its own numbers, and the counters, which have no
/// number, take the last line's and come later.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub boot: u32,
    pub sequence: u64,
    pub observed: u64,
}

/// The head of a page of lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The page's number in its half.
    pub number: u64,
    /// The day of running time in which it was begun.
    pub day: u32,
    /// The last record that was erased from it: its boot and its number.
    pub erased: (u32, u64),
}

/// What a page of lines begins with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begins {
    /// Nothing was ever written there, or nothing in these days.
    Blank,
    Head(Head),
    /// It can't be read.
    Wrong,
}

impl Head {
    /// The head of a new page.
    pub const fn new(number: u64, day: u32) -> Head {
        Head {
            number,
            day,
            erased: (0, 0),
        }
    }

    /// Writes the head of the page at `at` of the object.
    pub fn write(&self, page: &mut Page, at: u32) {
        let Some((head, _)) = page.split_first_chunk_mut::<HEAD>() else {
            return;
        };
        head.fill(0);
        head[..4].copy_from_slice(&MAGIC);
        head[8..16].copy_from_slice(&self.number.to_be_bytes());
        head[16..20].copy_from_slice(&self.day.to_be_bytes());
        head[24..28].copy_from_slice(&self.erased.0.to_be_bytes());
        head[32..40].copy_from_slice(&self.erased.1.to_be_bytes());
        let sum = check(u64::from(at), &[&head[8..]]);
        head[4..8].copy_from_slice(&sum.to_be_bytes());
    }

    /// Reads what the page at `at` of the object, in this span, begins with.
    pub fn read(page: &Page, at: u32, span: &Span) -> Begins {
        let Some((head, _)) = page.split_first_chunk::<HEAD>() else {
            return Begins::Wrong;
        };
        if head.iter().all(|o| *o == 0) {
            return Begins::Blank;
        }
        let read = || {
            let mut r = Reader::new(head);
            let magic = r.take(4).ok()? == MAGIC;
            let sum = r.u32().ok()?;
            let number = r.u64().ok()?;
            let day = r.u32().ok()?;
            let zero = r.u32().ok()?;
            let boot = r.u32().ok()?;
            let zero2 = r.u32().ok()?;
            let erased = (boot, r.u64().ok()?);
            let whole = sum == check(u64::from(at), &[&head[8..]]);
            let here = number >= u64::from(span.count) && span.page(number) == at;
            let right = magic && whole && here && zero == 0 && zero2 == 0;
            right.then_some(Head {
                number,
                day,
                erased,
            })
        };
        let Some(head) = read() else {
            return Begins::Wrong;
        };
        match span.stretch {
            // It is left from the days that the stretch had before.
            Some(_) if !span.has(head.number) => Begins::Blank,
            Some(stretch) if head.day / STRETCH_DAYS != stretch => Begins::Wrong,
            _ => Begins::Head(head),
        }
    }
}

/// A line, as it is kept.
#[derive(Clone, Debug, PartialEq)]
pub struct Stored<'a> {
    pub key: Key,
    /// The last of the equal lines that came after it, or itself.
    pub last: Key,
    /// How many records were lost before it.
    pub lost: u32,
    /// How many equal lines came after it.
    pub repeated: u32,
    pub written: Written<'a>,
    /// Where its frame begins, and where the next line's would.
    pub at: usize,
    pub end: usize,
    /// Where its repetition stands, or would.
    pub(crate) repeat_at: usize,
}

/// One frame at `at`: its kind, its body, and where the next begins.
fn frame(page: &Page, seed: u64, at: usize) -> Option<(u8, &[u8], usize)> {
    let head = page.get(at..at + FRAME)?;
    let mut r = Reader::new(head);
    let length = r.u16().ok()?;
    let kind = r.u8().ok()?;
    let zero = r.u8().ok()?;
    let sum = r.u32().ok()?;
    let from = at + FRAME;
    let body = page.get(from..from + usize::from(length))?;
    let whole = zero == 0 && sum == check(seed ^ (at as u64) << 48, &[&head[..4], body]);
    whole.then_some((kind, body, from + body.len()))
}

/// What a frame's check covers besides its octets: the page's number and its
/// place in the object.
pub(crate) const fn seed(at: u32, number: u64) -> u64 {
    number.rotate_left(20) ^ at as u64
}

/// The line whose frame begins at `at`, on the page of this [`seed`], with
/// its repetition. `None` where the page ends.
pub fn line(page: &Page, seed: u64, at: usize) -> Option<Stored<'_>> {
    let (kind, body, end) = frame(page, seed, at)?;
    if kind != LINE_KIND {
        return None;
    }
    let mut r = Reader::new(body);
    let key = Key {
        boot: r.u32().ok()?,
        sequence: r.u64().ok()?,
        observed: r.u64().ok()?,
    };
    let lost = r.u32().ok()?;
    let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
    let written = decode_all(body.get(LINE..)?, &mut cx, Written::decode).ok()?;
    let mut line = Stored {
        key,
        last: key,
        lost,
        repeated: 0,
        written,
        at,
        end,
        repeat_at: end,
    };
    if let Some((REPEAT_KIND, body, end)) = frame(page, seed, end) {
        let mut r = Reader::new(body);
        let mut read = || Some((r.u32().ok()?, r.u64().ok()?, r.u64().ok()?));
        if let Some((repeated, sequence, observed)) = read().filter(|_| body.len() == REPEAT) {
            line.repeated = repeated;
            line.last = Key {
                boot: key.boot,
                sequence,
                observed,
            };
            line.end = end;
        }
    }
    Some(line)
}

/// The lines of a page, from an offset on.
pub struct Lines<'a> {
    page: &'a Page,
    seed: u64,
    at: usize,
}

impl<'a> Lines<'a> {
    /// All lines of the page at `at` of the object.
    pub fn of(page: &'a Page, at: u32, head: &Head) -> Lines<'a> {
        Lines {
            page,
            seed: seed(at, head.number),
            at: HEAD,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Stored<'a>;

    fn next(&mut self) -> Option<Stored<'a>> {
        let line = line(self.page, self.seed, self.at)?;
        self.at = line.end;
        Some(line)
    }
}

/// Writes one frame, and gives where the next begins. `None`, and nothing
/// that counts is written, if it doesn't fit.
fn put(
    page: &mut Page,
    seed: u64,
    at: usize,
    kind: u8,
    fill: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Option<usize> {
    let from = at + FRAME;
    let mut w = Writer::new(page.get_mut(from..)?);
    let length = fill(&mut w).ok().map(|()| w.len());
    let Some(length) = length else {
        page.get_mut(at..)?.fill(0);
        return None;
    };
    let end = from + length;
    let mut head = [0; FRAME];
    head[..2].copy_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
    head[2] = kind;
    let sum = check(
        seed ^ (at as u64) << 48,
        &[&head[..4], page.get(from..end)?],
    );
    head[4..].copy_from_slice(&sum.to_be_bytes());
    page.get_mut(at..from)?.copy_from_slice(&head);
    Some(end)
}

/// Writes a line's frame at `at`, and gives where the next begins.
pub fn put_line(
    page: &mut Page,
    seed: u64,
    at: usize,
    key: Key,
    lost: u32,
    written: &Written<'_>,
) -> Option<usize> {
    put(page, seed, at, LINE_KIND, |w| {
        w.u32(key.boot)?;
        w.u64(key.sequence)?;
        w.u64(key.observed)?;
        w.u32(lost)?;
        written.encode(w, &EncodeCx::ANY)
    })
}

/// Writes how often a line was repeated, right after it.
pub fn put_repeat(
    page: &mut Page,
    seed: u64,
    at: usize,
    repeated: u32,
    last: Key,
) -> Option<usize> {
    put(page, seed, at, REPEAT_KIND, |w| {
        w.u32(repeated)?;
        w.u64(last.sequence)?;
        w.u64(last.observed)
    })
}

/// How long the record is in its wire encoding.
pub fn length(written: &Written<'_>) -> usize {
    let mut w = Writer::measure();
    written
        .encode(&mut w, &EncodeCx::ANY)
        .map_or(usize::MAX, |()| w.len())
}
