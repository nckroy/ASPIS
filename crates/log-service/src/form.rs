// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The form of the node's log object, `0xf004` under the node's authority.
//!
//! | Pages | What |
//! |---|---|
//! | 0 | The form: its version and its sizes. Written once |
//! | 1 | The last 64 boots ([`crate::boots`]) |
//! | 2 | The names of the 36 places; the mark of an orderly end; what is known of older boots; the object of the authority before |
//! | 64, or 1,024 | The kernel's place |
//! | 64, or 1,024 | The root server's |
//! | 36 times 16, or 256 | A place for each other server, by name |
//! | 16 times 4 | Crash and boot records ([`crate::crash`]) |
//! | 4 | Who read ([`crate::who`]) |
//!
//! So there are 775 pages, or 11,335 on a volume of 1 GiB or more. The size
//! is chosen once, when the object is made.
//!
//! **A place is two rings of pages, its halves.** Pages of a ring are
//! numbered from the ring's length on, and page n lies at n modulo the
//! length. One half takes a writer's lines until the day's allowance is used
//! up, the other takes the rest and the counters.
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

/// A page's length in octets.
pub const PAGE: usize = 4096;
/// A page.
pub type Page = [u8; PAGE];

/// The form's version. An object of another one isn't read.
pub const VERSION: u16 = 1;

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

/// Crash and boot records.
pub const RECORDS: usize = 16;
pub const RECORD_PAGES: usize = 4;
/// The pages that say who read.
pub const WHO_PAGES: usize = 4;

/// The pages before the first place.
pub const FORM_PAGE: u32 = 0;
pub const BOOTS_PAGE: u32 = 1;
pub const NAMES_PAGE: u32 = 2;
const FIRST: u32 = 3;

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

/// The pages of a half: a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub first: u32,
    pub count: u32,
}

impl Span {
    /// Where the page of this number lies in the object.
    pub fn page(&self, number: u64) -> u32 {
        self.first + number.checked_rem(u64::from(self.count)).unwrap_or(0) as u32
    }
}

/// The sizes of the object, chosen when it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The pages of a server's place. Half of them are its day's.
    place: u32,
    /// The pages of the kernel's and of the root server's.
    big: u32,
    /// The pages that a writer may fill in a day.
    day: u32,
}

impl Layout {
    /// For a volume below [`Layout::LARGE_FROM`]: 775 pages.
    pub const SMALL: Layout = Layout {
        place: 16,
        big: 64,
        day: 1,
    };
    /// For a larger one: 11,335 pages.
    pub const LARGE: Layout = Layout {
        place: 256,
        big: 1024,
        day: 4,
    };
    /// The octets of a volume that gets the large one.
    pub const LARGE_FROM: u64 = 1 << 30;

    /// The one for a volume of so many octets.
    pub const fn of(volume: u64) -> Layout {
        if volume >= Layout::LARGE_FROM {
            Layout::LARGE
        } else {
            Layout::SMALL
        }
    }

    /// The object's pages.
    pub const fn pages(&self) -> u32 {
        self.who() + WHO_PAGES as u32
    }

    /// The pages of a writer's half.
    pub const fn span(&self, writer: usize, half: Half) -> Span {
        let (first, count) = if writer < BIG {
            (FIRST + writer as u32 * self.big, self.big / 2)
        } else {
            let before = (writer - BIG) as u32 * self.place;
            (FIRST + BIG as u32 * self.big + before, self.place / 2)
        };
        Span {
            first: match half {
                Half::Day => first,
                Half::Recent => first + count,
            },
            count,
        }
    }

    /// The pages that this writer may fill in a day.
    pub const fn allowance(&self, writer: usize) -> u32 {
        if writer < BIG { self.day * 4 } else { self.day }
    }

    /// The first page of a crash or boot record.
    pub const fn record(&self, slot: usize) -> u32 {
        FIRST + BIG as u32 * self.big + PLACES as u32 * self.place + (slot * RECORD_PAGES) as u32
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
            w.u32(self.place)?;
            w.u32(self.big)?;
            w.u32(self.day)
        });
    }

    /// Reads the object's first page. `None` if it is damaged, of another
    /// version, or of sizes that this code doesn't know.
    pub fn read(page: &Page) -> Option<Layout> {
        let mut r = entry(page, 0)?;
        let magic = r.take(OBJECT_MAGIC.len()).ok()? == OBJECT_MAGIC;
        let version = r.u16().ok()?;
        let layout = Layout {
            place: r.u32().ok()?,
            big: r.u32().ok()?,
            day: r.u32().ok()?,
        };
        let known = [Layout::SMALL, Layout::LARGE].contains(&layout);
        (magic && version == VERSION && known).then_some(layout)
    }
}

const _: () = assert!(Layout::SMALL.pages() == 775 && Layout::LARGE.pages() == 11_335);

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
    /// Nothing was ever written there.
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

    /// Reads what the page at `at` of the object, in this half, begins with.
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
            (magic && whole && here && zero == 0 && zero2 == 0).then_some(Head {
                number,
                day,
                erased,
            })
        };
        read().map_or(Begins::Wrong, Begins::Head)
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
