// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A search of the kernel's log ring: the newest lines that fit, oldest first,
//! a page at a time.
//!
//! **Nothing is kept between two pages,** since people come and go. The first
//! question reads the whole ring once, to find where the newest lines that fit
//! begin, and each answer says where to go on ([`Place`]).
//!
//! **The ring goes on while somebody reads.** A line may be overwritten before
//! its page comes. Lines are numbered, so a gap in the numbers says how many
//! are lost. And what came after the first question isn't shown, or a server
//! that writes a line for each question would keep the search going.
//!
//! **A line is somebody else's text.** Whatever could move a cursor, or make
//! one line look like two, is replaced ([`aspis_log::text::clean`]).

use alloc::{collections::VecDeque, string::String, vec::Vec};

use aspis_boot::badge::{PROGRAMS_NAME, Writer};
use aspis_interfaces::aspis::{
    kernel::log_ring::v1::types::Level as Rung,
    node::v1::{
        consts::{MAX_LAST, MAX_LINES, MAX_NAME, MAX_TEXT},
        types::{Date, Level, Line, Place},
    },
};
use aspis_log::text::clean;
use idl_rt::view::{Str, Unknown};

/// Most records that one answer reads. The ring holds far fewer, so this ends
/// a search only if others write faster than this reads.
pub const MOST_READ: usize = 16_384;

/// What the kernel's own lines are said to come from.
pub const KERNEL: &str = "kernel";
/// And the root server's, which isn't an entry of its own manifest.
pub const ROOT_SERVER: &str = "root-server";

/// One record of the ring.
#[derive(Clone, Copy, Debug)]
pub struct Record<'r> {
    /// Where the next one begins.
    pub position: u64,
    /// Its number, one more than the last one's.
    pub number: u64,
    /// The count when it was written.
    pub at: u64,
    pub level: Rung,
    pub tag: &'r str,
    pub text: &'r str,
}

/// The ring can't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// The kernel's log ring.
pub trait Ring {
    /// Gives each record after this position, or from the oldest on, until
    /// there is none yet or `each` has enough and says false.
    fn read(
        &mut self,
        after: Option<u64>,
        each: &mut dyn FnMut(&Record<'_>) -> bool,
    ) -> Result<(), Unreadable>;
}

/// The writers' names: the entries', by their places in the boot manifest.
#[derive(Clone, Copy, Debug)]
pub struct Names<'n>(pub &'n [String]);

impl<'n> Names<'n> {
    /// Who wrote a record with this tag. A program's tag has the badge that the
    /// root server gave it. One that no entry has stays as it is.
    pub fn of<'t>(self, tag: &'t str) -> &'t str
    where
        'n: 't,
    {
        let Some(badge) = tag.strip_prefix("user:") else {
            return KERNEL;
        };
        let badge = u64::from_str_radix(badge, 16).ok();
        match badge.and_then(Writer::of) {
            Some(Writer::Entry(run)) => self.0.get(run.entry).map_or(tag, |name| name),
            Some(Writer::Programs(_)) => PROGRAMS_NAME,
            Some(Writer::RootServer | Writer::Monitor | Writer::LastBoot) => ROOT_SERVER,
            None => tag,
        }
    }
}

/// `aspis.log`'s level for one of the kernel's.
fn level(rung: Rung) -> Level {
    match rung {
        Rung::DEBUG => Level::DEBUG,
        Rung::INFO => Level::INFO,
        Rung::NOTICE => Level::NOTICE,
        Rung::WARNING => Level::WARNING,
        Rung::ERROR => Level::ERROR,
        // A later one is worse than all that is known.
        _ => Level::PANIC,
    }
}

/// The text of a line, in whole characters.
fn text(of: &str) -> String {
    let mut text = String::new();
    for c in of.chars().map(clean) {
        if text.len().saturating_add(c.len_utf8()) > MAX_TEXT as usize {
            break;
        }
        text.push(c);
    }
    text
}

/// What fits.
pub struct Search<'q> {
    pub writer: Option<&'q str>,
    /// The least bad level.
    pub level: Option<Level>,
    pub since: Option<Date>,
    pub names: Names<'q>,
    /// The date at a count, if the node has one.
    pub date: &'q dyn Fn(u64) -> Option<Date>,
}

/// One answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub lines: Vec<Line<'static>>,
    pub next: Option<Place>,
    pub lost: u64,
}

/// Where a line that fits begins. There may be thousands, so it is short: it
/// counts from the first record of the search.
#[derive(Clone, Copy)]
struct Start {
    /// How far from the end of the first record it begins.
    after: u32,
    number: u32,
}

/// The gaps in the numbers of records that are read one after another.
#[derive(Default)]
struct Gaps {
    /// The number that comes next, if none is missing.
    next: Option<u64>,
    lost: u64,
}

impl Gaps {
    fn read(&mut self, number: u64) {
        let missing = self.next.map_or(0, |next| number.saturating_sub(next));
        self.lost = self.lost.saturating_add(missing);
        self.next = Some(number.saturating_add(1));
    }
}

impl Search<'_> {
    fn fits(&self, r: &Record<'_>) -> bool {
        self.level.is_none_or(|least| level(r.level).0 >= least.0)
            && self.writer.is_none_or(|name| self.names.of(r.tag) == name)
            && self.since.as_ref().is_none_or(|since| {
                let of = |d: &Date| (d.seconds, d.nanos);
                (self.date)(r.at).is_some_and(|date| of(&date) >= of(since))
            })
    }

    fn line(&self, r: &Record<'_>) -> Line<'static> {
        let writer = self.names.of(r.tag);
        let end = writer.floor_char_boundary(MAX_NAME as usize);
        let writer = writer.get(..end).unwrap_or_default();
        Line {
            time: (self.date)(r.at),
            level: level(r.level),
            writer: Str::Owned(writer.into()),
            text: Str::Owned(text(r.text)),
            unknown_: Unknown::default(),
        }
    }

    /// The first page of the newest `last` lines that fit.
    pub fn newest(&self, ring: &mut impl Ring, last: u16) -> Result<Page, Unreadable> {
        let last = usize::from(last).min(MAX_LAST as usize);
        let nothing = |lost| Page {
            lines: Vec::new(),
            next: None,
            lost,
        };
        if last == 0 {
            return Ok(nothing(0));
        }
        let mut starts: VecDeque<Start> = VecDeque::new();
        let mut gaps = Gaps::default();
        // The end of the record before, the first record's end and number, and
        // how many were lost before the first that fits.
        let (mut before, mut origin, mut missed) = (0, None, None);
        let mut read = 0usize;
        ring.read(None, &mut |r| {
            gaps.read(r.number);
            let (end, number) = *origin.get_or_insert((r.position, r.number));
            if self.fits(r) {
                if starts.len() == last {
                    starts.pop_front();
                }
                // Neither is ever over 32 bits: MOST_READ records have far less.
                let short = |n: u64, from| u32::try_from(n.saturating_sub(from));
                starts.push_back(Start {
                    after: short(before, end).unwrap_or(u32::MAX),
                    number: short(r.number, number).unwrap_or(u32::MAX),
                });
                missed.get_or_insert(gaps.lost);
            }
            before = r.position;
            read = read.saturating_add(1);
            read < MOST_READ
        })?;
        let (Some(first), Some((end, number))) = (starts.front().copied(), origin) else {
            return Ok(nothing(gaps.lost));
        };
        // With all of them found, what is missing before the first is older
        // than any that would be shown.
        let is_full = starts.len() == last;
        let lost = missed.filter(|_| !is_full).unwrap_or(0);
        drop(starts);
        let (after, first) = (u64::from(first.after), u64::from(first.number));
        // The first record of all has nothing before it to go on from.
        let after = (first != 0).then(|| end.saturating_add(after));
        let first = number.saturating_add(first);
        let until = gaps.next.map_or(first, |next| next.saturating_sub(1));
        let page = self.page(ring, after, first, until)?;
        Ok(Page {
            lost: page.lost.saturating_add(lost),
            ..page
        })
    }

    /// The page that begins at this place.
    pub fn from(&self, ring: &mut impl Ring, place: &Place) -> Result<Page, Unreadable> {
        self.page(ring, Some(place.after), place.line, place.until)
    }

    /// The lines after this position that fit, up to the number `until`. The
    /// first record to read has the number `number`, unless it is lost.
    fn page(
        &self,
        ring: &mut impl Ring,
        after: Option<u64>,
        number: u64,
        until: u64,
    ) -> Result<Page, Unreadable> {
        let mut lines = Vec::new();
        let mut next = None;
        let mut gaps = Gaps {
            next: Some(number),
            lost: 0,
        };
        // Behind the last line that this page has.
        let mut behind = (after, number, 0);
        let mut read = 0usize;
        ring.read(after, &mut |r| {
            // Nothing after `until` counts as lost.
            gaps.read(r.number.min(until.saturating_add(1)));
            if r.number > until {
                return false;
            }
            read = read.saturating_add(1);
            if self.fits(r) {
                if lines.len() == MAX_LINES as usize {
                    // It is the next page's, and so is what was lost since.
                    next = behind.0.map(|after| Place {
                        after,
                        line: behind.1,
                        until,
                    });
                    gaps.lost = behind.2;
                    return false;
                }
                lines.push(self.line(r));
                behind = (Some(r.position), r.number.saturating_add(1), gaps.lost);
            }
            read < MOST_READ
        })?;
        Ok(Page {
            lines,
            next,
            lost: gaps.lost,
        })
    }
}
