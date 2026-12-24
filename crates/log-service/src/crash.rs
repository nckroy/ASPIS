// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Crash and boot records: how each boot ended, and how servers did, kept
//! apart from the logs, so that no line pushes them out.
//!
//! There are 16 places of 4 pages: 6 for boots, 10 for ends of servers. A
//! new record takes the place of the oldest of its kind. One server has at
//! most 3 of the 10 and then replaces its own oldest, so a server that
//! crashes again and again doesn't push out the others.
//!
//! A record's first page, integers big-endian:
//!
//! | Octets | Field |
//! |---|---|
//! | 0–631 | An entry that checks itself: the record's number (u32), its kind (u8: 1 a boot, 2 an end), the server's run (u16), the boot in which it was written (u32), the count then (u64), the number of the line in the root server's ring (u64), the report's length (u32) and its check (u32), the server's name (string) and the summary (string of at most 512 octets) |
//! | 632–1023 | An entry that checks itself: what became of the copy of the server's memory (string of at most 256 octets) |
//! | 1024– | The kernel's report, up to 12 KiB, over the four pages |

use idl_rt::wire::Reader;

use crate::form::{PAGE, Page, RECORD_PAGES, check, entry, put_entry};
use crate::limits;

/// The places of boots, the first ones. The others are for ends.
pub const BOOTS: usize = 6;
/// How many ends of one server are kept.
pub const EACH: usize = 3;
/// The longest summary and the longest word about a copy, in octets.
pub const SUMMARY: usize = 512;
pub const COPIED: usize = 256;

const FIRST: usize = 632;
/// Where the report begins.
const REPORT: usize = 1024;
const _: () = assert!(REPORT + limits::REPORT <= RECORD_PAGES * PAGE);

/// What a record is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// How the boot before ended.
    Boot = 1,
    /// How a server ended.
    End = 2,
}

/// A record, without its report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    /// Records are numbered from 1, over all boots.
    pub number: u32,
    pub kind: Kind,
    /// The server that ended, or an empty name.
    pub name: &'a str,
    pub run: u16,
    /// The boot in which it was written, and the count.
    pub boot: u32,
    pub observed: u64,
    /// The line's number in the root server's ring, or 0.
    pub sequence: u64,
    pub summary: &'a str,
    /// What became of the copy of the server's memory, or nothing yet.
    pub copied: &'a str,
    /// The report's octets, and a check over them.
    pub report: u32,
    pub report_check: u32,
}

/// What keeps an entry of one place from counting at another.
const fn place(slot: usize, part: u64) -> u64 {
    0x5245_0000 + (slot as u64) * 2 + part
}

impl<'a> Record<'a> {
    /// Writes the first page of the record in this place. The report's first
    /// octets go behind it ([`put_report`]).
    pub fn write(&self, page: &mut Page, slot: usize) {
        page.fill(0);
        if let Some(to) = page.get_mut(..FIRST) {
            put_entry(to, place(slot, 0), |w| {
                w.u32(self.number)?;
                w.u8(self.kind as u8)?;
                w.u16(self.run)?;
                w.u32(self.boot)?;
                w.u64(self.observed)?;
                w.u64(self.sequence)?;
                w.u32(self.report)?;
                w.u32(self.report_check)?;
                w.str(self.name, 32)?;
                w.str(self.summary, SUMMARY as u32)
            });
        }
        put_copied(page, slot, self.copied);
    }

    /// Reads the first page of this place.
    pub fn read(page: &'a Page, slot: usize) -> Option<Record<'a>> {
        let mut r = entry(page.get(..FIRST)?, place(slot, 0))?;
        let number = r.u32().ok()?;
        let kind = match r.u8().ok()? {
            1 => Kind::Boot,
            2 => Kind::End,
            _ => return None,
        };
        let run = r.u16().ok()?;
        let boot = r.u32().ok()?;
        let observed = r.u64().ok()?;
        let sequence = r.u64().ok()?;
        let report = r.u32().ok()?;
        let report_check = r.u32().ok()?;
        let name = text(&mut r, 32)?;
        let summary = text(&mut r, SUMMARY)?;
        let copied = page.get(FIRST..REPORT)?;
        let copied = entry(copied, place(slot, 1)).and_then(|mut r| text(&mut r, COPIED));
        let right = (kind == Kind::Boot) == (slot < BOOTS);
        (right && report as usize <= limits::REPORT).then_some(Record {
            number,
            kind,
            name,
            run,
            boot,
            observed,
            sequence,
            summary,
            copied: copied.unwrap_or(""),
            report,
            report_check,
        })
    }
}

/// Writes what became of the copy into a first page that is there.
pub fn put_copied(page: &mut Page, slot: usize, copied: &str) {
    if let Some(to) = page.get_mut(FIRST..REPORT) {
        to.fill(0);
        if !copied.is_empty() {
            put_entry(to, place(slot, 1), |w| w.str(copied, COPIED as u32));
        }
    }
}

/// A string of the wire, borrowed.
fn text<'a>(r: &mut Reader<'a>, most: usize) -> Option<&'a str> {
    let length = usize::try_from(r.u32().ok()?).ok()?;
    let octets = r.take(length).ok().filter(|o| o.len() <= most)?;
    core::str::from_utf8(octets).ok()
}

/// The check over a report's octets.
pub fn report_check(report: &[u8]) -> u32 {
    check(0x5250, &[report])
}

/// Writes the part of the report that lies in page `n` of the record.
pub fn put_report(page: &mut Page, n: usize, report: &[u8]) {
    let (from, at) = part(n);
    let to = page.get_mut(at..).unwrap_or_default();
    for (to, from) in to.iter_mut().zip(report.iter().skip(from)) {
        *to = *from;
    }
}

/// Which part of the report page `n` has: from which octet of the report,
/// and where in the page.
pub const fn part(n: usize) -> (usize, usize) {
    if n == 0 {
        (0, REPORT)
    } else {
        (n * PAGE - REPORT, 0)
    }
}

/// What is remembered of each place, to choose the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub number: u32,
    pub boot: u32,
    pub observed: u64,
    pub sequence: u64,
    pub run: u16,
    pub given_up: bool,
    name: [u8; 32],
    len: u8,
}

impl Slot {
    pub(crate) fn of(record: &Record<'_>) -> Slot {
        let mut name = [0; 32];
        for (to, from) in name.iter_mut().zip(record.name.bytes()) {
            *to = from;
        }
        let given_up = matches!(
            aspis_log::events::Event::read(aspis_log::events::ENDED, record.summary),
            Some(aspis_log::events::Event::Ended {
                next: aspis_log::events::Next::GivenUp,
                ..
            })
        );
        Slot {
            number: record.number,
            boot: record.boot,
            observed: record.observed,
            sequence: record.sequence,
            run: record.run,
            given_up,
            name,
            len: record.name.len().min(32) as u8,
        }
    }

    pub(crate) fn is(&self, name: &str) -> bool {
        self.name.get(..usize::from(self.len)) == Some(name.as_bytes())
    }
}

/// The place that a new record takes.
pub(crate) fn choose(slots: &[Option<Slot>], kind: Kind, name: &str) -> usize {
    let from = match kind {
        Kind::Boot => 0..BOOTS,
        Kind::End => BOOTS..slots.len(),
    };
    let each = || from.clone().map(|i| (i, slots.get(i).copied().flatten()));
    let own = || each().filter(|(_, s)| kind == Kind::End && s.is_some_and(|s| s.is(name)));
    let oldest = |of: &mut dyn Iterator<Item = (usize, Option<Slot>)>| {
        of.min_by_key(|(_, s)| s.map_or(0, |s| s.number))
            .map(|(i, _)| i)
    };
    let slot = if own().count() >= EACH {
        oldest(&mut own())
    } else {
        // An empty place counts as the oldest.
        oldest(&mut each())
    };
    slot.unwrap_or(from.start)
}
