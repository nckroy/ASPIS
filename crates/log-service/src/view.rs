// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reading half: what stands in the log object, for the log service and
//! for a tool on another computer that has the object's pages.
//!
//! **It trusts no page.** What can't be read is skipped. Every loop has a
//! bound, and what is asked for says how many pages may be looked at.
//!
//! **A page that can't be read at all is one that makes no sense,** and no
//! error: whoever gives the pages fills it with [`UNREADABLE`]. An error is
//! for a storage that gives no page. So one bad block costs what lies on it.

use crate::boots::Boots;
use crate::crash;
use crate::form::{BOOTS_PAGE, Begins, FORM_PAGE, HEAD, Head, KERNEL, Key, Layout};
use crate::form::{NAMES_PAGE, PAGE, Page, RECORD_PAGES, RECORDS, Rows, STRETCH_DAYS, Span};
use crate::form::{Stored, Stretches, WHO_PAGES, WRITERS, line, seed};
use crate::limits;
use crate::names::Names;
use crate::who::Who;

/// Where the object's pages come from.
pub trait Pages {
    type Error;
    /// Reads a page of the object, or fills `into` with [`UNREADABLE`] if this
    /// page alone can't be read.
    fn page(&mut self, page: u32, into: &mut Page) -> Result<(), Self::Error>;
}

/// What a page has that can't be read: a question mark in each octet. No
/// part of the form begins so, and in a report it is text.
pub const UNREADABLE: u8 = b'?';

/// The object's first three pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Index {
    pub layout: Layout,
    pub boots: Boots,
    pub names: Names,
}

impl Index {
    /// Reads them. `None` if the first page isn't this form's.
    pub fn read<P: Pages>(pages: &mut P, buf: &mut Page) -> Result<Option<Index>, P::Error> {
        pages.page(FORM_PAGE, buf)?;
        let Some(layout) = Layout::read(buf) else {
            return Ok(None);
        };
        pages.page(NAMES_PAGE, buf)?;
        let names = Names::read(buf);
        pages.page(BOOTS_PAGE, buf)?;
        let mut boots = Boots::read(buf);
        boots.bound = names.bound;
        Ok(Some(Index {
            layout,
            boots,
            names,
        }))
    }
}

/// Finds out which days the stretch at this place has, and puts it into the
/// table. Its first page says it. If that is damaged, the other writers'
/// first pages there do, since no page is ever newer than its stretch.
///
/// What is left of former days is never newer either, so the newest counts.
pub fn stretch<P: Pages>(
    pages: &mut P,
    layout: &Layout,
    place: usize,
    into: &mut Stretches,
    buf: &mut Page,
) -> Result<(), P::Error> {
    let mut found: Option<u32> = None;
    for writer in KERNEL..WRITERS {
        let span = layout.day(writer, place, None);
        pages.page(span.first, buf)?;
        let days = match Head::read(buf, span.first, &span) {
            Begins::Head(head) => Some((head.number / u64::from(span.count) - 1, head.day)),
            Begins::Blank if writer == KERNEL => return Ok(()),
            _ => None,
        };
        let its = days.and_then(|(stretch, day)| {
            let stretch = u32::try_from(stretch).ok()?;
            (day / STRETCH_DAYS == stretch).then_some(stretch)
        });
        found = found.max(its);
        if writer == KERNEL && its.is_some() {
            break;
        }
    }
    if let Some(stretch) = found {
        into.put(place, stretch);
    }
    Ok(())
}

/// Which days each stretch of the object has.
pub fn stretches<P: Pages>(
    pages: &mut P,
    layout: &Layout,
    buf: &mut Page,
) -> Result<Stretches, P::Error> {
    let mut all = Stretches::new();
    for place in 0..layout.stretches() as usize {
        stretch(pages, layout, place, &mut all, buf)?;
    }
    Ok(all)
}

/// The stretches in which a writer's newest page of the day's half may be,
/// the newest first. `was` is its page when the newest stretch began
/// ([`crate::names::WasAt`]), or 0 if it had none. What came after that is in
/// the newest stretch, or in the one before.
///
/// Without `was`, which only damage takes away, all stretches are looked at.
pub(crate) fn next_stretch(
    rows: &Rows<'_>,
    stretches: &Stretches,
    was: Option<u64>,
    done: Option<u32>,
) -> Option<u32> {
    let (_, newest) = stretches.newest()?;
    let Some(done) = done else {
        return Some(newest);
    };
    let before = stretches.before(done)?;
    if done == newest {
        return Some(before);
    }
    match was {
        None => Some(before),
        Some(page) => {
            let stretch = rows.stretch_of(page)?;
            (stretch < done).then_some(stretch)
        }
    }
}

/// Finds the newest page of a writer's half, by its [`Rows`]. `was` is what
/// the third page says of it, for the day's half.
pub fn find_newest<P: Pages>(
    pages: &mut P,
    rows: &Rows<'_>,
    was: Option<u64>,
    buf: &mut Page,
) -> Result<Ends, P::Error> {
    let stretches = match rows {
        Rows::Recent(span) => return find(pages, span, buf),
        Rows::Day { stretches, .. } => *stretches,
    };
    let mut done = None;
    while let Some(stretch) = next_stretch(rows, stretches, was, done) {
        if let Some(span) = rows.stretch(stretch) {
            let ends = find(pages, &span, buf)?;
            if !ends.is_empty() {
                return Ok(Ends::of_days(ends.newest));
            }
        }
        done = Some(stretch);
    }
    Ok(Ends::default())
}

/// Both halves of a writer, for [`lines`], as a tool finds them that has
/// nothing but the object's pages.
pub fn halves<'a, P: Pages>(
    pages: &mut P,
    index: &Index,
    stretches: &'a Stretches,
    writer: usize,
    buf: &mut Page,
) -> Result<[(Rows<'a>, Ends); 2], P::Error> {
    let was = index.names.was(writer, stretches);
    let [day, recent] = Rows::both(index.layout, writer, stretches);
    Ok([
        (day, find_newest(pages, &day, was, buf)?),
        (recent, find_newest(pages, &recent, None, buf)?),
    ])
}

/// Which pages of a half have something, by their numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ends {
    /// The oldest that may be there.
    pub oldest: u64,
    /// The newest. 0 if the half was never used.
    pub newest: u64,
}

impl Ends {
    /// Those of a ring, or of one stretch, up to the page of this number.
    pub fn up_to(newest: u64, span: &Span) -> Ends {
        let count = u64::from(span.count);
        Ends {
            oldest: (newest + 1).saturating_sub(count).max(span.lowest()),
            newest,
        }
    }

    /// Those of the day's half up to the page of this number, over all
    /// stretches.
    pub fn of_days(newest: u64) -> Ends {
        Ends { oldest: 1, newest }
    }

    pub fn is_empty(&self) -> bool {
        self.newest == 0
    }
}

/// Finds the newest page of a ring, or a writer's newest one of a stretch,
/// without looking at all of them.
///
/// The pages of the newest round come first, and those of the round before
/// after them. So the border is searched for by halves. A page that can't be
/// read is passed over. In the worst case it looks at each page twice. In a
/// stretch there is one round, and what is left from before counts as blank.
pub fn find<P: Pages>(pages: &mut P, span: &Span, buf: &mut Page) -> Result<Ends, P::Error> {
    let count = u64::from(span.count);
    let mut begins = |i: u64, buf: &mut Page| {
        let at = span.first + i as u32;
        pages.page(at, buf)?;
        Ok(Head::read(buf, at, span))
    };
    let mut base = 0;
    let round = loop {
        if base == count {
            // Nothing can be read, so the half begins anew.
            return Ok(Ends::default());
        }
        match begins(base, buf)? {
            Begins::Wrong => base += 1,
            Begins::Blank if base == 0 => return Ok(Ends::default()),
            // Only pages that can't be read were ever written.
            Begins::Blank => return Ok(Ends::up_to(span.lowest() + base - 1, span)),
            Begins::Head(head) => break head.number / count,
        }
    };
    // `low` is in the newest round, and nothing from `high` on is.
    let (mut low, mut high) = (base, count);
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        let mut at = middle;
        let same = loop {
            if at == high {
                break false;
            }
            match begins(at, buf)? {
                Begins::Wrong => at += 1,
                Begins::Blank => break false,
                Begins::Head(head) => break head.number / count == round,
            }
        };
        if same { low = at } else { high = middle }
    }
    // A number that would run over is no page's of this form.
    let newest = round.saturating_mul(count).saturating_add(low);
    Ok(if newest > HIGHEST {
        Ends::default()
    } else {
        Ends::up_to(newest, span)
    })
}

/// The highest page number that counts.
const HIGHEST: u64 = 1 << 62;

/// How far somebody has read a writer's lines. What a client gives back as
/// its cursor may be anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// The last record that was looked at, or the last that repeated it. What
    /// comes next is after it.
    pub key: Key,
    /// The pages to go on from, by their numbers, or 0.
    pub pages: [u64; 2],
}

/// One half, while its lines are handed out.
struct Side<'a> {
    rows: Rows<'a>,
    ends: Ends,
    /// The page that is looked at, by its number, and where its next line
    /// is. 0 if the page isn't loaded.
    number: u64,
    at: usize,
}

impl Side<'_> {
    /// Goes on with the page of this number, or the next that there can be,
    /// but never past the newest one. So a reader that comes back with its
    /// cursor finds the same lines as one that reads all at once.
    fn go(&mut self, number: Option<u64>) {
        let next = number.and_then(|n| self.rows.from(n));
        let newest = self.ends.newest;
        (self.number, self.at) = (next.map_or(newest, |n| n.min(newest)), 0);
    }

    /// Whether it needs a page that it hasn't looked at.
    fn is_open(&self) -> bool {
        self.at == 0 && !self.ends.is_empty() && self.number <= self.ends.newest
    }

    /// The next line after `key`, or one that was repeated after it, on the
    /// loaded page or on one after it.
    /// `None` at the end, or if there are no more `looks`. Then the page isn't
    /// loaded.
    fn next<'b, P: Pages>(
        &mut self,
        pages: &mut P,
        buf: &'b mut Page,
        key: Key,
        looks: &mut usize,
    ) -> Result<Option<Stored<'b>>, P::Error> {
        while self.number <= self.ends.newest && !self.ends.is_empty() {
            let Some(span) = self.rows.span(self.number) else {
                self.number = u64::MAX;
                break;
            };
            let page = span.page(self.number);
            if self.at == 0 {
                if *looks == 0 {
                    return Ok(None);
                }
                *looks -= 1;
                pages.page(page, buf)?;
                match Head::read(buf, page, &span) {
                    Begins::Head(head) if head.number == self.number => self.at = HEAD,
                    // The newest may not be written yet, so nobody goes past it.
                    _ if self.number == self.ends.newest => self.at = PAGE,
                    Begins::Blank => {
                        self.go(self.rows.past(self.number));
                        continue;
                    }
                    _ => {
                        self.go(self.number.checked_add(1));
                        continue;
                    }
                }
            }
            let seed = seed(page, self.number);
            let mut found = None;
            while let Some(line) = line(buf, seed, self.at) {
                if newest(&line) > key {
                    found = Some(line.at);
                    break;
                }
                self.at = line.end;
            }
            if let Some(at) = found {
                self.at = at;
                return Ok(line(buf, seed, at));
            }
            if self.number == self.ends.newest {
                return Ok(None);
            }
            self.go(self.number.checked_add(1));
        }
        Ok(None)
    }
}

/// The last record that a line stands for: its last repetition, or itself.
fn newest(line: &Stored<'_>) -> Key {
    line.key.max(line.last)
}

/// Hands out a writer's lines after the cursor, in their order, over both
/// halves and all stretches, until `each` says false or `looks` pages were
/// looked at. The cursor then stands after the last line that `each` took.
/// True if there may be more.
///
/// **A line that was repeated since the cursor comes again,** with its new
/// count. So whoever follows a log sees that a server says the same again and
/// again.
///
/// A line's key comes after that of the one before. A page of which that isn't
/// so, which the log service never writes, gives only the lines for which it
/// is.
pub fn lines<P: Pages>(
    pages: &mut P,
    halves: [(Rows<'_>, Ends); 2],
    cursor: &mut Cursor,
    looks: usize,
    [day, recent]: &mut [Page; 2],
    mut each: impl FnMut(&Stored<'_>) -> bool,
) -> Result<bool, P::Error> {
    let mut looks = looks;
    let [mut a, mut b] = [0, 1].map(|n: usize| {
        let (rows, ends) = halves[n];
        let mut side = Side {
            rows,
            ends,
            number: 0,
            at: 0,
        };
        if !ends.is_empty() {
            side.go(Some(cursor.pages[n].min(ends.newest).max(ends.oldest)));
        }
        side
    });
    // Each turn hands out a line, and the pages that may be looked at bound
    // their number.
    let more = loop {
        let first = a.next(pages, day, cursor.key, &mut looks)?;
        let second = b.next(pages, recent, cursor.key, &mut looks)?;
        if a.is_open() || b.is_open() {
            // The page that it can't look at may have the next line.
            break true;
        }
        let line = match (&first, &second) {
            (None, None) => break false,
            (Some(line), None) | (None, Some(line)) => line,
            (Some(x), Some(y)) if y.key < x.key => y,
            (Some(x), Some(_)) => x,
        };
        if !each(line) {
            break true;
        }
        cursor.key = newest(line);
    };
    cursor.pages = [a.number, b.number];
    Ok(more)
}

/// Reads the first page of a crash or boot record into `buf`.
pub fn record<'b, P: Pages>(
    pages: &mut P,
    layout: &Layout,
    slot: usize,
    buf: &'b mut Page,
) -> Result<Option<crash::Record<'b>>, P::Error> {
    if slot >= RECORDS {
        return Ok(None);
    }
    pages.page(layout.record(slot), buf)?;
    Ok(crash::Record::read(buf, slot))
}

/// Reads up to `into`'s length of a record's report, from an octet on, and
/// gives how many there were. The record must be the one of `number`.
///
/// Whether the whole report is right shows [`report_is_whole`].
pub fn report<P: Pages>(
    pages: &mut P,
    layout: &Layout,
    slot: usize,
    number: u32,
    from: usize,
    into: &mut [u8],
    buf: &mut Page,
) -> Result<Option<usize>, P::Error> {
    let Some(length) = record(pages, layout, slot, buf)?
        .filter(|r| r.number == number)
        .map(|r| r.report as usize)
    else {
        return Ok(None);
    };
    let mut done = 0;
    for n in 0..RECORD_PAGES {
        let (first, at) = crash::part(n);
        let end = (first + PAGE - at).min(length);
        let next = from.saturating_add(done);
        if next < first || next >= end || done == into.len() {
            continue;
        }
        pages.page(layout.record(slot) + n as u32, buf)?;
        let part = buf.get(at + next - first..at + end - first);
        let to = into.get_mut(done..).unwrap_or_default();
        for (to, from) in to.iter_mut().zip(part.unwrap_or_default()) {
            *to = *from;
            done += 1;
        }
    }
    Ok(Some(done))
}

/// Whether a report's octets, read whole, are those that were written.
pub fn report_is_whole(record: &crash::Record<'_>, report: &[u8]) -> bool {
    report.len() == record.report as usize
        && report.len() <= limits::REPORT
        && crash::report_check(report) == record.report_check
}

/// Reads who read into `who`.
pub fn who<P: Pages>(pages: &mut P, layout: &Layout, who: &mut Who) -> Result<(), P::Error> {
    for n in 0..WHO_PAGES {
        if let Some(page) = who.page_mut(n) {
            pages.page(layout.who() + n as u32, page)?;
        }
    }
    Ok(())
}
