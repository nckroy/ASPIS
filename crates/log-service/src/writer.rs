// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One writer's place while the log service runs: the page that is being
//! filled, and what the writer may still have kept.
//!
//! **The page waits in memory** until a commit has room for it. Until then
//! only lines that fit on it are taken from the writer's ring, and the others
//! stay there. So a writer that says more than its page holds between two
//! commits loses lines of its own, and nobody else's.
//!
//! **Which half a line goes to:** the day's, as long as the writer hasn't
//! begun as many pages in this day of running time as it may, or the last of
//! them has room. Then the recent one.
//!
//! **A page of the day's half takes lines of its stretch's days only.** With a
//! new stretch a new page begins, so that a line never goes with a stretch
//! whose days are older than it is.

use aspis_interfaces::aspis::log::v1::types::Written;

use crate::form::{Begins, HEAD, Half, Head, Key, LINE_BESIDE, Lines, PAGE, Page, REPEATED, Rows};
use crate::form::{Span, Stretches, length, line, put_line, put_repeat, seed};
use crate::limits;
use crate::names::WasAt;
use crate::view::{Ends, Pages, find, next_stretch};

/// What is the same for all lines of a writer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Place {
    /// Its pages in the newest stretch, and its ring.
    pub spans: [Span; 2],
    /// The pages that it may fill in a day.
    pub allowance: u32,
    /// The longest record that it can have, in octets.
    pub longest: usize,
    /// How many times the usual limit it has.
    pub times: u64,
}

/// A line to keep.
pub(crate) struct Line<'a> {
    pub key: Key,
    /// How many were lost before it.
    pub lost: u32,
    pub written: &'a Written<'a>,
    pub warning: bool,
    /// It makes a commit come sooner.
    pub sooner: bool,
}

/// What became of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    Stored,
    /// It is the same as the one before.
    Repeated,
    /// The writer is over its limit, or its page is full.
    Dropped,
}

pub(crate) struct Writer {
    page: Page,
    /// Where the page lies in the object.
    at: u32,
    head: Head,
    half: Half,
    /// There is a page at all.
    loaded: bool,
    /// Where the next line goes, and where the last one is. 0 if the page has
    /// none.
    end: usize,
    last: usize,
    pub ends: [Ends; 2],
    /// The day of the newest page of the day's half, and how many pages were
    /// begun on it.
    pub day: u32,
    pub used: u32,
    /// The day's pages are full.
    closed: bool,
    /// The page has something that isn't stored.
    pub dirty: bool,
    /// Since when.
    pub since: u64,
    /// Something of it is a warning that wants a commit soon.
    pub urgent: bool,
    /// The last record that was kept.
    pub key: Key,
    /// Lost since the last line.
    lost: u32,
    /// When the writer's bucket is full again.
    full_at: u64,
    /// Octets that it may have before the bucket is asked, in a `stop`.
    pub free: u64,
}

impl Writer {
    pub(crate) const fn new() -> Writer {
        Writer {
            page: [0; PAGE],
            at: 0,
            head: Head::new(0, 0),
            half: Half::Day,
            loaded: false,
            end: HEAD,
            last: 0,
            ends: [Ends {
                oldest: 0,
                newest: 0,
            }; 2],
            day: 0,
            used: 0,
            closed: false,
            dirty: false,
            since: 0,
            urgent: false,
            key: Key {
                boot: 0,
                sequence: 0,
                observed: 0,
            },
            lost: 0,
            full_at: 0,
            free: 0,
        }
    }

    /// Makes it a writer that never wrote. It is as [`Writer::new`], without
    /// a second page on the stack.
    pub(crate) fn clear(&mut self) {
        self.loaded = false;
        self.ends = [Ends::default(); 2];
        self.key = Key::default();
        self.head = Head::new(0, 0);
        self.half = Half::Day;
        (self.end, self.last) = (HEAD, 0);
        (self.day, self.used, self.closed) = (0, 0, false);
        (self.dirty, self.urgent) = (false, false);
        (self.lost, self.full_at, self.since, self.free) = (0, 0, 0, 0);
    }

    /// Finds out from the pages where the writer was, and gives the highest
    /// day that one of them names. `was` is where it was when the newest
    /// stretch began, if that is known: its page, and its last record.
    pub(crate) fn load<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        (rows, stretches): (&Rows<'_>, &Stretches),
        (was, last): (Option<u64>, Option<WasAt>),
        buf: &mut Page,
    ) -> Result<u32, P::Error> {
        self.clear();
        let last = last.map_or((0, 0), |w| w.last);
        self.key = Key {
            boot: last.0,
            sequence: last.1,
            observed: 0,
        };
        let recent = self
            .look(pages, place, &place.spans[1], Half::Recent, buf)?
            .0;
        let (mut highest, mut done) = (recent, None);
        while let Some(stretch) = next_stretch(rows, stretches, was, done) {
            if let Some(span) = rows.stretch(stretch) {
                let (day, known) = self.look(pages, place, &span, Half::Day, buf)?;
                highest = highest.max(day);
                if known {
                    break;
                }
            }
            done = Some(stretch);
        }
        Ok(highest)
    }

    /// Looks at the newest pages of a ring or of one stretch, and gives the
    /// highest day that one of them names, and whether one said which record
    /// was the writer's last.
    fn look<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        span: &Span,
        half: Half,
        buf: &mut Page,
    ) -> Result<(u32, bool), P::Error> {
        let (mut highest, mut known) = (0, false);
        let found = find(pages, span, buf)?;
        if found.is_empty() {
            return Ok((0, false));
        }
        // The newest stretch that has one counts, and so do the day's pages
        // only if that is the stretch of today.
        let ends = &mut self.ends[half.at()];
        if ends.is_empty() {
            *ends = match half {
                Half::Day => Ends::of_days(found.newest),
                Half::Recent => found,
            };
        }
        let counts = half == Half::Day && *span == place.spans[0];
        let mut day = None;
        // One page more than a day may have, so that a newest page that can't
        // be read doesn't hide the one before.
        for back in 0..=u64::from(place.allowance) {
            let number = found.newest.saturating_sub(back);
            if number < found.oldest {
                break;
            }
            let at = span.page(number);
            pages.page(at, buf)?;
            let Begins::Head(head) = Head::read(buf, at, span) else {
                // It counts as a page of the day, so that damage gives nobody
                // more room.
                self.used += u32::from(counts);
                continue;
            };
            if head.number != number {
                break;
            }
            highest = highest.max(head.day);
            if !known {
                let erased = (head.erased.0 > 0).then_some(Key {
                    boot: head.erased.0,
                    sequence: head.erased.1,
                    observed: 0,
                });
                // A page without lines may have been begun and no more.
                let last = Lines::of(buf, at, &head).last().map(|l| l.last);
                if let Some(last) = last.or(erased) {
                    self.key = self.key.max(last);
                    known = true;
                }
            }
            let day = *day.get_or_insert(head.day);
            if counts && head.day == day {
                self.day = day;
                self.used += 1;
            } else if known {
                break;
            }
        }
        Ok((highest, known))
    }

    /// Whether a line of so many octets fits on the page.
    fn fits(&self, octets: usize) -> bool {
        self.end + octets + REPEATED <= PAGE
    }

    /// Whether a line can be taken now, on this day, without a page that has
    /// to be stored first.
    ///
    /// How long a line is shows only once it is taken, and it can't be put
    /// back. So a page counts as full once the longest one doesn't fit. Else a
    /// page's last octets would take one line for each commit.
    pub(crate) fn can_take(&self, place: &Place, day: u32) -> bool {
        let stays = match self.half {
            Half::Day => place.spans[0].has(self.head.number),
            Half::Recent => self.closed && day <= self.day,
        };
        !self.dirty || stays && self.fits(place.longest + LINE_BESIDE)
    }

    /// The same for the counters, which go to the recent half.
    pub(crate) fn can_count(&self, record: usize) -> bool {
        !self.dirty || self.half == Half::Recent && self.fits(record + LINE_BESIDE)
    }

    /// Begins a page of a half.
    fn begin(&mut self, half: Half, place: &Place, day: u32) {
        let span = &place.spans[half.at()];
        let ends = &mut self.ends[half.at()];
        // Its first page of the ring, or of the stretch, or the next.
        let number = (ends.newest + 1).max(span.lowest());
        let oldest = ends.oldest;
        *ends = match half {
            Half::Day => Ends::of_days(number),
            Half::Recent => Ends::up_to(number, span),
        };
        ends.oldest = ends.oldest.max(oldest);
        self.page.fill(0);
        self.at = span.page(number);
        self.head = Head::new(number, day);
        self.head.write(&mut self.page, self.at);
        self.half = half;
        self.loaded = true;
        (self.end, self.last) = (HEAD, 0);
    }

    /// Goes on with the newest page of a half. False if it can't be read.
    fn turn<P: Pages>(
        &mut self,
        pages: &mut P,
        half: Half,
        place: &Place,
    ) -> Result<bool, P::Error> {
        let span = &place.spans[half.at()];
        let newest = self.ends[half.at()].newest;
        let at = span.page(newest);
        self.loaded = false;
        pages.page(at, &mut self.page)?;
        let head = match Head::read(&self.page, at, span) {
            Begins::Head(head) if head.number == newest => head,
            _ => return Ok(false),
        };
        let last = Lines::of(&self.page, at, &head).last();
        (self.last, self.end) = last.map_or((0, HEAD), |l| (l.at, l.end));
        // What a write left half done.
        self.page.get_mut(self.end..).unwrap_or_default().fill(0);
        (self.at, self.head) = (at, head);
        (self.half, self.loaded) = (half, true);
        Ok(true)
    }

    /// Makes room for a frame of so many octets, in this half, or in the one
    /// that a line goes to now. False if the page has to be stored first.
    fn room<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        day: u32,
        octets: usize,
        half: Option<Half>,
    ) -> Result<bool, P::Error> {
        let octets = match half {
            Some(_) => octets,
            None => octets.max(place.longest + LINE_BESIDE),
        };
        if day > self.day {
            // The day's page goes on, whichever day it was begun on. So a
            // server that says little has its lines for longer.
            (self.day, self.used, self.closed) = (day, 0, false);
        }
        // At most: the day's page is read, it is full and so is the day, the
        // recent half's is read, it is full too, and a new one has room.
        for _ in 0..5 {
            let aim = half.unwrap_or(if self.closed { Half::Recent } else { Half::Day });
            // A page of the days before the newest stretch takes no more.
            let old = aim == Half::Day && !place.spans[0].has(self.head.number);
            let turns = !self.loaded || self.half != aim || old;
            if !turns && self.fits(octets) {
                return Ok(true);
            }
            if self.dirty {
                return Ok(false);
            }
            let (span, newest) = (&place.spans[aim.at()], self.ends[aim.at()].newest);
            if turns && span.has(newest) && self.turn(pages, aim, place)? {
                continue;
            }
            // Whatever was counted, no page goes past the stretch's end.
            let full = span.stretch.is_some() && span.has(newest) && !span.has(newest + 1);
            if aim == Half::Day && (full || self.used >= place.allowance) {
                self.closed = true;
                continue;
            }
            self.used += u32::from(aim == Half::Day);
            self.begin(aim, place, self.day);
        }
        Ok(false)
    }

    fn seed(&self) -> u64 {
        seed(self.at, self.head.number)
    }

    /// Counts lines that were lost.
    pub(crate) fn lose(&mut self, n: u32) {
        self.lost = self.lost.saturating_add(n);
    }

    /// Whether the last line on the page says the same, and how often it was
    /// repeated.
    fn repeats(&self, line_: &Line<'_>) -> Option<(usize, u32)> {
        if self.last == 0 || self.lost > 0 || line_.lost > 0 {
            return None;
        }
        let last = line(&self.page, self.seed(), self.last)?;
        let (a, b) = (&last.written, line_.written);
        let same = last.key.boot == line_.key.boot
            && (a.level, a.run, a.event, &a.date) == (b.level, b.run, b.event, &b.date)
            && a.text == b.text
            && a.call == b.call;
        same.then_some((last.repeat_at, last.repeated))
    }

    /// Keeps a line, if the writer has room for it. **After an error nothing
    /// has changed,** so the line can be kept another time.
    pub(crate) fn keep<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        day: u32,
        frequency: u32,
        line: &Line<'_>,
    ) -> Result<Kept, P::Error> {
        let here = self.half == Half::Recent || place.spans[0].has(self.head.number);
        if self.loaded
            && here
            && let Some((at, repeated)) = self.repeats(line)
        {
            let seed = self.seed();
            let repeated = repeated.saturating_add(1);
            if let Some(end) = put_repeat(&mut self.page, seed, at, repeated, line.key) {
                self.end = end;
                self.key = line.key;
                self.dirty = true;
                return Ok(Kept::Repeated);
            }
        }
        let before = (self.lost, self.full_at, self.free);
        self.lose(line.lost);
        let octets = LINE_BESIDE + length(line.written).min(PAGE);
        let kept = match self.take(place, line, frequency, octets) {
            true => self.put(pages, place, day, line, octets, None),
            false => Ok(false),
        };
        match kept {
            Ok(true) => {
                self.urgent |= line.sooner;
                Ok(Kept::Stored)
            }
            Ok(false) => {
                self.lose(1);
                Ok(Kept::Dropped)
            }
            Err(why) => {
                (self.lost, self.full_at, self.free) = before;
                Err(why)
            }
        }
    }

    /// Writes the counters into the recent half, or wherever the page is if
    /// this is the end. They cost the writer nothing.
    pub(crate) fn count<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        day: u32,
        line: &Line<'_>,
        ends: bool,
    ) -> Result<bool, P::Error> {
        let octets = LINE_BESIDE + length(line.written).min(PAGE);
        let half = (!ends).then_some(Half::Recent);
        self.put(pages, place, day, line, octets, half)
    }

    fn put<P: Pages>(
        &mut self,
        pages: &mut P,
        place: &Place,
        day: u32,
        line: &Line<'_>,
        octets: usize,
        half: Option<Half>,
    ) -> Result<bool, P::Error> {
        if HEAD + octets + REPEATED > PAGE || !self.room(pages, place, day, octets, half)? {
            return Ok(false);
        }
        let seed = self.seed();
        let (at, lost) = (self.end, self.lost);
        let Some(end) = put_line(&mut self.page, seed, at, line.key, lost, line.written) else {
            return Ok(false);
        };
        (self.last, self.end, self.lost) = (at, end, 0);
        self.key = line.key;
        self.dirty = true;
        Ok(true)
    }

    /// Gives the writer one full bucket for a `stop`, whatever it had left.
    /// Any line may use all of it, and after it there is next to nothing.
    pub(crate) fn last_bucket(&mut self, place: &Place, frequency: u32, now: u64) {
        let burst = limits::BURST * place.times;
        self.free = burst;
        let empty = u64::try_from(counts(place, frequency, burst)).unwrap_or(u64::MAX);
        self.full_at = now.saturating_add(empty);
    }

    /// Takes a line's octets from the writer's bucket: 8 KiB at once, and
    /// then 32 octets a second, of which the last quarter is for warnings.
    ///
    /// The bucket is one time, at which it is full again, as in the kernel's
    /// (`klog::limit`).
    fn take(&mut self, place: &Place, line: &Line<'_>, frequency: u32, octets: usize) -> bool {
        if let Some(rest) = self.free.checked_sub(octets as u64) {
            self.free = rest;
            return true;
        }
        let now = line.key.observed;
        let counts = |octets| counts(place, frequency, octets);
        let burst = limits::BURST * place.times;
        let most = if line.warning {
            burst
        } else {
            burst - burst / limits::FOR_WARNINGS
        };
        let next = u128::from(self.full_at.max(now)) + counts(octets as u64);
        if next - u128::from(now) > counts(most) {
            return false;
        }
        self.full_at = u64::try_from(next).unwrap_or(u64::MAX);
        true
    }

    /// The page, and where it goes.
    pub(crate) fn page(&self) -> (u32, &Page) {
        (self.at, &self.page)
    }

    /// Whether the page in memory is one of this span, and waits to be
    /// stored there.
    pub(crate) fn waits_in(&self, span: &Span) -> bool {
        self.dirty && self.half == Half::Day && span.has(self.head.number)
    }

    /// Notes that the stretch with these pages is used again. Nothing of the
    /// writer waits to be stored there.
    pub(crate) fn lose_stretch(&mut self, span: &Span) {
        if self.half == Half::Day && span.has(self.head.number) {
            self.loaded = false;
        }
        // It was the one with the oldest days, so nothing else is there.
        if span.has(self.ends[0].newest) {
            self.ends[0] = Ends::default();
        }
    }

    /// Whether the page of this number of this half is the one in memory.
    pub(crate) fn has(&self, half: Half, number: u64) -> bool {
        self.loaded && self.half == half && self.head.number == number
    }

    /// Erases the page's lines that are old. True if there were any.
    pub(crate) fn forget(&mut self, old: impl Fn(&Key) -> bool, buf: &mut Page) -> bool {
        let at = self.at;
        *buf = self.page;
        let Some(rest) = without(buf, &mut self.page, at, &mut self.head, old) else {
            return false;
        };
        (self.last, self.end) = rest;
        self.dirty = true;
        true
    }
}

/// In how many counts a writer may have so many octets kept.
fn counts(place: &Place, frequency: u32, octets: u64) -> u128 {
    let counts = u128::from(octets) * u128::from(frequency.max(1));
    counts.div_ceil(u128::from(limits::RATE * place.times))
}

/// Writes into `to` the page `from` without the lines that are old, and gives
/// where the last line is and where the next one goes. `None`, with `to` as it
/// was, if none is old.
pub(crate) fn without(
    from: &Page,
    to: &mut Page,
    at: u32,
    head: &mut Head,
    old: impl Fn(&Key) -> bool,
) -> Option<(usize, usize)> {
    let lines = || Lines::of(from, at, head);
    let last = lines().filter(|l| old(&l.last)).last()?.last;
    let mut new = *head;
    new.erased = (last.boot, last.sequence);
    to.fill(0);
    new.write(to, at);
    let seed = seed(at, new.number);
    let (mut last, mut end) = (0, HEAD);
    for line in lines().filter(|l| !old(&l.last)) {
        let begins = end;
        let Some(next) = put_line(to, seed, end, line.key, line.lost, &line.written) else {
            break;
        };
        end = next;
        if line.repeated > 0
            && let Some(next) = put_repeat(to, seed, end, line.repeated, line.last)
        {
            end = next;
        }
        last = begins;
    }
    *head = new;
    Some((last, end))
}
