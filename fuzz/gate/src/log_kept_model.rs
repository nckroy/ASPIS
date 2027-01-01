// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reference model of what the log service keeps, which
//! [`crate::log_kept_target`] holds `aspis-log-service` to: a second reader
//! of the pages of its object.
//!
//! It is written from the tables in the texts of the crate's `form`, `boots`,
//! `names`, `crash` and `who`, slow and plain: it reads all pages of a
//! writer's place and puts their lines in order first, where the crate looks
//! at one page of each half at a time. It takes nothing from any ASPIS crate.
//! Whether some octets are a record is handed in, since the generated grammar
//! says that.

use std::collections::VecDeque;

/// A page's octets.
pub const PAGE: usize = 4096;
/// The octets of a page's head, and of a frame's.
pub const HEAD: usize = 40;
pub const FRAME: usize = 8;
/// What stands before the record in a line's body, and a repetition's body.
pub const LINE: usize = 24;
pub const REPEAT: usize = 20;
/// The highest number of a page that counts.
pub const HIGHEST: u64 = 1 << 62;

/// The check of the form: FNV-1a over 64 bits from a seed, folded.
pub fn check(seed: u64, octets: &[u8]) -> u32 {
    let start = 14_695_981_039_346_656_037 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let hash = octets.iter().fold(start, |hash, octet| {
        (hash ^ u64::from(*octet)).wrapping_mul(1_099_511_628_211)
    });
    (hash >> 32) as u32 ^ hash as u32
}

/// Big-endian integers and strings, from the front. `None` past the end.
struct From<'a>(&'a [u8]);

impl<'a> From<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (now, later) = self.0.split_at_checked(count)?;
        self.0 = later;
        Some(now)
    }

    fn number(&mut self, octets: usize) -> Option<u64> {
        let all = self.take(octets)?;
        Some(all.iter().fold(0, |n, o| n << 8 | u64::from(*o)))
    }

    fn u32(&mut self) -> Option<u32> {
        self.number(4).map(|n| n as u32)
    }

    fn flag(&mut self) -> Option<bool> {
        match self.number(1)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn text(&mut self, most: usize) -> Option<String> {
        let length = self.number(4)? as usize;
        let octets = self.take(length).filter(|o| o.len() <= most)?;
        let text = String::from_utf8(octets.to_vec()).ok()?;
        // What the wire has no string for: U+0000 and the noncharacters.
        let never = |c: char| {
            let c = c as u32;
            c == 0 || c % 0x1_0000 >= 0xfffe || (0xfdd0..0xfdf0).contains(&c)
        };
        (!text.chars().any(never)).then_some(text)
    }
}

/// Where an entry lies that checks itself: its first octet in the page, its
/// length, and what its check begins with.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub at: usize,
    pub length: usize,
    pub seed: u64,
}

/// An entry without its check, if that is right and it isn't all zeros.
fn entry<'a>(page: &'a [u8], place: &Place) -> Option<From<'a>> {
    let all = &page[place.at..place.at + place.length];
    let is = From(all).u32();
    let body = &all[4..];
    (is == Some(check(place.seed, body)) && body.iter().any(|o| *o != 0)).then_some(From(body))
}

/// Makes an entry's check right, whatever else it has.
pub fn seal(page: &mut [u8], place: &Place) {
    let all = &mut page[place.at..place.at + place.length];
    if all.iter().any(|o| *o != 0) {
        let sum = check(place.seed, &all[4..]);
        all[..4].copy_from_slice(&sum.to_be_bytes());
    }
}

/// The object's first page.
pub const FORM: Place = Place {
    at: 0,
    length: PAGE,
    seed: 0,
};

/// The days of running time of a stretch.
pub const DAYS: u32 = 10;
/// The most stretches, which are enough for 3,650 days.
pub const STRETCHES: u32 = 366;

/// Whether the object is a small one or a large one, and how many stretches
/// it has. `None` if it is none.
pub fn form(page: &[u8]) -> Option<(bool, u32)> {
    let mut r = entry(page, &FORM)?;
    let head = r.take(8)? == b"ASPISLOG" && r.number(2)? == 2;
    let sizes = (r.u32()?, r.u32()?, r.u32()?);
    let stretches = r.u32()?;
    let large = match sizes {
        (8, 32, 1) => false,
        (128, 512, 4) => true,
        _ => return None,
    };
    (head && (1..=STRETCHES).contains(&stretches)).then_some((large, stretches))
}

/// The places of the 64 boots.
pub fn boot_places() -> Vec<Place> {
    let place = |i: usize| Place {
        at: i * 60,
        length: 60,
        seed: 1 << 32 | i as u64,
    };
    (0..64).map(place).collect()
}

/// One boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub number: u32,
    pub start: u64,
    pub last: u64,
    pub frequency: u32,
    pub ran_before: u64,
    /// The date at a count.
    pub anchor: Option<(u64, i64)>,
}

/// The boots of the second page. One that doesn't come after the one before
/// is left out.
pub fn boots(page: &[u8]) -> Vec<Boot> {
    let mut boots: Vec<Boot> = Vec::new();
    for place in boot_places() {
        let read = || {
            let mut r = entry(page, &place)?;
            let mut boot = Boot {
                number: r.u32()?,
                start: r.number(8)?,
                last: r.number(8)?,
                frequency: r.u32()?,
                ran_before: r.number(8)?,
                anchor: None,
            };
            let known = r.flag()?;
            let anchor = (r.number(8)?, r.number(8)? as i64);
            boot.anchor = known.then_some(anchor);
            Some(boot)
        };
        let before = boots.last().map_or(0, |b| b.number);
        boots.extend(read().filter(|b| b.number > before));
    }
    boots
}

/// The date of a count of a boot, in whole seconds, rounded down.
pub fn date(boot: &Boot, count: u64) -> Option<i64> {
    let (at, seconds) = boot.anchor?;
    let counts = i128::from(count) - i128::from(at);
    let frequency = i128::from(boot.frequency.max(1));
    let mut whole = counts / frequency;
    if counts % frequency < 0 {
        whole -= 1;
    }
    (i128::from(seconds) + whole).try_into().ok()
}

/// The places of the third page: 36 names, the bound, the logs of four earlier
/// authorities, the mark, the days, and where the writers were.
pub fn names_places() -> Vec<Place> {
    let place = |at: usize, length| Place {
        at,
        length,
        seed: 2 << 32,
    };
    let mut places: Vec<_> = (0..36).map(|i| place(i * 40, 40)).collect();
    for (i, place) in places.iter_mut().enumerate() {
        place.seed |= i as u64;
    }
    for (at, length) in [
        (1440, 20),
        (1460, 48),
        (1508, 48),
        (1556, 48),
        (1604, 48),
        (1652, 408),
        (2060, 8),
        (2068, 769),
    ] {
        let mut place = place(at, length);
        place.seed |= at as u64;
        places.push(place);
    }
    places
}

/// The third page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    /// Whose each of the 36 places is.
    pub names: Vec<Option<String>>,
    /// The boots below this number left the table, and ended before a date.
    pub bound: (u32, Option<i64>),
    /// The authorities of earlier logs.
    pub formers: [Option<Former>; 4],
    /// The boot that ended in order, and its words.
    pub mark: Option<(u32, String)>,
    /// For how many days records are kept.
    pub days: Option<u32>,
    pub was: Option<Was>,
}

/// The authority of an earlier log, the boot and the count at which it ended,
/// and the date, if that is known.
pub type Former = ([u8; 16], u32, u64, Option<i64>);

/// Where the writers were when the newest stretch began: the stretch, whether
/// pages of its former days are left, and for each of the 38 writers its
/// newest page, and the boot and the number of its last record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Was {
    pub stretch: u32,
    pub stale: bool,
    pub writers: Vec<(u64, u32, u64)>,
}

/// Reads the third page.
pub fn names(page: &[u8]) -> Names {
    let places = names_places();
    let mut all = Names::default();
    for place in &places[..36] {
        let name = entry(page, place).and_then(|mut r| r.text(32));
        let name = name.filter(|n| !n.is_empty() && !all.names.contains(&Some(n.clone())));
        all.names.push(name);
    }
    let bound = || {
        let mut r = entry(page, &places[36])?;
        let (below, known, date) = (r.u32()?, r.flag()?, r.number(8)? as i64);
        Some((below, known.then_some(date)))
    };
    all.bound = bound().unwrap_or_default();
    for (former, place) in all.formers.iter_mut().zip(&places[37..]) {
        *former = entry(page, place).and_then(|mut r| {
            let (authority, boot, at) = (r.take(16)?.try_into().ok()?, r.u32()?, r.number(8)?);
            let (known, date) = (r.flag()?, r.number(8)? as i64);
            Some((authority, boot, at, known.then_some(date)))
        });
    }
    all.mark = entry(page, &places[41]).and_then(|mut r| Some((r.u32()?, r.text(384)?)));
    all.days = entry(page, &places[42])
        .and_then(|mut r| r.u32())
        .filter(|days| (7..=3_650).contains(days));
    all.was = entry(page, &places[43]).and_then(|mut r| {
        let (number, stale) = (r.u32()?, r.flag()?);
        let writers = (0..38).map(|_| Some((r.number(8)?, r.u32()?, r.number(8)?)));
        Some(Was {
            writers: writers.collect::<Option<_>>()?,
            stretch: number.checked_sub(1)?,
            stale,
        })
    });
    all
}

/// The two places in the first page of the record of this slot.
pub fn record_places(slot: usize) -> [Place; 2] {
    let seed = 0x5245_0000 + 2 * slot as u64;
    let entry = Place {
        at: 0,
        length: 632,
        seed,
    };
    let copied = Place {
        at: 632,
        length: 392,
        seed: seed + 1,
    };
    [entry, copied]
}

/// A crash or boot record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub number: u32,
    /// How a boot ended, and not a server.
    pub is_boot: bool,
    pub run: u16,
    pub boot: u32,
    pub observed: u64,
    pub sequence: u64,
    pub name: String,
    pub summary: String,
    pub copied: String,
    /// The report's octets, and whether they are those that were written.
    pub report: Vec<u8>,
    pub whole: bool,
}

/// Reads the record of a slot out of its four pages.
pub fn record(pages: &[u8], slot: usize) -> Option<Record> {
    let [first, second] = record_places(slot);
    let mut r = entry(pages, &first)?;
    let number = r.u32()?;
    let is_boot = match r.number(1)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let (run, boot) = (r.number(2)? as u16, r.u32()?);
    let (observed, sequence) = (r.number(8)?, r.number(8)?);
    let (length, sum) = (r.u32()? as usize, r.u32()?);
    let (name, summary) = (r.text(32)?, r.text(512)?);
    // Six slots are for boots, and a report has 12 KiB at most.
    if is_boot != (slot < 6) || length > 12 * 1024 {
        return None;
    }
    let report = pages[1024..1024 + length].to_vec();
    Some(Record {
        number,
        is_boot,
        run,
        boot,
        observed,
        sequence,
        name,
        summary,
        copied: entry(pages, &second)
            .and_then(|mut r| r.text(256))
            .unwrap_or_default(),
        whole: check(0x5250, &report) == sum,
        report,
    })
}

/// The places of who read, in page `n` of the four.
pub fn who_places(n: usize) -> Vec<Place> {
    let place = |i: usize| Place {
        at: i * 96,
        length: 96,
        seed: (n * 42 + i) as u64,
    };
    (0..42).map(place).collect()
}

/// A reader on a day: its label, the day, the boot, the first count, how
/// often it bound, and how often it was refused.
pub type Who = (String, u32, u32, u64, u32, u32);

/// Reads one entry of who read.
pub fn who(page: &[u8], place: &Place) -> Option<Who> {
    let mut r = entry(page, place)?;
    let (day, boot, first) = (r.u32()?, r.u32()?, r.number(8)?);
    let (bound, refused) = (r.u32()?, r.u32()?);
    Some((r.text(64)?, day, boot, first, bound, refused))
}

/// A ring of a writer's, or its pages in one stretch: the number of its first
/// page in the object, and its pages.
#[derive(Clone, Copy)]
pub struct Half<'a> {
    pub first: u32,
    pub pages: &'a [Vec<u8>],
    /// Which stretch, or `None` for a ring.
    pub stretch: Option<u32>,
}

/// What a page of lines begins with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begins {
    Blank,
    Wrong,
    /// The page's number.
    Number(u64),
}

/// The octets of a page's head, with its check.
pub fn head(page: u32, number: u64, day: u32) -> [u8; HEAD] {
    let mut head = [0; HEAD];
    head[..4].copy_from_slice(b"ALOG");
    head[8..16].copy_from_slice(&number.to_be_bytes());
    head[16..20].copy_from_slice(&day.to_be_bytes());
    let sum = check(u64::from(page), &head[8..]);
    head[4..8].copy_from_slice(&sum.to_be_bytes());
    head
}

/// What the check of a frame begins with: the page in the object, its number,
/// and where in the page the frame is.
pub fn frame_seed(page: u32, number: u64, at: usize) -> u64 {
    number.rotate_left(20) ^ u64::from(page) ^ (at as u64) << 48
}

/// A frame of any body and kind, with its check.
pub fn frame(page: u32, number: u64, at: usize, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut head = (body.len() as u16).to_be_bytes().to_vec();
    head.extend([kind, 0]);
    let sum = check(frame_seed(page, number, at), &[&head[..], body].concat());
    [&head[..], &sum.to_be_bytes(), body].concat()
}

/// The number and the day of a head, of the page at this place in the object,
/// which is number `i` of `count` in its half. `None` if it isn't right.
fn read_head(octets: &[u8], page: u32, i: usize, count: u64) -> Option<(u64, u32)> {
    let head = &octets[..HEAD];
    let mut r = From(&head[4..]);
    let (sum, number, day) = (r.u32()?, r.number(8)?, r.u32()?);
    let zeros = head[20..24] == [0; 4] && head[28..32] == [0; 4];
    let right = head[..4] == *b"ALOG"
        && sum == check(u64::from(page), &head[8..])
        && zeros
        && number >= count
        && number % count == i as u64;
    right.then_some((number, day))
}

/// To which stretch a page of this number belongs, if a writer has `count` of
/// them in each. Its day must be one of those.
fn stretch_of(number: u64, day: u32, count: u64) -> Option<u32> {
    let stretch = u32::try_from(number / count - 1).ok()?;
    (day / DAYS == stretch).then_some(stretch)
}

/// Which stretch is at a place: what its first page says, which is the
/// kernel's, or else the newest that the first page of any other writer does.
/// Each page comes with its place in the object, and with how many its writer
/// has in a stretch.
pub fn stretch_at(kernel: (&[u8], u32, u64), others: &[(&[u8], u32, u64)]) -> Option<u32> {
    let says = |(octets, page, count): (&[u8], u32, u64)| {
        let (number, day) = read_head(octets, page, 0, count)?;
        stretch_of(number, day, count)
    };
    if kernel.0[..HEAD] == [0; HEAD] {
        return None;
    }
    says(kernel).or_else(|| others.iter().filter_map(|other| says(*other)).max())
}

impl Half<'_> {
    /// The lowest number that a page of it has.
    fn lowest(&self) -> u64 {
        let before = self.stretch.map_or(0, u64::from);
        (before + 1) * self.pages.len() as u64
    }

    /// What the page at this place of the ring, or of the stretch, begins
    /// with. What is left from a stretch's former days is as good as blank.
    pub fn begins(&self, i: usize) -> Begins {
        if self.pages[i][..HEAD] == [0; HEAD] {
            return Begins::Blank;
        }
        let count = self.pages.len() as u64;
        let head = read_head(&self.pages[i], self.first + i as u32, i, count);
        match (head, self.stretch) {
            (None, _) => Begins::Wrong,
            (Some((n, _)), Some(s)) if n / count - 1 != u64::from(s) => Begins::Blank,
            (Some((_, day)), Some(s)) if day / DAYS != s => Begins::Wrong,
            (Some((n, _)), _) => Begins::Number(n),
        }
    }

    /// The oldest and the newest page that the log service has written, though some pages of it may have been damaged since. `None` if
    /// the log service leaves no half like this one.
    pub fn ends(&self) -> Option<(u64, u64)> {
        let (count, lowest) = (self.pages.len(), self.lowest());
        let all: Vec<_> = (0..count).map(|i| self.begins(i)).collect();
        let newest = all.iter().filter_map(|b| match b {
            Begins::Number(n) => Some(*n),
            _ => None,
        });
        let newest = match newest.max() {
            Some(newest) if newest > HIGHEST => return None,
            Some(newest) => newest,
            None => {
                // No page can be read. Up to the first that is blank they
                // were written once, or all are damaged.
                let written = all.iter().position(|b| *b == Begins::Blank);
                let written = written.unwrap_or(0) as u64;
                let blank = all[written as usize..].iter().all(|b| *b == Begins::Blank);
                return match written {
                    0 if all[0] == Begins::Blank && !blank => None,
                    0 => Some((0, 0)),
                    _ if !blank => None,
                    _ => Some((lowest, lowest + written - 1)),
                };
            }
        };
        // Each page has the newest number that fits its place, or can't be
        // read. A blank one is after all others.
        let count = count as u64;
        let right = all.iter().enumerate().all(|(i, begins)| {
            let behind = (newest + count - i as u64) % count;
            match begins {
                Begins::Wrong => true,
                Begins::Number(n) => *n + behind == newest,
                Begins::Blank => newest - lowest < i as u64,
            }
        });
        let oldest = lowest.max((newest + 1).saturating_sub(count));
        right.then_some((oldest, newest))
    }

    /// The lines of the page of this number, in the order they stand in.
    fn lines(&self, number: u64, is_record: &mut dyn FnMut(&[u8]) -> bool) -> Vec<Line> {
        let i = (number % self.pages.len() as u64) as usize;
        if self.begins(i) != Begins::Number(number) {
            return Vec::new();
        }
        let page = &self.pages[i];
        // First every frame up to the first that isn't whole.
        let mut frames = Vec::new();
        let mut at = HEAD;
        while let Some(rest) = page.get(at + FRAME..) {
            let length = usize::from(page[at]) << 8 | usize::from(page[at + 1]);
            let Some(body) = rest.get(..length) else {
                break;
            };
            let kind = page[at + 2];
            if page[at..at + FRAME + length] != frame(self.first + i as u32, number, at, kind, body)
            {
                break;
            }
            frames.push((kind, body));
            at += FRAME + length;
        }
        // Then a line for each of kind 1, and a repetition belongs to it.
        let mut lines: Vec<Line> = Vec::new();
        let mut before = 0;
        for (kind, body) in frames {
            let mut r = From(body);
            match kind {
                1 if body.len() >= LINE && is_record(&body[LINE..]) => {
                    let mut next = |octets| r.number(octets).expect("a line's fields");
                    let key = (next(4) as u32, next(8), next(8));
                    lines.push(Line {
                        key,
                        last: key,
                        lost: next(4) as u32,
                        repeated: 0,
                        written: body[LINE..].to_vec(),
                    });
                }
                2 if before == 1 && body.len() == REPEAT => {
                    let mut next = |octets| r.number(octets).expect("a repetition's fields");
                    let line = lines.last_mut().expect("the line before");
                    line.repeated = next(4) as u32;
                    line.last = (line.key.0, next(8), next(8));
                }
                _ => break,
            }
            before = kind;
        }
        lines
    }
}

/// A boot, a record's number, and the count when it was read.
pub type Key = (u32, u64, u64);

/// A line that is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub key: Key,
    pub last: Key,
    pub lost: u32,
    pub repeated: u32,
    /// What the server wrote.
    pub written: Vec<u8>,
}

impl Line {
    /// The last record that it stands for. A repetition that claims to be
    /// from before the line counts for nothing here.
    fn newest(&self) -> Key {
        self.key.max(self.last)
    }
}

/// The ends of the day's half, whose stretches are given from the oldest to
/// the newest. Any page before the newest may be there.
pub fn days_ends(stretches: &[Half<'_>]) -> Option<(u64, u64)> {
    for stretch in stretches.iter().rev() {
        let ends = stretch.ends()?;
        if ends.1 > 0 {
            return Some((1, ends.1));
        }
    }
    Some((0, 0))
}

/// Everything after a cursor, which is a key and a page of each half, in the
/// order of the keys. The first half is the day's, with its stretches from
/// the oldest to the newest, and the second the ring. `ends` are the oldest
/// and the newest page of each half.
///
/// In a stretch nothing comes after a page that was never written, but for
/// the newest page of all, which only damage puts there.
///
/// A line comes only if it, or its repetition, is after all that came before
/// it.
pub fn after(
    halves: [&[Half<'_>]; 2],
    ends: [(u64, u64); 2],
    key: Key,
    from: [u64; 2],
    is_record: &mut dyn FnMut(&[u8]) -> bool,
) -> Vec<Line> {
    let mut queues = [VecDeque::new(), VecDeque::new()];
    for (side, half) in halves.iter().enumerate() {
        let (oldest, newest) = ends[side];
        let first = from[side].min(newest).max(oldest);
        for part in half.iter().filter(|_| newest > 0) {
            let (from, to) = match part.stretch {
                None => (first, newest),
                Some(_) => {
                    let last = part.lowest() + part.pages.len() as u64 - 1;
                    (first.max(part.lowest()), newest.min(last))
                }
            };
            let mut ended = false;
            for number in from..=to {
                let i = (number % part.pages.len() as u64) as usize;
                ended |= part.stretch.is_some() && part.begins(i) == Begins::Blank;
                if ended && number != newest {
                    continue;
                }
                queues[side].extend(part.lines(number, is_record));
            }
        }
    }
    let mut key = key;
    let mut lines = Vec::new();
    loop {
        for queue in &mut queues {
            while queue.front().is_some_and(|l: &Line| l.newest() <= key) {
                queue.pop_front();
            }
        }
        let fronts = [queues[0].front(), queues[1].front()];
        let second = match fronts.map(|l| l.map(|l| l.key)) {
            [None, None] => return lines,
            [Some(a), Some(b)] => b < a,
            [first, _] => first.is_none(),
        };
        let line = queues[usize::from(second)].pop_front();
        let line = line.expect("a front");
        key = line.newest();
        lines.push(line);
    }
}
