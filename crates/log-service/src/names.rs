// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The object's third page: whose each place is, and some things that
//! change seldom. Each entry checks itself, so damage to one costs that one.
//!
//! | Octets | What |
//! |---|---|
//! | 0–1439 | 36 names of 40 octets: the check, and a string of at most 32 octets |
//! | 1440–1459 | What is known of the boots that left the table ([`Bound`]) |
//! | 1460–1651 | The logs of earlier authorities that are still there, the oldest first: 4 entries of 48 octets ([`Former`]), each with the authority, the boot (u32) and the count (u64) of this log at which that one ended, 1 if its date is known (u8), and that date in seconds since 1970 (i64) |
//! | 1652–2059 | The mark of an orderly end: the boot (u32) and its words (string of at most 384 octets) |
//! | 2060–2067 | For how many days records are kept (u32). None if nobody ever said |
//! | 2068–2836 | Where the writers were when the newest stretch began ([`Was`]): the stretch's number and 1 (u32), 1 if pages of its former days may still be there (u8), and for each of the 38 writers the number of its newest page in the day's half (u64), and the boot (u32) and the number (u64) of its last record |

use aspis_object_id::Uuid;

use crate::boots::Bound;
use crate::form::{
    BIG, KERNEL, KERNEL_NAME, NAMES_PAGE, PLACES, Page, ROOT, ROOT_NAME, Stretches, WRITERS,
};
use crate::form::{entry, put_entry};
use crate::limits;

const EACH: usize = 40;
const BOUND: usize = PLACES * EACH;
const FORMER: usize = BOUND + Bound::ENTRY;
const EACH_FORMER: usize = 48;
const MARK: usize = FORMER + FORMERS * EACH_FORMER;
const DAYS: usize = MARK + 408;
const WAS: usize = DAYS + 8;
const END: usize = WAS + 4 + 5 + WRITERS * 20;
const _: () = assert!(MARK == 1652 && DAYS == 2060 && WAS == 2068 && END == 2837);
/// The logs of earlier authorities that may be there at once, beside this one.
pub const FORMERS: usize = 4;
/// The longest words of a mark, in octets: those of a line in a ring.
pub const MARK_WORDS: usize = 384;
/// The longest name of a server, in octets.
pub const NAME: usize = 32;

const fn place(at: usize) -> u64 {
    (NAMES_PAGE as u64) << 32 | at as u64
}

/// A text of at most `N` octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short<const N: usize> {
    octets: [u8; N],
    len: usize,
}

impl<const N: usize> Default for Short<N> {
    fn default() -> Self {
        Short::EMPTY
    }
}

impl<const N: usize> Short<N> {
    pub const EMPTY: Self = Short {
        octets: [0; N],
        len: 0,
    };

    /// The text, or its start in whole characters.
    pub fn of(text: &str) -> Self {
        let mut short = Self::EMPTY;
        short.len = text.floor_char_boundary(N);
        for (to, from) in short.octets.iter_mut().zip(text.bytes().take(short.len)) {
            *to = from;
        }
        short
    }

    pub fn as_str(&self) -> &str {
        let octets = self.octets.get(..self.len).unwrap_or_default();
        core::str::from_utf8(octets).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The log of an earlier authority, which goes once its last line is old
/// enough, or sooner if the log's part of the volume needs its room.
///
/// **Each log names all that are still there,** and not only the one before.
/// Else one that a second restore left behind would stay for ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Former {
    pub authority: Uuid,
    /// The boot of this log and the count when it took over. Boot 0 if that
    /// isn't known yet.
    pub boot: u32,
    pub at: u64,
    /// The date at which that log ended, in seconds since 1970, or a later
    /// one. The log that came after it knew it, whose boots this one doesn't
    /// have. `None` if it is the log just before, or if nobody knew it.
    pub date: Option<i64>,
}

impl Former {
    /// That of an authority whose log ends now.
    pub const fn now(authority: Uuid) -> Former {
        Former {
            authority,
            boot: 0,
            at: 0,
            date: None,
        }
    }
}

/// Where a writer was when the newest stretch began.
///
/// The stretch that made room for it took its lines along. So a server that
/// has said nothing for long may have no page left that says which of its
/// records were kept, and the log service, if it starts again in the same
/// boot, would take what is still in its ring for new.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WasAt {
    /// Its newest page in the day's half, or 0. Pages in the newest stretch
    /// and in the one before came later, perhaps.
    pub page: u64,
    /// Its last record that was kept: the boot and the number.
    pub last: (u32, u64),
}

/// Where all of them were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Was {
    /// The newest stretch.
    pub stretch: u32,
    /// It was used again, and pages of its former days may still be there.
    pub stale: bool,
    pub writers: [WasAt; WRITERS],
}

/// The page, taken apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    list: [Option<Short<NAME>>; PLACES],
    pub bound: Bound,
    /// The logs of earlier authorities, the oldest first.
    pub formers: [Option<Former>; FORMERS],
    /// The last boot that ended in order, and its words.
    pub mark: Option<(u32, Short<MARK_WORDS>)>,
    /// For how many days records are kept, as the service was last told.
    pub days: Option<u32>,
    /// `None` before the first stretch, and if the entry is damaged.
    pub was: Option<Was>,
}

impl Default for Names {
    fn default() -> Names {
        Names::new()
    }
}

impl Names {
    pub const fn new() -> Names {
        Names {
            list: [None; PLACES],
            bound: Bound {
                below: 0,
                before: None,
            },
            formers: [None; FORMERS],
            mark: None,
            days: None,
            was: None,
        }
    }

    /// The writer's name, if the place is somebody's.
    pub fn get(&self, writer: usize) -> Option<&str> {
        match writer {
            KERNEL => Some(KERNEL_NAME),
            ROOT => Some(ROOT_NAME),
            _ => self.list.get(writer - BIG)?.as_ref().map(Short::as_str),
        }
    }

    /// The place of a server of the manifest.
    pub fn find(&self, name: &str) -> Option<usize> {
        let mut names = self.list.iter();
        let at = names.position(|n| n.as_ref().is_some_and(|n| n.as_str() == name));
        at.map(|i| i + BIG)
    }

    /// A writer's newest page when the newest stretch began, for
    /// [`crate::view::find_newest`]. `None` if that isn't known.
    pub fn was(&self, writer: usize, stretches: &Stretches) -> Option<u64> {
        let newest = stretches.newest().map(|(_, stretch)| stretch);
        let was = self.was.as_ref().filter(|w| Some(w.stretch) == newest)?;
        was.writers.get(writer).map(|w| w.page)
    }

    /// Puts the log of an earlier authority after all others. The oldest must
    /// have gone before, if there are as many as may be.
    pub(crate) fn add_former(&mut self, former: Former) {
        self.forget_former(former.authority);
        if let Some(free) = self.formers.iter_mut().find(|f| f.is_none()) {
            *free = Some(former);
        }
    }

    /// Takes the log of this authority from the list, and leaves no gap.
    pub(crate) fn forget_former(&mut self, authority: Uuid) {
        let mut left = [None; FORMERS];
        let others = self.formers.iter().flatten();
        let others = others.filter(|f| f.authority != authority);
        for (to, from) in left.iter_mut().zip(others) {
            *to = Some(*from);
        }
        self.formers = left;
    }

    /// Gives a place to a server.
    pub fn set(&mut self, writer: usize, name: &str) {
        if let Some(to) = writer.checked_sub(BIG).and_then(|i| self.list.get_mut(i)) {
            *to = (!name.is_empty()).then(|| Short::of(name));
        }
    }

    pub fn write(&self, page: &mut Page) {
        page.fill(0);
        let (names, _) = page.split_at_mut(BOUND);
        for (i, (name, to)) in self
            .list
            .iter()
            .zip(names.as_chunks_mut::<EACH>().0)
            .enumerate()
        {
            if let Some(name) = name {
                put_entry(to, place(i), |w| w.str(name.as_str(), NAME as u32));
            }
        }
        if self.bound != Bound::default()
            && let Some(to) = page.get_mut(BOUND..FORMER)
        {
            self.bound.write(to, place(BOUND));
        }
        for (i, former) in self.formers.iter().enumerate() {
            let at = FORMER + i * EACH_FORMER;
            if let (Some(former), Some(to)) = (former, page.get_mut(at..at + EACH_FORMER)) {
                put_entry(to, place(at), |w| {
                    w.put(&former.authority.octets())?;
                    w.u32(former.boot)?;
                    w.u64(former.at)?;
                    w.bool(former.date.is_some())?;
                    w.i64(former.date.unwrap_or(0))
                });
            }
        }
        if let (Some((boot, words)), Some(to)) = (&self.mark, page.get_mut(MARK..DAYS)) {
            put_entry(to, place(MARK), |w| {
                w.u32(*boot)?;
                w.str(words.as_str(), MARK_WORDS as u32)
            });
        }
        if let (Some(days), Some(to)) = (self.days, page.get_mut(DAYS..WAS)) {
            put_entry(to, place(DAYS), |w| w.u32(days));
        }
        if let (Some(was), Some(to)) = (&self.was, page.get_mut(WAS..END)) {
            put_entry(to, place(WAS), |w| {
                w.u32(was.stretch.saturating_add(1))?;
                w.bool(was.stale)?;
                for writer in &was.writers {
                    w.u64(writer.page)?;
                    w.u32(writer.last.0)?;
                    w.u64(writer.last.1)?;
                }
                Ok(())
            });
        }
    }

    pub fn read(page: &Page) -> Names {
        let mut names = Names::new();
        let (list, _) = page.split_at(BOUND);
        for (i, from) in list.as_chunks::<EACH>().0.iter().enumerate() {
            let name = entry(from, place(i)).and_then(|mut r| {
                let name = r.str(NAME as u32).ok()?;
                (!name.is_empty()).then(|| Short::of(&name))
            });
            // A name stands once: a second place of it is nobody's.
            let twice = name.is_some_and(|n| names.find(n.as_str()).is_some());
            if let Some(to) = names.list.get_mut(i) {
                *to = name.filter(|_| !twice);
            }
        }
        let part = |from: usize, to: usize| entry(page.get(from..to)?, place(from));
        names.bound = page
            .get(BOUND..FORMER)
            .and_then(|from| Bound::read(from, place(BOUND)))
            .unwrap_or_default();
        for (i, former) in names.formers.iter_mut().enumerate() {
            let at = FORMER + i * EACH_FORMER;
            *former = part(at, at + EACH_FORMER).and_then(|mut r| {
                let mut former = Former {
                    authority: Uuid::from_octets(*r.take(16).ok()?.first_chunk()?),
                    boot: r.u32().ok()?,
                    at: r.u64().ok()?,
                    date: None,
                };
                let known = r.bool().ok()?;
                let date = r.i64().ok()?;
                former.date = known.then_some(date);
                Some(former)
            });
        }
        names.mark = part(MARK, DAYS)
            .and_then(|mut r| Some((r.u32().ok()?, Short::of(&r.str(MARK_WORDS as u32).ok()?))));
        names.days = part(DAYS, WAS)
            .and_then(|mut r| r.u32().ok())
            .filter(|days| (limits::LEAST_DAYS..=limits::MOST_DAYS).contains(days));
        names.was = part(WAS, END).and_then(|mut r| {
            let (number, stale) = (r.u32().ok()?, r.bool().ok()?);
            let mut writers = [WasAt::default(); WRITERS];
            for writer in &mut writers {
                writer.page = r.u64().ok()?;
                writer.last = (r.u32().ok()?, r.u64().ok()?);
            }
            Some(Was {
                stretch: number.checked_sub(1)?,
                stale,
                writers,
            })
        });
        names
    }
}
