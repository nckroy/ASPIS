// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session's windows: the spawner's own mappings of the executable and
//! of the process's objects it writes, in the spawner's window area
//! (`aspis_rt::window`).
//!
//! Each window takes the next pages of the area, so they lie in the order
//! they were made, and [`Windows::close`] unmaps them all and joins their
//! pages back into one area for the next session. A window onto a
//! segment's object records the link address of its first page, so a
//! relocation or a tail is written by its link address ([`Windows::poke`]).

use aspis_rt::kernel::Memory;
use aspis_rt::window::{Area, Ro, Rw, SpaceError, WindowError};

/// The most windows a session maps: the executable, up to two for each of
/// 16 segments, the IPC buffer, the thread-pointer area and the
/// environment.
const MAX: usize = 40;

/// A window's state.
#[derive(Debug, Default)]
enum State {
    /// Its pages were lost: an unmap failed, so they may still be mapped.
    #[default]
    Gone,
    /// Taken, not mapped.
    Free(Area),
    Ro(Ro),
    Rw(Rw),
}

#[derive(Debug, Default)]
struct Win {
    state: State,
    /// The link address of a segment window's first page.
    link: Option<u64>,
}

/// A session's windows (module docs).
#[derive(Debug)]
pub(crate) struct Windows {
    list: [Win; MAX],
    n: usize,
    /// The area's pages no window has taken.
    rest: Option<Area>,
}

impl Windows {
    /// Windows in `area`.
    pub(crate) fn new(area: Area) -> Windows {
        Windows {
            list: core::array::from_fn(|_| Win::default()),
            n: 0,
            rest: Some(area),
        }
    }

    /// The pages no window has taken.
    pub(crate) fn room(&self) -> u64 {
        self.rest.as_ref().map_or(0, Area::pages)
    }

    /// Takes the next `pages` pages for a window; its index, or None when
    /// there is no room.
    pub(crate) fn take(&mut self, pages: u64) -> Option<usize> {
        let slot = self.list.get_mut(self.n)?;
        let rest = self.rest.take()?;
        match rest.split(pages) {
            Ok((a, rest)) => {
                *slot = Win {
                    state: State::Free(a),
                    link: None,
                };
                self.rest = rest;
                self.n += 1;
                Some(self.n - 1)
            }
            Err(rest) => {
                self.rest = Some(rest);
                None
            }
        }
    }

    /// Takes window `i`'s area, if it isn't mapped.
    fn free_area(&mut self, i: usize) -> Option<(&mut Win, Area)> {
        let w = self.list.get_mut(i)?;
        match core::mem::take(&mut w.state) {
            State::Free(a) => Some((w, a)),
            other => {
                w.state = other;
                None
            }
        }
    }

    /// Maps window `i` read-only onto `memory` from page `offset`.
    pub(crate) fn map_ro(
        &mut self,
        i: usize,
        memory: Memory,
        offset: u64,
    ) -> Result<(), WindowError> {
        let (w, a) = self.free_area(i).ok_or(WindowError::BadRange)?;
        match Ro::map_in(a, memory, offset) {
            Ok(ro) => {
                w.state = State::Ro(ro);
                Ok(())
            }
            Err((a, e)) => {
                w.state = State::Free(a);
                Err(e)
            }
        }
    }

    /// Maps window `i` read-write onto `memory` from page `offset`; `link`
    /// is the link address of its first page, for a segment's object.
    pub(crate) fn map_rw(
        &mut self,
        i: usize,
        memory: Memory,
        offset: u64,
        link: Option<u64>,
    ) -> Result<(), WindowError> {
        let (w, a) = self.free_area(i).ok_or(WindowError::BadRange)?;
        match Rw::map_in(a, memory, offset) {
            Ok(rw) => {
                w.state = State::Rw(rw);
                w.link = link;
                Ok(())
            }
            Err((a, e)) => {
                w.state = State::Free(a);
                Err(e)
            }
        }
    }

    /// The executable's file: window 0's first `len` octets, or nothing
    /// when it isn't mapped.
    pub(crate) fn file(&self, len: u64) -> &[u8] {
        match self.list.first().map(|w| &w.state) {
            Some(State::Ro(ro)) => {
                let b = ro.bytes();
                usize::try_from(len)
                    .ok()
                    .and_then(|n| b.get(..n))
                    .unwrap_or(&[])
            }
            _ => &[],
        }
    }

    /// Writes `data` at `offset` in read-write window `i`. Whether it lay
    /// inside.
    pub(crate) fn write(&self, i: usize, offset: u64, data: &[u8]) -> bool {
        match self.list.get(i).map(|w| &w.state) {
            Some(State::Rw(rw)) => rw.write(offset, data),
            _ => false,
        }
    }

    /// The segment window holding the `n` octets at link address `link`,
    /// and their offset in it.
    fn find(&self, link: u64, n: u64) -> Option<(&Rw, u64)> {
        self.list.iter().take(self.n).find_map(|w| {
            let (State::Rw(rw), Some(start)) = (&w.state, w.link) else {
                return None;
            };
            let off = link.checked_sub(start)?;
            (off.checked_add(n)? <= rw.len()).then_some((rw, off))
        })
    }

    /// Writes `data` at link address `link` through the segments'
    /// windows: in one window, or octet by octet across two (a clone's and
    /// the anonymous object's after it). Whether every octet lay in one.
    pub(crate) fn poke(&self, link: u64, data: &[u8]) -> bool {
        if let Some((rw, off)) = self.find(link, data.len() as u64) {
            return rw.write(off, data);
        }
        data.iter()
            .zip(link..)
            .all(|(&b, a)| self.find(a, 1).is_some_and(|(rw, off)| rw.write(off, &[b])))
    }

    /// Reads the octets at link address `link` from one segment window.
    /// Whether they lay in one.
    pub(crate) fn peek(&self, link: u64, out: &mut [u8]) -> bool {
        self.find(link, out.len() as u64)
            .is_some_and(|(rw, off)| rw.read(off, out))
    }

    /// The octet at link address `link`, if a segment window holds it.
    pub(crate) fn peek_octet(&self, link: u64) -> Option<u8> {
        let mut o = [0u8];
        let ok = self.peek(link, &mut o);
        let [b] = o;
        ok.then_some(b)
    }

    /// Writes zeros over `n` octets at link address `link`, in one segment
    /// window. Whether they lay in one.
    pub(crate) fn zero(&self, link: u64, n: u64) -> bool {
        self.find(link, n).is_some_and(|(rw, off)| rw.zero(off, n))
    }

    /// Unmaps every window and joins the pages back into one area, which
    /// it returns, with the first unmap's failure. A window whose unmap
    /// failed loses its pages, and the area ends before them.
    pub(crate) fn close(&mut self) -> (Option<Area>, Result<(), SpaceError>) {
        let mut result = Ok(());
        let mut joined: Option<Area> = None;
        let mut gap = false;
        for w in self.list.iter_mut().take(self.n) {
            let area = match core::mem::take(&mut w.state) {
                State::Free(a) => Some(a),
                State::Ro(ro) => ro.unmap().map_err(|e| note(&mut result, e)).ok(),
                State::Rw(rw) => rw.unmap().map_err(|e| note(&mut result, e)).ok(),
                State::Gone => None,
            };
            w.link = None;
            gap |= area.is_none();
            if !gap {
                joined = join(joined, area);
            }
        }
        if !gap {
            joined = join(joined, self.rest.take());
        }
        self.rest = None;
        self.n = 0;
        (joined, result)
    }
}

/// Records `e` as `r`'s error, if it has none.
fn note(r: &mut Result<(), SpaceError>, e: SpaceError) {
    if r.is_ok() {
        *r = Err(e);
    }
}

/// `a` with `b` joined after it. Areas taken in order are adjacent, so
/// this never fails; if it did, `b` is dropped.
fn join(a: Option<Area>, b: Option<Area>) -> Option<Area> {
    match (a, b) {
        (Some(a), Some(b)) => match a.join(b) {
            Ok(j) => Some(j),
            Err((a, _)) => Some(a),
        },
        (a, None) => a,
        (None, b) => b,
    }
}
