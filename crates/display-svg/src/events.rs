// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What waits to be read by one holder: keys, clicks, and what has changed.
//!
//! - **Keys and pointer events** each take one of [`EVENTS`] places, whose
//!   memory is taken whole when the queue is made. A list that grows would
//!   leave copies of keys behind. A place is wiped where it is.
//! - **What tells of a state** takes none. It has a mark of its own, with the
//!   position of its newest value, and the reader gets the value that holds when
//!   it reads.
//! - **Positions only go up.** Whatever is new, or newer, has the next one.
//!
//! # When it is full
//!
//! What waits stays. What comes then is counted, until all that waits has been
//! read. Then there is one `lost` entry with the count. So a reader may have
//! the beginning of what was typed, and never a text with a gap that it isn't
//! told of. Nothing is kept of a key that was lost, so its reader is told of
//! no key's up or repeat unless it was told of the down after that.
//!
//! # When keys are missing before they get here
//!
//! The input side says so. A `lost` entry then takes a place among the keys,
//! where they are missing.
//!
//! # While a click isn't known to be whose
//!
//! It holds its place ([`Queue::hold`]), and whatever comes behind it is kept,
//! but not read. So a letter never overtakes it.
//!
//! # Reading
//!
//! A pull names the last position that its reader has. All up to there is
//! wiped, and what is left is written in order. The same pull again gets the
//! same, and whatever is new.

use alloc::vec::Vec;
use core::fmt;

use aspis_call::stream::BatchWriter;
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use idl_rt::wire::{EncodeError, Writer};
use zeroize::Zeroize;

use crate::{
    document::{Fixed, Handle},
    key::{Action, KEY_TEXT, Key},
    limits::EVENTS,
};

/// A movement or a click, at a place of a surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    pub action: PointerAction,
    pub x: Fixed,
    pub y: Fixed,
    pub button: u16,
    pub wheel: i32,
    pub modifiers: Modifiers,
    pub element: Option<Handle>,
}

/// A place for a key or a pointer event. It is flat, so that wiping it wipes
/// every octet that a key had.
#[derive(Clone)]
struct Slot {
    /// 0 if the place is free.
    position: u64,
    pointer: Option<Pointer>,
    usage: u32,
    /// 0 if there is no key, and then 1 for down, 2 for up, 3 for a repeat.
    /// [`MISSING`] says that keys are missing here, and [`HELD`] that a pointer
    /// event may come here.
    action: u8,
    modifiers: u8,
    long: u8,
    text: [u8; KEY_TEXT],
    /// For a key of the window manager's.
    behind: Behind,
}

/// Where the other keys were when one of the window manager's came
/// (`aspis.screen/1`, `reserved_key`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Behind {
    /// The surface that had them.
    pub(crate) surface: Option<u64>,
    /// The last position in its queue.
    pub(crate) after: u64,
}

/// A place's `action` that isn't a key's.
const MISSING: u8 = 4;
const HELD: u8 = 5;

impl Slot {
    const FREE: Slot = Slot {
        position: 0,
        pointer: None,
        usage: 0,
        action: 0,
        modifiers: 0,
        long: 0,
        text: [0; KEY_TEXT],
        behind: Behind {
            surface: None,
            after: 0,
        },
    };

    fn wipe(&mut self) {
        self.position = 0;
        self.pointer = None;
        self.usage.zeroize();
        self.action.zeroize();
        self.modifiers.zeroize();
        self.long.zeroize();
        self.text.zeroize();
        self.behind = Behind::default();
    }

    /// Only for a place that was wiped.
    fn put(&mut self, key: &Key) {
        self.usage = key.usage;
        self.action = match key.action {
            Action::Down => 1,
            Action::Up => 2,
            Action::Repeat => 3,
        };
        self.modifiers = key.modifiers.0;
        let text = key.text().as_bytes();
        if let Some(to) = self.text.get_mut(..text.len()) {
            to.copy_from_slice(text);
            self.long = text.len() as u8;
        }
    }

    fn is_repeat(&self) -> bool {
        self.position != 0 && self.action == 3
    }

    fn is_held(&self) -> bool {
        self.position != 0 && self.action == HELD
    }
}

/// A key that waits, where it lies.
pub(crate) struct Waiting<'q>(&'q Slot);

impl Waiting<'_> {
    pub(crate) fn usage(&self) -> u32 {
        self.0.usage
    }

    pub(crate) fn action(&self) -> Action {
        match self.0.action {
            1 => Action::Down,
            3 => Action::Repeat,
            _ => Action::Up,
        }
    }

    pub(crate) fn modifiers(&self) -> u8 {
        self.0.modifiers
    }

    pub(crate) fn behind(&self) -> Behind {
        self.0.behind
    }

    pub(crate) fn text(&self) -> &str {
        let octets = self.0.text.get(..self.0.long.into()).unwrap_or(&[]);
        core::str::from_utf8(octets).unwrap_or("")
    }
}

/// What a reader is told next.
pub(crate) enum Entry<'q> {
    Key(Waiting<'q>),
    Pointer(Pointer),
    /// The state of this number has changed.
    State(usize),
}

/// Where the next entry is.
#[derive(Clone, Copy)]
enum At {
    Slot(usize),
    Mark(usize),
    Lost(u64),
}

/// The queue (module docs), with marks for `M` states.
pub(crate) struct Queue<const M: usize> {
    slots: Vec<Slot>,
    /// The position of each state's newest value, 0 if there is no news.
    marks: [u64; M],
    /// The last position that was given.
    last: u64,
    /// All up to here is wiped.
    read: u64,
    /// How many were lost since it filled. Above 0 it takes no more.
    missed: u64,
    /// A `lost` entry, with its position and its count.
    lost: Option<(u64, u64)>,
}

impl<const M: usize> Queue<M> {
    /// None if the memory is short.
    pub(crate) fn new() -> Option<Self> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(EVENTS).ok()?;
        Some(Self::over(slots))
    }

    /// When the server starts, which can't go on without it.
    pub(crate) fn at_start() -> Self {
        Self::over(Vec::with_capacity(EVENTS))
    }

    fn over(mut slots: Vec<Slot>) -> Self {
        slots.resize(EVENTS, Slot::FREE);
        Queue {
            slots,
            marks: [0; M],
            last: 0,
            read: 0,
            missed: 0,
            lost: None,
        }
    }

    fn next(&mut self) -> u64 {
        // At one in each nanosecond they last for 584 years.
        self.last = self.last.saturating_add(1);
        self.last
    }

    /// The last position that was given.
    pub(crate) fn last(&self) -> u64 {
        self.last
    }

    pub(crate) fn read(&self) -> u64 {
        self.read
    }

    /// The state of this number has a new value.
    pub(crate) fn mark(&mut self, state: usize) {
        let position = self.next();
        if let Some(m) = self.marks.get_mut(state) {
            *m = position;
        }
    }

    /// Nobody needs to be told of it any more.
    pub(crate) fn unmark(&mut self, state: usize) {
        if let Some(m) = self.marks.get_mut(state) {
            *m = 0;
        }
    }

    pub(crate) fn is_marked(&self, state: usize) -> bool {
        self.marks.get(state).is_some_and(|m| *m != 0)
    }

    /// Adds a key. False if it was lost: then the reader knows of no key that
    /// is down.
    pub(crate) fn key(&mut self, key: &Key) -> bool {
        self.key_behind(key, Behind::default())
    }

    /// The same for one of the window manager's.
    pub(crate) fn key_behind(&mut self, key: &Key, behind: Behind) -> bool {
        // At most one repeat waits, so a slow reader gets no backlog.
        let older = match key.action {
            Action::Repeat => self.slots.iter().position(Slot::is_repeat),
            _ => None,
        };
        let Some((at, position)) = self.place(older) else {
            return false;
        };
        if let Some(s) = self.slots.get_mut(at) {
            s.position = position;
            s.put(key);
            s.behind = behind;
        }
        true
    }

    /// Adds a pointer event. False as for a key.
    pub(crate) fn pointer(&mut self, p: Pointer) -> bool {
        // A move takes the place of a move, if no click is between them.
        let all = self.slots.iter().enumerate();
        let newest = all
            .filter(|(_, s)| s.position != 0 && s.pointer.is_some())
            .max_by_key(|(_, s)| s.position);
        let older = newest
            .filter(|(_, s)| {
                let moved = |p: Pointer| p.action == PointerAction::MOVED;
                moved(p) && s.pointer.is_some_and(moved)
            })
            .map(|(at, _)| at);
        let Some((at, position)) = self.place(older) else {
            return false;
        };
        if let Some(s) = self.slots.get_mut(at) {
            s.position = position;
            s.pointer = Some(p);
        }
        true
    }

    /// Holds a place for a pointer event, and returns its position. Nobody reads
    /// past it until [`Queue::settle`]. None if the event is lost: then what comes
    /// next is lost as well, until all was read.
    pub(crate) fn hold(&mut self) -> Option<u64> {
        let (at, position) = self.place(None)?;
        let s = self.slots.get_mut(at)?;
        s.position = position;
        s.action = HELD;
        Some(position)
    }

    /// Whether any place is held.
    pub(crate) fn holds(&self) -> bool {
        self.slots.iter().any(Slot::is_held)
    }

    /// Puts the event in the place that was held for it, or gives that back if it
    /// was another's. False if the place isn't held any more.
    pub(crate) fn settle(&mut self, position: u64, p: Option<Pointer>) -> bool {
        let mut held = self.slots.iter_mut().filter(|s| s.is_held());
        let Some(s) = held.find(|s| s.position == position) else {
            return false;
        };
        s.wipe();
        if p.is_some() {
            s.position = position;
            s.pointer = p;
        }
        true
    }

    /// Keys are missing before the next one, so the reader is told so there.
    /// Twice with nothing between says no more than once.
    pub(crate) fn missing(&mut self) {
        let is_last = |s: &Slot| s.action == MISSING && s.position == self.last;
        if self.missed == 0 && self.slots.iter().any(is_last) {
            return;
        }
        if let Some((at, position)) = self.place(None)
            && let Some(s) = self.slots.get_mut(at)
        {
            s.position = position;
            s.action = MISSING;
        }
    }

    /// A free place, or this one, wiped. None if the event is lost.
    fn place(&mut self, older: Option<usize>) -> Option<(usize, u64)> {
        if self.missed == 0
            && let Some(at) = older.or_else(|| self.slots.iter().position(|s| s.position == 0))
        {
            self.slots.get_mut(at)?.wipe();
            return Some((at, self.next()));
        }
        self.missed = self.missed.saturating_add(1);
        None
    }

    /// Wipes all keys and pointer events that wait, and says that they are
    /// lost, with `more` that the reader isn't told of either.
    pub(crate) fn wipe(&mut self, more: u64) {
        for s in self.slots.iter_mut().filter(|s| s.is_held()) {
            s.wipe();
        }
        self.wipe_known(more);
    }

    /// The same, but the places that are held stay. What comes from now on is
    /// behind them still.
    pub(crate) fn wipe_known(&mut self, more: u64) {
        let before = self.lost.take().map_or(0, |(_, n)| n);
        let mut n = more.saturating_add(self.missed).saturating_add(before);
        for s in self.slots.iter_mut().filter(|s| !s.is_held()) {
            n = n.saturating_add(u64::from(s.position != 0));
            s.wipe();
        }
        self.missed = 0;
        if n > 0 {
            self.lost = Some((self.next(), n));
        }
    }

    /// The reader has all up to `after`. That is wiped.
    pub(crate) fn acknowledge(&mut self, after: u64) {
        let after = after.min(self.last);
        self.read = self.read.max(after);
        for s in &mut self.slots {
            if s.position != 0 && s.position <= after {
                s.wipe();
            }
        }
        for m in &mut self.marks {
            if *m <= after {
                *m = 0;
            }
        }
        if self.lost.is_some_and(|(at, _)| at <= after) {
            self.lost = None;
        }
        if self.missed > 0 && self.slots.iter().all(|s| s.position == 0) {
            self.lost = Some((self.next(), self.missed));
            self.missed = 0;
        }
    }

    /// What has the lowest position above this one.
    fn after(&self, after: u64) -> Option<(u64, At)> {
        let slots = self.slots.iter().enumerate();
        let slots = slots.map(|(i, s)| (s.position, At::Slot(i)));
        let marks = self.marks.iter().enumerate();
        let marks = marks.map(|(i, m)| (*m, At::Mark(i)));
        let lost = self.lost.iter().map(|(at, n)| (*at, At::Lost(*n)));
        slots
            .chain(marks)
            .chain(lost)
            .filter(|(position, _)| *position > after)
            .min_by_key(|(position, _)| *position)
    }

    /// Answers a pull (module docs). `write` writes an entry as the interface
    /// has it.
    pub(crate) fn pull(
        &mut self,
        after: u64,
        out: &mut BatchWriter<'_>,
        write: &mut dyn FnMut(Entry<'_>, &mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        // What it skips was there and isn't any more.
        let skipped = self.read.saturating_sub(after);
        if skipped > 0 && out.lost(self.read, skipped).is_err() {
            return;
        }
        self.acknowledge(after);
        let mut at = self.read;
        while let Some((position, what)) = self.after(at) {
            let written = match what {
                At::Lost(n) => out.lost(position, n),
                At::Mark(i) => out.item(position, &mut |w| write(Entry::State(i), w)),
                At::Slot(i) => {
                    let Some(s) = self.slots.get(i) else { return };
                    match s.action {
                        HELD => return,
                        MISSING => out.lost(position, 1),
                        _ => out.item(position, &mut |w| {
                            write(
                                match s.pointer {
                                    Some(p) => Entry::Pointer(p),
                                    None => Entry::Key(Waiting(s)),
                                },
                                w,
                            )
                        }),
                    }
                }
            };
            if written.is_err() {
                return;
            }
            at = position;
        }
    }

    /// Every octet that a place still has of a key's text, and its usage, free
    /// or not.
    #[cfg(feature = "testing")]
    pub(crate) fn remains(&self) -> impl Iterator<Item = (u32, [u8; KEY_TEXT])> {
        let all = self.slots.iter().map(|s| (s.usage, s.text));
        all.filter(|(usage, text)| *usage != 0 || text.iter().any(|o| *o != 0))
    }
}

impl<const M: usize> Drop for Queue<M> {
    fn drop(&mut self) {
        for s in &mut self.slots {
            s.wipe();
        }
    }
}

impl<const M: usize> fmt::Debug for Queue<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let waiting = self.slots.iter().filter(|s| s.position != 0).count();
        write!(f, "{waiting} events")
    }
}

#[cfg(test)]
mod tests {
    use core::mem::offset_of;

    use super::*;

    /// The memory search looks for a place in this form (`forms` in
    /// `xtask/src/typed.rs`). When this fails, change both, and what the test
    /// programs plant.
    #[test]
    fn the_memory_search_knows_how_it_lies() {
        let usage = offset_of!(Slot, usage);
        assert_eq!(offset_of!(Slot, action), usage + 4);
        assert_eq!(offset_of!(Slot, modifiers), usage + 5);
    }
}
