// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one table that all elements are in, and three ways through it: from
//! slot to slot of the tree, from a client's number to its slot, and to a free
//! slot.
//!
//! **Every walk is a loop.** Nothing here calls itself, however deep a tree
//! is.
//!
//! **A look-up takes at most 33 steps, whatever numbers a client chooses.**
//! The index is a binary tree whose links are in the nodes: at its level `i`
//! the way goes by bit `i` of the number, the lowest first. Numbers of 32 bits
//! can't lead deeper than 32, and those that are counted up from any start
//! lie about as flat as they can.

use alloc::boxed::Box;

use aspis_raster::{PixelRect, Transform};

use crate::{
    Bound, Handle, Kind,
    faces::Cost,
    limits::ELEMENTS,
    memory::{Meter, block},
    props::Props,
    refused::Fault,
    scroll::Fate,
    shape::{Geometry, Shape},
    style::Style,
    text::Run,
};

/// An element's place in the table. It stays while the element is there.
pub(crate) type Slot = u32;

/// No element.
pub(crate) const NONE: Slot = Slot::MAX;

/// A text that is as it was.
pub(crate) const SAME: u32 = u32::MAX;

/// Slots of a page. A page is taken as a whole, and never moves.
const PAGE: usize = 64;
/// For the root and twice the most elements: a batch may take all of them away
/// and make as many new ones, and until it is done both are there.
const PAGES: usize = 2 * ELEMENTS / PAGE + 1;

/// What has to be worked out again for an element.
pub(crate) mod dirty {
    /// Something below has to be.
    pub(crate) const BELOW: u8 = 1;
    /// Its style.
    pub(crate) const STYLE: u8 = 2;
    /// Its style and that of all below, whatever comes out.
    pub(crate) const STYLES: u8 = 4;
    /// Where it lies on the screen, and all below.
    pub(crate) const PLACES: u8 = 8;
    /// Its shape in its own numbers.
    pub(crate) const SHAPE: u8 = 16;
    /// What it covers with all below.
    pub(crate) const SUM: u8 = 32;
    /// For one that comes from nowhere.
    pub(crate) const ALL: u8 = STYLES | PLACES | SHAPE;
    /// It came to where it is, so that all of it is drawn anew, though it may
    /// look the same: others may lie above it now.
    pub(crate) const MOVED: u8 = 64;
}

/// What an element draws by itself, in its own numbers.
#[derive(Debug, Default)]
pub(crate) enum Own {
    #[default]
    Nothing,
    Shape(Shape),
    /// In a block of its own, which is counted from the start for each element
    /// that can have letters ([`own_block`]).
    Run(Box<Run>),
}

/// What an element of a kind counts for its [`Own::Run`].
const fn own_block(kind: Kind) -> usize {
    if kind.is_text() {
        block(size_of::<Run>())
    } else {
        0
    }
}

#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) handle: Handle,
    pub(crate) kind: Kind,
    /// Somebody has this slot.
    taken: bool,
    /// Made by the batch in progress.
    pub(crate) new: bool,
    /// Which of the next three the way back has already.
    pub(crate) saved: [bool; 3],
    /// Its letters have to be counted again.
    pub(crate) recount: bool,
    /// All of its letters look different.
    pub(crate) whole: bool,
    pub(crate) dirty: u8,
    /// What became of its pixels in the batch with this number, and which it had
    /// before that.
    pub(crate) fate: Fate,
    pub(crate) fated: u64,
    pub(crate) was: PixelRect,
    /// If only its text is another one: the step of the way back that has the
    /// one before.
    pub(crate) text_was: u32,

    pub(crate) parent: Slot,
    pub(crate) first: Slot,
    pub(crate) last: Slot,
    pub(crate) before: Slot,
    /// The next child of its parent. For a free slot, the next free one of
    /// the page.
    pub(crate) after: Slot,
    /// The index's links, for a bit that is 0 and for one that is 1.
    ways: [Slot; 2],

    pub(crate) props: Props,
    /// Its text, or its path or points in octets.
    pub(crate) content: Box<[u8]>,
    pub(crate) classes: Box<[u32]>,

    // What follows is worked out from the rest, and holds for elements that
    // lie in the root.
    pub(crate) style: Style,
    /// From its own numbers to the screen. None when nothing of it is drawn.
    pub(crate) place: Option<Transform>,
    pub(crate) own: Own,
    /// How many octets of its text are the same as when it was worked out
    /// last. [`SAME`] when none has changed.
    pub(crate) same: u32,
    /// The pixels that it may touch by itself, and with all below.
    pub(crate) covers: PixelRect,
    pub(crate) covers_all: PixelRect,
    /// What drawing it takes by itself, and with all below.
    pub(crate) work: u64,
    pub(crate) cost_all: Cost,
}

impl Node {
    fn new() -> Self {
        Self {
            handle: 0,
            kind: Kind::Svg,
            taken: false,
            new: false,
            saved: [false; 3],
            recount: true,
            whole: false,
            dirty: 0,
            fate: Fate::Changed,
            fated: 0,
            was: PixelRect::EMPTY,
            text_was: 0,
            parent: NONE,
            first: NONE,
            last: NONE,
            before: NONE,
            after: NONE,
            ways: [NONE; 2],
            props: Props::default(),
            content: Box::default(),
            classes: Box::default(),
            style: Style::INITIAL,
            place: None,
            own: Own::Nothing,
            same: SAME,
            covers: PixelRect::EMPTY,
            covers_all: PixelRect::EMPTY,
            work: 0,
            cost_all: Cost::default(),
        }
    }

    /// Its shape as its attributes have it.
    pub(crate) fn geometry(&self) -> Option<Geometry<'_>> {
        Geometry::of(self.kind, &self.props, &self.content)
    }

    /// What its own blocks of the heap count.
    pub(crate) fn octets(&self) -> usize {
        own_block(self.kind)
            + block(self.props.octets())
            + block(self.content.len())
            + block(size_of_val::<[u32]>(&self.classes))
    }
}

#[derive(Debug, Default)]
struct Page {
    /// Its length is in its type, since the pages of an empty document are most
    /// of what that has.
    nodes: Option<Box<[Node; PAGE]>>,
    taken: u8,
    /// How many of them leave when the batch in progress is kept.
    leaving: u8,
    /// The first that is free.
    free: Slot,
}

pub(crate) struct Table {
    pages: Box<[Page]>,
    /// No page before this one has a free slot.
    room_from: usize,
    /// What a slot is that isn't there. Nobody asks for one: it stands for a
    /// panic that this crate mustn't have.
    nowhere: Node,
    /// The index's first element.
    top: Slot,
    /// Steps taken in all walks.
    pub(crate) steps: u64,
}

const PAGE_OCTETS: usize = block(PAGE * size_of::<Node>());

impl Table {
    /// What a table without pages counts.
    pub(crate) const OCTETS: usize = block(PAGES * size_of::<Page>());

    pub(crate) fn new() -> Self {
        Self {
            pages: (0..PAGES).map(|_| Page::default()).collect(),
            room_from: 0,
            nowhere: Node::new(),
            top: NONE,
            steps: 0,
        }
    }

    pub(crate) fn get(&self, slot: Slot) -> &Node {
        debug_assert!(slot != NONE);
        let slot = slot as usize;
        self.pages
            .get(slot / PAGE)
            .and_then(|page| page.nodes.as_ref()?.get(slot % PAGE))
            .unwrap_or(&self.nowhere)
    }

    pub(crate) fn at(&mut self, slot: Slot) -> &mut Node {
        debug_assert!(slot != NONE);
        let slot = slot as usize;
        self.pages
            .get_mut(slot / PAGE)
            .and_then(|page| page.nodes.as_mut()?.get_mut(slot % PAGE))
            .unwrap_or(&mut self.nowhere)
    }

    // ---- Slots -----------------------------------------------------------

    /// A slot for a new element, which is in the index and lies nowhere.
    pub(crate) fn make(
        &mut self,
        handle: Handle,
        kind: Kind,
        meter: &mut Meter,
    ) -> Result<Slot, Fault> {
        let full = |page: &Page| usize::from(page.taken) == PAGE;
        while self.pages.get(self.room_from).is_some_and(full) {
            self.room_from += 1;
            self.steps += 1;
        }
        let number = self.room_from;
        let page = self
            .pages
            .get_mut(number)
            .ok_or(Fault::Over(Bound::Elements, ELEMENTS))?;
        let start = (number * PAGE) as Slot;
        let new = page.nodes.is_none();
        meter.take(own_block(kind) + if new { PAGE_OCTETS } else { 0 })?;
        if new {
            let nodes: Box<[Node]> = (0..PAGE as Slot)
                .map(|i| Node {
                    after: start + i + 1,
                    ..Node::new()
                })
                .collect();
            // Never on the stack.
            page.nodes = nodes.try_into().ok();
            page.free = start;
            self.steps += PAGE as u64;
        }
        let slot = page.free;
        page.taken += 1;
        let node = page.nodes.as_mut();
        let node = node.and_then(|nodes| nodes.get_mut((slot - start) as usize));
        let node = node.unwrap_or(&mut self.nowhere);
        let free = core::mem::replace(
            node,
            Node {
                handle,
                kind,
                taken: true,
                ..Node::new()
            },
        );
        page.free = free.after;
        self.index(slot);
        Ok(slot)
    }

    /// Gives back a slot whose element is out of the index and of any tree.
    pub(crate) fn free(&mut self, slot: Slot, meter: &mut Meter) {
        let number = slot as usize / PAGE;
        let Some(page) = self.pages.get_mut(number) else {
            return;
        };
        let nodes = page.nodes.as_mut();
        let Some(node) = nodes.and_then(|nodes| nodes.get_mut(slot as usize % PAGE)) else {
            return;
        };
        debug_assert!(node.taken);
        meter.give(node.octets());
        *node = Node {
            after: page.free,
            ..Node::new()
        };
        page.free = slot;
        page.taken -= 1;
        page.leaving = page.leaving.saturating_sub(1);
        if page.taken == 0 {
            *page = Page::default();
            meter.give(PAGE_OCTETS);
        }
        self.room_from = self.room_from.min(number);
    }

    /// Says that a slot will be given back if the batch is kept, and answers
    /// what will be given back with it.
    pub(crate) fn leaves(&mut self, slot: Slot) -> usize {
        let mut octets = self.get(slot).octets();
        if let Some(page) = self.pages.get_mut(slot as usize / PAGE) {
            page.leaving += 1;
            if page.leaving == page.taken {
                octets += PAGE_OCTETS;
            }
        }
        octets
    }

    /// The batch isn't kept.
    pub(crate) fn nobody_leaves(&mut self) {
        for page in &mut self.pages {
            page.leaving = 0;
        }
    }

    // ---- The index -------------------------------------------------------

    /// Finds an element by the client's number.
    pub(crate) fn find(&mut self, handle: Handle) -> Option<Slot> {
        let (found, steps) = self.look_up(handle);
        self.steps += steps;
        found
    }

    /// The same, for those who only look, with the steps it took.
    pub(crate) fn look_up(&self, handle: Handle) -> (Option<Slot>, u64) {
        let (mut at, mut bits, mut steps) = (self.top, handle, 1);
        while at != NONE {
            let node = self.get(at);
            if node.handle == handle {
                return (Some(at), steps);
            }
            at = way(&node.ways, bits);
            bits >>= 1;
            steps += 1;
        }
        (None, steps)
    }

    /// Puts an element into the index. Its number isn't there yet.
    pub(crate) fn index(&mut self, slot: Slot) {
        self.at(slot).ways = [NONE; 2];
        let mut bits = self.get(slot).handle;
        if self.top == NONE {
            self.top = slot;
            return;
        }
        let mut at = self.top;
        loop {
            self.steps += 1;
            let next = way(&self.get(at).ways, bits);
            if next == NONE {
                *way_of(&mut self.at(at).ways, bits) = slot;
                return;
            }
            at = next;
            bits >>= 1;
        }
    }

    /// Takes an element out of the index. In its place comes one from below
    /// that has none below it: its number agrees with all bits on the way.
    pub(crate) fn unindex(&mut self, slot: Slot) {
        let handle = self.get(slot).handle;
        let end = self.end_below(slot);
        if end != slot {
            self.relink(self.get(end).handle, end, NONE);
            self.at(end).ways = self.get(slot).ways;
            self.relink(handle, slot, end);
        } else {
            self.relink(handle, slot, NONE);
        }
        self.at(slot).ways = [NONE; 2];
    }

    /// The end of some way down from `slot`.
    fn end_below(&mut self, slot: Slot) -> Slot {
        let mut at = slot;
        loop {
            self.steps += 1;
            let [zero, one] = self.get(at).ways;
            at = match (zero, one) {
                (NONE, NONE) => return at,
                (NONE, one) => one,
                (zero, _) => zero,
            };
        }
    }

    /// Whoever leads to `slot`, on the way of `handle`, leads to `to`.
    fn relink(&mut self, handle: Handle, slot: Slot, to: Slot) {
        if self.top == slot {
            self.top = to;
            return;
        }
        let (mut at, mut bits) = (self.top, handle);
        while at != NONE {
            self.steps += 1;
            let next = way_of(&mut self.at(at).ways, bits);
            if *next == slot {
                *next = to;
                return;
            }
            at = *next;
            bits >>= 1;
        }
    }

    // ---- The tree --------------------------------------------------------

    /// Puts an element that lies nowhere into another one, before a child of
    /// that one, or with [`NONE`] after all of them.
    pub(crate) fn attach(&mut self, slot: Slot, parent: Slot, after: Slot) {
        let before = if after == NONE {
            core::mem::replace(&mut self.at(parent).last, slot)
        } else {
            core::mem::replace(&mut self.at(after).before, slot)
        };
        if before == NONE {
            self.at(parent).first = slot;
        } else {
            self.at(before).after = slot;
        }
        let node = self.at(slot);
        (node.parent, node.before, node.after) = (parent, before, after);
    }

    /// Takes an element out of its parent, and answers that one and the child
    /// that came after it.
    pub(crate) fn detach(&mut self, slot: Slot) -> (Slot, Slot) {
        let node = self.at(slot);
        let (parent, before, after) = (node.parent, node.before, node.after);
        (node.parent, node.before, node.after) = (NONE, NONE, NONE);
        if parent != NONE {
            if before == NONE {
                self.at(parent).first = after;
            } else {
                self.at(before).after = after;
            }
            if after == NONE {
                self.at(parent).last = before;
            } else {
                self.at(after).before = before;
            }
        }
        (parent, after)
    }

    /// Asks each element with letters below one whether it is to be looked at
    /// again, and answers whether any is.
    pub(crate) fn texts_again(
        &mut self,
        root: Slot,
        mut is: impl FnMut(&mut Node) -> bool,
    ) -> bool {
        let (mut at, mut any) = (root, false);
        while at != NONE {
            self.steps += 1;
            let node = self.at(at);
            if node.kind.is_text() && is(node) {
                any = true;
                self.mark(at, dirty::SHAPE);
            }
            (at, _) = self.next(root, at, true);
        }
        any
    }

    /// The element after `at` in the order of drawing, among those below
    /// `top`, with what lies in `at` or without it, and by how many levels it
    /// lies deeper. [`NONE`] after the last.
    pub(crate) fn next(&self, top: Slot, at: Slot, within: bool) -> (Slot, i32) {
        let first = self.get(at).first;
        if within && first != NONE {
            return (first, 1);
        }
        let (mut at, mut levels) = (at, 0);
        while at != top {
            let node = self.get(at);
            if node.after != NONE {
                return (node.after, levels);
            }
            at = node.parent;
            levels -= 1;
        }
        (NONE, levels)
    }

    /// The element before `at` in the order of drawing, for a walk that leaves
    /// out what lies in it: whether what lies in that one was walked through
    /// already. None before `top`.
    pub(crate) fn previous(&self, top: Slot, at: Slot) -> Option<(Slot, bool)> {
        let node = self.get(at);
        if at == top {
            None
        } else if node.before == NONE {
            Some((node.parent, true))
        } else {
            Some((node.before, false))
        }
    }

    /// Marks an element, and tells all that it lies in.
    pub(crate) fn mark(&mut self, slot: Slot, dirty: u8) {
        self.at(slot).dirty |= dirty;
        let mut at = self.get(slot).parent;
        while at != NONE && self.get(at).dirty & dirty::BELOW == 0 {
            self.steps += 1;
            self.at(at).dirty |= dirty::BELOW;
            at = self.get(at).parent;
        }
    }
}

fn way(ways: &[Slot; 2], bits: u32) -> Slot {
    let [zero, one] = *ways;
    if bits & 1 == 0 { zero } else { one }
}

fn way_of(ways: &mut [Slot; 2], bits: u32) -> &mut Slot {
    let [zero, one] = ways;
    if bits & 1 == 0 { zero } else { one }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test may panic")]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, vec::Vec};

    /// The most steps of a look-up in a full table of these numbers. With
    /// `leaving` some are taken out, and some of those put in again, on the
    /// way. Each is found where it is.
    fn deepest(leaving: bool, number: impl Fn(u32) -> Handle) -> u64 {
        let mut table = Table::new();
        let mut meter = Meter::new(0);
        let mut there = BTreeMap::new();
        for i in 0..ELEMENTS as u32 {
            let handle = number(i);
            let slot = table.make(handle, Kind::Rect, &mut meter).unwrap();
            assert_eq!(there.insert(handle, slot), None, "{handle} twice");
            // Every third one leaves again, one that is long there.
            if leaving && i % 3 == 2 {
                let handle = number(i / 2);
                if let Some(slot) = there.remove(&handle) {
                    table.unindex(slot);
                    assert_eq!(table.look_up(handle).0, None);
                    if i % 2 == 0 {
                        table.index(slot);
                        there.insert(handle, slot);
                    } else {
                        table.free(slot, &mut meter);
                    }
                }
            }
        }
        let mut most = 0;
        for i in 0..ELEMENTS as u32 {
            let handle = number(i);
            let (found, steps) = table.look_up(handle);
            assert_eq!(found, there.get(&handle).copied(), "{handle}");
            most = most.max(steps);
        }
        for (handle, slot) in there {
            table.unindex(slot);
            table.free(slot, &mut meter);
            assert_eq!(table.look_up(handle).0, None);
        }
        // All pages are given back.
        assert_eq!((table.top, meter.held()), (NONE, 0));
        most
    }

    #[test]
    fn no_choice_of_numbers_makes_a_look_up_long() {
        // Counted up: as flat as it can be.
        assert_eq!(deepest(false, |i| i), 14);
        assert_eq!(deepest(false, |i| u32::MAX - i), 14);
        // Those that agree in as many of the lowest bits as they can.
        assert_eq!(deepest(false, |i| i << 19), 32);
        // 32 of which each lies below the one before, and then odd ones.
        let single = |i: u32| if i < 32 { 1 << i } else { 2 * i + 1 };
        assert_eq!(deepest(false, single), 32);
        // Those that leave make no way longer.
        assert!(deepest(true, |i| i) <= 14);
        assert!(deepest(true, |i| i << 19) <= 33);
        assert!(deepest(true, single) <= 33);
        assert!(deepest(true, |i| i.wrapping_mul(0x9e37_79b1)) <= 33);
    }

    #[test]
    fn a_slot_is_used_again_and_a_page_given_back() {
        let mut table = Table::new();
        let mut meter = Meter::new(0);
        let slots: Vec<_> = (0..130)
            .map(|i| table.make(i, Kind::Rect, &mut meter).unwrap())
            .collect();
        assert_eq!(slots, (0..130).collect::<Vec<_>>());
        assert_eq!(meter.held(), 3 * PAGE_OCTETS);
        for slot in 64..128 {
            table.unindex(slot);
            table.free(slot, &mut meter);
        }
        assert_eq!(meter.held(), 2 * PAGE_OCTETS);
        assert_eq!(table.make(500, Kind::Rect, &mut meter), Ok(64));
        // Without room there is no page, and nothing changes.
        meter.allow(meter.held());
        for i in 0..63 + 62 {
            table.make(600 + i, Kind::Rect, &mut meter).unwrap();
        }
        let no = table.make(900, Kind::Rect, &mut meter);
        assert_eq!(no, Err(Fault::Memory));
        assert_eq!(table.look_up(900).0, None);
        assert_eq!(meter.held(), 3 * PAGE_OCTETS);
    }
}
