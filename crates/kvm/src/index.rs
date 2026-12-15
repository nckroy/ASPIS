// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A memory object's page index (kernel specification, "Memory objects and
//! mappings"): which of its pages it holds, and how.
//!
//! **The tree.** A radix tree of 512-byte nodes of 64 entries of 8 bytes,
//! from slab pages of the object's job ([`crate::slab`], class
//! [`Class::C512`]). A tree of height h covers page numbers below 2^(6h),
//! so six levels cover 2^36 pages, the largest object. The object's record
//! keeps the root's address, and in a word of its own the height and the
//! root's count of non-empty entries, so the root's address keeps all its
//! bits ([`Root`]). An empty node is freed at once, and an empty tree has
//! no root.
//!
//! **Interior entries** hold a child node's address (512-aligned) with tag
//! 1 in bits 7 and 8 and the child's count of non-empty entries, 1 to 64,
//! in bits 0 to 6, so freeing a node that empties needs no pass over it.
//!
//! **Leaf entries** ([`Entry`]), by the tag in bits 0 and 1:
//!
//! | Tag | Meaning | Other bits |
//! |---|---|---|
//! | 0 | Absent | none |
//! | 1 | Resident, owned by the object | frame (12-47), dirty (2), accessed (3), pins (48-55) |
//! | 2 | Shared with a snapshot clone, through a share record | the record's address (32-aligned, 5-47) |
//! | 3 | Pending: a page request is out for it | the pending-page record's address (128-aligned, 7-47) |
//!
//! **Work.** A lookup reads one entry a level. A change reads and writes
//! one entry a level, takes at most two nodes a level, ten in all (new
//! levels above the old root, and the page's path below the new one), and
//! frees at most one a level, so it is constant work (ADR 0052, rule 2). A change that needs nodes takes
//! them all before it links any, so one that finds no memory changes
//! nothing. [`next`] steps over absent subtrees at their level, so a walk
//! of a range costs the nodes present, never the range's length.

use crate::job::Class;
use crate::slab;
use crate::store::Records;
use crate::{Job, MAX_PAGES, PhysWords, Status};

/// Entries in a node.
pub const FANOUT: u64 = 64;
/// Bits of a page number a level consumes.
pub const LEVEL_BITS: u32 = 6;
/// The most levels: 6, covering 2^36 pages.
pub const MAX_HEIGHT: u8 = 6;
/// The most pins one page holds (K29): a count in its entry, "busy" past
/// it.
pub const MAX_PINS: u8 = 255;

const TAG_MASK: u64 = 0b11;
const ADDR_MASK: u64 = (1 << 48) - 1;
const INTERIOR: u64 = 1 << 7;
const COUNT_MASK: u64 = 0x7f;

/// A leaf entry, decoded (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Absent,
    /// A page the object owns, in the frame at `frame`. `pins` counts the
    /// IPC buffers registered on it (K29).
    Resident {
        frame: u64,
        dirty: bool,
        accessed: bool,
        pins: u8,
    },
    /// A page shared through the share record at the address.
    Shared(u64),
    /// A page a request is out for, with its pending-page record.
    Pending(u64),
}

impl Entry {
    /// The entry's word. Addresses must be aligned as the module docs say.
    pub const fn encode(self) -> u64 {
        match self {
            Entry::Absent => 0,
            Entry::Resident {
                frame,
                dirty,
                accessed,
                pins,
            } => {
                (frame & ADDR_MASK & !0xfff)
                    | (pins as u64) << 48
                    | (accessed as u64) << 3
                    | (dirty as u64) << 2
                    | 1
            }
            Entry::Shared(rec) => (rec & ADDR_MASK & !0x1f) | 2,
            Entry::Pending(rec) => (rec & ADDR_MASK & !0x7f) | 3,
        }
    }

    /// The entry a word holds, or `None` for a word no encoder writes.
    pub const fn decode(w: u64) -> Option<Entry> {
        let e = match w & TAG_MASK {
            0 => Entry::Absent,
            1 => Entry::Resident {
                frame: w & ADDR_MASK & !0xfff,
                dirty: w & 1 << 2 != 0,
                accessed: w & 1 << 3 != 0,
                pins: (w >> 48) as u8,
            },
            2 => Entry::Shared(w & ADDR_MASK & !0x1f),
            _ => Entry::Pending(w & ADDR_MASK & !0x7f),
        };
        if e.encode() == w { Some(e) } else { None }
    }

    pub const fn is_absent(&self) -> bool {
        matches!(self, Entry::Absent)
    }
}

/// The root of an object's index, as its record keeps it: the root node's
/// address, 0 when the tree is empty; the height; and the root's count of
/// non-empty entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Root {
    pub node: u64,
    pub height: u8,
    pub count: u8,
}

impl Root {
    /// The word that holds the height (bits 0-2) and the root's count
    /// (bits 8-15), beside the root's address.
    pub const fn shape_word(&self) -> u64 {
        (self.height as u64 & 7) | (self.count as u64) << 8
    }

    /// The root from its address and its shape word.
    pub const fn from_words(node: u64, shape: u64) -> Root {
        Root {
            node,
            height: (shape & 7) as u8,
            count: (shape >> 8) as u8,
        }
    }

    /// The pages a tree of this height covers.
    pub const fn span(&self) -> u64 {
        span(self.height)
    }
}

/// The pages a tree of height `h` covers: 2^(6h).
pub const fn span(h: u8) -> u64 {
    1u64 << (LEVEL_BITS * h as u32)
}

/// The smallest height whose tree covers `page`.
const fn height_for(page: u64) -> u8 {
    let mut h = 1;
    while h < MAX_HEIGHT && page >= span(h) {
        h += 1;
    }
    h
}

/// The entry index of `page` in a node at `level` below the root of a
/// tree of height `h`: level 0 is the root.
const fn slot(page: u64, h: u8, level: u8) -> u64 {
    (page >> (LEVEL_BITS * (h - 1 - level) as u32)) & (FANOUT - 1)
}

const fn interior(node: u64, count: u64) -> u64 {
    (node & ADDR_MASK & !0x1ff) | INTERIOR | (count & COUNT_MASK)
}

const fn child_of(w: u64) -> Option<(u64, u64)> {
    if w & INTERIOR == 0 || w & !(ADDR_MASK & !0x1ff | INTERIOR | COUNT_MASK) != 0 {
        return None;
    }
    Some((w & ADDR_MASK & !0x1ff, w & COUNT_MASK))
}

/// The nodes [`set`] takes to set a non-absent entry for `page` in a tree
/// grown to height `h`: a root for an empty tree, a node for each level
/// added above the root, and a node for each level of the page's path
/// below the first missing one.
fn nodes_needed<M: PhysWords>(mem: &M, root: &Root, page: u64, h: u8) -> usize {
    if root.node == 0 {
        return h as usize;
    }
    let grow = h - root.height;
    // Through the new levels: the path stays on entry 0 down to the old
    // root, or leaves it, and every level below is missing.
    for level in 0..grow {
        if slot(page, h, level) != 0 {
            return grow as usize + (h - 1 - level) as usize;
        }
    }
    // Through the old tree, whose levels start at `grow`.
    let mut node = root.node;
    for level in grow..h - 1 {
        match child_of(mem.read(node + 8 * slot(page, h, level))) {
            Some((c, _)) => node = c,
            None => return grow as usize + (h - 1 - level) as usize,
        }
    }
    grow as usize
}

/// The nodes [`set`] would take to set a non-absent entry for `page` now:
/// the most a later [`set`] of that page takes, whatever other pages are
/// set in between, since those only add nodes (C70; `crate::debug`
/// reserves them first).
pub(crate) fn nodes_for<M: PhysWords>(mem: &M, root: &Root, page: u64) -> usize {
    if page >= MAX_PAGES {
        return 0;
    }
    let h = if root.node == 0 {
        height_for(page)
    } else {
        root.height.max(height_for(page))
    };
    nodes_needed(mem, root, page, h)
}

/// The entry for `page`: one read a level.
pub fn lookup<M: PhysWords>(mem: &M, root: &Root, page: u64) -> Entry {
    if root.node == 0 || page >= root.span() {
        return Entry::Absent;
    }
    let mut node = root.node;
    for level in 0..root.height - 1 {
        let w = mem.read(node + 8 * slot(page, root.height, level));
        match child_of(w) {
            Some((c, _)) => node = c,
            None => return Entry::Absent,
        }
    }
    Entry::decode(mem.read(node + 8 * slot(page, root.height, root.height - 1)))
        .unwrap_or(Entry::Absent)
}

/// Sets the entry for `page` to `e`, and returns the entry it replaced.
/// Nodes come from `job`'s slab pages, and go back to it when they empty;
/// a tree that empties has no root. [`Status::NoMemory`] if a node it
/// needs can't be had, with nothing changed. Setting a page past
/// [`MAX_PAGES`] is refused as an argument.
pub fn set<S: Records>(
    s: &mut S,
    job: Job,
    root: &mut Root,
    page: u64,
    e: Entry,
) -> Result<Entry, Status> {
    if page >= MAX_PAGES {
        return Err(Status::InvalidArgument);
    }
    if e.is_absent() {
        return Ok(clear(s, root, page));
    }
    // The nodes it needs: a root for an empty tree, new levels above the
    // root, then a node on each level of the path that has none. All are
    // taken before any is linked.
    let h = if root.node == 0 {
        height_for(page)
    } else {
        root.height.max(height_for(page))
    };
    let need = nodes_needed(s, root, page, h);
    let mut taken = [0u64; 2 * MAX_HEIGHT as usize];
    for i in 0..need {
        match slab::take(s, job, Class::C512) {
            Some(n) => taken[i] = n,
            None => {
                for &n in &taken[..i] {
                    slab::give(s, n);
                }
                return Err(Status::NoMemory);
            }
        }
    }
    let mut next = taken[..need].iter().copied();
    if root.node == 0 {
        // An empty tree: a root of the height the page needs.
        root.node = next.next().unwrap_or(0);
        root.height = h;
        root.count = 0;
    }
    // Grow: each new root holds the old one at entry 0, with its count.
    while root.height < h {
        let n = next.next().unwrap_or(0);
        s.write(n, interior(root.node, root.count as u64));
        root.node = n;
        root.count = 1;
        root.height += 1;
    }
    // Down the path, making the nodes that are missing; record where each
    // node's count lives, to raise it if its entry becomes non-empty.
    let mut path = [(0u64, 0u64); MAX_HEIGHT as usize];
    let mut node = root.node;
    for level in 0..root.height - 1 {
        let at = node + 8 * slot(page, root.height, level);
        path[level as usize] = (node, at);
        node = match child_of(s.read(at)) {
            Some((c, _)) => c,
            None => {
                let c = next.next().unwrap_or(0);
                s.write(at, interior(c, 0));
                raise(s, root, &path, level);
                c
            }
        };
    }
    let leaf = root.height - 1;
    let at = node + 8 * slot(page, root.height, leaf);
    let old = Entry::decode(s.read(at)).unwrap_or(Entry::Absent);
    s.write(at, e.encode());
    if old.is_absent() {
        path[leaf as usize] = (node, at);
        raise(s, root, &path, leaf);
    }
    Ok(old)
}

/// The node at `level` of `path` gained a non-empty entry: raise its count,
/// kept in its parent's entry, or in the root.
fn raise<M: PhysWords>(mem: &mut M, root: &mut Root, path: &[(u64, u64)], level: u8) {
    if level == 0 {
        root.count += 1;
        return;
    }
    let (_, at) = path[level as usize - 1];
    let w = mem.read(at);
    if let Some((c, n)) = child_of(w) {
        mem.write(at, interior(c, n + 1));
    }
}

/// Clears the entry for `page`, freeing each node that empties.
fn clear<S: Records>(s: &mut S, root: &mut Root, page: u64) -> Entry {
    if root.node == 0 || page >= root.span() {
        return Entry::Absent;
    }
    let mut path = [(0u64, 0u64); MAX_HEIGHT as usize];
    let mut node = root.node;
    for level in 0..root.height - 1 {
        let at = node + 8 * slot(page, root.height, level);
        path[level as usize] = (node, at);
        match child_of(s.read(at)) {
            Some((c, _)) => node = c,
            None => return Entry::Absent,
        }
    }
    let leaf = root.height - 1;
    let at = node + 8 * slot(page, root.height, leaf);
    let old = Entry::decode(s.read(at)).unwrap_or(Entry::Absent);
    if old.is_absent() {
        return old;
    }
    s.write(at, 0);
    path[leaf as usize] = (node, at);
    // Up the path: lower each count, and free each node that empties.
    let mut level = leaf;
    loop {
        let (node, _) = path[level as usize];
        let left = if level == 0 {
            root.count -= 1;
            root.count as u64
        } else {
            let (_, pat) = path[level as usize - 1];
            let (c, n) = child_of(s.read(pat)).unwrap_or((node, 1));
            s.write(pat, interior(c, n.saturating_sub(1)));
            n.saturating_sub(1)
        };
        if left != 0 {
            break;
        }
        // The node is empty: free it, and clear its parent's entry.
        slab::give(s, node);
        if level == 0 {
            *root = Root::default();
            break;
        }
        let (_, pat) = path[level as usize - 1];
        s.write(pat, 0);
        level -= 1;
    }
    old
}

/// What [`next`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    /// The first non-absent entry at or after the walk's start and before
    /// its end, with its page, if the walk reached one.
    pub found: Option<(u64, Entry)>,
    /// Where to walk from next.
    pub resume: u64,
    /// The entries and nodes visited: the walk's cost in units.
    pub visits: u32,
}

/// The first non-absent entry in `[from, end)`, stepping over absent
/// subtrees at their level, so the cost follows the nodes present, never
/// the range's length. It stops once it has made `max_visits` visits, or
/// a few more to finish a descent, with where to go on.
pub fn next<M: PhysWords>(mem: &M, root: &Root, from: u64, end: u64, max_visits: u32) -> Next {
    // Nothing lies past the tree's span.
    let limit = end.min(if root.node == 0 { 0 } else { root.span() });
    let mut at = from;
    let mut visits = 0u32;
    'outer: while at < limit && visits < max_visits {
        // Down to the deepest node on `at`'s path.
        let mut node = root.node;
        let mut level = 0u8;
        while level + 1 < root.height {
            visits = visits.saturating_add(1);
            match child_of(mem.read(node + 8 * slot(at, root.height, level))) {
                Some((c, _)) => {
                    node = c;
                    level += 1;
                }
                None => break,
            }
        }
        // Across that node's entries.
        let span = span(root.height - 1 - level);
        loop {
            visits = visits.saturating_add(1);
            let w = mem.read(node + 8 * slot(at, root.height, level));
            if level + 1 < root.height {
                if child_of(w).is_some() {
                    continue 'outer;
                }
            } else if let Some(e) = Entry::decode(w)
                && !e.is_absent()
            {
                return Next {
                    found: Some((at, e)),
                    resume: at + 1,
                    visits,
                };
            }
            at = (at & !(span - 1)) + span;
            if at >= limit || visits >= max_visits || slot(at, root.height, level) == 0 {
                continue 'outer;
            }
        }
    }
    Next {
        found: None,
        resume: if at >= limit { end.max(from) } else { at },
        visits,
    }
}

/// Raises or lowers the pin count of the resident page `page` (K29):
/// [`Status::Busy`] past [`MAX_PINS`], [`Status::NotResident`] if the page
/// isn't resident and owned. Returns the new count.
pub fn pin<M: PhysWords>(mem: &mut M, root: &Root, page: u64, up: bool) -> Result<u8, Status> {
    let Some(at) = leaf_addr(mem, root, page) else {
        return Err(Status::NotResident);
    };
    let Some(Entry::Resident {
        frame,
        dirty,
        accessed,
        pins,
    }) = Entry::decode(mem.read(at))
    else {
        return Err(Status::NotResident);
    };
    let pins = if up {
        pins.checked_add(1).ok_or(Status::Busy)?
    } else {
        pins.saturating_sub(1)
    };
    mem.write(
        at,
        Entry::Resident {
            frame,
            dirty,
            accessed,
            pins,
        }
        .encode(),
    );
    Ok(pins)
}

/// The address of `page`'s leaf entry, if its leaf node exists.
fn leaf_addr<M: PhysWords>(mem: &M, root: &Root, page: u64) -> Option<u64> {
    if root.node == 0 || page >= root.span() {
        return None;
    }
    let mut node = root.node;
    for level in 0..root.height - 1 {
        node = child_of(mem.read(node + 8 * slot(page, root.height, level)))?.0;
    }
    Some(node + 8 * slot(page, root.height, root.height - 1))
}

/// Rewrites the non-absent entry for `page` in place with `f`, which must
/// return a non-absent entry: a dirty or accessed bit, a pin, a frame
/// taken back from a share. No node is taken or freed. Returns the old
/// entry, or `None` if the page's entry is absent.
pub fn update<M: PhysWords>(
    mem: &mut M,
    root: &Root,
    page: u64,
    f: impl FnOnce(Entry) -> Entry,
) -> Option<Entry> {
    let at = leaf_addr(mem, root, page)?;
    let old = Entry::decode(mem.read(at))?;
    if old.is_absent() {
        return None;
    }
    let new = f(old);
    if new.is_absent() {
        return None;
    }
    mem.write(at, new.encode());
    Some(old)
}
