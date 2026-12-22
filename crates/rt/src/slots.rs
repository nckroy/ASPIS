// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Free slots of a CNode, for the process's own objects (kernel
//! specification K65; the startup block's SELF record).
//!
//! [`Slots`] is a bump allocator over the slots of one CNode, which keeps
//! every slot given back: one bit each for the first [`TRACKED`], which
//! covers a CNode of radix 10 or less whole, and a list of [`FREE`] for
//! the rest; and when the last slot given comes back, the next to give
//! steps down. [`Slots::from_self`] covers the root CNode from SELF's
//! first free slot to its last; [`Slots::over`] covers a CNode of guard 0
//! that the process made in a root slot. Each slot it gives is a
//! [`CSlot`], which carries every name a call needs for it:
//!
//! - its **address**, at depth 64, to invoke what it holds and as a
//!   destination the kernel looks up at exactly 64 bits, such as
//!   `make_memory`'s and `clone`'s, or a source the spawn engine copies.
//!   The address resolves all 64 bits at the slot, so it also invokes a
//!   CNode put there: in a spawned process's root, the slot's index; in a
//!   CNode that [`Slots::over`] covers at radix 64 minus the root's level,
//!   the CNode's path and the offset; and in the root server's root (radix
//!   7, guard size 50), which resolves only 57 bits, the slot through the
//!   bridge, `(34 << 7) | r`, which [`Slots::from_self`] finds from SELF's
//!   root CNode (kernel specification K65, "Capability addresses"). A
//!   root slot's own address there, `r << 7`, stops after 57 bits, and the
//!   kernel refuses it as such a destination with `invalid_capability`.
//!   Only a CNode that [`Slots::over`] covers at a smaller radix leaves
//!   bits over: its slots' addresses invoke what they hold, a CNode
//!   excepted, and are no such destination;
//! - its **index and depth** from the root CNode, for a CNode operation on
//!   the slot itself (copy, mint, move, delete), which names the slot by
//!   the bits that reach it;
//! - **retype's destination**: the CNode that holds it, by its index and
//!   depth from the root (0 and 0 for the root itself), and its offset in
//!   that CNode.
//!
//! **The arithmetic.** An address resolves the root CNode's guard and
//! radix from its top bits, then each deeper CNode's, and the bits left
//! over resolve inside whatever the last slot holds. So a CNode reached by
//! the path value `p` at depth `d` (`p` is the address's top `d` bits),
//! with radix `r` and guard 0, has slot `k` at address `((p << r) | k) <<
//! (64 − d − r)`, and a CNode operation names that slot by index `(p << r)
//! | k` at depth `d + r`. The root is the CNode with `p` its guard and `d`
//! its guard size. For a spawned process (radix 8 to 12, guard size 64 − radix) a slot's
//! address is its index. For the root server (radix 7, guard size 50) a
//! root slot's index is `r` at depth 57, and its address the bridge's,
//! `(34 << 7) | r`: the root's 57 bits reach the bridge in root slot 34,
//! a copy of the root CNode with no guard, whose 7 reach slot `r`.
//!
//! **A spawned process's root can't grow.** Its root CNode resolves all 64
//! bits in one level, so no CNode in its slots can be reached by an
//! invocation, and [`Slots::over`] and [`crate::cspace::make_cnode`]
//! refuse every one: its slots are SELF's first free slot, 128, to its
//! root's last, 255 unless its spawner gave it a larger table (kernel
//! specification, "A spawned process's slots").
//!
//! Slots are a process's to share out: the allocator isn't locked, so a
//! program that allocates from more than one thread gives each its own
//! `Slots`, over its own CNode or over a part of one
//! ([`Slots::split_off`]), or serializes them.

use aspis_interfaces::aspis::kernel::cnode::v1 as cnode;
use aspis_startup_block::SelfRecord;

/// The slots below this offset a [`Slots`] keeps one bit each for, so it
/// never drops one given back: every slot of a CNode of radix 10 or less, as
/// the memory server's is. The bits take 128 octets.
pub const TRACKED: u64 = 1024;

/// The slots at or past [`TRACKED`] a [`Slots`] remembers as freed, besides
/// the last one given, which it takes back by stepping down.
pub const FREE: usize = 32;

/// The words of the bitmap of [`TRACKED`] slots.
const WORDS: usize = (TRACKED / 64) as usize;

/// One slot, with every name a call needs for it (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CSlot {
    /// The root CNode's capability address, which retype and CNode
    /// operations take as their `root`.
    pub root: u64,
    /// The slot's address at depth 64, which resolves all 64 bits at the
    /// slot but in a CNode [`Slots::over`] covers at a smaller radix: it
    /// invokes what the slot holds, and is a depth-64 destination or
    /// source (module docs).
    pub address: u64,
    /// Its index from the root, at [`CSlot::depth`].
    pub index: u64,
    /// The bits that reach it.
    pub depth: u8,
    /// Retype's destination: the CNode that holds the slot, by its index
    /// and depth from the root, 0 and 0 for the root itself.
    pub node_index: u64,
    pub node_depth: u8,
    /// The slot's offset in that CNode.
    pub offset: u64,
}

impl CSlot {
    /// The slot as a CNode operation names it.
    pub fn name(&self) -> cnode::plain::SlotName {
        cnode::plain::SlotName {
            cnode: self.root,
            index: self.index,
            depth: self.depth,
        }
    }
}

/// Free slots of one CNode (module docs).
#[derive(Clone, Debug)]
pub struct Slots {
    /// The root CNode's capability address.
    root: u64,
    /// The CNode's path value and the depth it is reached at.
    path: u64,
    depth: u32,
    /// Its radix.
    radix: u32,
    /// For a root that resolves fewer than 64 bits, the bridge's root
    /// slot's address, whose low bits a slot's offset fills (module docs).
    bridge: Option<u64>,
    /// Retype's destination node: the CNode's index and depth, or 0 and 0
    /// for the root.
    node_index: u64,
    node_depth: u8,
    /// The first slot it gives, which `next` never steps below; the next
    /// slot past every one given; and the slot past the last it may give.
    first: u64,
    next: u64,
    end: u64,
    /// Slots below [`TRACKED`] given back, one bit each.
    freed: [u64; WORDS],
    /// Slots at or past [`TRACKED`] given back, by offset.
    free: [u64; FREE],
    nfree: usize,
}

/// Why [`Slots::over`] refused a CNode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCNode;

impl Slots {
    /// The root CNode's slots from SELF's first free slot to its last.
    /// None if SELF's shape doesn't fit, which a decoded block's never
    /// fails. In the root server each slot's address goes through the
    /// bridge, so it resolves all 64 bits (module docs).
    pub fn from_self(s: &SelfRecord) -> Option<Slots> {
        let first = s.index(s.first_free)?;
        if !s.is_slot(s.first_free) {
            return None;
        }
        Some(Slots {
            root: s.root_cnode,
            path: s.guard,
            depth: u32::from(s.guard_size),
            radix: u32::from(s.radix),
            bridge: bridge(s),
            node_index: 0,
            node_depth: 0,
            first,
            next: first,
            end: s.slots(),
            freed: [0; WORDS],
            free: [0; FREE],
            nfree: 0,
        })
    }

    /// All the slots of a CNode of `radix` and guard 0 in the root slot at
    /// `cnode`, such as one the process made with
    /// [`crate::cspace::make_cnode`]. `cnode` names the root slot by its
    /// own address, or through the bridge as [`Slots::from_self`] gives
    /// it; an address that is both, the bridge's own `34 << 7`, is taken
    /// for the root slot. Refused when `cnode` names no root slot or the
    /// CNode's slots don't fit in the bits the root leaves: always in a
    /// spawned process, whose root leaves none (module docs).
    pub fn over(s: &SelfRecord, cnode: u64, radix: u8) -> Result<Slots, BadCNode> {
        let cnode = match bridge(s) {
            Some(b) if !s.is_slot(cnode) && cnode & !s.slots().wrapping_sub(1) == b => s
                .address(cnode & s.slots().wrapping_sub(1))
                .ok_or(BadCNode)?,
            _ => cnode,
        };
        if !s.is_slot(cnode) || radix == 0 {
            return Err(BadCNode);
        }
        let level = s.level();
        if level + u32::from(radix) > 64 {
            return Err(BadCNode);
        }
        let path = cnode.checked_shr(64 - level).ok_or(BadCNode)?;
        Ok(Slots {
            root: s.root_cnode,
            path,
            depth: level,
            radix: u32::from(radix),
            bridge: None,
            node_index: path,
            node_depth: level as u8,
            first: 0,
            next: 0,
            end: 1u64.checked_shl(u32::from(radix)).ok_or(BadCNode)?,
            freed: [0; WORDS],
            free: [0; FREE],
            nfree: 0,
        })
    }

    /// Takes every free slot out, and leaves this allocator with none: it
    /// then gives none and takes none back. So the slots have one owner,
    /// which two clones of an allocator would not. `aspis-session` takes a
    /// thread's this way.
    pub fn take(&mut self) -> Slots {
        let all = self.clone();
        self.first = self.end;
        self.next = self.end;
        self.freed = [0; WORDS];
        self.nfree = 0;
        all
    }

    /// Takes the CNode's last `n` slots out, as an allocator of their own,
    /// so that two threads, or two parts of a program, each have slots that
    /// the other can't give away. This one never gives those slots again,
    /// and takes none of them back. None when `n` is 0, or when one of
    /// them was given: only slots past every one given go.
    pub fn split_off(&mut self, n: u64) -> Option<Slots> {
        if n == 0 || n > self.remaining() {
            return None;
        }
        let first = self.end - n;
        let part = Slots {
            first,
            next: first,
            freed: [0; WORDS],
            free: [0; FREE],
            nfree: 0,
            ..self.clone()
        };
        self.end = first;
        Some(part)
    }

    /// The slot at `offset` in the CNode, whether given or not.
    pub fn slot(&self, offset: u64) -> Option<CSlot> {
        if offset >= self.end {
            return None;
        }
        let bits = self.depth + self.radix;
        let index = self.path.checked_shl(self.radix)? | offset;
        let address = match self.bridge {
            Some(b) => b | offset,
            None => index.checked_shl(64 - bits)?,
        };
        Some(CSlot {
            root: self.root,
            address,
            index,
            depth: bits as u8,
            node_index: self.node_index,
            node_depth: self.node_depth,
            offset,
        })
    }

    /// A free slot, or None when the CNode is full: the lowest slot given
    /// back below [`TRACKED`], else the last given back past it, else the
    /// next never given.
    pub fn alloc(&mut self) -> Option<CSlot> {
        for (i, w) in self.freed.iter_mut().enumerate() {
            if *w != 0 {
                let bit = u64::from(w.trailing_zeros());
                *w &= !(1 << bit);
                return self.slot(i as u64 * 64 + bit);
            }
        }
        if self.nfree > 0 {
            self.nfree -= 1;
            let o = self.free.get(self.nfree).copied()?;
            return self.slot(o);
        }
        if self.next >= self.end {
            return None;
        }
        let s = self.slot(self.next)?;
        self.next += 1;
        Some(s)
    }

    /// `n` free slots in a row, for a retype of `n` objects, or None.
    /// Only slots past every one given are used, so the run is
    /// consecutive.
    pub fn alloc_run(&mut self, n: u64) -> Option<CSlot> {
        let end = self.next.checked_add(n)?;
        if n == 0 || end > self.end {
            return None;
        }
        let s = self.slot(self.next)?;
        self.next = end;
        Some(s)
    }

    /// Gives back a slot the caller emptied. Whether it was kept for
    /// reuse: a slot of another CNode, one not given (below the first it
    /// gives, or past every one given), or one given back already isn't;
    /// nor is one past [`TRACKED`] when the list of [`FREE`] is full,
    /// unless it is the last slot given.
    pub fn free(&mut self, s: &CSlot) -> bool {
        let ours = self.slot(s.offset).is_some_and(|o| o == *s);
        if !ours || s.offset < self.first || s.offset >= self.next || self.is_freed(s.offset) {
            return false;
        }
        if s.offset < TRACKED {
            let (w, bit) = bit_of(s.offset);
            if let Some(w) = self.freed.get_mut(w) {
                *w |= bit;
            }
        } else if let Some(f) = self.free.get_mut(self.nfree) {
            *f = s.offset;
            self.nfree += 1;
        } else if s.offset + 1 == self.next {
            self.next -= 1;
        } else {
            return false;
        }
        self.step_down();
        true
    }

    /// Whether the slot at `offset` was given back and not given again.
    fn is_freed(&self, offset: u64) -> bool {
        if offset < TRACKED {
            let (w, bit) = bit_of(offset);
            self.freed.get(w).is_some_and(|w| w & bit != 0)
        } else {
            self.free
                .get(..self.nfree)
                .is_some_and(|f| f.contains(&offset))
        }
    }

    /// While the last slot given was given back, takes it off the free
    /// set and steps `next` down over it, so runs can use it again.
    fn step_down(&mut self) {
        while self.next > self.first && self.is_freed(self.next - 1) {
            let top = self.next - 1;
            if top < TRACKED {
                let (w, bit) = bit_of(top);
                if let Some(w) = self.freed.get_mut(w) {
                    *w &= !bit;
                }
            } else if let Some(i) = self
                .free
                .get(..self.nfree)
                .and_then(|f| f.iter().position(|&o| o == top))
            {
                self.nfree -= 1;
                let last = self.free.get(self.nfree).copied().unwrap_or(top);
                if let Some(f) = self.free.get_mut(i) {
                    *f = last;
                }
            }
            self.next = top;
        }
    }

    /// The root CNode's capability address, which every [`CSlot`] given
    /// carries as its `root`: a slot named by a depth-64 address is
    /// `(root, address, 64)` to a CNode operation.
    pub fn root(&self) -> u64 {
        self.root
    }

    /// The slots past every one given.
    pub fn remaining(&self) -> u64 {
        self.end - self.next
    }

    /// Every slot [`Slots::alloc`] can still give: those past every one
    /// given, and those given back.
    pub fn available(&self) -> u64 {
        let bits: u64 = self.freed.iter().map(|w| u64::from(w.count_ones())).sum();
        self.remaining() + bits + self.nfree as u64
    }
}

/// The bridge SELF's root CNode address goes through, as the address of
/// the bridge's root slot: when the root resolves fewer than 64 bits, and
/// a CNode of the root's radix with no guard, a copy of the root, takes
/// the rest (kernel specification K65, "Capability addresses"). None for a
/// root that resolves all 64 bits, or a shape a bridge can't fill.
fn bridge(s: &SelfRecord) -> Option<u64> {
    let level = s.level();
    if level >= 64 || level + u32::from(s.radix) != 64 {
        return None;
    }
    s.index(s.root_cnode).and_then(|b| s.address(b))
}

/// The bitmap word and bit of a slot below [`TRACKED`].
fn bit_of(offset: u64) -> (usize, u64) {
    ((offset / 64) as usize, 1 << (offset % 64))
}
