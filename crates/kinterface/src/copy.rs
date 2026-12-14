// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cnode/copy_table`: the capability-table copy (kernel specification
//! K09, "Copying a capability table"; ADR 0059, rule 1's operations the
//! library builds from several calls).
//!
//! The kernel has no table copy, as seL4 has none. The library builds one
//! from CNode calls and untyped retype, each checked by the kernel on its
//! own, so the copy can do nothing the caller couldn't do call by call.
//!
//! **What it copies.** The source is a capability space rooted at the
//! CNode the call is made on. The caller describes its shape in `layout`,
//! since identify reveals no CNode's radix or guard: entry 0 is the root
//! (address 0, depth 0, its radix and guard), and each later entry a CNode
//! of the tree, by its address and depth in the source, after the entry
//! of the CNode that holds it. The destination's root CNode, `dest`, has
//! the source root's radix and guard, so every address means the same
//! slot in both. aspis-rt records the CNodes it makes, so it can give the
//! layout (C17a; `aspis_rt::cspace`).
//!
//! **The steps.**
//!
//! 1. Check the layout, before any call: at most [`MAX_LAYOUT`] entries;
//!    entry 0 the root; each radix 1 to 63 and each guard within its size
//!    and within the 58 bits the guard word carries ([`guard_data`]);
//!    every CNode within the 64-bit address; each later entry a slot of an
//!    earlier one, and no entry twice; and the slots in all, `2^radix`
//!    each, at most `limit`. Then check that `scratch` is empty: identify
//!    reports `none` with no rights. Otherwise `invalid_argument`, or
//!    `busy` for scratch, and nothing has changed. A zombie, or a frame
//!    without rights, reports the same as an empty slot, and passes; the
//!    first mutate into scratch then refuses it with `busy`, after step 3
//!    may have made CNodes in `dest`.
//! 2. Check the layout against the source: each later entry must hold a
//!    CNode, and each entry's shape must be the CNode's, in the source
//!    and, for the root, in `dest` ([`shape`]): its slot 0 and its last
//!    slot resolve, and, with a guard, the address with the guard's lowest
//!    bit flipped doesn't. So a wrong radix or guard is caught here rather
//!    than making lookups in that CNode fail as if its slots were empty,
//!    or reach only some of its slots. Otherwise `invalid_argument`, and
//!    still nothing has changed.
//! 3. Make the destination's CNodes, parents first: retype one CNode of
//!    the entry's radix from `memory` into its slot in `dest`; then, if it
//!    has a guard, mutate it into `scratch` with the guard, and move it
//!    back. A failure leaves `scratch` empty: whatever is in it is
//!    deleted.
//! 4. Copy every other slot of every CNode in the layout, in the layout's
//!    order and then by index, to the same address in `dest`, with every
//!    right, each copy a child of its source (ADR 0049, rule 4). An empty
//!    slot's copy is refused with `invalid_capability` (both CNodes'
//!    shapes were checked in step 2, so no lookup failed), and isn't
//!    counted. Any other
//!    refusal, such as `not_derivable` for a zombie or untyped memory that
//!    has children, stops the copy (`refuse`) or is counted and passed
//!    over (`skip`). A frame, or any capability of a kind with no
//!    interface, is copied as any other; so is a CNode the layout doesn't
//!    list, which the source and the copy then share (K11).
//!
//! **What the caller keeps out of the source.** `memory`, `dest` and
//! `scratch` should lie outside the source tree, or the caller removes
//! their copies after. If the source holds `memory`, step 3 gives it
//! children, so step 4 refuses its copy with `not_derivable`, and a
//! `refuse` copy always stops there. A capability to the source's root,
//! or to `dest`, is copied as a shared CNode capability (K11), through
//! which the copy reaches the whole source. Which capabilities a child
//! may keep is policy, D95's and K10's, not the copy's.
//!
//! **Under change.** Each copy is a kernel-checked child of its source as
//! it was when that call was made, so the copy is safe whatever else
//! changes the source meanwhile. It is consistent only while the caller
//! holds the source still: fork stops the source's threads first. It
//! doesn't keep sharing between CNodes (K11). Its work is bounded by
//! `memory` and by `limit`.
//!
//! **Results.** The counts of slots copied and skipped, and the first
//! skipped. A refusal returns only its error to a program: what was copied
//! before it stays copied, and `cnode`'s errors carry no counts (kernel
//! specification, "Copying a capability table"). An error that comes after
//! the copy changed anything, a CNode made in step 3 or a slot copied in
//! step 4, carries the return word's delivered bit
//! (`aspis_kil_format::word::DELIVERED`), so aspis-rt reports it as
//! failed, never as the `[refused]` its IDL declares, which promises that
//! nothing ran (ADR 0065, rule 5). [`Outcome`] still holds
//! the counts so far, with `first_skipped` holding the address the
//! refusal concerns (the slot, the layout entry, or `scratch`'s index),
//! for the host tests and the library's own result words.

use crate::kind;
use aspis_kil_format::word::{DELIVERED, Error, Space, decode};

/// The most CNodes a layout lists: `seq<cnode_layout, 16>`, all the IPC
/// buffer's message area holds.
pub const MAX_LAYOUT: usize = 16;

/// The words of a layout in the IPC buffer: a count, then five words an
/// entry (address, depth, radix, guard size, guard), in the `[kernel]`
/// buffer layout (`idl_rt::kernel`).
pub const LAYOUT_WORDS: usize = 1 + 5 * MAX_LAYOUT;

/// `cnode`'s error codes that the copy makes itself.
pub mod code {
    pub const INVALID_CAPABILITY: u16 = 4;
    pub const INVALID_ARGUMENT: u16 = 7;
    pub const BUSY: u16 = 8;
}

/// The longest guard [`guard_data`] carries.
pub const MAX_GUARD_VALUE_BITS: u32 = 58;

/// One CNode of the tree to copy (`cnode_layout`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CNodeLayout {
    /// Its capability's address in the source, `depth` bits.
    pub address: u64,
    pub depth: u8,
    pub radix: u8,
    pub guard_size: u8,
    pub guard: u64,
}

impl CNodeLayout {
    /// The bits a lookup resolves at this CNode: its guard, then its
    /// index.
    pub fn level(&self) -> u32 {
        u32::from(self.guard_size).saturating_add(u32::from(self.radix))
    }

    /// The address and depth of slot `i`.
    pub fn slot(&self, i: u64) -> (u64, u8) {
        let level = self.level();
        let a = self.address.checked_shl(level).unwrap_or(0)
            | self.guard.checked_shl(u32::from(self.radix)).unwrap_or(0)
            | i;
        let d = u8::try_from(u32::from(self.depth).saturating_add(level)).unwrap_or(u8::MAX);
        (a, d)
    }

    /// Whether `e` names a slot of this CNode.
    fn holds(&self, e: &CNodeLayout) -> bool {
        let level = self.level();
        u32::from(e.depth) == u32::from(self.depth).saturating_add(level)
            && e.address.checked_shr(level).unwrap_or(0) == self.address
            && e.address.checked_shr(u32::from(self.radix)).unwrap_or(0)
                & low_mask(u32::from(self.guard_size))
                == self.guard
    }
}

/// The low `bits` bits.
fn low_mask(bits: u32) -> u64 {
    match 1u64.checked_shl(bits) {
        Some(b) => b.wrapping_sub(1),
        None => u64::MAX,
    }
}

/// A slot, named as seL4 names one (`slot_name`; K28): a CNode's
/// capability address in the caller's root CNode, an index in it, and the
/// bits the index consumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotName {
    pub cnode: u64,
    pub index: u64,
    pub depth: u8,
}

/// What the copy does with a slot it can't copy (`copy_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Stops, and returns the slot's refusal.
    Refuse,
    /// Counts it, and goes on.
    Skip,
}

impl Mode {
    /// The mode of `copy_mode`'s value, which is open: an unknown value is
    /// `None`, refused as `invalid_argument`.
    pub fn of(v: u64) -> Option<Mode> {
        match v {
            0 => Some(Mode::Refuse),
            1 => Some(Mode::Skip),
            _ => None,
        }
    }
}

/// What the copy did (`copied`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub copied: u32,
    pub skipped: u32,
    /// The first slot skipped, or 0; on a refusal, the address it
    /// concerns.
    pub first_skipped: u64,
}

/// The copy's end: what it did, and its return word, 0 for success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub copied: Copied,
    pub word: u64,
}

/// The calls the copy makes, each a library function's public call, with
/// public kinds and return words (`aspis_kil_format::word`). The library
/// implements this over its own functions; the host tests over kcap's
/// model.
pub trait Kernel {
    /// `cnode/identify` of the slot `at` names: its public kind
    /// ([`kind::public`]) and its rights. An empty slot is `kind::NONE`; a
    /// lookup that fails is `invalid_capability`.
    fn identify(&mut self, at: SlotName) -> Result<(u16, u8), u64>;
    /// `cnode/copy` of `from`'s capability into the empty slot `to`, with
    /// every right.
    fn copy(&mut self, to: SlotName, from: SlotName) -> Result<(), u64>;
    /// `untyped/retype` of one CNode of `2^radix` slots from the untyped
    /// memory at `memory` into slot `offset` of the CNode at `node_index`
    /// (`node_depth` bits) in the space rooted at `root`, or of `root`
    /// itself when `node_depth` is 0.
    fn retype_cnode(
        &mut self,
        memory: u64,
        radix: u8,
        root: u64,
        node_index: u64,
        node_depth: u8,
        offset: u64,
    ) -> Result<(), u64>;
    /// `cnode/mutate` of `from`'s CNode capability into the empty slot
    /// `to`, with the guard `data` encodes ([`guard_data`]).
    fn mutate(&mut self, to: SlotName, from: SlotName, data: u64) -> Result<(), u64>;
    /// `cnode/move` of `from`'s capability into the empty slot `to`.
    fn move_cap(&mut self, to: SlotName, from: SlotName) -> Result<(), u64>;
    /// `cnode/delete` of the capability in `at`.
    fn delete(&mut self, at: SlotName) -> Result<(), u64>;
}

/// The data word of `cnode/mint` and `cnode/mutate` for a CNode's guard:
/// its size in bits 0 to 5, its value from bit 6. `None` for a guard that
/// doesn't fit.
pub fn guard_data(size: u8, guard: u64) -> Option<u64> {
    if size > 63 || guard.checked_shr(MAX_GUARD_VALUE_BITS).unwrap_or(0) != 0 {
        return None;
    }
    if guard & !low_mask(u32::from(size)) != 0 {
        return None;
    }
    Some(u64::from(size) | guard.checked_shl(6).unwrap_or(0))
}

/// Reads a layout from its buffer words. `None` for a count past
/// [`MAX_LAYOUT`], or a depth, radix or guard size past its field's 8
/// bits.
pub fn decode_layout(words: &[u64; LAYOUT_WORDS]) -> Option<([CNodeLayout; MAX_LAYOUT], usize)> {
    let mut it = words.iter().copied();
    let count = usize::try_from(it.next()?).ok()?;
    if count > MAX_LAYOUT {
        return None;
    }
    let mut out = [CNodeLayout::default(); MAX_LAYOUT];
    for e in out.iter_mut().take(count) {
        let mut field = || it.next();
        *e = CNodeLayout {
            address: field()?,
            depth: u8::try_from(field()?).ok()?,
            radix: u8::try_from(field()?).ok()?,
            guard_size: u8::try_from(field()?).ok()?,
            guard: field()?,
        };
    }
    Some((out, count))
}

/// One copy's request.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The source's root CNode: the call's target.
    pub source: u64,
    /// The destination's root CNode.
    pub dest: u64,
    /// The untyped memory the destination's CNodes are made from.
    pub memory: u64,
    pub scratch: SlotName,
    pub layout: &'a [CNodeLayout],
    pub mode: Mode,
    /// The most slots the layout's CNodes may hold in all.
    pub limit: u32,
}

/// Step 1's check of the layout alone.
fn layout_ok(layout: &[CNodeLayout], limit: u32) -> bool {
    if layout.is_empty() || layout.len() > MAX_LAYOUT {
        return false;
    }
    let mut slots: u64 = 0;
    for (i, e) in layout.iter().enumerate() {
        if e.radix == 0 || e.radix > 63 || guard_data(e.guard_size, e.guard).is_none() {
            return false;
        }
        if u32::from(e.depth).saturating_add(e.level()) > 64 {
            return false;
        }
        if e.address & !low_mask(u32::from(e.depth)) != 0 {
            return false;
        }
        if i == 0 {
            if e.address != 0 || e.depth != 0 {
                return false;
            }
        } else if e.depth == 0
            || !layout.iter().take(i).any(|p| p.holds(e))
            || layout
                .iter()
                .take(i)
                .any(|p| p.address == e.address && p.depth == e.depth)
        {
            return false;
        }
        let Some(n) = 1u64.checked_shl(u32::from(e.radix)) else {
            return false;
        };
        slots = match slots.checked_add(n) {
            Some(s) => s,
            None => return false,
        };
    }
    slots <= u64::from(limit)
}

/// Whether a return word is one of the interface's own errors, rather
/// than `aspis.rpc`'s, which the copy passes through whatever its step.
fn own(w: u64) -> Option<u16> {
    match decode(w) {
        Ok(Some(Error {
            space: Space::Own,
            code,
            ..
        })) => Some(code),
        _ => None,
    }
}

/// Step 2's check that a CNode in `space` has `e`'s shape (module docs).
/// Slot 0 and the last slot differ in the index's top bit, so a guard
/// longer than `e`'s, or a radix shorter, makes one of them fail; with a
/// guard, the address with its lowest bit flipped resolves only if the
/// CNode's guard is shorter, or its radix longer, than `e`'s. A lookup's
/// refusal comes back as its word, a resolving flipped address as
/// `invalid_argument`.
fn shape<K: Kernel>(k: &mut K, space: u64, e: &CNodeLayout) -> Result<(), u64> {
    let at = |(index, depth): (u64, u8)| SlotName {
        cnode: space,
        index,
        depth,
    };
    for i in [0, low_mask(u32::from(e.radix))] {
        k.identify(at(e.slot(i)))?;
    }
    if e.guard_size > 0 {
        let (index, depth) = e.slot(0);
        let flipped = index ^ 1u64.checked_shl(u32::from(e.radix)).unwrap_or(0);
        match k.identify(at((flipped, depth))) {
            Ok(_) => return Err(Error::own(code::INVALID_ARGUMENT).word()),
            Err(w) if own(w).is_none() => return Err(w),
            Err(_) => {}
        }
    }
    Ok(())
}

/// Runs the copy (module docs).
pub fn copy_table<K: Kernel>(k: &mut K, r: &Request<'_>) -> Outcome {
    let mut copied = Copied::default();
    let stop = |mut copied: Copied, word: u64, at: u64| {
        copied.first_skipped = at;
        Outcome { copied, word }
    };
    // Once a CNode is made or a slot copied, an error carries the
    // delivered bit (module docs, "Results").
    let after = |mut copied: Copied, word: u64, at: u64| {
        copied.first_skipped = at;
        Outcome {
            copied,
            word: word | DELIVERED,
        }
    };
    let mut changed = false;
    let invalid = Error::own(code::INVALID_ARGUMENT).word();

    // 1. The layout, and scratch.
    let Some(root) = r.layout.first() else {
        return stop(copied, invalid, 0);
    };
    if !layout_ok(r.layout, r.limit) {
        return stop(copied, invalid, 0);
    }
    match k.identify(r.scratch) {
        // A frame has no public kind until C20, but carries rights.
        Ok((kind::NONE, 0)) => {}
        Ok(_) => {
            return stop(copied, Error::own(code::BUSY).word(), r.scratch.index);
        }
        Err(w) => return stop(copied, w, r.scratch.index),
    }

    // 2. The layout against the source, and the destination's root.
    let in_space = |space: u64, (index, depth): (u64, u8)| SlotName {
        cnode: space,
        index,
        depth,
    };
    for (i, e) in r.layout.iter().enumerate() {
        let wrong = |w: u64| match own(w) {
            Some(_) => invalid,
            None => w,
        };
        if i != 0 {
            match k.identify(in_space(r.source, (e.address, e.depth))) {
                Ok((kind, _)) if kind == kabi::iface::CNODE => {}
                Ok(_) => return stop(copied, invalid, e.address),
                Err(w) => return stop(copied, wrong(w), e.address),
            }
        }
        if let Err(w) = shape(k, r.source, e) {
            return stop(copied, wrong(w), e.address);
        }
    }
    if let Err(w) = shape(k, r.dest, root) {
        let w = match own(w) {
            Some(_) => invalid,
            None => w,
        };
        return stop(copied, w, 0);
    }

    // 3. The destination's CNodes, parents first.
    for (i, e) in r.layout.iter().enumerate().skip(1) {
        let Some(p) = r.layout.iter().take(i).find(|p| p.holds(e)) else {
            return stop(copied, invalid, e.address);
        };
        let offset = e.address & low_mask(u32::from(p.radix));
        if let Err(w) = k.retype_cnode(r.memory, e.radix, r.dest, p.address, p.depth, offset) {
            if changed {
                return after(copied, w, e.address);
            }
            return stop(copied, w, e.address);
        }
        changed = true;
        if e.guard_size == 0 {
            continue;
        }
        let place = in_space(r.dest, (e.address, e.depth));
        let Some(data) = guard_data(e.guard_size, e.guard) else {
            return after(copied, invalid, e.address);
        };
        if let Err(w) = k.mutate(r.scratch, place, data) {
            return after(copied, w, e.address);
        }
        if let Err(w) = k.move_cap(place, r.scratch) {
            // Scratch is left empty on every path (K09).
            let _ = k.delete(r.scratch);
            return after(copied, w, e.address);
        }
    }

    // 4. Every other slot.
    let is_cnode = |(a, d): (u64, u8)| {
        r.layout
            .iter()
            .skip(1)
            .any(|e| e.address == a && e.depth == d)
    };
    for e in r.layout {
        let count = 1u64.checked_shl(u32::from(e.radix)).unwrap_or(0);
        for i in 0..count {
            let at = e.slot(i);
            if is_cnode(at) {
                continue;
            }
            match k.copy(in_space(r.dest, at), in_space(r.source, at)) {
                Ok(()) => {
                    changed = true;
                    copied.copied = copied.copied.saturating_add(1);
                }
                Err(w) => match (own(w), r.mode) {
                    // An empty source slot: both CNodes' shapes were
                    // checked in step 2, so neither lookup failed.
                    (Some(code::INVALID_CAPABILITY), _) => {}
                    (Some(_), Mode::Skip) => {
                        if copied.skipped == 0 {
                            copied.first_skipped = at.0;
                        }
                        copied.skipped = copied.skipped.saturating_add(1);
                    }
                    (Some(_), Mode::Refuse) | (None, _) if changed => {
                        return after(copied, w, at.0);
                    }
                    (Some(_), Mode::Refuse) | (None, _) => return stop(copied, w, at.0),
                },
            }
        }
    }
    Outcome { copied, word: 0 }
}
