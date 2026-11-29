// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot allocator: the kernel's only page source before untyped memory
//! exists (ADR 0048, rule 1; kernel specification, "Boot memory").
//!
//! It hands out single pages of usable RAM, top-down from the highest
//! usable range, for what the kernel keeps for itself: its page tables,
//! later chunks' boot objects and other cores' stacks; and runs of pages
//! with an alignment, for the interrupt table and the LPI tables (C13b). Once
//! the boot objects are made the kernel seals it, and from then on every
//! request fails: after boot, the kernel never allocates memory that no job
//! supplied. What it never handed out becomes untyped memory.
//!
//! The kernel zeroes each page it takes; this module only does the
//! bookkeeping.

use crate::memmap::{CLASS_RANGES, ClassSet};
use crate::ranges::{Full, RangeSet};
use crate::{PAGE_SIZE, align_down};

/// The most separate runs of pages the allocator can hand out. Single pages
/// are taken top-down from a range's end, so they coalesce into one run per
/// usable range used, and never split a free range. An aligned run
/// ([`BootAlloc::alloc_run`]) can leave a gap of free pages above it: the
/// kernel's are the interrupt table, the LPI property table and one
/// 64 KiB-aligned pending table per core, so they add at most
/// `kirq::MAX_CORES` + 2 taken runs and `kirq::MAX_CORES` + 2 free ranges.
/// That is far within this bound, but not always within the free set's
/// (`CLASS_RANGES`), which the memory map may fill: a run whose removal
/// would split a free range past it is passed over for one that doesn't
/// split, and only when none fits does the request fail
/// [`AllocError::Full`].
pub const TAKEN_RANGES: usize = 64;

/// Why a page couldn't be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    /// The allocator is sealed (ADR 0048, rule 1). The kernel panics if
    /// this happens: it is a kernel bug.
    Sealed,
    /// No free page lies in the range asked for.
    Exhausted,
    /// Free pages fit the request, but taking any of them would split a
    /// free range past the free set's bound, or add a run past the taken
    /// set's ([`TAKEN_RANGES`]). The kernel panics, naming the full set.
    Full,
}

/// The boot allocator.
#[derive(Clone, Debug)]
pub struct BootAlloc {
    /// Usable RAM not yet taken.
    free: ClassSet,
    /// The pages handed out.
    taken: RangeSet<TAKEN_RANGES>,
    sealed: bool,
}

impl Default for BootAlloc {
    fn default() -> Self {
        Self::new()
    }
}

impl BootAlloc {
    /// An allocator with nothing to give. The kernel keeps one in a static
    /// and calls [`BootAlloc::start`].
    pub const fn new() -> Self {
        Self {
            free: RangeSet::new(),
            taken: RangeSet::new(),
            sealed: false,
        }
    }

    /// Starts over with every page of `usable`, which must be page-aligned.
    pub fn start(&mut self, usable: &ClassSet) -> Result<(), Full> {
        self.free.copy_from(usable)?;
        self.taken.clear();
        self.sealed = false;
        Ok(())
    }

    /// Takes the highest free page, within `[limit.0, limit.1)` if a limit is
    /// given. The kernel gives none: it reaches any page through its boot
    /// window before the switch to its own tables, and through the direct
    /// map after it.
    pub fn alloc(&mut self, limit: Option<(u64, u64)>) -> Result<u64, AllocError> {
        if self.sealed {
            return Err(AllocError::Sealed);
        }
        let (lo, hi) = limit.unwrap_or((0, u64::MAX));
        let page = self
            .free
            .iter()
            .rev()
            .map(|(s, e)| (s.max(lo), e.min(hi)))
            .find(|&(s, e)| e >= s.saturating_add(PAGE_SIZE))
            .map(|(_, e)| e - PAGE_SIZE)
            .ok_or(AllocError::Exhausted)?;
        // Taking a page from the middle of a range, below a limit, can
        // split it.
        self.take(page, page + PAGE_SIZE)?;
        Ok(page)
    }

    /// Moves `[base, end)` from the free set to the taken set, or changes
    /// nothing and fails [`AllocError::Full`] when either set can't hold
    /// the result.
    fn take(&mut self, base: u64, end: u64) -> Result<(), AllocError> {
        self.free
            .remove(base, end)
            .map_err(|Full| AllocError::Full)?;
        if self.taken.insert(base, end).is_err() {
            // Put it back, so the two sets stay exact. Removing it split
            // at most one range, so putting it back never needs a slot.
            let _ = self.free.insert(base, end);
            return Err(AllocError::Full);
        }
        Ok(())
    }

    /// Takes the highest run of `pages` free pages whose base is aligned to
    /// `align`, a power of two of at least a page (C13b: the interrupt
    /// table, the LPI property table, and the pending tables, which
    /// `GICR_PENDBASER` needs aligned to 64 KiB). The free pages above the
    /// run stay free. A run of 0 pages, or an alignment that isn't a power
    /// of two, is [`AllocError::Exhausted`]: no such run exists.
    ///
    /// Each free range, from the highest, offers two runs: its highest
    /// aligned run, and its lowest one if that starts at the range's base,
    /// which never splits it. A run whose taking would overflow either set
    /// is passed over ([`TAKEN_RANGES`]); [`AllocError::Full`] means every
    /// run that fits was.
    pub fn alloc_run(&mut self, pages: u64, align: u64) -> Result<u64, AllocError> {
        if self.sealed {
            return Err(AllocError::Sealed);
        }
        if pages == 0 || !align.is_power_of_two() {
            return Err(AllocError::Exhausted);
        }
        let align = align.max(PAGE_SIZE);
        let len = pages.checked_mul(PAGE_SIZE).ok_or(AllocError::Exhausted)?;
        let mut result = Err(AllocError::Exhausted);
        // From the highest range down. A refused take leaves the free set
        // as it was, so the index stays valid; one that succeeds returns.
        for i in (0..self.free.as_slice().len()).rev() {
            let (s, e) = self.free.as_slice()[i];
            let Some(top) = e.checked_sub(len).map(|t| align_down(t, align)) else {
                continue;
            };
            if top < s {
                continue;
            }
            let bottom = (s.is_multiple_of(align) && s != top).then_some(s);
            for base in core::iter::once(top).chain(bottom) {
                match self.take(base, base + len) {
                    Ok(()) => return Ok(base),
                    Err(err) => result = Err(err),
                }
            }
        }
        result
    }

    /// Seals the allocator: every later request fails.
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// The pages handed out.
    pub fn taken(&self) -> &RangeSet<TAKEN_RANGES> {
        &self.taken
    }

    /// The usable pages never handed out: after the seal, the RAM that
    /// becomes untyped memory.
    pub fn free(&self) -> &RangeSet<CLASS_RANGES> {
        &self.free
    }
}
