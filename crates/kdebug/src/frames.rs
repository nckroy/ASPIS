// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic path's frame walk (ADR 0061, rule 2; kernel specification
//! K68, "The panic symbol table").
//!
//! `cargo xtask build` builds the kernel with frame pointers (`-C
//! force-frame-pointers=yes`), so every function that calls another keeps
//! a frame record, as AAPCS64, the Arm 64-bit procedure call standard,
//! lays it out: two words at the frame pointer `x29`, the caller's frame
//! pointer
//! and then the return address. The records chain up the stack, each
//! higher than the last. [`walk`] follows the chain from a starting frame
//! pointer and returns the return addresses it finds, which the panic
//! path names with the panic symbol table.
//!
//! The walk trusts nothing it reads. It stops at the first record that
//! fails a check:
//!
//! - the frame pointer is 16-aligned, as AAPCS64 keeps the stack;
//! - the record, the 16 octets at the frame pointer, lies inside the stack
//!   that holds the walk's first frame pointer: one of the stacks the
//!   caller names, this core's own;
//! - frame pointers strictly rise, so the walk can't loop;
//! - both words read, and the return address isn't 0, which ends a chain
//!   (the kernel's entry code zeroes `x29` and `x30` where a chain starts).
//!
//! It also stops after [`MAX_FRAMES`] return addresses, or after
//! [`MAX_STEPS`] records, skipped ones included. A first frame pointer in
//! none of the stacks gives no frames.
//!
//! **Skipped frames.** The caller decides which return addresses to leave
//! out, through `skip`: the kernel skips the leading frames in the panic
//! handler and in `core`, so the first frame is the function that
//! panicked.
//! A skipped frame doesn't count towards [`MAX_FRAMES`].
//!
//! Pointer authentication isn't used in the kernel yet. When MH turns it
//! on, the kernel strips each return address (`XPACLRI`) before it looks
//! it up; the walk itself doesn't change.

/// The most return addresses a walk gives: the panic report's bound.
pub const MAX_FRAMES: usize = 32;

/// The most frame records a walk visits, skipped ones included.
pub const MAX_STEPS: usize = 256;

/// One stack: the addresses `[low, high)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stack {
    pub low: u64,
    pub high: u64,
}

impl Stack {
    /// No stack: holds nothing. For a stack that doesn't exist yet, such
    /// as a core's entry stack before its slot is mapped.
    pub const NONE: Stack = Stack { low: 0, high: 0 };

    /// Whether `[at, at + len)` lies inside the stack.
    pub fn holds(&self, at: u64, len: u64) -> bool {
        at >= self.low && at.checked_add(len).is_some_and(|end| end <= self.high)
    }
}

/// The size of a frame record: the caller's frame pointer, then the
/// return address.
const RECORD: u64 = 16;

/// The return addresses a walk found, innermost first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frames {
    returns: [u64; MAX_FRAMES],
    len: usize,
}

impl Frames {
    /// No frames.
    pub const fn new() -> Self {
        Self {
            returns: [0; MAX_FRAMES],
            len: 0,
        }
    }

    /// The return addresses, innermost first.
    pub fn as_slice(&self) -> &[u64] {
        self.returns.get(..self.len).unwrap_or(&[])
    }

    /// Whether the walk found nothing.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether there is room for another frame.
    fn full(&self) -> bool {
        self.len >= MAX_FRAMES
    }

    fn push(&mut self, ret: u64) {
        if let Some(slot) = self.returns.get_mut(self.len) {
            *slot = ret;
            self.len = self.len.saturating_add(1);
        }
    }
}

impl Default for Frames {
    fn default() -> Self {
        Self::new()
    }
}

/// The stack among `stacks` that holds a frame record at `fp`, if any.
pub fn stack_of(fp: u64, stacks: &[Stack]) -> Option<Stack> {
    stacks.iter().copied().find(|s| s.holds(fp, RECORD))
}

/// Walks the frame records from `start_fp` (module docs). `read_word`
/// reads the 64-bit word at an address; the walk calls it only for the
/// two words of a record it has checked lies inside the stack, so the
/// caller may read them without a check of its own. `skip` says whether
/// to leave a return address out.
pub fn walk(
    start_fp: u64,
    stacks: &[Stack],
    mut read_word: impl FnMut(u64) -> Option<u64>,
    mut skip: impl FnMut(u64) -> bool,
) -> Frames {
    let mut out = Frames::new();
    let Some(stack) = stack_of(start_fp, stacks) else {
        return out;
    };
    let mut fp = start_fp;
    let mut previous: Option<u64> = None;
    for _ in 0..MAX_STEPS {
        if out.full()
            || fp & (RECORD - 1) != 0
            || !stack.holds(fp, RECORD)
            || previous.is_some_and(|p| fp <= p)
        {
            break;
        }
        let Some(ret_at) = fp.checked_add(8) else {
            break;
        };
        let (Some(next), Some(ret)) = (read_word(fp), read_word(ret_at)) else {
            break;
        };
        if ret == 0 {
            break;
        }
        if !skip(ret) {
            out.push(ret);
        }
        previous = Some(fp);
        fp = next;
    }
    out
}

/// The call site of return address `ret`: the `BL` or `BLR` before it,
/// 4 octets back. The report prints call sites, not return addresses,
/// since a call to a function that doesn't return is often its caller's
/// last instruction, and its return address then lies in the next
/// function.
pub fn call_site(ret: u64) -> u64 {
    ret.wrapping_sub(4)
}
