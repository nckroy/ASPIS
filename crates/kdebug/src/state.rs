// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A thread's hardware debug state, and how a core's slots follow it
//! (kernel specification K70, "Debugger access to threads and memory";
//! ADR 0061, rule 3).
//!
//! **Where.** Each thread keeps its state in the 192 octets of its object
//! from 0x740 ([`ThreadDebug`]), as seL4 keeps it in its TCB. Retype makes
//! a thread from zeroed memory, so a new thread has no slot enabled, isn't
//! stepping, and has epoch 0.
//!
//! **Epochs.** A global counter, advanced under the kernel lock, gives
//! each change of any thread's state a fresh epoch, which the thread
//! records. It never repeats, so a thread made where a destroyed one was
//! can't match a stale load. Each core remembers the epoch it last loaded
//! into its slots (0 for none) and whether `MDSCR_EL1.MDE` is set.
//!
//! **Lazy loading.** On each return to EL0, under the kernel lock:
//!
//! - a thread with an enabled slot has its state loaded if the core's
//!   epoch differs from its own ([`needs_load`]), and `MDE` set;
//! - a thread with none has `MDE` cleared, which disables every slot at
//!   once, whatever stale values they hold.
//!
//! So a thread that never debugs costs one comparison per exit. A load
//! writes every slot up to the count ([`load_plan`]), each disabled one
//! with control 0, never only the thread's enabled ones: values are plain
//! virtual addresses with no context match, so a slot left armed by the
//! last thread loaded would fire in this one. The test build checks
//! [`loaded_matches`] right after.

use crate::compose::{self, Kind, Pair, Refusal};
use crate::counts::{Counts, MAX_BREAKPOINTS, MAX_WATCHPOINTS};

/// The breakpoint slots a thread's state holds, as a `usize`.
const BPS: usize = MAX_BREAKPOINTS as usize;
/// The watchpoint slots a thread's state holds, as a `usize`.
const WPS: usize = MAX_WATCHPOINTS as usize;

/// [`ThreadDebug::flags`]' bits.
pub mod flag {
    /// Breakpoint `n` is enabled: bit `n`, 0 to 5.
    pub const BREAKPOINTS: u32 = 0x3f;
    /// Watchpoint `n` is enabled: bit `8 + n`, 8 to 11.
    pub const WATCHPOINT_SHIFT: u32 = 8;
    pub const WATCHPOINTS: u32 = 0xf << WATCHPOINT_SHIFT;
    /// The thread is stepping.
    pub const STEPPING: u32 = 1 << 16;
}

/// A thread's debug state, at offset 0x740 of its object.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0x740 | 4 | flags ([`flag`]) |
/// | 0x744 | 4 | reserved |
/// | 0x748 | 8 | the step interval: instructions per fault, 0 when off |
/// | 0x750 | 8 | the steps left before the next fault |
/// | 0x758 | 8 | the epoch of the last change |
/// | 0x760 | 48 | breakpoint values, `DBGBVR<n>_EL1`, 6 |
/// | 0x790 | 32 | watchpoint values, `DBGWVR<n>_EL1`, 4 |
/// | 0x7b0 | 24 | breakpoint controls, `DBGBCR<n>_EL1`, 6 |
/// | 0x7c8 | 16 | watchpoint controls, `DBGWCR<n>_EL1`, 4 |
/// | 0x7d8 | 40 | spare |
///
/// A disabled slot's value and control are 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadDebug {
    pub flags: u32,
    pub reserved: u32,
    pub step_interval: u64,
    pub steps_left: u64,
    pub epoch: u64,
    pub bvr: [u64; BPS],
    pub wvr: [u64; WPS],
    pub bcr: [u32; BPS],
    pub wcr: [u32; WPS],
    pub spare: [u64; 5],
}

/// The size of [`ThreadDebug`]: the 192 octets C12 kept at 0x740.
pub const SIZE: usize = 192;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ThreadDebug>() == SIZE);
    assert!(offset_of!(ThreadDebug, step_interval) == 0x08);
    assert!(offset_of!(ThreadDebug, steps_left) == 0x10);
    assert!(offset_of!(ThreadDebug, epoch) == 0x18);
    assert!(offset_of!(ThreadDebug, bvr) == 0x20);
    assert!(offset_of!(ThreadDebug, wvr) == 0x50);
    assert!(offset_of!(ThreadDebug, bcr) == 0x70);
    assert!(offset_of!(ThreadDebug, wcr) == 0x88);
    assert!(offset_of!(ThreadDebug, spare) == 0x98);
};

impl ThreadDebug {
    /// No state: as retype makes a thread.
    pub const NONE: ThreadDebug = ThreadDebug {
        flags: 0,
        reserved: 0,
        step_interval: 0,
        steps_left: 0,
        epoch: 0,
        bvr: [0; BPS],
        wvr: [0; WPS],
        bcr: [0; BPS],
        wcr: [0; WPS],
        spare: [0; 5],
    };

    /// Whether any breakpoint or watchpoint slot is enabled.
    pub const fn has_enabled_slots(&self) -> bool {
        self.flags & (flag::BREAKPOINTS | flag::WATCHPOINTS) != 0
    }

    /// Whether the thread is stepping.
    pub const fn stepping(&self) -> bool {
        self.flags & flag::STEPPING != 0
    }

    /// The bit of `flags` for slot `n` of `kind`.
    const fn bit(kind: Kind, n: usize) -> u32 {
        match kind {
            Kind::Breakpoint => 1 << n,
            Kind::Watchpoint => 1 << (flag::WATCHPOINT_SHIFT as usize).wrapping_add(n),
        }
    }

    /// Whether slot `n` of `kind` is enabled.
    pub const fn is_enabled(&self, kind: Kind, n: usize) -> bool {
        let max = match kind {
            Kind::Breakpoint => BPS,
            Kind::Watchpoint => WPS,
        };
        n < max && self.flags & Self::bit(kind, n) != 0
    }

    /// Slot `n` of `kind`, if the state holds it: its value and control,
    /// 0 and 0 when disabled.
    pub fn slot(&self, kind: Kind, n: usize) -> Option<Pair> {
        let (value, control) = match kind {
            Kind::Breakpoint => (self.bvr.get(n)?, self.bcr.get(n)?),
            Kind::Watchpoint => (self.wvr.get(n)?, self.wcr.get(n)?),
        };
        Some(Pair {
            value: *value,
            control: *control,
        })
    }

    /// Writes slot `n` of `kind`: `Some` enables it with the pair, `None`
    /// disables it and zeroes both registers. `n` is below the state's
    /// size: the callers check it against the counts first.
    fn put(&mut self, kind: Kind, n: usize, pair: Option<Pair>) {
        let Pair { value, control } = pair.unwrap_or(Pair {
            value: 0,
            control: 0,
        });
        let slots = match kind {
            Kind::Breakpoint => self.bvr.get_mut(n).zip(self.bcr.get_mut(n)),
            Kind::Watchpoint => self.wvr.get_mut(n).zip(self.wcr.get_mut(n)),
        };
        if let Some((v, c)) = slots {
            *v = value;
            *c = control;
            if pair.is_some() {
                self.flags |= Self::bit(kind, n);
            } else {
                self.flags &= !Self::bit(kind, n);
            }
        }
    }

    /// `set_breakpoint(number, address)`: checks the request against
    /// `counts`, then sets the slot, replacing whatever it held. A refusal
    /// changes nothing.
    pub fn set_breakpoint(
        &mut self,
        counts: Counts,
        number: u8,
        address: u64,
    ) -> Result<(), Refusal> {
        let pair = check_breakpoint(counts, number, address)?;
        self.put(Kind::Breakpoint, number as usize, Some(pair));
        Ok(())
    }

    /// `set_watchpoint(number, address, size, access)`, as
    /// [`ThreadDebug::set_breakpoint`].
    pub fn set_watchpoint(
        &mut self,
        counts: Counts,
        number: u8,
        address: u64,
        size: u8,
        access: u8,
    ) -> Result<(), Refusal> {
        let pair = check_watchpoint(counts, number, address, size, access)?;
        self.put(Kind::Watchpoint, number as usize, Some(pair));
        Ok(())
    }

    /// `unset_breakpoint(kind, number)`: disables the slot. Unsetting a
    /// slot that isn't set does nothing, and succeeds.
    pub fn unset(&mut self, counts: Counts, kind: u8, number: u8) -> Result<(), Refusal> {
        let kind = check_unset(counts, kind, number)?;
        self.put(kind, number as usize, None);
        Ok(())
    }

    /// `configure_single_stepping(instructions)`: a debug fault after
    /// every `instructions` instructions, or stepping off with 0, as
    /// seL4's count. The steps left restart from the interval.
    pub fn configure_stepping(&mut self, instructions: u64) {
        self.step_interval = instructions;
        self.steps_left = instructions;
        if instructions == 0 {
            self.flags &= !flag::STEPPING;
        } else {
            self.flags |= flag::STEPPING;
        }
    }

    /// Clears every slot and stepping: no debug state, as a new thread,
    /// except the epoch, which the caller advances.
    pub fn clear(&mut self) {
        let epoch = self.epoch;
        *self = ThreadDebug::NONE;
        self.epoch = epoch;
    }

    /// Whether an enabled breakpoint slot holds `pc`.
    pub fn has_breakpoint_at(&self, pc: u64) -> bool {
        (0..BPS).any(|n| self.is_enabled(Kind::Breakpoint, n) && self.bvr.get(n) == Some(&pc))
    }

    /// Whether any watchpoint slot is enabled.
    pub const fn has_watchpoint(&self) -> bool {
        self.flags & flag::WATCHPOINTS != 0
    }
}

/// The checks of `set_breakpoint`, which change nothing: the pair to set.
pub const fn check_breakpoint(counts: Counts, number: u8, address: u64) -> Result<Pair, Refusal> {
    if number >= counts.breakpoints || number >= MAX_BREAKPOINTS {
        return Err(Refusal::InvalidArgument);
    }
    compose::breakpoint(address)
}

/// The checks of `set_watchpoint`, which change nothing: the pair to set.
pub const fn check_watchpoint(
    counts: Counts,
    number: u8,
    address: u64,
    size: u8,
    access: u8,
) -> Result<Pair, Refusal> {
    if number >= counts.watchpoints || number >= MAX_WATCHPOINTS {
        return Err(Refusal::InvalidArgument);
    }
    compose::watchpoint(address, size, access)
}

/// The checks of `unset_breakpoint`, which change nothing: the slot's
/// kind.
pub const fn check_unset(counts: Counts, kind: u8, number: u8) -> Result<Kind, Refusal> {
    let Some(kind) = Kind::from_u8(kind) else {
        return Err(Refusal::InvalidArgument);
    };
    let count = match kind {
        Kind::Breakpoint => counts.breakpoints,
        Kind::Watchpoint => counts.watchpoints,
    };
    if number >= count {
        return Err(Refusal::InvalidArgument);
    }
    Ok(kind)
}

/// Whether a core whose slots hold epoch `core_epoch` must load a thread's
/// state of epoch `thread_epoch` before it returns to it: only when the
/// thread has an enabled slot, and the epochs differ.
pub const fn needs_load(thread_epoch: u64, core_epoch: u64, enabled: bool) -> bool {
    enabled && thread_epoch != core_epoch
}

/// One register pair a load writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write {
    pub kind: Kind,
    pub n: u8,
    pub pair: Pair,
}

/// The writes that load `d` into a core's slots: every breakpoint slot
/// below `counts.breakpoints` and every watchpoint slot below
/// `counts.watchpoints`, each disabled one with value 0 and control 0
/// (module docs). `counts` is the smaller of the published counts and
/// the core's own.
pub fn load_plan(d: &ThreadDebug, counts: Counts) -> impl Iterator<Item = Write> + '_ {
    let slots = |kind: Kind, count: u8, max: u8| {
        (0..count.min(max)).map(move |n| Write {
            kind,
            n,
            pair: if d.is_enabled(kind, n as usize) {
                d.slot(kind, n as usize).unwrap_or(Pair {
                    value: 0,
                    control: 0,
                })
            } else {
                Pair {
                    value: 0,
                    control: 0,
                }
            },
        })
    };
    slots(Kind::Breakpoint, counts.breakpoints, MAX_BREAKPOINTS).chain(slots(
        Kind::Watchpoint,
        counts.watchpoints,
        MAX_WATCHPOINTS,
    ))
}

/// A core's debug state, as the test build reads it back from the
/// hardware for [`loaded_matches`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreView {
    /// The epoch the core last loaded, 0 for none.
    pub epoch: u64,
    /// `MDSCR_EL1.MDE`.
    pub mde: bool,
    /// The slots below the counts, read back.
    pub bvr: [u64; BPS],
    pub bcr: [u32; BPS],
    pub wvr: [u64; WPS],
    pub wcr: [u32; WPS],
}

/// The invariant after a return to EL0's load (module docs): if `d` has an
/// enabled slot, `MDE` is set, the core's epoch is the thread's, and each
/// slot below `counts` holds the thread's value and control, 0 and 0 for a
/// disabled one; otherwise `MDE` is clear, whatever stale values the
/// slots hold.
pub fn loaded_matches(d: &ThreadDebug, core: &CoreView, counts: Counts) -> bool {
    if !d.has_enabled_slots() {
        return !core.mde;
    }
    let hw = |w: &Write| match w.kind {
        Kind::Breakpoint => core.bvr.get(w.n as usize).zip(core.bcr.get(w.n as usize)),
        Kind::Watchpoint => core.wvr.get(w.n as usize).zip(core.wcr.get(w.n as usize)),
    };
    core.mde
        && core.epoch == d.epoch
        && load_plan(d, counts)
            .all(|w| hw(&w).is_some_and(|(v, c)| *v == w.pair.value && *c == w.pair.control))
}
