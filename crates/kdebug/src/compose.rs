// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A slot's value and control registers, from a debugger's request, and
//! the check that a pair is safe to load (kernel specification K70,
//! "Debugger access to threads and memory").
//!
//! The encoding is Linux's (`arch/arm64/kernel/hw_breakpoint.c`), not
//! seL4's: a slot matches EL0 alone (`PMC`/`PAC` = 0b10), in either
//! security state (`SSC` = 0), never at EL2 (`HMC` = 0), unlinked
//! (`LBN` = 0, `BT` = 0, `WT` = 0), with no range mask (`MASK` = 0).
//!
//! - **A breakpoint** watches one A64 instruction: its address, 4-aligned,
//!   and `BAS` = 0b1111.
//! - **A watchpoint** watches exactly its addressed bytes: the value is
//!   the address rounded down to 8, and `BAS` has one bit per byte, `size`
//!   bits shifted by the address's offset in its doubleword. seL4 writes
//!   the raw address with a mask from the size alone (ADR 0047, rule 3).
//!
//! **Refusals.** An address at or above 2^48, a size not in {1, 2, 4, 8},
//! an unknown access, or a number past the slot count is
//! [`Refusal::InvalidArgument`]; a breakpoint's address with `address & 3
//! != 0`, or a watchpoint whose bytes cross a doubleword, `(address & 7) +
//! size > 8`, is [`Refusal::Misaligned`]. Any offset inside a doubleword is
//! allowed, so 1- and 2-octet watchpoints work at every offset, and `BAS`
//! never needs more than its 8 bits.
//!
//! **Back.** [`describe`] reads a pair back into its request, for
//! `read_debug` (C70): the inverse of both, on every safe pair.

use crate::regs::{USER_LIMIT, ctrl};

/// Why a request is refused: `aspis.kernel.thread`'s errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `invalid_argument`.
    InvalidArgument,
    /// `misaligned`.
    Misaligned,
}

/// A slot's kind: `aspis.kernel.thread`'s `debug_kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Breakpoint = 1,
    Watchpoint = 2,
}

impl Kind {
    /// The kind numbered `v`, if it is one.
    pub const fn from_u8(v: u8) -> Option<Kind> {
        match v {
            1 => Some(Kind::Breakpoint),
            2 => Some(Kind::Watchpoint),
            _ => None,
        }
    }
}

/// Which accesses a watchpoint matches: `aspis.kernel.thread`'s
/// `watch_access`, whose numbers are `LSC`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    Load = 1,
    Store = 2,
    Both = 3,
}

impl Access {
    /// The access numbered `v`, if it is one.
    pub const fn from_u8(v: u8) -> Option<Access> {
        match v {
            1 => Some(Access::Load),
            2 => Some(Access::Store),
            3 => Some(Access::Both),
            _ => None,
        }
    }
}

/// A slot's two registers: the value (`DBGBVR<n>_EL1` or `DBGWVR<n>_EL1`)
/// and the control (`DBGBCR<n>_EL1` or `DBGWCR<n>_EL1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    pub value: u64,
    pub control: u32,
}

/// The one control a breakpoint has.
pub const BREAKPOINT_CONTROL: u32 = ctrl::E | ctrl::PRIV_EL0 | ctrl::BAS_MASK_BREAKPOINT;

/// A breakpoint at `address`.
pub const fn breakpoint(address: u64) -> Result<Pair, Refusal> {
    if address >= USER_LIMIT {
        return Err(Refusal::InvalidArgument);
    }
    if address & 3 != 0 {
        return Err(Refusal::Misaligned);
    }
    Ok(Pair {
        value: address,
        control: BREAKPOINT_CONTROL,
    })
}

/// A watchpoint over the `size` octets at `address`, for `access`, which
/// is `watch_access`'s number.
pub const fn watchpoint(address: u64, size: u8, access: u8) -> Result<Pair, Refusal> {
    if address >= USER_LIMIT {
        return Err(Refusal::InvalidArgument);
    }
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err(Refusal::InvalidArgument);
    }
    let Some(access) = Access::from_u8(access) else {
        return Err(Refusal::InvalidArgument);
    };
    // Both are at most 8, so neither the sum nor the shift overflows.
    let offset = (address & 7) as u32;
    let size = size as u32;
    if offset.wrapping_add(size) > 8 {
        return Err(Refusal::Misaligned);
    }
    let bas = (1u32 << size).wrapping_sub(1) << offset;
    Ok(Pair {
        value: address & !7,
        control: ctrl::E
            | ctrl::PRIV_EL0
            | (access as u32) << ctrl::LSC_SHIFT
            | bas << ctrl::BAS_SHIFT,
    })
}

/// Whether an enabled slot's `value` and `control` are safe to load: what
/// [`breakpoint`] or [`watchpoint`] makes, and nothing else (the test
/// build's invariant checker applies it to every enabled slot).
///
/// - A breakpoint: `control` is [`BREAKPOINT_CONTROL`] exactly, and the
///   value is below 2^48 with bits 1:0 clear.
/// - A watchpoint: `E` = 1, `PAC` = 0b10, `LSC` not 0, `BAS` one nonzero
///   run of ones, and every other bit 0 (`HMC`, `SSC`, `LBN`, `WT`,
///   `MASK` among them); the value below 2^48 with bits 2:0 clear.
pub const fn is_safe(kind: Kind, value: u64, control: u32) -> bool {
    if value >= USER_LIMIT {
        return false;
    }
    match kind {
        Kind::Breakpoint => value & 3 == 0 && control == BREAKPOINT_CONTROL,
        Kind::Watchpoint => {
            let known = ctrl::E | ctrl::PRIV_MASK | ctrl::LSC_MASK | ctrl::BAS_MASK_WATCHPOINT;
            let bas = (control & ctrl::BAS_MASK_WATCHPOINT) >> ctrl::BAS_SHIFT;
            value & 7 == 0
                && control & !known == 0
                && control & ctrl::E != 0
                && control & ctrl::PRIV_MASK == ctrl::PRIV_EL0
                && control & ctrl::LSC_MASK != 0
                && is_one_run(bas)
        }
    }
}

/// A slot as `aspis.kernel.thread`'s `debug_slot` reports it to
/// `read_debug` (C70): the request that composed the pair, back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Described {
    /// The first watched or matched address.
    pub address: u64,
    /// A watchpoint's octets; 0 for a breakpoint.
    pub size: u8,
    /// A watchpoint's `watch_access` number; 0 for a breakpoint.
    pub access: u8,
}

/// The request [`breakpoint`] or [`watchpoint`] composed `pair` from: the
/// address is the value plus `BAS`'s trailing zeros, the size `BAS`'s ones
/// and the access `LSC`. `None` for a pair that isn't safe to load
/// ([`is_safe`]), which no slot of a thread holds enabled.
pub const fn describe(kind: Kind, pair: Pair) -> Option<Described> {
    if !is_safe(kind, pair.value, pair.control) {
        return None;
    }
    Some(match kind {
        Kind::Breakpoint => Described {
            address: pair.value,
            size: 0,
            access: 0,
        },
        Kind::Watchpoint => {
            let bas = (pair.control & ctrl::BAS_MASK_WATCHPOINT) >> ctrl::BAS_SHIFT;
            // A safe watchpoint's value has bits 2:0 clear, and `BAS` is
            // 8 bits, so its trailing zeros fit there: the OR adds them.
            Described {
                address: pair.value | bas.trailing_zeros() as u64,
                size: bas.count_ones() as u8,
                access: ((pair.control & ctrl::LSC_MASK) >> ctrl::LSC_SHIFT) as u8,
            }
        }
    })
}

/// Whether `bas` is one nonzero run of ones, as `0b0011_1000`.
const fn is_one_run(bas: u32) -> bool {
    if bas == 0 {
        return false;
    }
    let shifted = bas >> bas.trailing_zeros();
    shifted & (shifted.wrapping_add(1)) == 0
}
