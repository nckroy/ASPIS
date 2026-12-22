// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shared tables' sizes, and the piece of untyped memory they need
//! (K85): one linear stream table, the command queue and the event queue.

use crate::ste;

/// The most stream IDs the table covers, in bits: 2^16, a PCIe segment's
/// requester IDs, for 4 MiB of table.
pub const MAX_STREAM_BITS: u8 = 16;
/// The fewest: 64 entries, one page, the smallest table the kernel makes.
pub const MIN_STREAM_BITS: u8 = 6;

/// A page, in bits: each queue's size, and the least a piece can be.
const PAGE_BITS: u8 = 12;

const _: () = assert!(crate::queue::COMMANDS.bytes() == 1 << PAGE_BITS);
const _: () = assert!(crate::queue::EVENTS.bytes() == 1 << PAGE_BITS);
const _: () = assert!(ste::BYTES << MIN_STREAM_BITS == 1 << PAGE_BITS);

/// What a shared table is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    StreamTable,
    CommandQueue,
    EventQueue,
}

/// The shared tables of one SMMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tables {
    stream_bits: u8,
    sid_bits: u8,
}

/// The tables for streams 0 to `largest`, the largest stream ID the host
/// bridges can give, on an SMMU whose stream IDs have `sid_bits` bits: the
/// table's entries are rounded up to a power of two, at least 2^6 and at
/// most 2^16. A stream past the table aborts, and [`Tables::covers`] says
/// so before a device is made for it.
pub const fn streams(largest: u32, sid_bits: u8) -> Tables {
    let mut bits = (u32::BITS - largest.leading_zeros()) as u8;
    if bits > sid_bits {
        bits = sid_bits;
    }
    if bits > MAX_STREAM_BITS {
        bits = MAX_STREAM_BITS;
    }
    if bits < MIN_STREAM_BITS {
        bits = MIN_STREAM_BITS;
    }
    Tables {
        stream_bits: bits,
        sid_bits,
    }
}

/// log2 of the smallest power of two at least `x`, `x` at least 1.
const fn ceil_log2(x: u64) -> u32 {
    x.next_power_of_two().trailing_zeros()
}

impl Tables {
    /// The stream table's entries, in bits: `STRTAB_BASE_CFG.LOG2SIZE`.
    pub const fn stream_bits(&self) -> u8 {
        self.stream_bits
    }

    /// Whether stream `sid` has an entry the SMMU can reach.
    pub const fn covers(&self, sid: u32) -> bool {
        let bits = if self.sid_bits < self.stream_bits {
            self.sid_bits
        } else {
            self.stream_bits
        };
        sid as u64 >> bits == 0
    }

    /// The tables in the order they are made, from the largest down, so
    /// that each lands aligned to its size with no gap after the first:
    /// `(role, size in bits)`.
    pub const fn sizes(&self) -> [(Role, u8); 3] {
        [
            (
                Role::StreamTable,
                self.stream_bits + ste::BYTES.trailing_zeros() as u8,
            ),
            (Role::CommandQueue, PAGE_BITS),
            (Role::EventQueue, PAGE_BITS),
        ]
    }

    /// The octets of every table together.
    pub fn total(&self) -> u64 {
        self.sizes().iter().map(|&(_, b)| 1u64 << b).sum()
    }

    /// The size in bits of the smallest piece that holds the tables which
    /// `made` says aren't made yet: what a refusal reports. Powers of two
    /// from the largest down pack with no gap.
    pub fn need_bits(&self, made: impl Fn(Role) -> bool) -> u8 {
        let total: u64 = self
            .sizes()
            .iter()
            .filter(|t| !made(t.0))
            .map(|&(_, b)| 1u64 << b)
            .sum();
        ceil_log2(total.max(1 << PAGE_BITS)) as u8
    }

    /// Whether a piece of `size` octets whose watermark is `watermark`
    /// holds the tables which `made` says aren't made yet, each aligned to
    /// its size as a retype places it.
    pub fn fits(&self, watermark: u64, size: u64, made: impl Fn(Role) -> bool) -> bool {
        let mut at = watermark;
        for &(_, b) in self.sizes().iter().filter(|t| !made(t.0)) {
            let Some(end) = at
                .checked_next_multiple_of(1 << b)
                .and_then(|start| start.checked_add(1 << b))
            else {
                return false;
            };
            at = end;
        }
        at <= size
    }
}
