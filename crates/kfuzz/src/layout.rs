// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The numbers of an executor's capability space (`pool.rs` says what they
//! lay out).
//!
//! The kernel's planted bugs (`kernel/src/testing/plant.rs`) include this
//! file itself, as fuzz mode does `reports.rs`: they tell what the pool held
//! when a program started from what its records made. So it holds constants
//! and nothing else.

/// The pool CNode's radix.
pub const RADIX: u32 = 10;
/// The pool's slots.
pub const SLOTS: u64 = 1 << RADIX;

/// The root CNode's radix: the pool at index 0, the handles at index 1.
pub const ROOT_RADIX: u32 = 1;
/// The root CNode's guard, of zeros, which leaves [`RADIX`] bits for the
/// CNodes under it.
pub const ROOT_GUARD_SIZE: u32 = 64 - ROOT_RADIX - RADIX;
/// The pool's entry in the root CNode.
pub const ROOT_POOL: u64 = 0;
/// The handles CNode's entry in the root CNode.
pub const ROOT_HANDLES: u64 = 1;
/// The handles CNode's radix.
pub const HANDLES_RADIX: u32 = 1;
/// The handles CNode's guard, of zeros.
pub const HANDLES_GUARD_SIZE: u32 = RADIX - HANDLES_RADIX;
/// The pool CNode's capability in the handles CNode.
pub const HANDLE_POOL: u64 = 0;
/// The address of the pool CNode's capability.
pub const POOL_CNODE: u64 = ROOT_HANDLES << RADIX | HANDLE_POOL;

/// The slots of one record.
pub const PER_RECORD: u64 = 8;
/// The first record's first slot.
pub const FIRST_MADE: u64 = 256;
