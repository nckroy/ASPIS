// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's capability slots.
//!
//! A run gets a table of 1,024 slots, of which the first 128 hold what it
//! starts with. The others are divided once, as it starts:
//!
//! | Slots | Hold | Whose |
//! |---|---|---|
//! | 496 | pieces, lent or free, and what they were made from | S and W, as `aspis_memory::pieces` says |
//! | 1 | the job's copy of a piece, from the lend until C sent it | S fills it, C empties it |
//! | 32 | job-memory capabilities, one for each row | S fills it, W empties it |
//! | 64 | the pagers' endpoints, two for each row | C fills it, W empties it |
//! | 64 | the two sessions made ahead for each row | C |
//! | [`CALLS`] | C's badges, answers and runtime | C |
//! | [`STATE`] | S's | S |
//! | the rest | the threads' own objects, and W's | W |
//!
//! **The first five are fixed.** No allocator gives them, so the threads can
//! share them. Each has one thread that fills it and one that empties it,
//! and `aspis-memory` says when.

use aspis_memory::pieces::{self, SLOTS};
use aspis_memory::rows::PAGERS;
use aspis_memory::settings::ROWS;
use aspis_rt::interfaces::cnode::v1::{self as cnode, plain::SlotName, types::Rights};
use aspis_rt::kernel::{CNode, JobMemory, Untyped};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::Object;
use idl_rt::kernel::Slot;

use crate::{calls, state};

/// The slots of C's and of S's allocators.
pub const CALLS: u64 = calls::SLOTS;
pub const STATE: u64 = state::SLOTS;
/// The least that W keeps.
const HELPER: u64 = 40;

/// The sessions made ahead for a row: one of `aspis.memory`, and one of
/// `aspis.memory.pager`.
pub const SESSIONS: usize = 2;

const JOBS_COPY: usize = SLOTS;
const JOB: usize = JOBS_COPY + 1;
const PAGER: usize = JOB + ROWS;
const SESSION: usize = PAGER + ROWS * PAGERS;
const FIXED: usize = SESSION + ROWS * SESSIONS;

/// The free slots of a run whose table has 1,024.
const FREE: u64 = 1_024 - 128;
const _: () = assert!(FIXED as u64 + CALLS + STATE + HELPER <= FREE);

/// The fixed slots. Every thread has a copy: it gives none out and takes
/// none back.
#[derive(Clone)]
pub struct Table {
    slots: Slots,
    first: u64,
}

impl Table {
    /// Cuts the fixed slots off a run's free ones.
    pub fn cut(free: &mut Slots) -> Option<Table> {
        let mut slots = free.split_off(FIXED as u64)?;
        let first = slots.alloc()?.offset;
        Some(Table { slots, first })
    }

    fn at(&self, n: usize) -> CSlot {
        match self.slots.slot(self.first + n as u64) {
            Some(s) if n < FIXED => s,
            _ => panic!("there is no fixed slot {n}"),
        }
    }

    pub fn piece(&self, s: pieces::Slot) -> CSlot {
        self.at(s.index())
    }

    pub fn jobs_copy(&self) -> CSlot {
        self.at(JOBS_COPY)
    }

    pub fn job_slot(&self, row: usize) -> CSlot {
        self.at(JOB + row % ROWS)
    }

    /// The memory of a row's job.
    pub fn job(&self, row: usize) -> JobMemory {
        JobMemory::from(Slot(self.job_slot(row).address))
    }

    pub fn pager(&self, row: usize, place: usize) -> CSlot {
        self.at(PAGER + row % ROWS * PAGERS + place % PAGERS)
    }

    pub fn session(&self, row: usize, which: usize) -> CSlot {
        self.at(SESSION + row % ROWS * SESSIONS + which % SESSIONS)
    }
}

/// The CNode that a slot is named from.
fn root(of: &CSlot) -> CNode {
    CNode::from(Slot(of.root))
}

pub fn untyped(at: &CSlot) -> Untyped {
    Untyped::from(Slot(at.address))
}

/// Deletes what was made from what is in the slot. Whether the kernel did.
pub fn revoke(s: &CSlot) -> bool {
    cnode::Calls::revoke(&root(s), s.index, s.depth).is_ok()
}

/// Empties a slot, which may be empty already.
pub fn delete(s: &CSlot) -> bool {
    cnode::Calls::delete(&root(s), s.index, s.depth).is_ok()
}

/// Makes a badged copy of an endpoint's capability in the empty slot `to`,
/// which sends and calls, and nothing more.
pub fn mint(endpoint: &CSlot, to: &CSlot, badge: u64) -> bool {
    let rights = Rights(Rights::WRITE.0 | Rights::GRANT_REPLY.0);
    let from = endpoint.name();
    cnode::Calls::mint(&root(to), to.index, to.depth, from, rights, badge).is_ok()
}

/// Makes one piece of untyped memory of 2^`bits` octets from the next of
/// what is in `from`, into the empty slot `to`. When nothing is left of what
/// was made from it, the kernel begins again at its start, and clears it all
/// first unless only a page was used.
pub fn carve(from: &CSlot, bits: u8, to: &CSlot) -> bool {
    use aspis_rt::interfaces::untyped::v1::Calls;
    let what = Object::Untyped(bits);
    let (at, size) = (Slot(to.root), what.size_arg());
    let u = untyped(from);
    Calls::retype(
        &u,
        what.kind(),
        size,
        at,
        to.node_index,
        to.node_depth,
        to.offset,
        1,
    )
    .is_ok()
}

/// The keep node: one slot for each original. An original in it can only be
/// moved out and back in, since a process can't name what is inside a CNode
/// of its own.
#[derive(Clone, Copy)]
pub struct Keep(CSlot);

/// Its slots, as a power of two.
pub const KEEP_BITS: u8 = 8;
const _: () = assert!(1 << KEEP_BITS == pieces::ORIGINALS);

impl Keep {
    pub fn new(node: CSlot) -> Keep {
        Keep(node)
    }

    /// Moves an original into the empty slot `to`.
    pub fn take(&self, original: pieces::Original, to: &CSlot) -> bool {
        let from = SlotName {
            cnode: self.0.address,
            index: original.index() as u64,
            depth: KEEP_BITS,
        };
        cnode::Calls::r#move(&root(to), to.index, to.depth, from).is_ok()
    }

    /// Moves an original back to its place. Nothing may be left of what was
    /// made from it.
    pub fn put(&self, original: pieces::Original, from: &CSlot) -> bool {
        let node = CNode::from(Slot(self.0.address));
        let place = original.index() as u64;
        cnode::Calls::r#move(&node, place, KEEP_BITS, from.name()).is_ok()
    }
}
