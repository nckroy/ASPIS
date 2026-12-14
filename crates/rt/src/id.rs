// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's ID (ADR 0050, rule 6; kernel specification K67).
//!
//! The ID lives in the startup block's ID record, which the creator
//! reserves at full size. A process named at spawn finds it there; a
//! process spawned before it could be named finds the present word 0, and
//! its manager later writes the ID's octets, issues `DMB ISH` (or writes
//! the present word with a store-release), writes the present word, issues
//! `DMB ISH` again, and advances the ID eventcount. The record changes
//! once, from absent to present.
//!
//! So the runtime reads the ID from the mapped block, never from its own
//! copy: the present word first, with an acquire load, then the octets.
//! [`id`] doesn't wait on the eventcount when the word is set, so it
//! depends on the manager's first barrier, which makes the octets visible
//! before the present word (K67). [`wait_id`] waits on the ID eventcount
//! until the manager advances it.
//!
//! The block page is read-only in the process. An atomic load on
//! read-only memory is sound only as a relaxed load of at most a word
//! (`core::sync::atomic`, "Atomic accesses to read-only memory"), so the
//! present word is read relaxed and followed by an acquire fence, which
//! orders the octets' reads after it just as an acquire load would.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

use aspis_interfaces::aspis::kernel::eventcount::v1 as eventcount;
use aspis_startup_block::{ID_EVENTCOUNT, ID_LEN, ID_OCTETS, ID_PRESENT};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::kernel::Eventcount;

/// The ID record's payload in the mapped block, 0 before [`install`].
static RECORD: AtomicUsize = AtomicUsize::new(0);
/// The ID eventcount's capability address, or 0 for none.
static EVENTCOUNT: AtomicU64 = AtomicU64::new(0);

/// Records where the process's ID record is. The runtime's start calls it
/// with the mapped block's address plus the decoded block's
/// `id_offset()`; host tests call it with a record of their own.
///
/// # Safety
///
/// `record` is 8-aligned and valid for reads of the ID record's 48
/// octets for the rest of the process's life, and nothing but the
/// process's manager writes them (K67).
pub unsafe fn install(record: *const u8) {
    let ec = if record.is_null() {
        0
    } else {
        // SAFETY: the caller's promise: the record is readable.
        u64::from_le(unsafe { record.add(ID_EVENTCOUNT).cast::<u64>().read_volatile() })
    };
    EVENTCOUNT.store(ec, Ordering::Relaxed);
    RECORD.store(record.expose_provenance(), Ordering::Release);
}

/// The ID eventcount's capability address, or None if the block names
/// none.
pub fn eventcount() -> Option<Eventcount> {
    match EVENTCOUNT.load(Ordering::Relaxed) {
        0 => None,
        a => Some(Eventcount::from(Slot(a))),
    }
}

/// The process's ID, or None while it has none or before [`install`].
pub fn id() -> Option<[u8; ID_LEN]> {
    let at = RECORD.load(Ordering::Acquire);
    if at == 0 {
        return None;
    }
    let record = core::ptr::with_exposed_provenance::<u8>(at);
    // SAFETY: `install`'s promise: the record is readable and 8-aligned,
    // and the present word is its first word. A relaxed load of one word
    // is sound on read-only memory (module docs).
    let present = unsafe {
        AtomicU64::from_ptr(record.add(ID_PRESENT).cast::<u64>().cast_mut()).load(Ordering::Relaxed)
    };
    if u64::from_le(present) != 1 {
        return None;
    }
    // The manager's first barrier ordered the octets before the present
    // word, and this fence orders the reads after it (K67).
    fence(Ordering::Acquire);
    let mut id = [0u8; ID_LEN];
    for (i, b) in id.iter_mut().enumerate() {
        // SAFETY: `install`'s promise: the record's 48 octets are
        // readable; the ID's 32 lie at 8 to 40. Volatile, since the
        // manager writes them.
        *b = unsafe { record.add(ID_OCTETS + i).read_volatile() };
    }
    Some(id)
}

/// Why [`wait_id`] returned without an ID.
#[derive(Clone, Debug, PartialEq)]
pub enum WaitError {
    /// The block names no ID eventcount, and there is no ID.
    NoEventcount,
    /// The wait failed.
    Wait(CallError<'static, eventcount::errors::Error<'static>>),
    /// The eventcount was advanced, but the present word is still 0: a
    /// manager that broke K67's order.
    NotWritten,
}

/// The process's ID, waiting on the ID eventcount until the manager
/// writes it (K67).
pub fn wait_id() -> Result<[u8; ID_LEN], WaitError> {
    if let Some(id) = id() {
        return Ok(id);
    }
    let ec = eventcount().ok_or(WaitError::NoEventcount)?;
    // The manager advances it once, from 0 to 1, after the write; the
    // wait returns at once if it already has. The advance ordered the
    // manager's writes before it, and the wait the reads after it.
    eventcount::Calls::wait(&ec, 1, None).map_err(WaitError::Wait)?;
    id().ok_or(WaitError::NotWritten)
}
