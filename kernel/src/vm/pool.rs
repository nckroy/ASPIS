// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root job's stand-in, until C16 (kernel specification, "The root job
//! until C16"; ADR 0048, rule 1; ADR 0058, rule 1).
//!
//! Every page a memory object, an address space or a kernel record needs
//! comes from the job responsible ([`kvm::job::JobMem`]). Until C16 there is
//! one job, the root job, whose free memory is a pool of whole pages, fed
//! from untyped memory the root server gives it ([`give_piece`], the test
//! build's POOL_GIVE call; C16's job capability later).
//!
//! **The record** is two boot pages, a boot object. The first is its
//! header:
//!
//! | Word | Field |
//! |---|---|
//! | 0 | The head of the list of pages given back, threaded through each page's first word |
//! | 1 | How many pages that list holds |
//! | 2 | How many pieces the pool holds |
//! | 3 | The first piece that may still have untaken pages |
//! | 4, 5, 6 | Pages charged: frames, slab pages, tables |
//! | 7, 8, 9 | The heads of the lists of partial slab pages, by class |
//!
//! The rest is kept for C16. The second page holds 128 capability slots,
//! one for each piece given: an untyped capability moved there, keeping its
//! place in the derivation tree, which no lookup reaches, so nothing can
//! revoke or retype it. A piece's next untaken page is its watermark,
//! advanced one page a take, so the pool keeps no runs.
//!
//! **Every page leaves the pool zero.** Untyped memory above its watermark
//! is zero; a page given back is zeroed on its way in ([`give`]), its first
//! word then linking the list, and that word is cleared as it is taken.

use super::store::KStore;
use crate::cap::DirectSlots;
use crate::mm::arch;
use crate::mm::phys::{DirectMem, Window};
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::mdb;
use kcap::slot;
use kipc::msg::Status;
use kmem::PAGE_SIZE;
use kvm::job::{Charges, Class, Use};
use kvm::{Job, PhysWords};

/// The most pieces the pool holds: one page of slots.
pub const MAX_PIECES: u64 = 128;

const W_FREE: u64 = 0;
const W_FREE_COUNT: u64 = 8;
const W_PIECES: u64 = 16;
const W_CURSOR: u64 = 24;
const W_FRAMES: u64 = 32;
const W_SLAB: u64 = 40;
const W_TABLES: u64 = 48;
const W_PARTIAL: u64 = 56;

/// The header page's address, with bit 0 set once [`init`] has run.
static HEADER: AtomicU64 = AtomicU64::new(0);
/// The slots page's address.
static SLOTS: AtomicU64 = AtomicU64::new(0);

/// Sets the pool up in two zeroed boot pages, at boot.
pub fn init(header: u64, slots: u64) {
    assert!(
        HEADER.swap(header | 1, Ordering::Relaxed) == 0,
        "the root job's record is made twice"
    );
    SLOTS.store(slots, Ordering::Relaxed);
}

fn header() -> u64 {
    let h = HEADER.load(Ordering::Relaxed);
    assert_ne!(h, 0, "the root job's record isn't made");
    h & !1
}

/// The root job, by its record's address: the job of every memory object,
/// address space and thread until C16.
pub fn root_job() -> Job {
    Job(header())
}

fn word(off: u64) -> u64 {
    KStore.read(header() + off)
}

fn set_word(off: u64, v: u64) {
    KStore.write(header() + off, v)
}

/// The slot that holds piece `i`.
fn piece_slot(i: u64) -> SlotRef {
    SlotRef(SLOTS.load(Ordering::Relaxed)).offset(i)
}

fn counter(usage: Use) -> u64 {
    match usage {
        Use::Frame => W_FRAMES,
        Use::Slab => W_SLAB,
        Use::Table => W_TABLES,
    }
}

/// Every charge is the root job's until C16: a page taken for no job, as a
/// boot object would ask, is a kernel bug.
fn check_job(job: Job) {
    debug_assert_eq!(job, root_job(), "a page for a job that isn't the root job");
}

/// A zeroed page for `usage`, charged to the root job, or `None` when the
/// pool is empty (module docs).
pub fn take(job: Job, usage: Use) -> Option<u64> {
    check_job(job);
    let head = word(W_FREE);
    let pa = if head != 0 {
        // The given-back list first: its link word is all that isn't zero.
        set_word(W_FREE, KStore.read(head));
        KStore.write(head, 0);
        set_word(W_FREE_COUNT, word(W_FREE_COUNT) - 1);
        head
    } else {
        from_pieces()?
    };
    let c = counter(usage);
    set_word(c, word(c) + 1);
    Some(pa)
}

/// The next untaken page of the first piece that has one.
fn from_pieces() -> Option<u64> {
    let pieces = word(W_PIECES);
    let mut i = word(W_CURSOR);
    while i < pieces {
        let s = piece_slot(i);
        if let Cap::Untyped {
            base,
            bits,
            device: false,
            watermark,
        } = slot::cap(&DirectSlots, s)
            && watermark + PAGE_SIZE <= 1 << bits
        {
            slot::set_cap(
                &mut DirectSlots,
                s,
                Cap::Untyped {
                    base,
                    bits,
                    device: false,
                    watermark: watermark + PAGE_SIZE,
                },
            );
            return Some(base + watermark);
        }
        i += 1;
        set_word(W_CURSOR, i);
    }
    None
}

/// Returns the page at `pa`, taken for `usage`, to the root job: zeroed,
/// with the zeroes visible to every table walker before it is used again,
/// then on the given-back list.
pub fn give(job: Job, usage: Use, pa: u64) {
    check_job(job);
    // SAFETY: a page of a piece the pool holds, usable RAM in the direct
    // map, which its last user has let go of: every entry that mapped it
    // was cleared and invalidated first (`kvm`'s one rule for frees).
    unsafe { arch::zero(DirectMem.va(pa), PAGE_SIZE) };
    arch::dsb_ishst();
    KStore.write(pa, word(W_FREE));
    set_word(W_FREE, pa);
    set_word(W_FREE_COUNT, word(W_FREE_COUNT) + 1);
    let c = counter(usage);
    set_word(c, word(c).saturating_sub(1));
}

/// What is charged to the root job.
pub fn charged(job: Job) -> Charges {
    check_job(job);
    Charges {
        frames: word(W_FRAMES),
        slab_pages: word(W_SLAB),
        tables: word(W_TABLES),
    }
}

/// The head of the root job's list of partial slab pages of `class`.
pub fn partial(job: Job, class: Class) -> u64 {
    check_job(job);
    word(W_PARTIAL + 8 * class.index() as u64)
}

/// Sets that head.
pub fn set_partial(job: Job, class: Class, pa: u64) {
    check_job(job);
    set_word(W_PARTIAL + 8 * class.index() as u64, pa)
}

/// The pool's free pages: those given back, and those its pieces haven't
/// handed out yet.
pub fn free_pages() -> u64 {
    let mut n = word(W_FREE_COUNT);
    for i in word(W_CURSOR)..word(W_PIECES) {
        if let Cap::Untyped {
            bits, watermark, ..
        } = slot::cap(&DirectSlots, piece_slot(i))
        {
            n += ((1u64 << bits) - watermark) / PAGE_SIZE;
        }
    }
    n
}

/// Gives the pool the RAM untyped capability in `ut` (the test build's
/// POOL_GIVE; C16's job capability later): it must be a root of the
/// derivation tree, a boot piece, with nothing derived from it and its
/// watermark at 0, so all of its memory is free and zero. It moves into
/// the record's slots, keeping its place in the tree, where no lookup can
/// name it. "busy" once the pool holds [`MAX_PIECES`].
pub fn give_piece(ut: SlotRef) -> Result<(), Status> {
    let s = slot::read(&DirectSlots, ut);
    match s.cap {
        Cap::Untyped {
            device: false,
            watermark: 0,
            ..
        } if s.depth == 0 && !mdb::has_children(&DirectSlots, ut) => {}
        Cap::Untyped { .. } => return Err(Status::InvalidArgument),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    }
    let n = word(W_PIECES);
    if n == MAX_PIECES {
        return Err(Status::Busy);
    }
    kcap::ops::move_cap(&mut DirectSlots, ut, piece_slot(n))
        .map_err(|_| Status::InvalidArgument)?;
    set_word(W_PIECES, n + 1);
    Ok(())
}

/// How many pieces the pool holds.
pub fn pieces() -> u64 {
    word(W_PIECES)
}

/// Calls `f` with each piece the pool holds, for the tests that account
/// for every boot piece.
#[cfg(aspis_test_build)]
pub fn for_each_piece(mut f: impl FnMut(Cap)) {
    for i in 0..word(W_PIECES) {
        f(slot::cap(&DirectSlots, piece_slot(i)));
    }
}
