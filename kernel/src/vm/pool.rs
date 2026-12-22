// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root job's record and the node's store of free pages (C16; kernel
//! specification, "Job memory"; ADR 0048, rule 1; ADR 0058, rule 1).
//!
//! Every page a memory object, an address space or a kernel record needs
//! comes from the job responsible ([`kvm::job::JobMem`]), and every job's
//! free pages are a count over one store for the node, which the root job
//! holds (`kjob::store`; K03). C15's stand-in pool became that store: this
//! module keeps the root job's record, a boot object, and the calls C15's
//! tests and the test trap's POOL_GIVE and POOL_INFO make, now served by
//! `kjob` for the root job. The rest of jobs is [`crate::job`]'s.
//!
//! **The record** is a boot page, of which the root job's 2 KiB record is
//! the first half (`kjob::object`), and the store's first 128 boot-piece
//! slots are a second boot page; past them, the store's own pieces supply
//! the slot pages (C19a; `kjob::store`). Boot pieces given to the store
//! keep their place in the derivation tree in those slots, where no lookup
//! reaches them, so nothing can revoke or retype them
//! (`kjob::store::give`). The store holds
//! fault pages only: a job's untyped pieces are made from their givers'
//! untyped memory, never from the store (`kjob::piece`).
//!
//! **Every page leaves the store zero.** Untyped memory above its
//! watermark is zero; a page given back is zeroed on its way in
//! (`kjob::accounts::give_page`, through [`crate::cap::DirectSlots`]'s
//! clear, which makes the zeroes visible to every table walker first), its
//! first word then linking its list, and that word is cleared as it is
//! taken.

use crate::cap::DirectSlots;
use crate::job::KJobs;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::ops::Error;
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::slot;
use kipc::msg::Status;
use kvm::Job;
use kvm::job::{Charges, Class, Use};

/// The root job's record's address, with bit 0 set once [`init`] has run.
static HEADER: AtomicU64 = AtomicU64::new(0);

/// Makes the root job's record in the zeroed boot page `header`, with its
/// store's slots in the zeroed boot page `slots`, at boot.
pub fn init(header: u64, slots: u64) {
    assert!(
        HEADER.swap(header | 1, Ordering::Relaxed) == 0,
        "the root job's record is made twice"
    );
    kjob::accounts::init_root(&mut KJobs, kjob::Job(header), slots);
}

fn header() -> u64 {
    let h = HEADER.load(Ordering::Relaxed);
    assert_ne!(h, 0, "the root job's record isn't made");
    h & !1
}

/// The root job, by its record's address.
pub fn root_job() -> Job {
    Job(header())
}

fn root() -> kjob::Job {
    kjob::Job(header())
}

const fn use_of(usage: Use) -> kjob::Use {
    match usage {
        Use::Frame => kjob::Use::Frame,
        Use::Slab => kjob::Use::Slab,
        Use::Table => kjob::Use::Table,
    }
}

/// A zeroed page for `usage` from `job`'s free pages, charged to it, or
/// `None` when it has none. [`Job::NONE`], a boot object's, never takes a
/// page: a boot object's own records are boot pages. An address space the
/// kernel builds at boot takes its tables from the root job instead, so it
/// is set up with the root job's word (module [`super`], C17b's seam).
pub fn take(job: Job, usage: Use) -> Option<u64> {
    if job == Job::NONE {
        debug_assert!(false, "a page taken for a boot object");
        return None;
    }
    kjob::accounts::take_page(&mut KJobs, root(), kjob::Job(job.0), use_of(usage))
}

/// Returns the page at `pa`, taken for `usage`, to `job`'s free pages:
/// zeroed, with the zeroes visible to every table walker before it is used
/// again, then in the store.
pub fn give(job: Job, usage: Use, pa: u64) {
    if job == Job::NONE {
        debug_assert!(false, "a page given back for a boot object");
        return;
    }
    kjob::accounts::give_page(&mut KJobs, root(), kjob::Job(job.0), use_of(usage), pa);
}

/// What is charged to `job`.
pub fn charged(job: Job) -> Charges {
    if job == Job::NONE {
        return Charges::default();
    }
    let a = kjob::accounts::accounts(&KJobs, kjob::Job(job.0));
    Charges {
        frames: a.frames,
        slab_pages: a.slab,
        tables: a.tables,
    }
}

/// The head of `job`'s list of partial slab pages of `class`.
pub fn partial(job: Job, class: Class) -> u64 {
    if job == Job::NONE {
        return 0;
    }
    kjob::accounts::partial(&KJobs, kjob::Job(job.0), class.index() as u64)
}

/// Sets that head.
pub fn set_partial(job: Job, class: Class, pa: u64) {
    if job == Job::NONE {
        debug_assert!(false, "a slab page of a boot object");
        return;
    }
    kjob::accounts::set_partial(&mut KJobs, kjob::Job(job.0), class.index() as u64, pa)
}

/// The root job's free pages: the pool, the store's pages no other job
/// holds. Root-job untyped memory outside the store isn't counted
/// (kernel specification, "Job memory").
pub fn free_pages() -> u64 {
    kjob::accounts::accounts(&KJobs, root()).free
}

/// Gives the store the RAM untyped capability in `ut` (JOB_GIVE_ROOT, after
/// its check of the root job's capability, and the test trap's POOL_GIVE,
/// which checks no job capability): it must be a root of the
/// derivation tree, a boot piece, with nothing derived from it. It moves
/// into the store's slots, which grow with any number of pieces, keeping
/// its place in the tree, where no lookup can name it, and its pages are
/// the root job's, free and reserved (`kjob`'s invariant 4).
///
/// **Reset-on-give** (C19a; ADR 0074, rule 1). A piece with a raised
/// watermark is reset first, as a retype would, so all of it is zero. That
/// is long: at a preemption point it returns [`Preempted`], with the
/// progress in the piece's own watermark, and the call is made again, from
/// the lookup of `ut` on. Every call checks the piece afresh, so one that
/// another thread retyped from meanwhile is refused, and stays what it is.
/// The give itself has no preemption point.
pub fn give_piece<P: Pending>(
    ut: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let s = slot::read(&DirectSlots, ut);
    let used = match s.cap {
        Cap::Untyped {
            device: false,
            watermark,
            job: 0,
            piece: None,
            ..
        } if s.depth == 0 && !kcap::mdb::has_children(&DirectSlots, ut) => watermark != 0,
        Cap::Untyped { .. } => return Ok(Err(Status::InvalidArgument)),
        Cap::Null => return Ok(Err(Status::InvalidCapability)),
        _ => return Ok(Err(Status::WrongKind)),
    };
    if used {
        match crate::cap::reset_with(ut, budget) {
            Ok(()) => {}
            Err(Error::Preempted) => return Err(Preempted),
            // Checked above: nothing derives from it.
            Err(_) => return Ok(Err(Status::InvalidArgument)),
        }
    }
    let Ok(pages) = kjob::store::give(&mut KJobs, root(), ut) else {
        return Ok(Err(Status::InvalidArgument));
    };
    kjob::accounts::give_root(&mut KJobs, root(), pages);
    Ok(Ok(()))
}

/// How many boot pieces the store holds.
pub fn pieces() -> u64 {
    kjob::store::boot_count(&KJobs, root())
}

/// Calls `f` with each boot piece the store holds, for the tests that
/// account for every boot piece.
#[cfg(aspis_test_build)]
pub fn for_each_piece(mut f: impl FnMut(Cap)) {
    kjob::store::for_each_slot(&KJobs, root(), |s| f(slot::cap(&DirectSlots, s)));
}
