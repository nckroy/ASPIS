// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's jobs (C16): nested job objects, their memory accounts,
//! reservations, borrowing and limits, object pieces, CPU shares, and the
//! long operations that stop, resume and end them (ADR 0058; ADR 0047,
//! rule 3; ADR 0048, rule 1; ADR 0051, rule 1), kept apart from the kernel
//! so that they can be tested on the host.
//!
//! The mechanism is in `docs/design/kernel-specification.md`, sections
//! "Job memory", "Job capabilities", "Ending a job" and "Suspending a
//! thread", with the answers C16 settles there (K02 to K07, K13, K14, K23,
//! K41, K53 to K57 and K62). seL4 has no jobs; Zircon's job tree is the
//! nearest model, and the kernel specification lists where ASPIS differs.
//! No seL4 or Fuchsia source is copied.
//!
//! Nothing here touches hardware. The kernel runs this logic over its
//! direct map through [`kcap::slot::Mem`], whose `read_word` and
//! `write_word` reach the job records and the threads' job words, and the
//! work an end needs from the rest of the kernel through [`JobStore`]; the
//! host tests run it over vectors. The crate is `no_std`, has no `unsafe`,
//! allocates nothing, and never panics on its input: every count is
//! checked before it changes, and a record that breaks an invariant is
//! reported as [`Error::Corrupt`], which the kernel treats as a bug.
//!
//! - [`object`]: the job record's layout, and the bytes C16 keeps in a
//!   thread.
//! - [`tree`]: the trees a job keeps (its children, with the largest limit
//!   among them; its threads; its pieces) and the relations between jobs.
//! - [`store`]: the node's store of free pages, which the root job holds,
//!   for faults, tables, slab pages and records (K03).
//! - [`accounts`]: making a child, carving, lending, taking back, limits,
//!   taking and returning pages, and the counts that follow a piece in and
//!   out (K03, K05, K56).
//! - [`piece`]: object pieces, made from their givers' untyped memory as in
//!   seL4, and device pieces; their unbind step; taking a piece back (K04,
//!   K06).
//! - [`share`]: CPU shares per core, carved from the parent's (K13).
//! - [`op`]: stop, resume and end, as long operations with their cursors in
//!   the job's record (K23), and threads joining and leaving a job.
//! - [`list`]: listing a job's threads and children by path and cursor
//!   (K41).
//! - [`check`]: the invariants the tests and the kernel's debug checks use.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod accounts;
pub mod check;
pub mod list;
pub mod object;
pub mod op;
pub mod piece;
pub mod share;
pub mod store;
pub mod tree;

use kcap::SlotRef;
use kcap::slot::Mem;

/// A job, by its 2 KiB record's physical address. [`Job::NONE`] is no job:
/// a boot object's, which counts as every job's ancestor, and the parent
/// of the root job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Job(pub u64);

impl Job {
    /// No job.
    pub const NONE: Job = Job(0);
}

/// The page size, 4 KiB (ADR 0048, rule 3).
pub const PAGE_SIZE: u64 = kmem::PAGE_SIZE;

/// The deepest a job sits below the root job: the root is at depth 0, and a
/// job past depth 32 is refused, so every walk up the tree is at most 32
/// steps (kernel specification, "Job capabilities"). Zircon also bounds its
/// job tree's height.
pub const MAX_DEPTH: u64 = 32;

// A reserved piece nests only inside its parent's, so object-piece
// bindings nest at most one per level of the job tree, the bound kcap's
// revocation order relies on (`kcap::mdb::MAX_PIECE_NESTING`).
const _: () = assert!(kcap::mdb::MAX_PIECE_NESTING as u64 == MAX_DEPTH);

/// The cores a job keeps a share of: `kirq::MAX_CORES`, which the kernel
/// checks at compile time.
pub const CORES: usize = 8;

/// No node: the null link of every tree here.
pub const NIL: u64 = ksched::NIL;

/// Why an operation was refused. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A device piece needs a piece record, and its job has no free page
    /// for one.
    NoMemory,
    /// The change would take a job's subtree past its limit, or an
    /// ancestor's (ADR 0058, rule 4).
    AtLimit,
    /// The job, or an ancestor, is ending or has ended.
    Dying,
    /// The new job would sit past [`MAX_DEPTH`], or a piece's giver lies
    /// too deep in the derivation tree for the job to retype from the
    /// piece (`kcap::ops::MAX_GIVER_DEPTH`).
    TooDeep,
    /// A piece is in use, or being taken back.
    Busy,
    /// An argument the operation doesn't take: a count past what the job
    /// holds, a limit out of range, an operation on the root job that only
    /// other jobs allow, a piece that isn't there, a giver that isn't the
    /// giving job's untyped memory of a piece's size with nothing derived
    /// from it.
    Invalid,
    /// A record breaks an invariant: a kernel bug.
    Corrupt,
}

/// One unit of a long operation (kernel specification, "The kernel lock
/// and long operations").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// More units are left: call again.
    More,
    /// The operation has ended.
    Done,
}

/// What a page from a job's free pages is for: the job seam's uses
/// (`kvm::job::Use`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// A frame of a memory object.
    Frame,
    /// A slab page of kernel records.
    Slab,
    /// A translation table.
    Table,
}

/// The rest of the kernel, as a job's long operations need it: the memory
/// of the records (the supertrait) and the work an end does outside this
/// crate. The kernel implements it over its direct map, its deletion hooks,
/// its scheduler and its slab pages; the host tests over vectors.
pub trait JobStore: Mem {
    /// One unit of deleting the capability in `slot`: `kcap`'s
    /// `delete::delete_unit` with the kernel's deletion hooks. An end
    /// revokes a piece's subtree this way, and deletes the piece's binding
    /// and the job's memory-endpoint copy. Returns the units it took, as
    /// `delete_unit` reports them, which the long operation's budget counts.
    fn delete_unit(&mut self, slot: SlotRef) -> u32;

    /// The job-stopped flag of the thread at `thread` changed to `stopped`
    /// ([`op`]): the scheduler takes it off its core, with a remote call if
    /// it runs on another, or makes it runnable if nothing else stops it
    /// (kernel specification, "Suspending a thread").
    fn stop_changed(&mut self, thread: u64, stopped: bool);

    /// One unit of finishing `job`'s memory-request record as its end
    /// requires: an unreceived request withdrawn, and each waiter sent back
    /// to repeat its access (kernel specification, "Ending a job"). Returns
    /// whether nothing is left, and the units the unit took
    /// (`kvm::memreq::UNIT_COST` for a waiter).
    fn finish_request(&mut self, job: Job) -> (bool, u32);

    /// Whether a 128-byte piece record from `job`'s slab pages is free now,
    /// so that [`JobStore::record`] takes no page.
    fn record_ready(&self, job: Job) -> bool;

    /// A zeroed 128-byte piece record from `job`'s slab pages, taking a
    /// page from its free pages if none is free, or `None` if it has none.
    fn record(&mut self, job: Job) -> Option<u64>;

    /// Frees a piece record of `job`.
    fn free_record(&mut self, job: Job, pa: u64);
}
