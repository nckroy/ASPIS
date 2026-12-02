// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job seam: where every page a memory operation needs comes from, who
//! pays for it, and how jobs relate (ADR 0048, rule 1; ADR 0057, rules 1
//! and 4; ADR 0058; kernel specification, "Job memory").
//!
//! C15 named the job responsible at every place it takes or returns
//! memory, and checked every relation between jobs that a record asks for,
//! through [`JobMem`], so C16 changed no call site: the kernel implements
//! [`JobMem`] over `kjob`, whose jobs hold free pages as a count over the
//! node's store, with reservations, limits and borrowing (kernel
//! specification K03 to K06), and answers the relations from the real
//! tree of jobs. The host tests implement [`JobMem`] with a tree of jobs,
//! each with its own pool, or over `kjob` (`Sys::with_kjob`).
//!
//! **Who pays.** Every call site names the job responsible (kernel
//! specification, "Memory objects and mappings"): the object's job for its
//! frames, page-index nodes and pending-page records; the address space's
//! job for its page tables and mapping records, of any object; the frame's
//! own job for its share record (K47); the clone's job for its index
//! nodes; the writer's object's job for a copy-on-write. A take that finds
//! no free memory on the fault path asks the paying job for memory, through
//! its memory-request record and memory endpoint ([`crate::memreq`];
//! K51); on an explicit call it is "no memory" at once.
//!
//! **Memory requests** (C16). The seam also gives the fault path what a
//! memory request needs of the paying job: its record, its memory
//! endpoint's slot, whether it is dying, and the job whose limit binds
//! (kernel specification K51 and K54).

use kcap::SlotRef;
use kcap::cap::Cap;

use crate::Job;

/// What a page from a job's free memory is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// A frame: a page of a memory object, mapped into user space.
    Frame,
    /// A slab page, divided into kernel records ([`crate::slab`]).
    Slab,
    /// A translation table of an address space.
    Table,
}

/// The size classes of kernel records in slab pages (K02).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// 32 bytes: share records (K47).
    C32,
    /// 128 bytes: mapping records and pending-page records.
    C128,
    /// 512 bytes: page-index nodes.
    C512,
}

impl Class {
    /// Every class, in size order.
    pub const ALL: [Class; 3] = [Class::C32, Class::C128, Class::C512];

    /// The record's size in bytes.
    pub const fn bytes(self) -> u64 {
        match self {
            Class::C32 => 32,
            Class::C128 => 128,
            Class::C512 => 512,
        }
    }

    /// The class's index, 0 to 2.
    pub const fn index(self) -> usize {
        match self {
            Class::C32 => 0,
            Class::C128 => 1,
            Class::C512 => 2,
        }
    }

    /// The class with index `i`.
    pub const fn from_index(i: u64) -> Option<Class> {
        match i {
            0 => Some(Class::C32),
            1 => Some(Class::C128),
            2 => Some(Class::C512),
            _ => None,
        }
    }
}

/// The pages charged to a job, by use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charges {
    pub frames: u64,
    pub slab_pages: u64,
    pub tables: u64,
}

impl Charges {
    /// Every page charged.
    pub const fn total(&self) -> u64 {
        self.frames + self.slab_pages + self.tables
    }
}

/// The job seam (module docs). The kernel implements it over `kjob`'s jobs
/// (C16), and the host tests over their model.
pub trait JobMem {
    /// A zeroed page from `job`'s free memory for `usage`, charged to it, or
    /// `None` if it has no free memory.
    fn take_page(&mut self, job: Job, usage: Use) -> Option<u64>;

    /// Returns the page at `pa`, taken for `usage`, to `job`'s free memory,
    /// and uncharges it. The page is zeroed on its way back, so every page
    /// leaves the free memory zero.
    fn give_page(&mut self, job: Job, usage: Use, pa: u64);

    /// What is charged to `job`.
    fn charged(&self, job: Job) -> Charges;

    /// The head of `job`'s list of slab pages of `class` with a free
    /// record, 0 for none ([`crate::slab`]).
    fn partial(&self, job: Job, class: Class) -> u64;

    /// Sets the head of `job`'s list of partial slab pages of `class`.
    fn set_partial(&mut self, job: Job, class: Class, pa: u64);

    /// The job the untyped memory `cap` belongs to: a new object's job is
    /// the job of the untyped memory it is made from (ADR 0057, rule 1).
    fn job_of_untyped(&self, cap: &Cap) -> Job;

    /// The job of the thread at `tcb`.
    fn job_of_thread(&self, tcb: u64) -> Job;

    /// Whether `job` is `ancestor` or descends from it. Every job descends
    /// from [`Job::NONE`], a boot object's, so a boot object is every job's
    /// ancestor.
    fn same_or_descendant(&self, job: Job, ancestor: Job) -> bool;

    /// The address of `job`'s memory-request record, 128 bytes of its job
    /// object ([`crate::memreq`]), or `None` for a job that sends no
    /// memory request: [`Job::NONE`], a boot object's.
    fn request_record(&self, job: Job) -> Option<u64>;

    /// The slot that holds `job`'s copy of its memory endpoint, slot 1 of
    /// its job object, or `None` if it has none (ADR 0058, rule 6).
    fn memory_endpoint(&self, job: Job) -> Option<SlotRef>;

    /// Whether `job`, or an ancestor, is ending: a fault it pays for takes
    /// a memory fault at once, and sends no request (kernel specification,
    /// "Ending a job").
    fn dying(&self, job: Job) -> bool;

    /// The nearest job, from `job` up, whose subtree would pass its limit
    /// with `pages` more, and its generations up from `job`; `None` when
    /// no limit binds, and only the pool is short (ADR 0058, rule 4; K54).
    fn limit_info(&self, job: Job, pages: u64) -> Option<(Job, u8)>;
}

/// A frame for an object of `job`: a zeroed page, charged to it (ADR 0057,
/// rule 1).
pub fn take_frame<J: JobMem>(jobs: &mut J, job: Job) -> Option<u64> {
    jobs.take_page(job, Use::Frame)
}

/// Returns a frame to `job`.
pub fn give_frame<J: JobMem>(jobs: &mut J, job: Job, pa: u64) {
    jobs.give_page(job, Use::Frame, pa)
}

/// Whether a snapshot clone made from untyped memory of job `clone_job`
/// may share the pages of an object of job `source_job`: the clone's job
/// must be the source's or descend from it, so the frames it shares,
/// charged to the source's job, outlive it (ADR 0057, rule 4; K47).
pub fn may_snapshot<J: JobMem>(jobs: &J, clone_job: Job, source_job: Job) -> bool {
    jobs.same_or_descendant(clone_job, source_job)
}

/// Whether a thread of job `thread_job` may register an IPC buffer in an
/// object of job `object_job`: the object's job must be the thread's or
/// an ancestor's, so the buffer's page outlives the thread's job (K29).
pub fn may_register<J: JobMem>(jobs: &J, thread_job: Job, object_job: Job) -> bool {
    jobs.same_or_descendant(thread_job, object_job)
}
