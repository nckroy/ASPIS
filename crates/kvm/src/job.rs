// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job seam: where every page a memory operation needs comes from, who
//! pays for it, and how jobs relate (ADR 0048, rule 1; ADR 0057, rules 1
//! and 4; ADR 0058; kernel specification, "The root job until C16").
//!
//! Jobs are C16's. C15 already names the job responsible at every place it
//! takes or returns memory, and checks every relation between jobs that a
//! record asks for, through [`JobMem`], so C16 changes no call site: it
//! implements [`JobMem`] over the job's pieces, with reservations, limits
//! and borrowing (kernel specification K03 to K06), and gives the
//! relations a real tree of jobs.
//!
//! Until C16 the kernel has one job, the root job's stand-in, whose free
//! memory is a pool of whole pages fed from untyped memory the root server
//! gives it (a test-build call), and whose relations answer yes. The host
//! tests implement [`JobMem`] with a real tree of jobs, each with its own
//! pool, so the refusals and the per-job charges are tested now.
//!
//! **Who pays.** Every call site names the job responsible (kernel
//! specification, "Memory objects and mappings"): the object's job for its
//! frames, page-index nodes and pending-page records; the address space's
//! job for its page tables and mapping records, of any object; the frame's
//! own job for its share record (K47); the clone's job for its index
//! nodes; the writer's object's job for a copy-on-write. A take that finds
//! no free memory is a memory fault on the fault path, or "no memory" on
//! an explicit call, at once: the places C16 turns into memory requests
//! (K51).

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

/// The job seam (module docs). The kernel's root-job stand-in implements it
/// until C16; C16's jobs implement it after.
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
