// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's jobs (C16; ADR 0058; ADR 0047, rule 3; ADR 0048, rule 1;
//! ADR 0051, rule 1; ADR 0054, rule 3; kernel specification, "Job memory",
//! "Job capabilities", "Ending a job", "Memory requests and reclaim" and
//! "Suspending a thread"): the logic of the `kjob` crate, run on real
//! memory.
//!
//! `kjob` holds the logic, tested on the host, with `specs/Job.tla`
//! modeling it. This module gives it what it needs from the kernel:
//!
//! - [`KJobs`]: the words of job records, threads and the store's free
//!   pages through the direct map, and the work an end needs from the
//!   rest of the kernel (`kjob::JobStore`): a deletion unit with the
//!   kernel's hooks, a thread's job-stopped flag reaching the scheduler,
//!   the memory-request record's finish, and piece records from the job's
//!   slab pages;
//! - the relations the rest of the kernel asks: a capability's or a
//!   thread's job, whether one job descends from another, whether a job is
//!   dying ([`of_untyped`], [`of_thread`], [`same_or_descendant`],
//!   [`dying`]);
//! - the hooks: a thread joining its job at its retype and leaving it at
//!   its zombify, a job's zombie draining its end, a memory endpoint's copy
//!   and a piece's binding unbinding ([`drain`], [`unbind_memory_endpoint`],
//!   [`unbind_piece`]);
//! - [`ops`]: the job and job-memory capabilities' operations, which
//!   [`syscall`] decodes for the test trap now and C17's entry table later;
//! - [`memreq`]: memory requests' effects on threads, endpoints and work
//!   lists (K51).
//!
//! **The root job** is a boot object: its record is a boot page
//! ([`crate::vm::pool`]), its original capability is in the originals
//! page, slot 20, and root slot 7 holds a copy ([`crate::cap::boot`]), so
//! the root server deleting slot 7 never makes its zombie, and it is never
//! destroyed (ADR 0058, rule 1). Its limit is unlimited and its share is
//! the whole of each core. Ending, stopping, resuming it, and setting its
//! limit or share, are refused.
//!
//! **Who pays** for every page is the job of the untyped memory an object
//! was made from (ADR 0057, rule 1): an untyped capability names its job
//! (`kcap::cap::Cap::untyped_job`), and boot untyped memory is the root
//! job's. A thread joins its job at its retype, a scheduling context
//! counts against its job's share from its retype (K14), and an address
//! space pays for its tables with its job's pages (C15).
//!
//! # Seams for later chunks
//!
//! - **C17:** the system-call numbers of [`syscall`]'s calls, JOB_GIVE_ROOT
//!   among them, and their argument layouts: JOB_CARVE's and JOB_LEND's
//!   giver in x3, JOB_LIST_CHILDREN's run of destination slots in x2 and
//!   its yields' status in x3, JOB_INFO's two bound counts; the `[kernel]`
//!   IDL of the job and job-memory interfaces; the numbers of statuses 19
//!   to 21.
//! - **C17 and C49:** the rest of K62, how a spawner gets a job; a listing
//!   of a job's children yields their job capabilities, which is one way.
//! - **C19:** the root server chooses which boot pieces feed the store
//!   with JOB_GIVE_ROOT and which stay untyped memory (K04), carves its
//!   first jobs' reserved pieces from root-job untyped memory, holds the
//!   root job's job-memory capability, and answers memory requests, lending
//!   from the pool's untyped memory, until C83's memory server does.
//! - **C20:** device pieces for driver jobs (JOB_GIVE_DEVICE).
//! - **C49 and C83:** the process manager and the memory server hold the
//!   ancestors of the pieces they give, and are trusted not to revoke a
//!   running job's reserved pieces (ADR 0058, rule 3); the memory server
//!   splits the pool's untyped memory into pieces and reuses them itself
//!   (K04).

pub mod memreq;
pub mod ops;
pub mod syscall;
#[cfg(aspis_test_build)]
mod tests;

use crate::cap::{DirectSlots, KernelHooks};
use crate::sched::object::Tcb;
use crate::vm::KStore;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::delete::Drain;
use kcap::slot::Mem;
use kipc::msg::Status;
use kjob::{Error, Job};
use kvm::job::{Class, JobMem};

// `kjob` keeps a share for each core the kernel can run, and `kvm`'s
// memory-request record is the 128 bytes `kjob` keeps for it.
const _: () = assert!(kjob::CORES == kirq::MAX_CORES);
const _: () = assert!(kvm::memreq::RECORD_BYTES == kjob::object::REQUEST_BYTES);
const _: () = assert!(kjob::object::REQUEST.is_multiple_of(128));

/// The kernel's store for `kjob` (module docs). Every word it reaches is
/// RAM in the direct map, read-write, under the kernel lock: job records,
/// retyped from untyped memory or the root job's boot page; threads;
/// capability slots; the store's free pages, whose first word links
/// their list; and piece records, in slab pages.
pub struct KJobs;

impl Mem for KJobs {
    fn read(&self, slot: SlotRef) -> [u64; 4] {
        DirectSlots.read(slot)
    }

    fn write(&mut self, slot: SlotRef, words: [u64; 4]) {
        DirectSlots.write(slot, words)
    }

    fn clear(&mut self, pa: u64, len: u64) {
        DirectSlots.clear(pa, len)
    }

    fn corrupt(&self, slot: SlotRef) -> ! {
        DirectSlots.corrupt(slot)
    }

    fn read_word(&self, pa: u64) -> u64 {
        DirectSlots.read_word(pa)
    }

    fn write_word(&mut self, pa: u64, value: u64) {
        DirectSlots.write_word(pa, value)
    }
}

impl kjob::JobStore for KJobs {
    fn delete_unit(&mut self, slot: SlotRef) -> u32 {
        let units = kcap::delete::delete_unit(&mut DirectSlots, &mut KernelHooks, slot);
        // Mapping records whose copies went (C15).
        crate::vm::reap();
        units
    }

    fn stop_changed(&mut self, thread: u64, _stopped: bool) {
        // On another core it is stalled there first; then it goes where it
        // belongs, which the flag decides (`crate::sched::run::eligible`).
        let t = Tcb(thread);
        crate::smp::remote::stall(t);
        crate::sched::run::place(t);
    }

    fn finish_request(&mut self, job: Job) -> (bool, u32) {
        if kvm::memreq::finish_unit(&mut KStore, kvm::Job(job.0)) {
            (true, 1)
        } else {
            (false, kvm::memreq::UNIT_COST)
        }
    }

    fn record_ready(&self, job: Job) -> bool {
        KStore.partial(kvm::Job(job.0), Class::C128) != 0
    }

    fn record(&mut self, job: Job) -> Option<u64> {
        kvm::slab::take(&mut KStore, kvm::Job(job.0), Class::C128)
    }

    fn free_record(&mut self, _job: Job, pa: u64) {
        kvm::slab::give(&mut KStore, pa);
    }
}

/// The root job.
pub fn root() -> Job {
    Job(crate::vm::pool::root_job().0)
}

/// A refusal of `kjob`'s, as a status. A record that breaks an invariant
/// is a kernel bug.
pub fn status(e: Error) -> Status {
    match e {
        Error::NoMemory => Status::NoMemory,
        Error::AtLimit => Status::AtLimit,
        Error::Dying => Status::JobDying,
        Error::TooDeep => Status::TooDeep,
        Error::Busy => Status::Busy,
        Error::Invalid => Status::InvalidArgument,
        Error::Corrupt => panic!("a job's record is corrupt"),
    }
}

/// The job the untyped memory `cap` belongs to: its job field, 0 meaning
/// the root job (ADR 0057, rule 1; K04).
pub fn of_untyped(cap: &Cap) -> Job {
    kjob::accounts::job_of_untyped(cap, root())
}

/// The job of the thread at `t`: the job it joined at its retype. The first
/// thread, a boot object, joined the root job at boot; a thread that
/// joined none counts as the root job's.
pub fn of_thread(t: u64) -> Job {
    match kjob::object::thread_job(&KJobs, t) {
        Job::NONE => root(),
        j => j,
    }
}

/// Whether `job` is `ancestor` or descends from it. Every job descends from
/// [`Job::NONE`], a boot object's.
pub fn same_or_descendant(job: Job, ancestor: Job) -> bool {
    kjob::tree::same_or_descendant(&KJobs, job, ancestor)
}

/// Whether `job`, or an ancestor, is ending or has ended.
pub fn dying(job: Job) -> bool {
    job != Job::NONE && kjob::tree::dying(&KJobs, job)
}

/// The checks a retype or an untyped copy from the untyped capability
/// `cap` makes first (kernel specification, "Job memory"): "job dying"
/// when its job is dying, so an end's work stays bounded, and "busy" from
/// inside a piece being taken back. Anything but untyped memory passes.
pub fn check_untyped(cap: &Cap) -> Result<(), Status> {
    kjob::piece::check_untyped(&KJobs, cap).map_err(status)
}

/// The thread at `t`, just retyped from untyped memory of `job`, joins it
/// (ADR 0057, rule 1; kernel specification, "Suspending a thread"): it
/// starts job-stopped if its job or an ancestor is stopped. Its job isn't
/// dying: [`check_untyped`] refused the retype otherwise.
pub fn thread_made(t: Tcb, job: Job) {
    if let Err(e) = kjob::op::join_thread(&mut KJobs, job, t.0) {
        panic!("thread {:#x} can't join job {:#x}: {e:?}", t.0, job.0);
    }
}

/// The thread at `t` is becoming a zombie: it leaves its job.
pub fn thread_destroyed(t: Tcb) {
    kjob::op::leave_thread(&mut KJobs, t.0);
}

/// One step of the drain of job `ptr`'s zombie: one unit of the node's
/// deferred ends, its own among them, with the units it took (kernel
/// specification, "Ending a job"). [`Drain::Park`] when the step is nested
/// inside a job unit.
pub fn drain(ptr: u64) -> (Drain, u32) {
    match kjob::op::drain(&mut KJobs, root(), Job(ptr)) {
        Ok((kjob::op::Drained::Done, u)) => (Drain::Done, u),
        Ok((kjob::op::Drained::More, u)) => (Drain::More, u),
        Ok((kjob::op::Drained::Park, u)) => (Drain::Park, u),
        Err(e) => panic!("the end of job {ptr:#x} failed: {e:?}"),
    }
}

/// The job whose record holds `slot`.
fn holding(slot: SlotRef) -> Job {
    Job(slot.0 & !(kjob::object::SIZE - 1))
}

/// A job's copy of its memory endpoint, in its slot 1, is being deleted
/// (its unbind step): its memory request, received or not, ends, and its
/// waiters repeat their access (kernel specification, "Memory requests and
/// reclaim"; `kvm::memreq::endpoint_gone`).
pub fn unbind_memory_endpoint(slot: SlotRef) {
    kvm::memreq::endpoint_gone(&mut KStore, kvm::Job(holding(slot).0));
}

/// A piece's binding is being deleted (its unbind step), by a revoke of its
/// giver or of anything above, or by its job's end or a take-back: it
/// leaves its job's tree, and its pages go back to its giver's job
/// (`kjob::piece::unbind`; kernel specification, "Job memory"). Every role
/// is a binding (C16), so the accounts follow a piece out on every path. A
/// binding missing from its job's tree is a kernel bug.
pub fn unbind_piece(slot: SlotRef, cap: &Cap) {
    if let Err(e) = kjob::piece::unbind(&mut KJobs, root(), slot, cap) {
        panic!("the binding in slot {:#x} can't unbind: {e:?}", slot.0);
    }
}

/// The job a scheduling context counts against: the one its untyped memory
/// belonged to at its retype (K14), the root job for the first thread's.
pub fn of_context(job_word: u64) -> Job {
    match job_word {
        0 => root(),
        j => Job(j),
    }
}

/// Checks `kjob`'s invariants over the root job and `jobs`, every other
/// live job of the node (test builds; kernel specification, "Job memory";
/// `kjob::check`): the counting ones, 1 to 7; every job's trees; and the
/// structural one, 8, over every piece binding: in its job's tree, alone
/// at its base, with only its job's or its descendants' untyped memory
/// below it, and below its giver, or what remains above it once the giver
/// is deleted.
#[cfg(aspis_test_build)]
pub fn check(jobs: &[Job]) {
    if let Err(e) = kjob::check::invariants(&mut KJobs, root(), jobs) {
        panic!("the jobs' accounts are broken: {e:?}");
    }
}
