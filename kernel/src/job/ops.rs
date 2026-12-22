// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job and job-memory capabilities' operations (C16; ADR 0058, rules 1
//! to 9; ADR 0049, rule 2; kernel specification, "Job capabilities", K41,
//! K53, K62), on capabilities and slots the caller has looked up:
//! [`super::syscall`] decodes them from the test trap's registers, and the
//! in-QEMU tests call them directly.
//!
//! **Rights** (kernel specification, "Rights by object type"):
//!
//! - a job capability with the read right lists the job's threads and
//!   children as descriptions, lists its pieces, reads its accounts, and
//!   asks whether untyped memory is its own ([`Need::Read`]);
//! - with the write right it does everything else: makes children, and
//!   carves into them and sets their limits and shares, naming each child
//!   by its job capability, since these draw on this job's own reservation,
//!   limit and share (ADR 0058, rules 1, 4 and 9; [`child_of`]); lends and
//!   takes back; gives device pieces; sets the memory endpoint; stops,
//!   resumes and ends; yields thread, address-space and child-job
//!   capabilities from a listing (K41); derives a job-memory capability;
//!   and, on the root job, gives it boot pieces ([`Need::Write`], which
//!   job memory gives too: [`Need::Memory`]);
//! - a job-memory capability lends (as the target, or as the pool when it
//!   names the root job), takes back, reads accounts and lists pieces,
//!   answers memory requests and, when it names the root job, gives it boot
//!   pieces, and nothing else, which is "wrong kind" (K53; [`Need::Memory`],
//!   [`Need::Accounts`]).
//!
//! Every refusal comes before any change to the job named. A long
//! operation first helps the node's deferred ends along, as every job
//! operation does (`kjob::op::run`), so a call it then refuses may still
//! have done that work for other jobs. A refusal of `kjob`'s maps to a
//! status ([`super::status`]): "job dying", "at limit" and "too deep" are
//! C16's statuses 19 to 21, which C17a's status catalog numbered for good
//! (K30).

use super::{KJobs, root, status};
use crate::cap::{self, DirectSlots};
use crate::sched::object::{Tcb, flag};
use crate::vm::KStore;
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, JOB_MEMORY_ENDPOINT_SLOT};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kipc::msg::Status;
use kjob::accounts::{self, Accounts};
use kjob::object;
use kjob::op::Want;
use kjob::piece::Source;
use kjob::{Job, Unit};

/// The authority an operation needs (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// A job capability with the read right.
    Read,
    /// A job capability with the read right, or job memory: accounts and
    /// pieces.
    Accounts,
    /// A job capability with the write right, or job memory: lend, take
    /// back, answer and give the root job a boot piece.
    Memory,
    /// A job capability with the write right.
    Write,
}

/// The job the capability `cap` names, if it gives the authority `need`.
pub fn job_of(cap: &Cap, need: Need) -> Result<Job, Status> {
    match *cap {
        Cap::Null => Err(Status::InvalidCapability),
        Cap::Job { ptr, rights } => {
            let right = match need {
                Need::Read | Need::Accounts => Rights::READ,
                Need::Memory | Need::Write => Rights::WRITE,
            };
            if rights.contains(right) {
                Ok(Job(ptr))
            } else {
                Err(Status::MissingRight)
            }
        }
        Cap::JobMemory { ptr } if matches!(need, Need::Accounts | Need::Memory) => Ok(Job(ptr)),
        _ => Err(Status::WrongKind),
    }
}

/// The job the capability `child` names, which must be a child of the job
/// that `parent` names with the write right: carving, a child's limit and
/// a child's share draw on the parent's reservation, limit and share, so
/// they need the parent's authority, as making the child does (ADR 0058,
/// rules 1, 3, 4 and 9; ADR 0048, rule 1; ADR 0049, rule 2). The child's
/// capability only names it, with any rights. "Invalid argument" for a job
/// that isn't the parent's child.
pub fn child_of(parent: &Cap, child: &Cap) -> Result<Job, Status> {
    let p = job_of(parent, Need::Write)?;
    let c = match *child {
        Cap::Job { ptr, .. } => Job(ptr),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    if !object::is_live(&KJobs, c) {
        return Err(Status::JobDying);
    }
    if object::parent(&KJobs, c) != p {
        return Err(Status::InvalidArgument);
    }
    Ok(c)
}

/// Refuses a job that isn't live, or is dying.
fn live(job: Job) -> Result<(), Status> {
    if !object::is_live(&KJobs, job) || super::dying(job) {
        return Err(Status::JobDying);
    }
    Ok(())
}

/// The pages of the piece the giver's untyped capability in `giver` would
/// make: its size. Anything else makes none, and `kjob` refuses it.
fn giver_pages(giver: SlotRef) -> u64 {
    match cap::cap(giver) {
        Cap::Untyped { bits, .. } => 1 << bits.saturating_sub(12),
        _ => 0,
    }
}

/// JOB_CHILD: makes a child of the job `parent` names, with `limit` pages,
/// retyping its 2 KiB record from the RAM untyped capability in `ut` into
/// the empty slot `dst` (ADR 0058, rule 1). The untyped memory must be the
/// parent's own, so the child's record is charged where the parent pays;
/// the manager should use untyped memory it alone holds. Refused with "job
/// dying", "too deep" past depth 32, and "invalid argument" for a limit
/// above the parent's or another job's untyped memory. The retype's reset
/// is long: at a preemption point it returns [`Preempted`], having made
/// progress, and is made again.
pub fn make_child<P: Pending>(
    parent: &Cap,
    ut: SlotRef,
    dst: SlotRef,
    limit: u64,
    budget: &mut Budget<P>,
) -> Result<Result<Job, Status>, Preempted> {
    let checked = (|| -> Result<Job, Status> {
        let parent = job_of(parent, Need::Write)?;
        let u = cap::cap(ut);
        match u {
            Cap::Untyped { device: false, .. } => {}
            Cap::Untyped { .. } => return Err(Status::NotRam),
            Cap::Null => return Err(Status::InvalidCapability),
            _ => return Err(Status::WrongKind),
        }
        super::check_untyped(&u)?;
        live(parent)?;
        if super::of_untyped(&u) != parent {
            return Err(Status::InvalidArgument);
        }
        if object::get(&KJobs, parent, object::DEPTH) + 1 > kjob::MAX_DEPTH {
            return Err(Status::TooDeep);
        }
        if limit > object::get(&KJobs, parent, object::LIMIT) {
            return Err(Status::InvalidArgument);
        }
        if !kcap::slot::is_empty(&DirectSlots, dst) {
            return Err(Status::Busy);
        }
        Ok(parent)
    })();
    let parent = match checked {
        Ok(p) => p,
        Err(s) => return Ok(Err(s)),
    };
    let child = match kcap::ops::retype_job(&mut DirectSlots, ut, dst, budget) {
        Ok(Cap::Job { ptr, .. }) => Job(ptr),
        Ok(c) => panic!("a job's retype made {c:x?}"),
        Err(kcap::ops::Error::Preempted) => return Err(Preempted),
        Err(e) => return Ok(Err(crate::vm::syscall::retype_status(e))),
    };
    // Checked above, under the kernel lock: it can't be refused now.
    if let Err(e) = accounts::make_child(&mut KJobs, parent, child, limit) {
        panic!(
            "a child of {:#x} was refused after its checks: {e:?}",
            parent.0
        );
    }
    Ok(Ok(child))
}

/// JOB_CARVE: moves `pages` of the reservation of the job `parent` names
/// into its child that `child` names, as free pages, or, with `piece`, an
/// object piece made from the giver's untyped capability in the first slot
/// given, whose process capability goes into the empty second slot (ADR
/// 0058, rule 3; kernel specification, "Job memory"). The giver is
/// untyped memory of the parent, inside one of its reserved pieces, or
/// root-job untyped memory for a child of the root job; it is exactly the
/// piece's size, 2^12 to 2^26 bytes, with nothing derived from it.
/// Returns the pages moved.
pub fn carve(
    parent: &Cap,
    child: &Cap,
    piece: Option<(SlotRef, SlotRef)>,
    pages: u64,
) -> Result<u64, Status> {
    let job = child_of(parent, child)?;
    match piece {
        None => accounts::carve_pages(&mut KJobs, job, pages)
            .map(|()| pages)
            .map_err(status),
        Some((giver, dst)) => {
            let p = giver_pages(giver);
            kjob::piece::give(&mut KJobs, root(), job, Source::Carve, giver, dst)
                .map(|_| p)
                .map_err(status)
        }
    }
}

/// JOB_LEND: lends `pages` from the pool, which `pool` names (the root
/// job's job-memory or write job capability), to the job `target` names,
/// as free pages, or, with `piece`, as an object piece made from the
/// pool's untyped memory, root-job untyped memory of the piece's size in
/// the first slot given, with its process capability in the empty second;
/// counted as borrowed (ADR 0058, rule 4). Returns the pages moved.
pub fn lend(
    pool: &Cap,
    target: &Cap,
    piece: Option<(SlotRef, SlotRef)>,
    pages: u64,
) -> Result<u64, Status> {
    if job_of(pool, Need::Memory)? != root() {
        return Err(Status::InvalidArgument);
    }
    let job = job_of(target, Need::Memory)?;
    match piece {
        None => accounts::lend_pages(&mut KJobs, root(), job, pages)
            .map(|()| pages)
            .map_err(status),
        Some((giver, dst)) => {
            let p = giver_pages(giver);
            kjob::piece::give(&mut KJobs, root(), job, Source::Lend, giver, dst)
                .map(|_| p)
                .map_err(status)
        }
    }
}

/// JOB_TAKE_BACK of pages: moves up to `pages` of the job's free borrowed
/// pages to the pool, never a reserved page nor what its lent pieces hold
/// (K05, K56). Returns the pages moved.
pub fn take_back_pages(target: &Cap, pages: u64) -> Result<u64, Status> {
    let job = job_of(target, Need::Memory)?;
    if object::is_root(&KJobs, job) {
        return Err(Status::InvalidArgument);
    }
    Ok(accounts::take_back_pages(&mut KJobs, root(), job, pages))
}

/// Runs `want` on `job` to its end, one unit at a time under `budget`: at
/// a preemption point it returns [`Preempted`], with the progress in the
/// job's op record, and the call is made again (K23).
fn run_op<P: Pending>(
    job: Job,
    want: Want,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    loop {
        match kjob::op::run_units(&mut KJobs, root(), job, want) {
            Ok((Unit::Done, _)) => return Ok(Ok(())),
            // A unit's cost counts the work it did: a deletion that ended
            // waits, or a memory-request waiter (K22).
            Ok((Unit::More, units)) => budget.tick(units)?,
            Err(e) => return Ok(Err(status(e))),
        }
    }
}

/// JOB_TAKE_BACK of a piece: takes the borrowed piece at `base` back from
/// the job `target` names, once nothing but untyped capabilities derive
/// from it, whatever their watermark, else "busy" with nothing deleted; its
/// binding's deletion returns it to the pool's untyped memory, its giver,
/// whose next retype resets it (kernel specification, "Job memory"; K06).
/// A page-aligned base where the job holds no piece succeeds at once: the
/// piece is already back. A long operation.
pub fn take_back_piece<P: Pending>(
    target: &Cap,
    base: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let job = match job_of(target, Need::Memory) {
        Ok(j) => j,
        Err(s) => return Ok(Err(s)),
    };
    run_op(job, Want::TakeBack(base), budget)
}

/// JOB_STOP, JOB_RESUME and JOB_END: `want` on the job `job` names, a long
/// operation (kernel specification, "Ending a job", "Suspending a thread").
/// The root job refuses them.
pub fn run<P: Pending>(
    job: &Cap,
    want: Want,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let job = match job_of(job, Need::Write) {
        Ok(j) => j,
        Err(s) => return Ok(Err(s)),
    };
    run_op(job, want, budget)
}

/// A piece, as JOB_LIST_PIECES describes it in two words: its base, then
/// its size in bits, its role (1 reserved, 2 borrowed, 3 device) shifted by
/// 8, and whether it is certainly empty shifted by 16.
pub fn piece_words(d: &kjob::piece::Desc) -> [u64; 2] {
    let role = match d.role {
        kcap::cap::Piece::Reserved => 1,
        kcap::cap::Piece::Borrowed => 2,
        kcap::cap::Piece::Device => 3,
    };
    [
        d.base,
        u64::from(d.bits) | role << 8 | u64::from(d.empty) << 16,
    ]
}

/// JOB_LIST_PIECES: the job's pieces from base address `cursor` on, at most
/// `out.len()`, as [`piece_words`]. Returns how many, and the next cursor,
/// 0 at the end.
pub fn list_pieces(job: &Cap, cursor: u64, out: &mut [[u64; 2]]) -> Result<(usize, u64), Status> {
    let job = job_of(job, Need::Accounts)?;
    let mut n = 0;
    let next = kjob::piece::list(&KJobs, job, cursor, out.len() as u64, |d| {
        out[n] = piece_words(&d);
        n += 1;
    });
    Ok((n, next))
}

/// JOB_GIVE_DEVICE: moves the device untyped capability in `dev`, of at
/// most 2^26 bytes with nothing derived from it, into a device piece of the
/// job `job` names, and puts the process's copy in the empty slot `dst`
/// (kernel specification, "Job memory"). The capability is the root job's
/// or of an ancestor of the job, so device pieces nest along the job tree;
/// it is refused "too deep" past `kjob::piece::MAX_DEVICE_DEPTH`, and "job
/// dying" from a dying job's memory, as every move of untyped memory is. No
/// count changes: device memory counts against no reservation or limit
/// (ADR 0058, rule 2).
pub fn give_device(job: &Cap, dev: SlotRef, dst: SlotRef) -> Result<(), Status> {
    let job = job_of(job, Need::Write)?;
    match cap::cap(dev) {
        Cap::Untyped { device: true, .. } => {}
        Cap::Untyped { .. } => return Err(Status::InvalidArgument),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    }
    if kcap::slot::read(&DirectSlots, dev).cap.is_binding() {
        return Err(Status::InvalidArgument);
    }
    kjob::piece::give_device(&mut KJobs, job, dev, dst)
        .map(|_| ())
        .map_err(status)
}

/// JOB_SET_LIMIT: the limit of the child that `child` names, set by its
/// parent, which `parent` names (ADR 0058, rule 4: "a child's limit, which
/// its parent sets"). Refused below what the child's subtree holds, above
/// the parent's limit, below one of the child's children's, and on the
/// root job, which is no job's child.
pub fn set_limit(parent: &Cap, child: &Cap, limit: u64) -> Result<(), Status> {
    let job = child_of(parent, child)?;
    accounts::set_limit(&mut KJobs, job, limit).map_err(status)
}

/// JOB_SET_SHARE: the share of `core` of the child that `child` names,
/// `budget_us` in `period_us`, carved from its parent's, which `parent`
/// names (ADR 0058, rules 8 and 9; K13); a period of 0 is no share.
/// Refused "at limit" past the parent's share or below what the child's
/// contexts and children use; "invalid argument" on the root job, for a
/// core past the last, for a budget or a period outside a context's limits
/// (`ksched::time::check_limits`), or when the parent's new sum would need
/// too fine a fraction (`ksched::share`'s module docs); "job dying" while
/// the child or an ancestor is dying.
pub fn set_share(
    parent: &Cap,
    child: &Cap,
    core: u64,
    budget_us: u64,
    period_us: u64,
) -> Result<(), Status> {
    let job = child_of(parent, child)?;
    if core >= kjob::CORES as u64 {
        return Err(Status::InvalidArgument);
    }
    // A share is held to a context's limits: the platform's shortest budget
    // among them (K94).
    let (timing, clock) = (crate::sched::boot::timing(), crate::sched::run::clock());
    if period_us != 0 && ksched::time::check_limits(timing, clock, budget_us, period_us).is_err() {
        return Err(Status::InvalidArgument);
    }
    if period_us == 0 && budget_us != 0 {
        return Err(Status::InvalidArgument);
    }
    kjob::share::set(&mut KJobs, job, core as usize, budget_us, period_us).map_err(status)
}

/// JOB_SET_MEMORY_EP: the job's memory endpoint, a copy of the badged
/// endpoint capability in `ep`, with the write right, kept in the job's
/// slot 1 as a binding; `None` unsets it (ADR 0058, rule 6). One marked
/// calls-only is refused: a memory request is no call (C18). Deleting the
/// old copy ends its request, received or not, and its waiters repeat
/// their access (`super::unbind_memory_endpoint`), so a manager replacing a
/// dead memory server recovers them. The deletion is long: at a
/// preemption point it returns [`Preempted`], and the call is made again.
pub fn set_memory_endpoint<P: Pending>(
    job: &Cap,
    ep: Option<SlotRef>,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let checked = (|| -> Result<Job, Status> {
        let job = job_of(job, Need::Write)?;
        live(job)?;
        if let Some(e) = ep {
            match cap::cap(e) {
                Cap::Endpoint {
                    ptr, rights, badge, ..
                } => {
                    if !rights.contains(Rights::WRITE) {
                        return Err(Status::MissingRight);
                    }
                    if badge == 0 || crate::ipc::endpoint::is_calls_only(ptr) {
                        return Err(Status::InvalidArgument);
                    }
                }
                Cap::Null => return Err(Status::InvalidCapability),
                _ => return Err(Status::WrongKind),
            }
            if kcap::slot::read(&DirectSlots, e).depth == kcap::slot::MAX_DEPTH {
                return Err(Status::InvalidArgument);
            }
        }
        Ok(job)
    })();
    let job = match checked {
        Ok(j) => j,
        Err(s) => return Ok(Err(s)),
    };
    let slot = SlotRef(job.0).offset(JOB_MEMORY_ENDPOINT_SLOT);
    if !kcap::slot::is_empty(&DirectSlots, slot) {
        cap::delete_with(slot, budget)?;
    }
    if let Some(e) = ep {
        kcap::ops::bind_copy(&mut DirectSlots, e, slot, Binding::MemoryEndpoint)
            .unwrap_or_else(|err| panic!("can't bind a memory endpoint after its checks: {err:?}"));
    }
    Ok(Ok(()))
}

/// A thread, as JOB_LIST_THREADS describes it in two words: its join
/// number; then its flags (bit 0 job-stopped, bit 1 suspended, bit 2 has an
/// address space), its wait (bits 8 to 15) and the core it last ran on or
/// is queued on (bits 16 to 23).
pub fn thread_words(t: Tcb, join: u64) -> [u64; 2] {
    let s = t.state();
    let flags = u64::from(t.job_stopped())
        | u64::from(s.flags & flag::RESUMED == 0) << 1
        | u64::from(matches!(t.slot_cap(2), Cap::AddressSpace { .. })) << 2;
    [
        join,
        flags | u64::from(s.wait) << 8 | u64::from(s.core) << 16,
    ]
}

/// The descendant of the job `job` names that `path` names: a join number
/// per level, from its children down; an empty path names the job (K41).
fn resolve(job: Job, path: &[u64]) -> Result<Job, Status> {
    kjob::tree::resolve(&KJobs, job, path.iter().copied()).map_err(status)
}

/// A listing's refusal to yield a capability, as the yields' status: a
/// full destination is "busy"; a thread or child whose anchor is gone, or
/// holds its zombie, is "object destroyed"; a child whose anchor is a
/// job-memory capability is "wrong kind" (K41).
fn yield_status(e: kcap::ops::Error) -> Status {
    match e {
        kcap::ops::Error::DestNotEmpty => Status::Busy,
        kcap::ops::Error::WrongKind => Status::WrongKind,
        kcap::ops::Error::Empty => Status::ObjectDestroyed,
        _ => Status::InvalidArgument,
    }
}

/// What a listing did: how many it listed, the next cursor (0 at
/// the end), and the first refusal of a capability it was to yield, ok if
/// none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub count: usize,
    pub next: u64,
    pub yielded: Status,
}

/// JOB_LIST_THREADS: the threads of the job at `path` below the job `job`
/// names, from join number `cursor` on, at most `out.len()`, as
/// [`thread_words`] (ADR 0058, rule 9; K41), with the read right. With
/// `dsts`, which needs the write right as well, each listed thread's
/// capability is also yielded into `dsts[i]`, a sibling inserted before
/// the thread's anchor (`kcap::ops::list_thread`), with every right; a
/// thread whose anchor is gone or holds its zombie yields none. With `spaces`, which needs the
/// write right too, each listed thread's address space, if it has one, is
/// yielded into `spaces[i]`: a child of the thread's own copy in its slot
/// 2, with that copy's rights, as listing mappings yields a mapping's
/// object from its record's copy (K42), so revoking the space's capability
/// the thread was configured with reaches it. The first refusal of either
/// is reported, the listing going on. A dying job, or one below a dying
/// ancestor, yields nothing: "job dying", since every capability yielded
/// is one more for its end to delete.
pub fn list_threads(
    job: &Cap,
    path: &[u64],
    cursor: u64,
    out: &mut [[u64; 2]],
    dsts: Option<&[SlotRef]>,
    spaces: Option<&[SlotRef]>,
) -> Result<Listed, Status> {
    let yields = dsts.is_some() || spaces.is_some();
    // The descriptions need the read right, and yields the write right as
    // well (kernel specification, "Job capabilities").
    let j = job_of(job, Need::Read)?;
    if yields {
        job_of(job, Need::Write)?;
    }
    let j = resolve(j, path)?;
    for d in [dsts, spaces].into_iter().flatten() {
        if d.len() < out.len() {
            return Err(Status::InvalidArgument);
        }
    }
    if yields && super::dying(j) {
        return Err(Status::JobDying);
    }
    let mut n = 0;
    let mut found = [0u64; 64];
    let max = out.len().min(found.len());
    let next = kjob::list::threads(&KJobs, j, cursor, max as u64, |t, join| {
        out[n] = thread_words(Tcb(t), join);
        found[n] = t;
        n += 1;
    });
    let mut yielded = Status::Ok;
    let mut refused = |e: kcap::ops::Error| {
        if yielded == Status::Ok {
            yielded = yield_status(e);
        }
    };
    for (i, &t) in found[..n].iter().enumerate() {
        if let Some(d) = dsts
            && let Err(e) = kcap::ops::list_thread(&mut DirectSlots, t, d[i], Rights::ALL)
        {
            refused(e);
        }
        if let Some(sp) = spaces
            && matches!(Tcb(t).slot_cap(2), Cap::AddressSpace { .. })
            && let Err(e) = kcap::ops::mint(
                &mut DirectSlots,
                Tcb(t).slot(2),
                sp[i],
                Rights::ALL,
                kcap::ops::MintData::None,
            )
        {
            refused(e);
        }
    }
    Ok(Listed {
        count: n,
        next,
        yielded,
    })
}

/// A child, as JOB_LIST_CHILDREN describes it in seven words: its join
/// number, depth, flags, reservation, borrowed pages, limit and what its
/// subtree holds.
pub fn child_words(c: &kjob::list::Child) -> [u64; 7] {
    [
        c.join,
        c.depth,
        c.flags,
        c.accounts.reserved,
        c.accounts.borrowed,
        c.accounts.limit,
        c.accounts.subtree,
    ]
}

/// JOB_LIST_CHILDREN: the children of the job at `path` below the job `job`
/// names, from join number `cursor` on, at most `out.len()`, as
/// [`child_words`] (ADR 0058, rule 9; ADR 0049, rule 4; K41). With `dsts`,
/// which needs the write right as well as the read right, as a thread
/// listing's yields do, each listed child's job capability is also
/// yielded into `dsts[i]` (`kcap::ops::list_job`): a sibling inserted just
/// before the child's anchor, its first capability, normally the one
/// JOB_CHILD returned, at the anchor's depth under the anchor's parent, the
/// untyped memory the child's record was made from. Its rights are `job`'s masked by the
/// anchor's, so a listing never widens what the child's manager was given.
/// Revoking anything the anchor derives from reaches it, the parent's end
/// among them when the record lies in the parent's memory; revoking `job`
/// doesn't, and neither does the child's own end, after which it names an
/// ended job, as the manager's own capability does.
///
/// A child yields none, the listing going on and the first refusal being
/// reported, when its own end has begun ("job dying"), or when its anchor
/// isn't a job capability: a job-memory capability, which a job capability
/// placed before it would widen, or the job's zombie ("wrong kind" and
/// "object destroyed", as a thread listing reports). A dying job, or one
/// below a dying ancestor, yields nothing: "job dying", since every
/// capability yielded is one more for its end to delete.
pub fn list_children(
    job: &Cap,
    path: &[u64],
    cursor: u64,
    out: &mut [[u64; 7]],
    dsts: Option<&[SlotRef]>,
) -> Result<Listed, Status> {
    // The descriptions need the read right, and yields the write right as
    // well (kernel specification, "Job capabilities").
    let j = job_of(job, Need::Read)?;
    if dsts.is_some() {
        job_of(job, Need::Write)?;
    }
    let j = resolve(j, path)?;
    if let Some(d) = dsts {
        if d.len() < out.len() {
            return Err(Status::InvalidArgument);
        }
        if super::dying(j) {
            return Err(Status::JobDying);
        }
    }
    // `job_of` gave the authority asked, so `job` is a job capability.
    let rights = match *job {
        Cap::Job { rights, .. } => rights,
        _ => Rights::NONE,
    };
    let mut n = 0;
    let mut found = [Job::NONE; 64];
    let max = out.len().min(found.len());
    let next = kjob::list::children(&KJobs, j, cursor, max as u64, |c| {
        out[n] = child_words(&c);
        found[n] = c.job;
        n += 1;
    });
    let mut yielded = Status::Ok;
    if let Some(d) = dsts {
        for (i, &c) in found[..n].iter().enumerate() {
            // `j` isn't dying, so a dying child's end is its own.
            let r = if super::dying(c) {
                Err(Status::JobDying)
            } else {
                kcap::ops::list_job(&mut DirectSlots, c.0, d[i], rights)
                    .map(|_| ())
                    .map_err(yield_status)
            };
            if let Err(s) = r
                && yielded == Status::Ok
            {
                yielded = s;
            }
        }
    }
    Ok(Listed {
        count: n,
        next,
        yielded,
    })
}

/// What JOB_INFO reads.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub accounts: Accounts,
    /// The largest limit among its children, 0 if it has none.
    pub max_child_limit: u64,
    /// Its flags (`kjob::object`).
    pub flags: u64,
    /// Its share of each core, budget and period.
    pub shares: [(u64, u64); kjob::CORES],
}

/// JOB_INFO: the job's accounts, its children's largest limit, its flags
/// and its shares.
pub fn info(job: &Cap) -> Result<Info, Status> {
    let job = job_of(job, Need::Accounts)?;
    Ok(info_of(job))
}

/// [`info`], of `job` itself.
pub fn info_of(job: Job) -> Info {
    let mut shares = [(0, 0); kjob::CORES];
    for (c, s) in shares.iter_mut().enumerate() {
        let sh = kjob::share::share(&KJobs, job, c);
        *s = (sh.budget_us, sh.period_us);
    }
    Info {
        accounts: accounts::accounts(&KJobs, job),
        max_child_limit: kjob::tree::max_child_limit(&KJobs, job),
        flags: object::flags(&KJobs, job),
        shares,
    }
}

/// JOB_DERIVE_MEMORY: a job-memory capability, made from the write job
/// capability in `job` into the empty slot `dst`, as its child, so revoking
/// the manager's capability revokes it (K53).
pub fn derive_memory(job: SlotRef, dst: SlotRef) -> Result<(), Status> {
    kcap::ops::derive_job_memory(&mut DirectSlots, job, dst)
        .map(|_| ())
        .map_err(|e| match e {
            kcap::ops::Error::Empty => Status::InvalidCapability,
            kcap::ops::Error::WrongKind => Status::WrongKind,
            kcap::ops::Error::MissingRight => Status::MissingRight,
            kcap::ops::Error::DestNotEmpty => Status::Busy,
            _ => Status::InvalidArgument,
        })
}

/// MEM_ANSWER: the answer to the paying job's memory request `seq`, given
/// through its job-memory capability (or its write job capability): 1
/// lent, 2 freed, 3 refused. A stale sequence number is "invalid
/// argument", so a late answer never resolves a later request (K51).
pub fn answer(job: &Cap, seq: u64, code: u64) -> Result<(), Status> {
    let job = job_of(job, Need::Memory)?;
    let a = kvm::memreq::Answer::from_code(code).ok_or(Status::InvalidArgument)?;
    let seq = u32::try_from(seq).map_err(|_| Status::InvalidArgument)?;
    kvm::memreq::answer(&mut KStore, kvm::Job(job.0), seq, a)
}

/// JOB_OWNS: whether the untyped memory `ut` is the job's or a descendant's
/// (K62).
pub fn owns(job: &Cap, ut: &Cap) -> Result<bool, Status> {
    let job = job_of(job, Need::Read)?;
    match ut {
        Cap::Untyped { .. } => Ok(super::same_or_descendant(super::of_untyped(ut), job)),
        Cap::Null => Err(Status::InvalidCapability),
        _ => Err(Status::WrongKind),
    }
}

/// JOB_GIVE_ROOT: moves the RAM untyped capability in `ut`, a boot piece
/// with nothing derived from it, into the node's store, as the root job's
/// free and reserved pages (kernel specification, "Job memory"). Only the
/// root job's write capability or its job memory does it (ADR 0074, rule
/// 3): any other job is "invalid argument". A used piece is reset first,
/// which is long: at a preemption point it returns [`Preempted`], with the
/// progress in the piece's watermark, and the call is made again
/// (`crate::vm::pool::give_piece`; C19a).
pub fn give_root<P: Pending>(
    job: &Cap,
    ut: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    match job_of(job, Need::Memory) {
        Ok(j) if j == root() => crate::vm::pool::give_piece(ut, budget),
        Ok(_) => Ok(Err(Status::InvalidArgument)),
        Err(s) => Ok(Err(s)),
    }
}
