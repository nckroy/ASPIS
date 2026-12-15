// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A process's manager, as a debugger's (ADR 0061, rule 4; kernel
//! specification, "Software breakpoints in a private clone", K71; C70).
//!
//! Rule 4 puts the policy in the manager, not the kernel: the manager
//! holds each process's address-space capability and reaches its threads
//! through its job, and it decides what a debugger gets. This module is
//! the manager's side of a debug session, over what [`Process`] keeps:
//! the address space, the executable's read-only copy and its code
//! segments, and the process's own job ([`Begin::own_job`]). Every
//! function takes only the [`Process`], never a job: the kernel can't
//! tell whether two capabilities name one object (kernel specification
//! K11), so only a job made for the process alone names exactly its
//! threads. A process spawned without one is refused,
//! [`DebugError::NoOwnJob`].
//!
//! - [`stop`] and [`resume`]: `job/stop` and `job/resume` on the own job.
//! - [`threads`]: each thread of the own job, with every right, and its
//!   address space, yielded by `job/list_threads` (K41).
//! - [`attach`]: stops the process, records which threads are suspended
//!   now and which have a fault delivered now, as two records, and, for a
//!   session that may write,
//!   replaces each code mapping with a private read-through clone of the
//!   executable, then resumes it. A failure undoes what it did; if the
//!   undo fails too, it gives the session back ([`AttachError`]).
//! - [`debug_copies`]: the copies a debugger works through, derived in
//!   the manager's own space, with the rights rule 4 gives. No function
//!   here sends them to another process: that hand-out comes with the
//!   process manager (C49), behind the policy decision point's decision
//!   (C32).
//! - [`detach`]: undoes the session in eight steps. If one fails, it
//!   gives back what it couldn't remove ([`DetachError`]).
//!
//! **The private clone** (K71). A session that may write gets one
//! read-through clone of the immutable executable per code mapping, over
//! the whole mapping, made eagerly at attach. A clone of an immutable
//! object copies nothing until a page is written, so the whole mapping
//! costs one object record, and a frame for each page a breakpoint is
//! written into. It is made from [`Process::executable`], the manager's
//! own copy, never from a capability a listing yielded: attach's unmap of
//! the original mapping revokes that mapping's copy and everything listed
//! from it, which would cut such a clone (K78). Its record and its frames
//! come from untyped memory of the process's own job, which the caller
//! gives at attach and gets back, with nothing derived from it, at
//! detach. It is mapped read-only and executable, with the original's
//! fetch timeout; the kernel's debugger write is the only way code gets
//! into it (`address_space/write_memory`, with the clone's capability),
//! which makes the instructions coherent, so a debugger must never write
//! code through a mapping of its own. A debugger's copy of the clone has
//! the write right alone, and a copy a listing yields from the clone's
//! read-only executable mapping has read alone, so it can't map the clone
//! writable either. Refused, with
//! nothing changed: a process with no code, a code segment that is an
//! anonymous clone, which no ASPIS link makes, one inside the kernel
//! interface library's code (ADR 0059, rule 3), a code mapping that is no
//! longer the executable's, and one of a mutable object.
//!
//! **Detach** runs, in order: 1. stop; 2. revoke every copy
//! [`debug_copies`] made, first, so a debugger acting meanwhile can't
//! undo a later step: set a breakpoint, a step or a suspend after step 6,
//! make itself the fault or timeout endpoint again after step 4, or list the
//! restored code mapping after step 3; 3. in a session that may write,
//! unmap each clone and map the executable's range back in its place,
//! with the same fetch timeout; 4. set each thread's fault and timeout
//! endpoints to the ones given ([`Handlers`]), or none: a fault still
//! queued on the debugger's endpoint is withdrawn, the thread suspended
//! and the fault logged (K50); 5. cancel
//! each delivered fault, unless the thread had one delivered at attach:
//! the debugger holds it, and once resumed the thread runs the faulting
//! instruction again, now from the immutable code, so a `brk` the
//! debugger wrote is gone; 6. clear every hardware breakpoint and
//! watchpoint slot and single steps on every thread, then resume every
//! thread suspended now, unless it was suspended at attach: the
//! debugger's suspends and step 4's withdrawals; 7. destroy each clone,
//! so its memory has nothing derived from it; 8. resume. The two records
//! are kept apart, so a thread suspended at attach that the debugger
//! resumed and then held a fault of still has that fault canceled, and a
//! thread with a fault delivered at attach whose next fault step 4
//! withdrew is still resumed. Two cases stay open, for C49 (kernel
//! specification K84): a thread with a fault delivered at attach,
//! answered during the session, and with a new one delivered to the
//! debugger at detach keeps it, since a thread's state doesn't say where
//! a delivered fault went; and a thread the process suspended itself
//! during the session is resumed at step 6 too, since the manager can't
//! tell who suspended it. Every step runs even if one
//! fails, and the first failure is returned, with the session if it
//! still holds a clone or a copy: the caller detaches it again.
//!
//! **What stays open** (kernel specification K42, K84): a debugger that listed
//! the address space's mappings with write holds capabilities derived
//! from the mappings' own copies, which revoking its copies doesn't
//! reach. For code mappings the gap closes: attach's unmap revokes
//! everything listed from the original mapping, and detach's unmap and the
//! clone's destruction everything listed from the clone; detach revokes
//! the debugger's copies before it maps the original back, so the
//! debugger can't list the restored mapping. For every other
//! mapping the manager holds no capability to map the object again, so it
//! can't close the gap by unmapping and mapping again; closing it needs a
//! record. And a thread copy's write right also sets a thread's root
//! CNode and address space, IPC buffer, bound eventcount, priorities and
//! scheduling context; each binding derives from the capability the
//! debugger presented, so revoking the copy doesn't undo it, and detach
//! resets only the fault and timeout endpoints (K84, open for C49).
//! Detach sets those endpoints to [`Handlers`] on every thread, so an
//! endpoint the process set on a thread itself isn't restored: no call
//! reads a thread's endpoints back (K84). And the address space's copy
//! with write also maps and unmaps: in a session that may write, a
//! debugger can map an object of its own into the process, executable
//! too, or unmap one of the process's mappings. A mapping it made derives
//! from the memory capability it presented, so revoking the space's copy
//! doesn't remove it, and the debugger keeps writing that object after
//! detach, which puts back only the code mappings (K84, open for C49).
//! Before M4 no debugger gets a capability from a manager at all.
//!
//! The capabilities here live in the slots the caller passes, which must
//! be the spawner's own ([`crate::Spawner::slots`]): copies are named by
//! their depth-64 addresses from that root.

use aspis_elf::MAX_LOADS;
use aspis_interfaces::aspis::kernel::{
    address_space::v1 as space, cnode::v1 as cnode, job::v1 as job, memory::v1 as memory,
    thread::v1 as thread,
};
use aspis_rt::kernel::{AddressSpace, CNode, Endpoint, Job, Memory, Thread, Untyped};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::Piece;
use idl_rt::error::ErrorKind;
use idl_rt::kernel::Slot;

use crate::{
    CNodeError, CodeSegment, JobError, KernelError, MemoryError, Process, SpaceError, ThreadError,
    by_address, delete, map, rights,
};

/// The most threads [`attach`] records as suspended, and the most it
/// records with a fault delivered.
pub const MAX_RECORDED: usize = 32;

/// The most thread copies [`debug_copies`] makes.
pub const MAX_THREAD_COPIES: usize = 32;

/// The threads one `job/list_threads` call lists, and the slots each of
/// its two yield runs takes (`aspis.kernel.job`'s `list_threads`).
const LISTED: u64 = 16;

/// A listed thread's state word: it has an address space (bit 2).
const HAS_SPACE: u64 = 1 << 2;

/// A listed mapping's flags word (`aspis.kernel.address_space`'s
/// `mapping`; kvm's `mapping::listed`): the rights in bits 0 to 2,
/// immutable in bit 8, a destroyed object in bit 9 and one still being
/// made in bit 10.
mod listed {
    pub const RIGHTS: u64 = 0b111;
    pub const IMMUTABLE: u64 = 1 << 8;
    pub const DESTROYED: u64 = 1 << 9;
    pub const BEING_MADE: u64 = 1 << 10;
}

/// The most hardware breakpoint and watchpoint slots a thread has (K70).
const BREAKPOINTS: u8 = 6;
const WATCHPOINTS: u8 = 4;

/// Why a debug function failed.
#[derive(Clone, Debug, PartialEq)]
pub enum DebugError {
    /// The process was spawned without a job of its own
    /// ([`crate::Begin::own_job`]), so no job names exactly its threads
    /// (module docs).
    NoOwnJob,
    /// The process has a session already: detach it first.
    Attached,
    /// More than [`MAX_RECORDED`] threads to record in one of attach's
    /// records, or more
    /// than [`MAX_THREAD_COPIES`] to copy. Nothing is left changed, and an
    /// attach resumes the job.
    SessionFull,
    /// [`debug_copies`] ran for the session already.
    CopiesMade,
    /// The clone's memory isn't the process's own job's (K62).
    NotJobMemory,
    /// The process has no executable segment to clone.
    NoCode,
    /// An executable segment is an anonymous clone, which a private clone
    /// can't replace.
    AnonymousCode,
    /// An executable segment lies in the kernel interface library's code,
    /// which only hardware breakpoints reach (ADR 0061, rule 4).
    LibraryCode,
    /// A code mapping is of a mutable object.
    MutableCode,
    /// A code mapping is no longer the executable's as spawn mapped it:
    /// the process unmapped or replaced it.
    CodeReplaced,
    /// A listing yielded no capability for a thread: the error code the
    /// kernel reported for its yields.
    NotYielded(u16),
    /// The caller's slots are full, or don't give a run of 32 slots with
    /// consecutive addresses for a listing's yields.
    NoSlots,
    /// A kernel call failed.
    Kernel(KernelError),
}

impl From<KernelError> for DebugError {
    fn from(e: KernelError) -> DebugError {
        DebugError::Kernel(e)
    }
}

macro_rules! from_kernel {
    ($($t:ty),* $(,)?) => {
        $(impl From<$t> for DebugError {
            fn from(e: $t) -> DebugError {
                DebugError::Kernel(e.into())
            }
        })*
    };
}

from_kernel!(ThreadError, JobError, SpaceError, MemoryError, CNodeError);

/// The process's own job, or [`DebugError::NoOwnJob`].
fn own_job(p: &Process) -> Result<Job, DebugError> {
    p.own_job().ok_or(DebugError::NoOwnJob)
}

/// Stops every thread of the process: `job/stop` on its own job.
pub fn stop(p: &Process) -> Result<(), DebugError> {
    Ok(job::Calls::stop(&own_job(p)?)?)
}

/// Resumes them: `job/resume` on its own job. A thread suspended with
/// `thread/suspend` stays suspended.
pub fn resume(p: &Process) -> Result<(), DebugError> {
    Ok(job::Calls::resume(&own_job(p)?)?)
}

/// A thread of the process, as [`threads`] yields it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Its join number in the job: a position that only grows, not an ID.
    pub join: u64,
    /// Its state word (`aspis.kernel.job`'s `thread_entry`).
    pub state: u64,
    /// Its capability, with every right, in one of the listing's slots.
    pub thread: Thread,
    /// Its address space, when it has one, with the rights of the copy it
    /// was configured with.
    pub space: Option<AddressSpace>,
}

/// The two runs of [`LISTED`] slots one listing yields into: threads,
/// then their address spaces.
struct Runs {
    first: CSlot,
}

impl Runs {
    /// Takes `2 * LISTED` slots in a row, whose addresses must be
    /// consecutive, as the kernel names a run: from its first slot's
    /// address up.
    fn alloc(slots: &mut Slots) -> Result<Runs, DebugError> {
        let first = slots.alloc_run(2 * LISTED).ok_or(DebugError::NoSlots)?;
        let r = Runs { first };
        let consecutive = (0..2 * LISTED)
            .all(|i| slots.slot(first.offset + i).map(|s| s.address) == Some(first.address + i));
        if !consecutive {
            r.free(slots);
            return Err(DebugError::NoSlots);
        }
        Ok(r)
    }

    fn threads(&self) -> u64 {
        self.first.address
    }

    fn spaces(&self) -> u64 {
        self.first.address + LISTED
    }

    /// Deletes the first `n` yields of each run, so the runs are empty for
    /// the next page.
    fn empty(&self, slots: &Slots, n: u64) -> Result<(), DebugError> {
        let mut first = Ok(());
        for i in (0..n).chain(LISTED..LISTED + n) {
            if let Some(s) = slots.slot(self.first.offset + i)
                && let Err(e) = delete(&s)
                && first.is_ok()
            {
                first = Err(e.into());
            }
        }
        first
    }

    /// Gives the slots back, the last first, so the allocator steps down
    /// over them.
    fn free(self, slots: &mut Slots) {
        for i in (0..2 * LISTED).rev() {
            if let Some(s) = slots.slot(self.first.offset + i) {
                slots.free(&s);
            }
        }
    }
}

/// Calls `visit` on each thread of the process's own job, in join order,
/// with its capability and its address space yielded into slots of
/// `slots` (K41): `job/list_threads` with the write right, a page of up to
/// 16 at a time. The yields are deleted after each page, so `visit` copies
/// any capability it keeps, into `slots`, which it is passed. The listing isn't a snapshot unless the job
/// is stopped. The first error ends it, after the page's yields are
/// deleted.
pub fn threads(
    p: &Process,
    slots: &mut Slots,
    mut visit: impl FnMut(&Listed, &mut Slots) -> Result<(), DebugError>,
) -> Result<(), DebugError> {
    let job_ = own_job(p)?;
    let runs = Runs::alloc(slots)?;
    let r = (|| {
        for page in aspis_rt::listing::threads(job_, runs.threads(), runs.spaces(), &[]) {
            let page = page?;
            let entries = page.entries.as_slice();
            let mut result = match page.yielded {
                0 => Ok(()),
                code => Err(DebugError::NotYielded(code)),
            };
            for (i, e) in (0..).zip(entries) {
                if result.is_err() {
                    break;
                }
                let l = Listed {
                    join: e.join,
                    state: e.state,
                    thread: Thread::from(Slot(runs.threads() + i)),
                    space: (e.state & HAS_SPACE != 0)
                        .then(|| AddressSpace::from(Slot(runs.spaces() + i))),
                };
                result = visit(&l, slots);
            }
            let emptied = runs.empty(slots, entries.len() as u64);
            result?;
            emptied?;
        }
        Ok(())
    })();
    runs.free(slots);
    r
}

/// Copies the capability at depth-64 address `from` into a new slot of
/// `slots`, with `mask`.
fn copy(slots: &mut Slots, from: u64, mask: cnode::types::Rights) -> Result<CSlot, DebugError> {
    let d = slots.alloc().ok_or(DebugError::NoSlots)?;
    let root = slots.root();
    match cnode::Calls::copy(
        &CNode::from(Slot(d.root)),
        d.index,
        d.depth,
        by_address(root, from),
        mask,
    ) {
        Ok(()) => Ok(d),
        Err(e) => {
            slots.free(&d);
            Err(e.into())
        }
    }
}

/// Revokes and deletes the capability in `s`, and gives the slot back.
fn remove(slots: &mut Slots, s: CSlot) -> Result<(), DebugError> {
    cnode::Calls::revoke(&CNode::from(Slot(s.root)), s.index, s.depth)?;
    delete(&s)?;
    slots.free(&s);
    Ok(())
}

/// Where a code mapping stands while a clone replaces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mapped {
    /// The executable's range, as spawn mapped it.
    Original,
    /// Neither: the original is unmapped and the clone not yet mapped.
    Neither,
    /// The clone.
    Clone,
}

/// One private clone of a code mapping (module docs).
#[derive(Clone, Copy, Debug)]
struct CloneOf {
    segment: CodeSegment,
    /// The manager's capability to the clone, every right.
    clone: CSlot,
    /// The original mapping's fetch timeout.
    fetch_timeout: u64,
    mapped: Mapped,
}

/// The copies [`debug_copies`] made.
#[derive(Clone, Copy, Debug, Default)]
struct Copies {
    space: Option<CSlot>,
    clones: [Option<CSlot>; MAX_LOADS],
    threads: [Option<(u64, CSlot)>; MAX_THREAD_COPIES],
}

impl Copies {
    fn slots(&self) -> impl Iterator<Item = CSlot> + '_ {
        self.space
            .into_iter()
            .chain(self.clones.iter().flatten().copied())
            .chain(self.threads.iter().flatten().map(|&(_, s)| s))
    }

    /// Revokes and deletes every copy, the first failure returned. A copy
    /// that couldn't be removed stays recorded.
    fn remove(&mut self, slots: &mut Slots) -> Result<(), DebugError> {
        let mut first = Ok(());
        let mut each = |c: &mut Option<CSlot>, slots: &mut Slots| {
            if let Some(s) = *c {
                let r = remove(slots, s);
                if r.is_ok() {
                    *c = None;
                }
                note(&mut first, r);
            }
        };
        each(&mut self.space, slots);
        for c in &mut self.clones {
            each(c, slots);
        }
        for t in &mut self.threads {
            if let Some((join, s)) = *t {
                let mut c = Some(s);
                each(&mut c, slots);
                *t = c.map(|s| (join, s));
            }
        }
        first
    }

    fn is_empty(&self) -> bool {
        self.slots().next().is_none()
    }
}

/// Keeps the first failure in `first`.
fn note<E>(first: &mut Result<(), E>, r: Result<(), E>) {
    if first.is_ok() {
        *first = r;
    }
}

/// Join numbers, at most [`MAX_RECORDED`].
#[derive(Clone, Copy, Debug, Default)]
struct Joins {
    joins: [u64; MAX_RECORDED],
    n: usize,
}

impl Joins {
    fn as_slice(&self) -> &[u64] {
        self.joins.get(..self.n).unwrap_or(&[])
    }

    fn contains(&self, join: u64) -> bool {
        self.as_slice().contains(&join)
    }

    fn push(&mut self, join: u64) -> Result<(), DebugError> {
        let r = self.joins.get_mut(self.n).ok_or(DebugError::SessionFull)?;
        *r = join;
        self.n += 1;
        Ok(())
    }
}

/// A debug session on one process, from [`attach`] to [`detach`]. It holds
/// the clones and the copies, which only [`detach`] removes: a session
/// dropped without it leaves them, and the process's code mapped from the
/// clones.
#[derive(Debug)]
#[must_use = "a session's clones and copies are removed only by detach"]
pub struct Session {
    /// The join numbers of the threads suspended at attach.
    suspended: Joins,
    /// The join numbers of the threads with a fault delivered at attach.
    delivered: Joins,
    /// The clone's memory, in a session that may write.
    memory: Option<Piece>,
    /// Each code segment's clone, in [`Process::code`]'s order.
    clones: [Option<CloneOf>; MAX_LOADS],
    copies: Option<Copies>,
}

impl Session {
    fn new(memory: Option<Piece>) -> Session {
        Session {
            suspended: Joins::default(),
            delivered: Joins::default(),
            memory,
            clones: [None; MAX_LOADS],
            copies: None,
        }
    }

    /// The join numbers of the threads suspended at attach, which detach
    /// doesn't resume.
    pub fn suspended_at_attach(&self) -> &[u64] {
        self.suspended.as_slice()
    }

    /// The join numbers of the threads with a fault delivered at attach,
    /// whose delivered fault detach doesn't cancel.
    pub fn delivered_at_attach(&self) -> &[u64] {
        self.delivered.as_slice()
    }

    /// Whether the session still holds a clone or a copy, which only
    /// [`detach`] removes.
    fn holds_anything(&self) -> bool {
        self.clones.iter().any(Option::is_some) || self.copies.is_some()
    }

    /// Whether the session may write: it has private clones.
    pub fn writes(&self) -> bool {
        self.memory.is_some()
    }

    /// The clone's memory the caller gave, in a session that may write.
    pub fn memory(&self) -> Option<Piece> {
        self.memory
    }

    /// Each code segment and the manager's own capability to its clone,
    /// with every right, in a session that may write.
    pub fn clones(&self) -> impl Iterator<Item = (CodeSegment, Memory)> + '_ {
        self.clones
            .iter()
            .flatten()
            .map(|c| (c.segment, Memory::from(Slot(c.clone.address))))
    }

    /// [`debug_copies`]' copy of the address space.
    pub fn address_space(&self) -> Option<AddressSpace> {
        let s = self.copies.as_ref()?.space?;
        Some(AddressSpace::from(Slot(s.address)))
    }

    /// [`debug_copies`]' copies of the clones, with the write right alone:
    /// `address_space/write_memory`'s `memory` argument for each code
    /// segment.
    pub fn clone_copies(&self) -> impl Iterator<Item = (CodeSegment, Memory)> + '_ {
        let copies = self.copies.as_ref().map(|c| &c.clones);
        self.clones
            .iter()
            .zip(copies.into_iter().flatten())
            .filter_map(|(c, k)| {
                Some((c.as_ref()?.segment, Memory::from(Slot(k.as_ref()?.address))))
            })
    }

    /// [`debug_copies`]' copy of the thread with join number `join`.
    pub fn thread(&self, join: u64) -> Option<Thread> {
        self.threads().find(|&(j, _)| j == join).map(|(_, t)| t)
    }

    /// [`debug_copies`]' thread copies, with their join numbers.
    pub fn threads(&self) -> impl Iterator<Item = (u64, Thread)> + '_ {
        self.copies
            .iter()
            .flat_map(|c| c.threads.iter().flatten())
            .map(|&(j, s)| (j, Thread::from(Slot(s.address))))
    }
}

/// The checks of a session that may write that need no call (module
/// docs): the process has code, each segment is mapped in place, and none
/// lies in the library's code.
fn check_code(p: &Process) -> Result<(), DebugError> {
    let mut any = false;
    for c in p.code() {
        any = true;
        if !c.in_place {
            return Err(DebugError::AnonymousCode);
        }
        let end = c
            .address
            .saturating_add(c.pages.saturating_mul(crate::PAGE));
        if c.address < p.library.end && p.library.start < end {
            return Err(DebugError::LibraryCode);
        }
    }
    if any { Ok(()) } else { Err(DebugError::NoCode) }
}

/// The code mapping of `c`, as `address_space/list` describes it, must
/// still be the executable's as spawn mapped it: at its address, of its
/// pages from its offset, read-only and executable, of a live immutable
/// object. Returns its fetch timeout.
fn described(space_: AddressSpace, c: &CodeSegment) -> Result<u64, DebugError> {
    let page = space::Calls::list(&space_, c.address, 0)?;
    let Some(m) = page.mappings.as_slice().first() else {
        return Err(DebugError::CodeReplaced);
    };
    if m.address != c.address || m.pages != c.pages || m.offset != c.offset {
        return Err(DebugError::CodeReplaced);
    }
    if m.flags & listed::IMMUTABLE == 0 {
        return Err(DebugError::MutableCode);
    }
    if m.flags & listed::RIGHTS != u64::from(map::RX.0)
        || m.flags & (listed::DESTROYED | listed::BEING_MADE) != 0
    {
        return Err(DebugError::CodeReplaced);
    }
    Ok(m.fetch_timeout)
}

/// Maps `pages` pages of `object` from `offset` at `address`, read-only
/// and executable.
fn map_code(
    object: Memory,
    space_: AddressSpace,
    c: &CodeSegment,
    offset: u64,
    fetch_timeout: u64,
) -> Result<(), DebugError> {
    Ok(memory::Calls::map(
        &object,
        space_.slot(),
        c.address,
        offset,
        c.pages,
        map::RX,
        fetch_timeout,
    )?)
}

/// Puts the executable's range back in place of `k`'s clone, as far as it
/// was replaced.
fn restore(p: &Process, k: &mut CloneOf) -> Result<(), DebugError> {
    let space_ = p.address_space();
    if k.mapped == Mapped::Clone {
        space::Calls::unmap(&space_, k.segment.address, k.segment.pages)?;
        k.mapped = Mapped::Neither;
    }
    if k.mapped == Mapped::Neither {
        map_code(
            p.executable(),
            space_,
            &k.segment,
            k.segment.offset,
            k.fetch_timeout,
        )?;
        k.mapped = Mapped::Original;
    }
    Ok(())
}

/// Replaces each code mapping with a private clone made from `memory`
/// (module docs), every mapping checked first. On a failure, the error is
/// returned with what was done left in `s`, for [`attach`] to undo.
fn swap_in(
    p: &Process,
    slots: &mut Slots,
    s: &mut Session,
    memory_: Piece,
) -> Result<(), DebugError> {
    let space_ = p.address_space();
    let mut timeouts = [0u64; MAX_LOADS];
    for (t, c) in timeouts.iter_mut().zip(p.code()) {
        *t = described(space_, c)?;
    }
    for ((k, c), &t) in s.clones.iter_mut().zip(p.code()).zip(&timeouts) {
        let d = slots.alloc().ok_or(DebugError::NoSlots)?;
        if let Err(e) = memory::Calls::clone(
            &p.executable(),
            Untyped::from(Slot(memory_.slot)).slot(),
            c.offset,
            c.pages,
            d.address,
        ) {
            slots.free(&d);
            return Err(e.into());
        }
        let k = k.insert(CloneOf {
            segment: *c,
            clone: d,
            fetch_timeout: t,
            mapped: Mapped::Original,
        });
        space::Calls::unmap(&space_, c.address, c.pages)?;
        k.mapped = Mapped::Neither;
        map_code(Memory::from(Slot(d.address)), space_, c, 0, t)?;
        k.mapped = Mapped::Clone;
    }
    Ok(())
}

/// Puts back every code mapping a clone replaced, and destroys the
/// clones: detach's steps 3 and 7, and an attach's undo.
fn undo_clones(p: &Process, slots: &mut Slots, s: &mut Session) -> Result<(), DebugError> {
    let mut first = Ok(());
    for k in s.clones.iter_mut().flatten() {
        note(&mut first, restore(p, k));
    }
    note(&mut first, destroy_clones(slots, s));
    first
}

/// Destroys each clone whose code mapping is back to the original: its
/// capability revoked and deleted, so its memory has nothing derived from
/// it. A clone still mapped is kept, so the process's code stays mapped.
fn destroy_clones(slots: &mut Slots, s: &mut Session) -> Result<(), DebugError> {
    let mut first = Ok(());
    for k in &mut s.clones {
        if let Some(c) = *k
            && c.mapped == Mapped::Original
        {
            let r = remove(slots, c.clone);
            if r.is_ok() {
                *k = None;
            }
            note(&mut first, r);
        }
    }
    first
}

/// An [`attach`] that failed: its error, and, when undoing what it did
/// failed too, the session that still holds a clone whose code mapping
/// couldn't be put back or that couldn't be destroyed. The process is
/// then attached: [`detach`] the session to finish the work, as after a
/// [`DetachError`]. With no session, nothing is left.
#[derive(Debug)]
pub struct AttachError {
    pub error: DebugError,
    pub session: Option<Session>,
}

impl From<DebugError> for AttachError {
    fn from(error: DebugError) -> AttachError {
        AttachError {
            error,
            session: None,
        }
    }
}

/// Attaches to `p` (module docs): stops it, records the threads that are
/// suspended now and those that have a fault delivered now, and, with
/// `clone_memory`,
/// untyped memory of the process's own job, replaces each code mapping
/// with a private clone; then resumes it. A refusal changes nothing, and
/// leaves the job running. A failure after the stop undoes what attach
/// did; if that undo fails too, the error gives the session back
/// ([`AttachError`]).
pub fn attach(
    p: &mut Process,
    slots: &mut Slots,
    clone_memory: Option<Piece>,
) -> Result<Session, AttachError> {
    let job_ = own_job(p)?;
    if p.attached {
        return Err(DebugError::Attached.into());
    }
    if let Some(m) = clone_memory {
        check_code(p)?;
        if !job::Calls::owns(&job_, Slot(m.slot)).map_err(DebugError::from)? {
            return Err(DebugError::NotJobMemory.into());
        }
    }
    // 1. Stop.
    stop(p)?;
    let mut s = Session::new(clone_memory);
    let r: Result<(), DebugError> = (|| {
        // 2. Record what detach leaves as it is: the threads suspended
        // now, and, apart, those with a fault delivered now. A thread made
        // later is in neither.
        threads(p, slots, |l, _| {
            let st = thread::Calls::read_state(&l.thread)?;
            if st.suspended {
                s.suspended.push(l.join)?;
            }
            if st.fault == thread::types::FaultState::DELIVERED {
                s.delivered.push(l.join)?;
            }
            Ok(())
        })?;
        // 3. The private clones.
        if let Some(m) = clone_memory {
            swap_in(p, slots, &mut s, m)?;
        }
        Ok(())
    })();
    // A failure undoes the clones while the job is stopped. Best-effort:
    // the first error is the one returned.
    if r.is_err() {
        let _ = undo_clones(p, slots, &mut s);
    }
    // 4. Resume, whatever happened.
    let resumed = resume(p);
    let error = match (r, resumed) {
        (Ok(()), Ok(())) => {
            p.attached = true;
            return Ok(s);
        }
        (Err(e), _) => e,
        (Ok(()), Err(e)) => {
            // The job stays stopped.
            let _ = undo_clones(p, slots, &mut s);
            e
        }
    };
    // An undo that failed leaves a clone: the session goes back with it,
    // and the process stays attached until it is detached.
    let session = s.holds_anything().then_some(s);
    p.attached = session.is_some();
    Err(AttachError { error, session })
}

/// Derives the copies a debugger works through, in the manager's own
/// slots, and records them in the session (ADR 0061, rule 4): each
/// thread's, with read and write, as rule 4 hands it; the address
/// space's, with read, or read and write when `write` is set; and, in a
/// session that may write, each clone's, with the write right alone,
/// `address_space/write_memory`'s `memory` argument. The threads are
/// those listed now; a thread made later gets none. Once a session: a
/// second call is [`DebugError::CopiesMade`]. A failure removes what the
/// call made. No function sends them to another process (module docs).
pub fn debug_copies(
    s: &mut Session,
    p: &Process,
    slots: &mut Slots,
    write: bool,
) -> Result<(), DebugError> {
    if s.copies.is_some() {
        return Err(DebugError::CopiesMade);
    }
    let mut made = Copies::default();
    let r = (|| {
        let mask = if write {
            rights::READ_WRITE
        } else {
            rights::READ
        };
        made.space = Some(copy(slots, p.address_space.address, mask)?);
        for (k, c) in made.clones.iter_mut().zip(&s.clones) {
            if let Some(c) = c {
                *k = Some(copy(slots, c.clone.address, cnode::types::Rights::WRITE)?);
            }
        }
        let mut free = made.threads.iter_mut();
        threads(p, slots, |l, slots| {
            let k = free.next().ok_or(DebugError::SessionFull)?;
            *k = Some((l.join, copy(slots, l.thread.address(), rights::READ_WRITE)?));
            Ok(())
        })
    })();
    match r {
        Ok(()) => {
            s.copies = Some(made);
            Ok(())
        }
        Err(e) => {
            let _ = made.remove(slots);
            Err(e)
        }
    }
}

/// A [`detach`] that failed: its first failure, and the session if it
/// still holds a clone whose code mapping couldn't be put back or a copy
/// that couldn't be revoked. The process stays attached while it does:
/// detach the session again to finish.
#[derive(Debug)]
pub struct DetachError {
    pub error: DebugError,
    pub session: Option<Session>,
}

/// What [`detach`] sets every thread's fault and timeout endpoints to:
/// the manager's, or None to unset one. A process's main thread had a copy
/// of the spawner's endpoint badged for it as its fault endpoint
/// ([`Process::badge`]), and none as its timeout endpoint, so the manager
/// passes such a copy, with write and grant, as `fault`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Handlers {
    pub fault: Option<Endpoint>,
    pub timeout: Option<Endpoint>,
}

/// Undoes the session on `p` (module docs, "Detach"): eight steps, each
/// run even if one fails, the first failure returned. `handlers` gives
/// what every thread's fault and timeout endpoints are set to, so a
/// debugger that set either through its thread copy keeps neither. The
/// clone's memory has nothing derived
/// from it afterwards, unless a step failed. A clone whose code mapping
/// couldn't be put back is kept, so the process's code stays mapped if it
/// was, and a copy that couldn't be revoked is kept: the failure gives
/// the session back with them ([`DetachError`]), the process stays
/// attached, and detaching it again finishes the work.
pub fn detach(
    p: &mut Process,
    slots: &mut Slots,
    mut s: Session,
    handlers: Handlers,
) -> Result<(), DetachError> {
    let mut first = Ok(());
    // 1. Stop.
    note(&mut first, stop(p));
    // 2. Revoke every copy the session made, before anything is put back.
    if let Some(mut c) = s.copies.take() {
        note(&mut first, c.remove(slots));
        if !c.is_empty() {
            s.copies = Some(c);
        }
    }
    // 3. The immutable code back in place of each clone.
    for k in s.clones.iter_mut().flatten() {
        note(&mut first, restore(p, k));
    }
    // 4. Each thread's fault and timeout endpoints: a fault still queued
    // on the debugger's is withdrawn, the thread suspended (K50).
    let roles = [
        (thread::types::EndpointRole::FAULT, handlers.fault),
        (thread::types::EndpointRole::TIMEOUT, handlers.timeout),
    ];
    let mut each = Ok(());
    note(
        &mut first,
        threads(p, slots, |l, _| {
            for (role, e) in roles {
                note(
                    &mut each,
                    thread::Calls::set_endpoint(&l.thread, role, e.map(|e| e.slot()))
                        .map_err(DebugError::from),
                );
            }
            Ok(())
        }),
    );
    note(&mut first, core::mem::replace(&mut each, Ok(())));
    // 5. Cancel each fault the debugger holds: delivered, unless one was
    // delivered at attach.
    note(
        &mut first,
        threads(p, slots, |l, _| {
            note(&mut each, cancel_held(&s, l));
            Ok(())
        }),
    );
    note(&mut first, core::mem::replace(&mut each, Ok(())));
    // 6. Clear the hardware debug state, then resume what the session
    // suspended.
    note(
        &mut first,
        threads(p, slots, |l, _| {
            note(&mut each, clear_debug(l.thread));
            note(&mut each, resume_unrecorded(&s, l));
            Ok(())
        }),
    );
    note(&mut first, core::mem::replace(&mut each, Ok(())));
    // 7. Destroy the clones.
    note(&mut first, destroy_clones(slots, &mut s));
    // 8. Resume.
    note(&mut first, resume(p));
    match first {
        Ok(()) => {
            p.attached = false;
            Ok(())
        }
        Err(error) => {
            let session = s.holds_anything().then_some(s);
            p.attached = session.is_some();
            Err(DetachError { error, session })
        }
    }
}

/// Detach's step 5 for one thread: cancels a delivered fault, unless the
/// thread had one delivered at attach.
fn cancel_held(s: &Session, l: &Listed) -> Result<(), DebugError> {
    if s.delivered.contains(l.join) {
        return Ok(());
    }
    let st = thread::Calls::read_state(&l.thread)?;
    if st.fault == thread::types::FaultState::DELIVERED {
        thread::Calls::cancel(&l.thread)?;
    }
    Ok(())
}

/// Detach's step 6's first half: unsets every breakpoint and watchpoint
/// slot, up to the thread's count, and stops single steps. A slot number
/// past the count is "invalid argument", which ends that kind.
fn clear_debug(t: Thread) -> Result<(), DebugError> {
    for (kind, slots) in [
        (thread::types::DebugKind::BREAKPOINT, BREAKPOINTS),
        (thread::types::DebugKind::WATCHPOINT, WATCHPOINTS),
    ] {
        for n in 0..slots {
            match thread::Calls::unset_breakpoint(&t, kind, n) {
                Ok(()) => {}
                Err(e) if is_invalid_argument(&e) => break,
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(thread::Calls::configure_single_stepping(&t, 0)?)
}

/// Detach's step 6's second half: resumes a thread suspended now that
/// wasn't at attach.
fn resume_unrecorded(s: &Session, l: &Listed) -> Result<(), DebugError> {
    if s.suspended.contains(l.join) {
        return Ok(());
    }
    if thread::Calls::read_state(&l.thread)?.suspended {
        thread::Calls::resume(&l.thread)?;
    }
    Ok(())
}

/// Whether a thread call refused its argument.
fn is_invalid_argument(e: &ThreadError) -> bool {
    matches!(
        e.kind,
        ErrorKind::App(thread::errors::Error::InvalidArgument(_))
    )
}
