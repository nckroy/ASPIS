// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Memory requests (C16; ADR 0058, rules 6 and 7; ADR 0056, rules 3 and 4;
//! kernel specification, "Memory requests and reclaim", "Ending a job",
//! K51 and K54). `specs/MemoryRequest.tla` models them, and the host tests
//! check traces of this module against the spec's steps.
//!
//! **A fault that finds no free page.** Each page a fault takes comes from
//! the paying job: the faulting object's job, or the address space's for
//! its tables ([`crate::fault::Short`]). When that job has no free page,
//! the fault asks it for memory ([`request`]):
//!
//! 1. A job with no memory-request record ([`crate::Job::NONE`], a boot
//!    object's) takes a memory fault at once, cause "no request".
//! 2. A dying job, one whose end has begun, takes a memory fault at once,
//!    cause "refused", and sends nothing.
//! 3. A job with no memory endpoint takes a memory fault at once, cause
//!    "no request".
//! 4. A fault whose attempt's deadline has passed takes a memory fault at
//!    once, cause "timed out" (ADR 0056, rule 4).
//! 5. A request decided but not yet finished, its waiters still ending on
//!    the work list: the fault helps it by one unit, and its access is
//!    retried (K23).
//! 6. A request out, queued or received: the thread joins it as a waiter,
//!    and sends nothing.
//! 7. Otherwise a new request, with the record's next sequence number: the
//!    thread carries it, queued on the memory endpoint as a sender that
//!    donates nothing, or delivered at once to a waiting memory server.
//!
//! So a job has at most one request outstanding (K51), and the memory
//! server is never flooded. The kernel waits for nothing and buffers
//! nothing: the message is made from the record when the memory server
//! receives it ([`received`]), with the job whose limit binds then (K54).
//!
//! **The record** (128 bytes in the paying job's object, which
//! [`crate::job::JobMem::request_record`] names; the out-of-memory path
//! allocates nothing):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x00 | 8 | State ([`RState`]) in bits 0 to 3, the work list's queued bit in bit 8, the core whose list holds it in bits 9 to 15, the waiters' count in bits 16 to 47 |
//! | 0x08 | 8 | The current request's sequence number, in bits 0 to 31 |
//! | 0x10 | 8 | The carrier: the thread whose request is queued, 0 once received |
//! | 0x18 | 8 | The first waiter |
//! | 0x20 | 8 | The most pages any one waiter's fault needs, in bits 0 to 31, sent as it stands at receipt; the first's use in bits 32 to 39 |
//! | 0x28 | 8 | `limit_up` at receipt in bits 0 to 7; a refused request's cause in bits 8 to 15 |
//! | 0x30 | 8 | The paying job |
//! | 0x38 | 8 | Spare |
//! | 0x40 | 16 | Its links on a core's work list (`ksched::worklist`), once decided |
//! | 0x50 | 48 | Spare |
//!
//! **A memory wait** keeps its state in the page wait's words of the
//! thread's kept bytes ([`crate::pager::T_STATE`] on), since a thread never
//! waits on a page and on memory at once: in the state word, the memory
//! wait's own bits ([`MWait`], bits 2 and 3, leaving the page wait's bits
//! 0 and 1 clear), the fault's cause in bits 8 to 15 and its need in bits
//! 32 to 33; the record it waits on; its links in the record's waiters; and
//! the abort's syndrome and address. Its deadline is the fault attempt's
//! ([`crate::fault::Attempt`]), so the fetch timeout covers the wait for
//! memory too (ADR 0056, rule 4; K52).
//!
//! **The answer** ([`answer`]), which the memory server gives through the
//! job's job-memory capability, names the request's sequence number: an
//! answer to any other, or to a request not received, is stale, and
//! refused with "invalid argument", so a late answer never resolves a
//! later request. "Lent" and "freed" make every waiter repeat its access;
//! "refused" gives each a memory fault, "at limit" if a limit bound when
//! the request was received, else "refused". Either way the decision is
//! made at the call, and the work list ends each waiter's wait in its own
//! unit ([`work_unit`]); a waiter whose timeout or cancel comes first ends
//! as the call decided.
//!
//! **Every wait ends.** At its fetch timeout or a cancel, the thread is
//! detached ([`detach`]) and takes a memory fault, "timed out" or
//! "canceled": a carrier passes the request to the next waiter, which
//! joins the endpoint's queue as a new arrival, or, as the last waiter,
//! withdraws it. A received request stays outstanding until its answer,
//! the memory endpoint's loss ([`endpoint_gone`]), or the job's end
//! ([`finish_unit`]); each of those last two ends it, and its waiters
//! repeat their access. Canceling the endpoint's sends under the job's
//! badge withdraws an unreceived request the same way ([`drop_request`]).
//! A suspended or job-stopped waiter stays attached: neither touches its
//! wait.

use kcap::cap::{Binding, Cap};
use kcap::slot;

use crate::fault::{Need, Short};
use crate::pager::{T_ESR, T_FAR, T_LINKS, T_PEND, T_STATE};
use crate::store::VmStore;
use crate::{Job, PhysWords, Status};

// ---------------------------------------------------------------------------
// The record.

const R_STATE: u64 = 0x00;
const R_SEQ: u64 = 0x08;
const R_CARRIER: u64 = 0x10;
const R_WAITERS: u64 = 0x18;
const R_NEED: u64 = 0x20;
const R_LIMIT: u64 = 0x28;
const R_JOB: u64 = 0x30;
const R_WNEXT: u64 = 0x40;
const R_WPREV: u64 = 0x48;

/// The record's size in bytes.
pub const RECORD_BYTES: u64 = 128;

const QUEUED_BIT: u64 = 1 << 8;
/// The bits the work list's store keeps: the queued bit and the core.
const LIST_BITS: u64 = 0xff00;
const CORE_SHIFT: u32 = 9;
const COUNT_SHIFT: u32 = 16;
const COUNT_MASK: u64 = 0xffff_ffff;

/// `limit_up` when no limit binds: a job is at most 32 generations below
/// the root job (`aspis.kernel.memory_request/1`'s `no_limit`).
pub const NO_LIMIT: u8 = 255;

/// A memory-request record's state (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RState {
    /// No request: nothing waits.
    Idle,
    /// Its request is queued on the memory endpoint, carried by a waiter.
    Queued,
    /// The memory server has received it.
    Received,
    /// Decided: its waiters repeat their access, one per unit.
    Repeat,
    /// Decided: its waiters take a memory fault with the record's cause,
    /// one per unit.
    Refused,
}

impl RState {
    const fn code(self) -> u64 {
        match self {
            RState::Idle => 0,
            RState::Queued => 1,
            RState::Received => 2,
            RState::Repeat => 3,
            RState::Refused => 4,
        }
    }

    const fn from_code(c: u64) -> RState {
        match c {
            1 => RState::Queued,
            2 => RState::Received,
            3 => RState::Repeat,
            4 => RState::Refused,
            _ => RState::Idle,
        }
    }

    /// Whether a request is out: queued or received.
    pub const fn outstanding(self) -> bool {
        matches!(self, RState::Queued | RState::Received)
    }

    /// Whether it is decided, its waiters ending on the work list.
    pub const fn decided(self) -> bool {
        matches!(self, RState::Repeat | RState::Refused)
    }
}

/// Why a memory fault's memory couldn't be had: `aspis.kernel.fault/1`'s
/// `memory_cause`, with its codes (ADR 0058, rules 6 and 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The memory server refused, and a limit bound when it received the
    /// request.
    AtLimit,
    /// The memory server refused, or the job is dying.
    Refused,
    /// The fault's fetch timeout passed.
    TimedOut,
    /// The wait was canceled.
    Canceled,
    /// The paying job has no memory endpoint: no request was sent.
    NoRequest,
}

impl Cause {
    /// The cause's code in `aspis.kernel.fault/1`.
    pub const fn code(self) -> u64 {
        match self {
            Cause::AtLimit => 1,
            Cause::Refused => 2,
            Cause::TimedOut => 3,
            Cause::Canceled => 4,
            Cause::NoRequest => 5,
        }
    }

    /// The cause with code `c`.
    pub const fn from_code(c: u64) -> Option<Cause> {
        Some(match c {
            1 => Cause::AtLimit,
            2 => Cause::Refused,
            3 => Cause::TimedOut,
            4 => Cause::Canceled,
            5 => Cause::NoRequest,
            _ => return None,
        })
    }
}

impl Need {
    /// The use's code in `aspis.kernel.memory_request/1`'s `memory_use`.
    pub const fn code(self) -> u64 {
        match self {
            Need::Frame => 1,
            Need::Record => 2,
            Need::Table => 3,
        }
    }

    /// The use with code `c`.
    pub const fn from_code(c: u64) -> Option<Need> {
        Some(match c {
            1 => Need::Frame,
            2 => Need::Record,
            3 => Need::Table,
            _ => return None,
        })
    }
}

/// A memory-request record, read whole (but its links).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReqRec {
    pub state: RState,
    pub seq: u32,
    pub carrier: u64,
    pub first: u64,
    pub waiters: u64,
    pub pages: u64,
    pub need: Need,
    pub limit_up: u8,
    /// A refused request's cause.
    pub cause: Option<Cause>,
    pub job: Job,
}

/// The record at `rec`.
pub fn read<M: PhysWords>(mem: &M, rec: u64) -> ReqRec {
    let w = mem.read(rec + R_STATE);
    let n = mem.read(rec + R_NEED);
    let l = mem.read(rec + R_LIMIT);
    ReqRec {
        state: RState::from_code(w & 0xf),
        seq: mem.read(rec + R_SEQ) as u32,
        carrier: mem.read(rec + R_CARRIER),
        first: mem.read(rec + R_WAITERS),
        waiters: (w >> COUNT_SHIFT) & COUNT_MASK,
        pages: n & 0xffff_ffff,
        need: Need::from_code((n >> 32) & 0xff).unwrap_or(Need::Frame),
        limit_up: (l & 0xff) as u8,
        cause: Cause::from_code((l >> 8) & 0xff),
        job: Job(mem.read(rec + R_JOB)),
    }
}

fn write<M: PhysWords>(mem: &mut M, rec: u64, r: &ReqRec) {
    let list = mem.read(rec + R_STATE) & LIST_BITS;
    mem.write(
        rec + R_STATE,
        r.state.code() | list | (r.waiters & COUNT_MASK) << COUNT_SHIFT,
    );
    mem.write(rec + R_SEQ, u64::from(r.seq));
    mem.write(rec + R_CARRIER, r.carrier);
    mem.write(rec + R_WAITERS, r.first);
    mem.write(rec + R_NEED, (r.pages & 0xffff_ffff) | r.need.code() << 32);
    mem.write(
        rec + R_LIMIT,
        u64::from(r.limit_up) | r.cause.map_or(0, Cause::code) << 8,
    );
    mem.write(rec + R_JOB, r.job.0);
}

/// The record's links on a core's work list, as `ksched::worklist` keeps
/// them: the kernel's work-list store reads and writes them here.
pub fn wlinks<M: PhysWords>(mem: &M, rec: u64) -> ksched::worklist::WLinks {
    ksched::worklist::WLinks {
        next: mem.read(rec + R_WNEXT),
        prev: mem.read(rec + R_WPREV),
        queued: mem.read(rec + R_STATE) & QUEUED_BIT != 0,
    }
}

/// Writes the record's work-list links.
pub fn set_wlinks<M: PhysWords>(mem: &mut M, rec: u64, l: ksched::worklist::WLinks) {
    mem.write(rec + R_WNEXT, l.next);
    mem.write(rec + R_WPREV, l.prev);
    let w = mem.read(rec + R_STATE) & !QUEUED_BIT;
    mem.write(rec + R_STATE, w | if l.queued { QUEUED_BIT } else { 0 });
}

/// The core whose work list holds the record, as the kernel recorded it.
pub fn core_of<M: PhysWords>(mem: &M, rec: u64) -> usize {
    ((mem.read(rec + R_STATE) >> CORE_SHIFT) & 0x7f) as usize
}

/// Records that core `core`'s work list holds the record.
pub fn set_core<M: PhysWords>(mem: &mut M, rec: u64, core: usize) {
    let w = mem.read(rec + R_STATE) & !(0x7f << CORE_SHIFT);
    mem.write(rec + R_STATE, w | ((core as u64) & 0x7f) << CORE_SHIFT);
}

// ---------------------------------------------------------------------------
// The memory wait, in the page wait's words of the thread (module docs).

/// The memory wait's bits in the state word.
const MWAIT_SHIFT: u32 = 2;
const CAUSE_SHIFT: u32 = 8;
const NEED_SHIFT: u32 = 32;

/// Where a thread's memory wait stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MWait {
    /// No memory wait.
    None,
    /// Waiting on the record at [`T_PEND`].
    Waiting,
    /// Detached by its timeout or a cancel: a memory fault is owed, with
    /// the cause in its details once it is known ([`owe`]).
    Owed,
}

/// Where the thread at `t`'s memory wait stands.
pub fn mwait<M: PhysWords>(mem: &M, t: u64) -> MWait {
    match (mem.read(t + T_STATE) >> MWAIT_SHIFT) & 3 {
        1 => MWait::Waiting,
        2 => MWait::Owed,
        _ => MWait::None,
    }
}

fn set_mwait<M: PhysWords>(mem: &mut M, t: u64, w: MWait) {
    let v = match w {
        MWait::None => 0,
        MWait::Waiting => 1,
        MWait::Owed => 2,
    };
    let old = mem.read(t + T_STATE) & !(3 << MWAIT_SHIFT);
    mem.write(t + T_STATE, old | v << MWAIT_SHIFT);
}

/// The record the thread at `t` waits on, if it waits on memory.
pub fn waiting_on<M: PhysWords>(mem: &M, t: u64) -> Option<u64> {
    (mwait(mem, t) == MWait::Waiting).then(|| mem.read(t + T_PEND))
}

/// What a memory fault the thread takes after its wait carries (kernel
/// specification, "Fault delivery"): the abort's syndrome and address,
/// what it needed, and why it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Details {
    pub esr: u64,
    pub far: u64,
    pub need: Need,
    /// `None` until the wait ends in a fault.
    pub cause: Option<Cause>,
}

/// The memory-fault details of the thread at `t`.
pub fn details<M: PhysWords>(mem: &M, t: u64) -> Details {
    let w = mem.read(t + T_STATE);
    Details {
        esr: mem.read(t + T_ESR),
        far: mem.read(t + T_FAR),
        need: Need::from_code((w >> NEED_SHIFT) & 3).unwrap_or(Need::Frame),
        cause: Cause::from_code((w >> CAUSE_SHIFT) & 0xff),
    }
}

fn set_cause<M: PhysWords>(mem: &mut M, t: u64, c: Cause) {
    let w = mem.read(t + T_STATE) & !(0xff << CAUSE_SHIFT);
    mem.write(t + T_STATE, w | c.code() << CAUSE_SHIFT);
}

/// Writes the thread's fault site: its syndrome, address and need; clears
/// the rest of the page wait's words that a memory wait uses.
fn set_site<M: PhysWords>(mem: &mut M, t: u64, need: Need, esr: u64, far: u64) {
    mem.write(t + T_STATE, need.code() << NEED_SHIFT);
    mem.write(t + T_PEND, 0);
    mem.write(t + T_LINKS, 0);
    mem.write(t + T_LINKS + 8, 0);
    mem.write(t + T_ESR, esr);
    mem.write(t + T_FAR, far);
}

/// Records the cause of the memory fault the thread at `t` is owed, once
/// donation ended its wait timed out or canceled. The kernel then raises
/// it ([`details`]).
pub fn owe<M: PhysWords>(mem: &mut M, t: u64, cause: Cause) {
    set_cause(mem, t, cause);
}

/// Clears the thread's memory wait once its fault is raised, or it repeats
/// its access: the kernel calls it after [`VmStore::end_memory_wait`] and
/// after raising an owed fault. The details stay until the next fault.
pub fn clear_wait<M: PhysWords>(mem: &mut M, t: u64) {
    set_mwait(mem, t, MWait::None);
    mem.write(t + T_PEND, 0);
}

fn push_waiter<M: PhysWords>(mem: &mut M, rec: u64, t: u64) {
    let mut r = read(mem, rec);
    mem.write(t + T_LINKS, 0);
    mem.write(t + T_LINKS + 8, r.first);
    if r.first != 0 {
        mem.write(r.first + T_LINKS, t);
    }
    r.first = t;
    r.waiters += 1;
    write(mem, rec, &r);
    mem.write(t + T_PEND, rec);
    set_mwait(mem, t, MWait::Waiting);
}

/// Takes `t` out of the record's waiters; its wait state is the caller's.
fn remove_waiter<M: PhysWords>(mem: &mut M, rec: u64, t: u64) {
    let mut r = read(mem, rec);
    let prev = mem.read(t + T_LINKS);
    let next = mem.read(t + T_LINKS + 8);
    if prev == 0 {
        r.first = next;
    } else {
        mem.write(prev + T_LINKS + 8, next);
    }
    if next != 0 {
        mem.write(next + T_LINKS, prev);
    }
    mem.write(t + T_LINKS, 0);
    mem.write(t + T_LINKS + 8, 0);
    r.waiters = r.waiters.saturating_sub(1);
    write(mem, rec, &r);
}

/// The waiter after `t` in its record's list, 0 at the end.
pub fn next_waiter<M: PhysWords>(mem: &M, t: u64) -> u64 {
    mem.read(t + T_LINKS + 8)
}

// ---------------------------------------------------------------------------
// The fault path.

/// What a fault that found no free page came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requested {
    /// The thread waits on its paying job's memory request, carrying it or
    /// joining it.
    Wait,
    /// The fault helped a decided request's work by one unit: the access
    /// is retried, with the same attempt.
    Retry,
    /// A memory fault at once (module docs, steps 1 to 4).
    Fault(Cause),
}

/// The paying job's copy of its memory endpoint, if it has one.
fn endpoint<S: VmStore>(s: &S, job: Job) -> Option<Cap> {
    let at = s.memory_endpoint(job)?;
    match slot::cap(&s.slots(), at) {
        c @ Cap::Endpoint {
            binding: Some(Binding::MemoryEndpoint),
            ..
        } => Some(c),
        _ => None,
    }
}

const fn badge_of(ep: &Cap) -> u64 {
    match *ep {
        Cap::Endpoint { badge, .. } => badge,
        _ => 0,
    }
}

/// The thread at `t` faulted at `far`, with syndrome `esr` and its
/// attempt's `deadline`, and its paying job had no free page for `short`
/// (module docs): it joins the job's request, or carries a new one, or
/// helps a decided one, or takes a memory fault at once.
pub fn request<S: VmStore>(
    s: &mut S,
    t: u64,
    short: Short,
    esr: u64,
    far: u64,
    deadline: u64,
) -> Requested {
    let job = short.job;
    let Some(rec) = s.request_record(job) else {
        return Requested::Fault(Cause::NoRequest);
    };
    // A dying job sends nothing (kernel specification, "Ending a job").
    if s.dying(job) {
        return Requested::Fault(Cause::Refused);
    }
    let Some(ep) = endpoint(s, job) else {
        return Requested::Fault(Cause::NoRequest);
    };
    if deadline <= s.now() {
        return Requested::Fault(Cause::TimedOut);
    }
    let mut r = read(s, rec);
    match r.state {
        // Help first (K23): one unit of the decided request's work, then
        // the access again, which finds memory or the record idle.
        RState::Repeat | RState::Refused => {
            work_unit(s, rec);
            Requested::Retry
        }
        // Out already: join it, sending nothing.
        RState::Queued | RState::Received => {
            r.pages = r.pages.max(short.pages);
            write(s, rec, &r);
            set_site(s, t, short.need, esr, far);
            push_waiter(s, rec, t);
            s.begin_memory_wait(t, deadline);
            Requested::Wait
        }
        RState::Idle => {
            let seq = r.seq.wrapping_add(1).max(1);
            write(
                s,
                rec,
                &ReqRec {
                    state: RState::Queued,
                    seq,
                    carrier: t,
                    first: 0,
                    waiters: 0,
                    pages: short.pages.max(1),
                    need: short.need,
                    limit_up: 0,
                    cause: None,
                    job,
                },
            );
            set_site(s, t, short.need, esr, far);
            push_waiter(s, rec, t);
            s.begin_memory_wait(t, deadline);
            // Last: a memory server waiting to receive gets it at once, and
            // the record must already say so ([`received`]).
            s.send_request(t, &ep);
            Requested::Wait
        }
    }
}

/// The memory request a memory server receives
/// (`aspis.kernel.memory_request/1`'s `memory_request`), and the badge of
/// the endpoint copy it came through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub seq: u32,
    pub pages: u32,
    pub need: Need,
    pub limit_badge: u64,
    pub limit_up: u8,
    pub badge: u64,
}

/// The memory server received the request that the thread at `t`
/// carries: the record is received, with the job whose limit binds now
/// (K54). The carrier keeps waiting. `None` if `t` carries no memory
/// request, which the kernel's IPC never asks.
pub fn received<S: VmStore>(s: &mut S, t: u64) -> Option<Request> {
    let rec = waiting_on(s, t)?;
    let mut r = read(s, rec);
    if r.state != RState::Queued || r.carrier != t {
        return None;
    }
    let badge = endpoint(s, r.job).map_or(0, |ep| badge_of(&ep));
    let (limit_badge, limit_up) = match s.limit_info(r.job, r.pages) {
        Some((j, up)) => (endpoint(s, j).map_or(0, |ep| badge_of(&ep)), up),
        None => (0, NO_LIMIT),
    };
    r.state = RState::Received;
    r.carrier = 0;
    r.limit_up = limit_up;
    write(s, rec, &r);
    Some(Request {
        seq: r.seq,
        pages: r.pages.min(u64::from(u32::MAX)) as u32,
        need: r.need,
        limit_badge,
        limit_up,
        badge,
    })
}

/// The memory server's answer to a memory request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It lent pages to the job: the waiters repeat their access.
    Lent,
    /// It freed pages of the job, by eviction: the waiters repeat.
    Freed,
    /// It can't: the waiters take a memory fault.
    Refused,
}

impl Answer {
    /// The answer with code `c`, as the call names it: 1 lent, 2 freed, 3
    /// refused.
    pub const fn from_code(c: u64) -> Option<Answer> {
        Some(match c {
            1 => Answer::Lent,
            2 => Answer::Freed,
            3 => Answer::Refused,
            _ => return None,
        })
    }
}

/// Answers `job`'s memory request `seq` (module docs). Constant work: the
/// waiters end from the work list. Refused with
/// [`Status::InvalidArgument`] if `seq` isn't the job's received request,
/// with nothing changed. The caller checked the job-memory capability.
pub fn answer<S: VmStore>(s: &mut S, job: Job, seq: u32, a: Answer) -> Result<(), Status> {
    let rec = s.request_record(job).ok_or(Status::InvalidArgument)?;
    let r = read(s, rec);
    if r.state != RState::Received || r.seq != seq {
        return Err(Status::InvalidArgument);
    }
    match a {
        Answer::Lent | Answer::Freed => decide(s, rec, RState::Repeat, None),
        Answer::Refused => {
            let cause = if r.limit_up == NO_LIMIT {
                Cause::Refused
            } else {
                Cause::AtLimit
            };
            decide(s, rec, RState::Refused, Some(cause));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deciding a request, and the work list.

/// The record goes back to idle: no request, nothing waits, off the work
/// list.
fn to_idle<S: VmStore>(s: &mut S, rec: u64) {
    let mut r = read(s, rec);
    r.state = RState::Idle;
    r.carrier = 0;
    r.cause = None;
    write(s, rec, &r);
    if wlinks(s, rec).queued {
        s.unqueue_memory(rec);
    }
}

/// Decides the outstanding request at `rec` as `state` says, with `cause`
/// for a refusal: an unreceived carrier leaves the endpoint's queue, and
/// the record goes on the work list, or back to idle if no one waits.
fn decide<S: VmStore>(s: &mut S, rec: u64, state: RState, cause: Option<Cause>) {
    let mut r = read(s, rec);
    if r.state == RState::Queued && r.carrier != 0 {
        s.withdraw_request(r.carrier);
    }
    r.carrier = 0;
    r.state = state;
    r.cause = cause;
    write(s, rec, &r);
    if r.waiters == 0 {
        to_idle(s, rec);
    } else if !wlinks(s, rec).queued {
        s.queue_memory(rec);
    }
}

/// One unit of the decided record at `rec`'s work: its first waiter
/// repeats its access, or takes its memory fault with the record's cause.
/// Returns true when no waiter is left, and the record is idle.
pub fn work_unit<S: VmStore>(s: &mut S, rec: u64) -> bool {
    let r = read(s, rec);
    if !r.state.decided() {
        // Not the work list's: nothing to do.
        return true;
    }
    let t = r.first;
    if t == 0 {
        to_idle(s, rec);
        return true;
    }
    remove_waiter(s, rec, t);
    let end = match (r.state, r.cause) {
        (RState::Refused, Some(c)) => {
            set_cause(s, t, c);
            End::Fault(c)
        }
        (RState::Refused, None) => {
            set_cause(s, t, Cause::Refused);
            End::Fault(Cause::Refused)
        }
        _ => End::Repeat,
    };
    clear_wait(s, t);
    s.end_memory_wait(t, end);
    if read(s, rec).waiters == 0 {
        to_idle(s, rec);
        true
    } else {
        false
    }
}

/// How a memory wait ends ([`VmStore::end_memory_wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The thread repeats its access, with the same fault attempt.
    Repeat,
    /// A memory fault, with this cause; the details are the thread's.
    Fault(Cause),
}

/// How a detached memory wait ends ([`detach`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detached {
    /// The thread had no memory wait.
    NotWaiting,
    /// Decided to repeat before its unit: it repeats its access.
    Repeat,
    /// Refused before its unit: a memory fault with this cause.
    Fault(Cause),
    /// Still outstanding: a memory fault, timed out or canceled, as
    /// donation's result says ([`owe`]).
    Deadline,
}

/// The memory wait of the thread at `t` ends at its fetch timeout or a
/// cancel (module docs; ADR 0056, rule 4): it leaves its record, a
/// carrier passing the request to the next waiter or withdrawing it as
/// the last; and it ends as the record says, which an answer may have
/// decided already. The thread's wait state says it is owed a fault, for
/// the kernel to raise once donation has ended the wait. Constant work.
pub fn detach<S: VmStore>(s: &mut S, t: u64) -> Detached {
    let Some(rec) = waiting_on(s, t) else {
        return Detached::NotWaiting;
    };
    let r = read(s, rec);
    remove_waiter(s, rec, t);
    let out = match r.state {
        RState::Repeat => Detached::Repeat,
        RState::Refused => {
            let c = r.cause.unwrap_or(Cause::Refused);
            set_cause(s, t, c);
            Detached::Fault(c)
        }
        RState::Queued if r.carrier == t => {
            s.withdraw_request(t);
            let mut rr = read(s, rec);
            rr.carrier = rr.first;
            write(s, rec, &rr);
            if rr.first == 0 {
                // The last waiter: the request is withdrawn.
                to_idle(s, rec);
            } else if let Some(ep) = endpoint(s, r.job) {
                // The next waiter carries it, as a new arrival.
                s.send_request(rr.first, &ep);
            } else {
                // No endpoint, which its loss would have ended the request
                // for: the waiters repeat, and meet its absence.
                rr.carrier = 0;
                write(s, rec, &rr);
                decide(s, rec, RState::Repeat, None);
            }
            Detached::Deadline
        }
        _ => Detached::Deadline,
    };
    if r.state.decided() && read(s, rec).waiters == 0 {
        to_idle(s, rec);
    }
    s.write(t + T_PEND, 0);
    set_mwait(
        s,
        t,
        match out {
            Detached::Fault(_) | Detached::Deadline => MWait::Owed,
            _ => MWait::None,
        },
    );
    out
}

/// Ends the memory wait of the thread at `t` at its fetch timeout or a
/// cancel with `cause`, [`Cause::TimedOut`] or [`Cause::Canceled`],
/// raising what it is owed through [`VmStore::end_memory_wait`]: the host
/// model's whole path. The kernel ends a memory wait through
/// `ksched::donation` instead: its `cancel_other` runs [`detach`], and the
/// kernel raises what is owed, the same steps in the same order. Returns
/// how it ended.
pub fn end_wait<S: VmStore>(s: &mut S, t: u64, cause: Cause) -> Detached {
    let d = detach(s, t);
    let end = match d {
        Detached::NotWaiting => return d,
        Detached::Repeat => End::Repeat,
        Detached::Fault(c) => End::Fault(c),
        Detached::Deadline => {
            owe(s, t, cause);
            End::Fault(cause)
        }
    };
    set_mwait(s, t, MWait::None);
    s.end_memory_wait(t, end);
    d
}

/// The host model's cancel of the thread at `t` in a memory wait: its
/// fault attempt is cleared first, as the kernel's cancel clears it, so a
/// waiter that repeats does so with a fresh attempt; then [`end_wait`].
pub fn cancel<S: VmStore>(s: &mut S, t: u64) -> Detached {
    crate::fault::clear(s, t);
    end_wait(s, t, Cause::Canceled)
}

/// Canceling the memory endpoint's sends under the job's badge took the
/// carrier at `t` out of the queue (`kipc::endpoint::cancel_badged`): the
/// request it carried is withdrawn, and its waiters, the carrier among
/// them, repeat their access.
pub fn drop_request<S: VmStore>(s: &mut S, t: u64) {
    let Some(rec) = waiting_on(s, t) else {
        return;
    };
    let mut r = read(s, rec);
    if r.state != RState::Queued || r.carrier != t {
        return;
    }
    // It has left the queue already.
    r.carrier = 0;
    write(s, rec, &r);
    decide(s, rec, RState::Repeat, None);
}

/// `job`'s memory endpoint is unset or replaced, or its copy unbound
/// (module docs): its request, received or not, ends, and its waiters
/// repeat their access, so a manager that replaces a dead memory server
/// recovers them. Constant work.
pub fn endpoint_gone<S: VmStore>(s: &mut S, job: Job) {
    let Some(rec) = s.request_record(job) else {
        return;
    };
    if read(s, rec).state.outstanding() {
        decide(s, rec, RState::Repeat, None);
    }
}

/// One unit of finishing `job`'s memory-request record as its end needs
/// (kernel specification, "Ending a job", step 3a): an outstanding
/// request ends, and its waiters, of any job, repeat their access, one per
/// unit; a decided one's waiters end as decided. Returns true when nothing
/// is left: no carrier and no waiter.
pub fn finish_unit<S: VmStore>(s: &mut S, job: Job) -> bool {
    let Some(rec) = s.request_record(job) else {
        return true;
    };
    match read(s, rec).state {
        RState::Idle => {}
        RState::Queued | RState::Received => decide(s, rec, RState::Repeat, None),
        RState::Repeat | RState::Refused => {
            work_unit(s, rec);
        }
    }
    read(s, rec).state == RState::Idle
}

/// The units a work-list unit of a memory-request record takes, for the
/// batch (K24): ending one waiter's wait, and raising its fault.
pub const UNIT_COST: u32 = 2;
