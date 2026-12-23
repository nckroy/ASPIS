// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pager protocol (ADR 0057, rules 5 to 8; ADR 0056, rules 3 and 4;
//! kernel specification, "The pager protocol", "Waiting for a page", K17,
//! K20, K43 to K45, K52, K74). `specs/Pager.tla` models it, and the host
//! tests check traces of it against the spec's steps.
//!
//! **A missing page.** A fault on a page of a pager-backed object that
//! isn't resident takes a frame and a pending-page record from the
//! object's job, marks the page pending in the object's index, and waits
//! on the page: the faulting thread carries the page request, queued on
//! the pager's endpoint as a sender that donates nothing, or delivered at
//! once to a waiting pager ([`request`]). The kernel waits for nothing and
//! buffers nothing: the request is the carrier's, and its message is made
//! from the record when the pager receives it ([`received`]). Threads that
//! touch the page while it is pending join the wait, and send nothing. A
//! job with no free memory keeps nothing, and the fault asks it for memory
//! (`crate::memreq`; K51). An object whose pager endpoint is gone, or going, gets a
//! page-unavailable fault with the kernel's key `no_pager`.
//!
//! **The record** (128 bytes, a slab record of the object's job):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x00 | 8 | The frame the pager fills |
//! | 0x08 | 8 | The object |
//! | 0x10 | 8 | The page, in pages |
//! | 0x18 | 8 | State ([`PState`]) in bits 0 to 3, the work list's queued bit in bit 8, the core whose list holds it in bits 9 to 15, the waiters' count in bits 16 to 47 |
//! | 0x20 | 8 | The carrier: the thread whose request is queued, 0 once received |
//! | 0x28 | 8 | The first waiter |
//! | 0x30 | 16 | Its links in its object's list: the queued list while its request isn't received, the held list after |
//! | 0x40 | 16 | Its links on a core's work list (`ksched::worklist`), once decided |
//! | 0x50 | 8 | The badge of the pager endpoint's copy when the request was made |
//! | 0x58 | 40 | A Fail's error key, 36 octets and 4 zero |
//!
//! The object keeps its records in two lists, the requests not yet
//! received (the queued list) and the others (the held list), so unsetting
//! the pager endpoint drops the unreceived ones one per unit from the
//! queued list's head.
//!
//! **A page wait** keeps its state in the thread's kept bytes, at
//! [`T_STATE`]: whether it waits and on which record, its links in the
//! record's waiters, the abort's syndrome and address, and, once it ends in
//! a fault, the fault's details ([`details`]). Its deadline is the fault
//! attempt's ([`crate::fault::Attempt`]), so helping long operations can't
//! keep it from timing out.
//!
//! **Supply and Fail decide.** [`supply`] fills each pending page of its
//! range by copying from the pager's own address space (K43): it maps
//! nothing and needs no memory. [`fail`] frees each pending page's frame
//! and keeps the error key in its record (K74). Either way the record
//! leaves the index, is decided, and goes on the core's work list, which
//! resumes or faults its waiters one per unit ([`work_unit`]). The outcome
//! is decided at the call: a waiter whose fetch timeout or cancel comes
//! before its unit ends as the call decided ([`detach`]). Each takes at
//! most 64 pages and is never made again once its body has started: it
//! returns masks of what it did, so a page no longer pending is a no-op,
//! reported in the result (K45).
//!
//! **Every wait ends** (ADR 0057, rule 6): at its fetch timeout, or a
//! cancel, the thread is detached ([`detach`]): a carrier passes its
//! request to the next waiter, which joins the endpoint's queue as a new
//! arrival at its own priority (K44), or, as the last waiter, drops it,
//! freeing the frame; then the thread takes a page-deadline fault.
//!
//! **Dropped requests.** Unsetting the object's pager endpoint drops its
//! unreceived requests, one per unit ([`unbind_step`]), and canceling the
//! endpoint's sends under the object's badge drops the request each
//! carrier it takes carried ([`drop_request`]): the frame goes back, the
//! mark is cleared, and the waiters repeat their access, which sends a new
//! request, or with no pager takes a page-unavailable fault.

use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::delete::Unbound;
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::slot;

use crate::fault::{Access, Need, Short};
use crate::index::{self, Entry};
use crate::job::{self, Class};
use crate::mapping::{self, Target};
use crate::object::{self, Kind, ObjRec};
use crate::store::VmStore;
use crate::{MAX_PAGER_PAGES, Obj, PAGE_SIZE, Pend, PhysWords, Status, list, range, slab, space};

// ---------------------------------------------------------------------------
// The record.

const R_FRAME: u64 = 0x00;
const R_OBJ: u64 = 0x08;
const R_PAGE: u64 = 0x10;
const R_STATE: u64 = 0x18;
const R_CARRIER: u64 = 0x20;
const R_WAITERS: u64 = 0x28;
/// The record's links in its object's lists.
pub const R_LINKS: u64 = 0x30;
const R_WNEXT: u64 = 0x40;
const R_WPREV: u64 = 0x48;
const R_BADGE: u64 = 0x50;
const R_KEY: u64 = 0x58;

const QUEUED_BIT: u64 = 1 << 8;
/// The bits the work list's store keeps: the queued bit and the core.
const LIST_BITS: u64 = 0xff00;
const CORE_SHIFT: u32 = 9;
const COUNT_SHIFT: u32 = 16;
const COUNT_MASK: u64 = 0xffff_ffff;

/// A pending-page record's state (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PState {
    /// Its request is queued on the pager's endpoint, carried by a waiter.
    Queued,
    /// The pager has received its request.
    Received,
    /// The pager asked for it with Read-ahead: no request was sent.
    ReadAhead,
    /// Decided: supplied, evicted or dropped. Its waiters repeat their
    /// access.
    Resume,
    /// Decided: failed. Its waiters take a page-unavailable fault with
    /// its key.
    Failed,
}

impl PState {
    const fn code(self) -> u64 {
        match self {
            PState::Queued => 1,
            PState::Received => 2,
            PState::ReadAhead => 3,
            PState::Resume => 4,
            PState::Failed => 5,
        }
    }

    const fn from_code(c: u64) -> PState {
        match c {
            1 => PState::Queued,
            2 => PState::Received,
            3 => PState::ReadAhead,
            4 => PState::Resume,
            _ => PState::Failed,
        }
    }

    /// Whether the record is still the page's: its entry in the index
    /// names it.
    pub const fn undecided(self) -> bool {
        matches!(self, PState::Queued | PState::Received | PState::ReadAhead)
    }
}

/// A pending-page record, read whole (but its links and key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendRec {
    pub frame: u64,
    pub obj: Obj,
    pub page: u64,
    pub state: PState,
    pub waiters: u64,
    pub carrier: u64,
    pub first: u64,
    pub badge: u64,
}

/// The record `p`.
pub fn read<M: PhysWords>(mem: &M, p: Pend) -> PendRec {
    let w = mem.read(p.0 + R_STATE);
    PendRec {
        frame: mem.read(p.0 + R_FRAME),
        obj: Obj(mem.read(p.0 + R_OBJ)),
        page: mem.read(p.0 + R_PAGE),
        state: PState::from_code(w & 0xf),
        waiters: (w >> COUNT_SHIFT) & COUNT_MASK,
        carrier: mem.read(p.0 + R_CARRIER),
        first: mem.read(p.0 + R_WAITERS),
        badge: mem.read(p.0 + R_BADGE),
    }
}

fn write<M: PhysWords>(mem: &mut M, p: Pend, r: &PendRec) {
    let queued = mem.read(p.0 + R_STATE) & LIST_BITS;
    mem.write(p.0 + R_FRAME, r.frame);
    mem.write(p.0 + R_OBJ, r.obj.0);
    mem.write(p.0 + R_PAGE, r.page);
    mem.write(
        p.0 + R_STATE,
        r.state.code() | queued | (r.waiters & COUNT_MASK) << COUNT_SHIFT,
    );
    mem.write(p.0 + R_CARRIER, r.carrier);
    mem.write(p.0 + R_WAITERS, r.first);
    mem.write(p.0 + R_BADGE, r.badge);
}

/// The record's links on a core's work list, as `ksched::worklist` keeps
/// them: the kernel's work-list store reads and writes them here.
pub fn wlinks<M: PhysWords>(mem: &M, p: Pend) -> ksched::worklist::WLinks {
    ksched::worklist::WLinks {
        next: mem.read(p.0 + R_WNEXT),
        prev: mem.read(p.0 + R_WPREV),
        queued: mem.read(p.0 + R_STATE) & QUEUED_BIT != 0,
    }
}

/// Writes the record's work-list links.
pub fn set_wlinks<M: PhysWords>(mem: &mut M, p: Pend, l: ksched::worklist::WLinks) {
    mem.write(p.0 + R_WNEXT, l.next);
    mem.write(p.0 + R_WPREV, l.prev);
    let w = mem.read(p.0 + R_STATE) & !QUEUED_BIT;
    mem.write(p.0 + R_STATE, w | if l.queued { QUEUED_BIT } else { 0 });
}

/// The core whose work list holds `p`, as the kernel recorded it.
pub fn core_of<M: PhysWords>(mem: &M, p: Pend) -> usize {
    ((mem.read(p.0 + R_STATE) >> CORE_SHIFT) & 0x7f) as usize
}

/// Records that core `core`'s work list holds `p`.
pub fn set_core<M: PhysWords>(mem: &mut M, p: Pend, core: usize) {
    let w = mem.read(p.0 + R_STATE) & !(0x7f << CORE_SHIFT);
    mem.write(p.0 + R_STATE, w | ((core as u64) & 0x7f) << CORE_SHIFT);
}

/// A Fail's key, as its record keeps it.
fn key_of<M: PhysWords>(mem: &M, p: Pend) -> [u64; 5] {
    core::array::from_fn(|i| mem.read(p.0 + R_KEY + 8 * i as u64))
}

// ---------------------------------------------------------------------------
// The page wait, in the thread's kept bytes (kernel specification K07:
// C15's part of a thread starts at 0x5C0).

/// The page wait's state word: [`TWait`] in bits 0 and 1, the access in
/// bits 4 and 5 (1 read, 2 write, 3 execute), a page-deadline fault's cause
/// in bits 8 to 15, the request's suggested length in bits 16 to 31.
pub const T_STATE: u64 = 0x5c0;
/// The pending-page record it waits on.
pub const T_PEND: u64 = 0x5c8;
/// Its links in the record's list of waiters.
pub const T_LINKS: u64 = 0x5d0;
/// The abort's syndrome, `ESR_EL1`.
pub const T_ESR: u64 = 0x5e0;
/// The abort's address, `FAR_EL1`.
pub const T_FAR: u64 = 0x5e8;
/// The badge a page fault carries: the pager endpoint's copy's.
pub const T_BADGE: u64 = 0x5f0;
/// A word the kernel keeps for its own list of faults to raise after a
/// page wait that a cancel or a deadline ended (`crate::vm` in the
/// kernel). This crate never touches it.
pub const T_KERNEL: u64 = 0x5f8;
/// The page-unavailable fault's key: 36 octets and 4 zero.
pub const T_KEY: u64 = 0x600;

/// Where a thread's page wait stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TWait {
    /// No page wait.
    None,
    /// Waiting on the record at [`T_PEND`].
    Waiting,
    /// Detached by its timeout or a cancel: a page-deadline fault is owed.
    OwedDeadline,
    /// Detached by its timeout or a cancel after a Fail decided: a
    /// page-unavailable fault is owed, with the key at [`T_KEY`].
    OwedUnavailable,
}

/// A page-deadline fault's cause (ADR 0056, rule 3; `aspis.kernel.fault/1`'s
/// `deadline_cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    TimedOut,
    Canceled,
}

impl Cause {
    const fn code(self) -> u64 {
        match self {
            Cause::TimedOut => 1,
            Cause::Canceled => 2,
        }
    }
}

/// How a page wait ends ([`VmStore::end_page_wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitEnd {
    /// The thread repeats its access: the page was supplied, evicted or
    /// dropped, or its object destroyed.
    Resume,
    /// A page-unavailable fault, with the key in [`details`].
    Unavailable,
    /// A page-deadline fault, timed out or canceled.
    Deadline(Cause),
}

/// What a page fault the thread takes carries (kernel specification,
/// "Fault delivery"): the abort's syndrome and address, the object's
/// badge, and a page-deadline fault's cause or a page-unavailable fault's
/// key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Details {
    pub esr: u64,
    pub far: u64,
    pub badge: u64,
    pub access: Access,
    /// 0 for none, 1 timed out, 2 canceled.
    pub cause: u64,
    /// The key's octets; all zero for none.
    pub key: [u8; 36],
}

fn t_word<M: PhysWords>(mem: &M, t: u64) -> u64 {
    mem.read(t + T_STATE)
}

/// Where the thread at `t`'s page wait stands.
pub fn twait<M: PhysWords>(mem: &M, t: u64) -> TWait {
    match t_word(mem, t) & 3 {
        1 => TWait::Waiting,
        2 => TWait::OwedDeadline,
        3 => TWait::OwedUnavailable,
        _ => TWait::None,
    }
}

fn set_twait<M: PhysWords>(mem: &mut M, t: u64, w: TWait) {
    let v = match w {
        TWait::None => 0,
        TWait::Waiting => 1,
        TWait::OwedDeadline => 2,
        TWait::OwedUnavailable => 3,
    };
    let old = t_word(mem, t) & !3;
    mem.write(t + T_STATE, old | v);
}

/// The record the thread at `t` waits on, if it waits on one.
pub fn waiting_on<M: PhysWords>(mem: &M, t: u64) -> Option<Pend> {
    (twait(mem, t) == TWait::Waiting).then(|| Pend(mem.read(t + T_PEND)))
}

const fn access_code(a: Access) -> u64 {
    match a {
        Access::Read => 1,
        Access::Write => 2,
        Access::Exec => 3,
    }
}

const fn access_of(c: u64) -> Access {
    match c {
        2 => Access::Write,
        3 => Access::Exec,
        _ => Access::Read,
    }
}

/// The page fault details of the thread at `t` (module docs).
pub fn details<M: PhysWords>(mem: &M, t: u64) -> Details {
    let w = t_word(mem, t);
    let mut key = [0u8; 36];
    for i in 0..5u64 {
        let b = mem.read(t + T_KEY + 8 * i).to_be_bytes();
        for (j, &o) in b.iter().enumerate() {
            if let Some(k) = key.get_mut((i * 8) as usize + j) {
                *k = o;
            }
        }
    }
    Details {
        esr: mem.read(t + T_ESR),
        far: mem.read(t + T_FAR),
        badge: mem.read(t + T_BADGE),
        access: access_of((w >> 4) & 3),
        cause: (w >> 8) & 0xff,
        key,
    }
}

/// The suggested length of the request the thread at `t` would carry.
fn t_length<M: PhysWords>(mem: &M, t: u64) -> u64 {
    (t_word(mem, t) >> 16) & 0xffff
}

/// Writes the thread's fault site: its syndrome, address, access and the
/// length its request would suggest; clears the rest.
fn set_site<M: PhysWords>(mem: &mut M, t: u64, f: &Site) {
    mem.write(
        t + T_STATE,
        access_code(f.access) << 4 | (f.length & 0xffff) << 16,
    );
    mem.write(t + T_PEND, 0);
    mem.write(t + T_LINKS, 0);
    mem.write(t + T_LINKS + 8, 0);
    mem.write(t + T_ESR, f.esr);
    mem.write(t + T_FAR, f.far);
    mem.write(t + T_BADGE, 0);
    for i in 0..5 {
        mem.write(t + T_KEY + 8 * i, 0);
    }
}

/// Writes the thread's details for a page-deadline fault, timed out, that
/// it takes at once, without waiting ([`crate::fault::fault`]): `badge` is
/// the object's, its endpoint copy's, as a fault after a wait carries it.
pub fn deadline_site<M: PhysWords>(
    mem: &mut M,
    t: u64,
    esr: u64,
    far: u64,
    access: Access,
    badge: u64,
) {
    set_site(
        mem,
        t,
        &Site {
            esr,
            far,
            access,
            length: 0,
        },
    );
    mem.write(t + T_BADGE, badge);
    set_cause(mem, t, Cause::TimedOut);
}

fn set_cause<M: PhysWords>(mem: &mut M, t: u64, c: Cause) {
    let w = t_word(mem, t) & !(0xff << 8);
    mem.write(t + T_STATE, w | c.code() << 8);
}

/// Writes the key `k`, 5 words as a record keeps them, into the thread.
fn set_key<M: PhysWords>(mem: &mut M, t: u64, k: &[u64; 5]) {
    for (i, w) in k.iter().enumerate() {
        mem.write(t + T_KEY + 8 * i as u64, *w);
    }
}

/// The key `k`, 36 octets, as the five words a record and a thread keep.
pub fn key_words(k: &[u8; 36]) -> [u64; 5] {
    let mut o = [0u8; 40];
    o[..36].copy_from_slice(k);
    core::array::from_fn(|i| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&o[i * 8..i * 8 + 8]);
        u64::from_be_bytes(b)
    })
}

/// The kernel's key `aspis.kernel.fault/1!no_pager` (code 2) for the
/// interface whose 32-octet ID is `interface`, major 1. The kernel passes
/// `aspis.kernel.fault`'s ID, which this crate doesn't depend on.
pub fn kernel_key(interface: &[u8; 32], code: u16) -> [u8; 36] {
    let mut k = [0u8; 36];
    k[..32].copy_from_slice(interface);
    k[32..34].copy_from_slice(&1u16.to_be_bytes());
    k[34..].copy_from_slice(&code.to_be_bytes());
    k
}

/// The code of `aspis.kernel.fault/1!no_pager`.
pub const NO_PAGER_CODE: u16 = 2;
/// The code of `aspis.kernel.fault/1!original_destroyed` (K46).
pub const ORIGINAL_DESTROYED_CODE: u16 = 1;

/// Writes the thread's details for a page-unavailable fault it takes at
/// once with the kernel's key of `code` ([`kernel_key`]): a clone's fault
/// on a page it reads through from a destroyed original (K46).
pub fn unavailable_site<M: PhysWords>(
    mem: &mut M,
    t: u64,
    site: &Site,
    interface: &[u8; 32],
    code: u16,
) {
    set_site(mem, t, site);
    set_key(mem, t, &key_words(&kernel_key(interface, code)));
}

/// Clears the thread's page wait once its fault is raised, or it repeats
/// its access: the kernel calls it after [`VmStore::end_page_wait`] and
/// after raising an owed fault.
pub fn clear_wait<M: PhysWords>(mem: &mut M, t: u64) {
    set_twait(mem, t, TWait::None);
    mem.write(t + T_PEND, 0);
}

// ---------------------------------------------------------------------------
// Waiters.

fn push_waiter<M: PhysWords>(mem: &mut M, p: Pend, t: u64) {
    let mut r = read(mem, p);
    mem.write(t + T_LINKS, 0);
    mem.write(t + T_LINKS + 8, r.first);
    if r.first != 0 {
        mem.write(r.first + T_LINKS, t);
    }
    r.first = t;
    r.waiters += 1;
    write(mem, p, &r);
    mem.write(t + T_PEND, p.0);
    set_twait(mem, t, TWait::Waiting);
}

/// Takes `t` out of `p`'s waiters; its page-wait state is the caller's.
fn remove_waiter<M: PhysWords>(mem: &mut M, p: Pend, t: u64) {
    let mut r = read(mem, p);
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
    write(mem, p, &r);
}

/// The waiter after `t` in its record's list, 0 at the end.
pub fn next_waiter<M: PhysWords>(mem: &M, t: u64) -> u64 {
    mem.read(t + T_LINKS + 8)
}

// ---------------------------------------------------------------------------
// The fault path.

/// Where a fault happened: what a page fault the thread takes carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site {
    pub esr: u64,
    pub far: u64,
    pub access: Access,
    /// The pages the request suggests: from the faulting one to the end of
    /// the faulting mapping, at most 64.
    pub length: u64,
}

/// What a missing page of a pager-backed object came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requested {
    /// The thread waits on the page, carrying its request or joining one.
    Wait,
    /// A page-unavailable fault at once: the object has no pager endpoint.
    /// The key is in the thread's details.
    Unavailable,
    /// The object's job has no free page for the frame or the record: the
    /// fault asks it for memory (K51). Nothing was taken.
    Memory(Short),
    /// The page is resident after all: the access is retried.
    Retry,
}

/// The pager endpoint's copy in slot 1 of the object `o`, if it has one
/// and it isn't being unset.
fn endpoint<S: VmStore>(s: &S, o: Obj, r: &ObjRec) -> Option<Cap> {
    if r.flags.pager_gone {
        return None;
    }
    match slot::cap(&s.slots(), SlotRef(o.0 + 0x20)) {
        c @ Cap::Endpoint {
            binding: Some(Binding::PagerEndpoint),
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

/// The badge of the pager-backed object `o`'s pager endpoint copy, which
/// its page requests carry, or 0 if it has none: what listing reports for
/// a mapping of it (K41).
pub fn endpoint_badge<S: VmStore>(s: &S, o: Obj) -> u64 {
    match object::read(s, o) {
        Some(r) if r.flags.kind == Kind::PagerBacked => {
            endpoint(s, o, &r).map_or(0, |ep| badge_of(&ep))
        }
        _ => 0,
    }
}

/// The thread at `t` faulted on page `page` of the pager-backed object
/// `o`, which isn't resident, with its fault attempt's `deadline` (module
/// docs): it joins the page's request if one is out, or takes a frame and
/// a record from the object's job and carries a new one. The fetch timeout
/// was checked: it hasn't passed, and isn't 0. `key_interface` is
/// `aspis.kernel.fault`'s ID, for the `no_pager` key.
pub fn request<S: VmStore>(
    s: &mut S,
    t: u64,
    o: Obj,
    page: u64,
    site: &Site,
    deadline: u64,
    key_interface: &[u8; 32],
) -> Requested {
    set_site(s, t, site);
    let Some(rec) = object::read(s, o) else {
        return Requested::Retry;
    };
    let mut root = rec.index;
    match index::lookup(s, &root, page) {
        // A request is out: join it, sending nothing.
        Entry::Pending(p) => {
            let p = Pend(p);
            let badge = read(s, p).badge;
            s.write(t + T_BADGE, badge);
            push_waiter(s, p, t);
            s.begin_page_wait(t, deadline);
            Requested::Wait
        }
        Entry::Absent => {
            let Some(ep) = endpoint(s, o, &rec) else {
                let k = kernel_key(key_interface, NO_PAGER_CODE);
                set_key(s, t, &key_words(&k));
                return Requested::Unavailable;
            };
            // All that it needs, if anything is missing.
            let short = |s: &S, need| {
                let record = slab::pages_for(s, rec.job, Class::C128, 1);
                let short = Short::page(s, need, rec.job, &rec.index, page, record);
                Requested::Memory(short)
            };
            // The frame first, then the record, from the object's job.
            let Some(frame) = job::take_frame(s, rec.job) else {
                return short(s, Need::Frame);
            };
            let Some(pa) = slab::take(s, rec.job, Class::C128) else {
                job::give_frame(s, rec.job, frame);
                return short(s, Need::Record);
            };
            let p = Pend(pa);
            if index::set(s, rec.job, &mut root, page, Entry::Pending(pa)).is_err() {
                slab::give(s, pa);
                job::give_frame(s, rec.job, frame);
                return short(s, Need::Record);
            }
            object::set_index_root(s, o, &root);
            let badge = badge_of(&ep);
            write(
                s,
                p,
                &PendRec {
                    frame,
                    obj: o,
                    page,
                    state: PState::Queued,
                    waiters: 0,
                    carrier: t,
                    first: 0,
                    badge,
                },
            );
            list::push(s, object::queued_head(o), pa, R_LINKS);
            s.write(t + T_BADGE, badge);
            push_waiter(s, p, t);
            s.begin_page_wait(t, deadline);
            // Last: a pager waiting to receive gets it at once, and the
            // record must already say so ([`received`]).
            s.send_request(t, &ep);
            Requested::Wait
        }
        // Resident, or shared: the fault path maps it, and never asks.
        Entry::Resident { .. } | Entry::Shared(_) => Requested::Retry,
    }
}

/// The page request a pager receives (`aspis.kernel.pager/1`'s
/// `page_request`): the page's offset in the object in octets, the pages
/// suggested, the access, and the badge of the endpoint copy it came
/// through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub offset: u64,
    pub length: u64,
    pub access: Access,
    pub badge: u64,
}

/// The pager received the request that the thread at `t` carries: the
/// record is received, and leaves the queued list (module docs). The
/// carrier keeps waiting. `None` if `t` carries no request, which the
/// kernel's IPC never asks.
pub fn received<S: VmStore>(s: &mut S, t: u64) -> Option<Request> {
    let p = waiting_on(s, t)?;
    let mut r = read(s, p);
    if r.state != PState::Queued || r.carrier != t {
        return None;
    }
    r.state = PState::Received;
    r.carrier = 0;
    write(s, p, &r);
    list::remove(s, object::queued_head(r.obj), p.0, R_LINKS);
    list::push(s, object::held_head(r.obj), p.0, R_LINKS);
    Some(Request {
        offset: r.page * PAGE_SIZE,
        length: t_length(s, t).clamp(1, MAX_PAGER_PAGES),
        access: details(s, t).access,
        badge: r.badge,
    })
}

// ---------------------------------------------------------------------------
// Deciding a record, and the work list.

/// Frees the decided record `p`, which has no waiter left: off the work
/// list and its object's list, back to its slab page.
fn free_record<S: VmStore>(s: &mut S, p: Pend) {
    let r = read(s, p);
    if wlinks(s, p).queued {
        s.unqueue_pending(p);
    }
    list::remove(s, object::held_head(r.obj), p.0, R_LINKS);
    slab::give(s, p.0);
}

/// Decides the record `p` of page `page` (module docs): it leaves the
/// object's index, which the caller has rewritten, the carrier's request,
/// if still queued, leaves the endpoint, and the record goes to the held
/// list and the work list, or is freed if no one waits.
fn decide<S: VmStore>(s: &mut S, p: Pend, state: PState) {
    let mut r = read(s, p);
    if r.state == PState::Queued {
        if r.carrier != 0 {
            s.withdraw_request(r.carrier);
        }
        list::remove(s, object::queued_head(r.obj), p.0, R_LINKS);
        list::push(s, object::held_head(r.obj), p.0, R_LINKS);
    }
    r.state = state;
    r.carrier = 0;
    write(s, p, &r);
    if r.waiters == 0 {
        free_record(s, p);
    } else if !wlinks(s, p).queued {
        s.queue_pending(p);
    }
}

/// Drops the undecided record `p` (module docs): its frame goes back to the
/// object's job, its mark leaves the index, and its waiters repeat their
/// access. Constant work: the waiters are resumed from the work list.
fn drop_record<S: VmStore>(s: &mut S, p: Pend) {
    let r = read(s, p);
    if let Some(rec) = object::read(s, r.obj) {
        let mut root = rec.index;
        let _ = index::set(s, rec.job, &mut root, r.page, Entry::Absent);
        object::set_index_root(s, r.obj, &root);
        job::give_frame(s, rec.job, r.frame);
    }
    decide(s, p, PState::Resume);
}

/// Drops the pending page whose record is `p`, if it is still the page's,
/// for Evict (K45): [`drop_record`].
pub(crate) fn drop_pending<S: VmStore>(s: &mut S, p: Pend) {
    let r = read(s, p);
    if !r.state.undecided() {
        return;
    }
    if r.state == PState::Queued && r.carrier != 0 {
        s.withdraw_request(r.carrier);
        let mut rr = r;
        rr.carrier = 0;
        write(s, p, &rr);
    }
    drop_record(s, p);
}

/// One unit of the decided record `p`'s work (K24, K74): its first waiter
/// is resumed, or takes its page-unavailable fault with the record's key.
/// Returns true when no waiter is left, and the record is freed.
pub fn work_unit<S: VmStore>(s: &mut S, p: Pend) -> bool {
    let r = read(s, p);
    if r.state.undecided() {
        // Not the work list's: nothing to do.
        return true;
    }
    let t = r.first;
    if t == 0 {
        free_record(s, p);
        return true;
    }
    remove_waiter(s, p, t);
    let end = if r.state == PState::Failed {
        let k = key_of(s, p);
        set_key(s, t, &k);
        WaitEnd::Unavailable
    } else {
        supplied(s, &r, t);
        WaitEnd::Resume
    };
    clear_wait(s, t);
    s.end_page_wait(t, end);
    if read(s, p).waiters == 0 {
        free_record(s, p);
        true
    } else {
        false
    }
}

/// How a detached page wait ends ([`detach`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detached {
    /// The thread had no page wait.
    NotWaiting,
    /// Supplied, evicted or dropped before its unit: it repeats its access.
    Resume,
    /// Failed before its unit: a page-unavailable fault with the key, which
    /// is in its details.
    Unavailable,
    /// Still pending: a page-deadline fault.
    Deadline,
}

/// The page wait of the thread at `t` ends at its fetch timeout or a
/// cancel (module docs; ADR 0057, rule 6; K17): it leaves its record, a
/// carrier passing the request to the next waiter or dropping it as the
/// last; and it ends as the record says, which a Supply or a Fail may have
/// decided already (K74). The thread's wait state says which fault it is
/// owed, for the kernel to raise once donation has ended the wait
/// ([`owe`]). Constant work.
pub fn detach<S: VmStore>(s: &mut S, t: u64) -> Detached {
    let Some(p) = waiting_on(s, t) else {
        return Detached::NotWaiting;
    };
    let r = read(s, p);
    remove_waiter(s, p, t);
    let out = match r.state {
        PState::Resume => {
            supplied(s, &r, t);
            Detached::Resume
        }
        PState::Failed => {
            let k = key_of(s, p);
            set_key(s, t, &k);
            Detached::Unavailable
        }
        PState::Queued if r.carrier == t => {
            s.withdraw_request(t);
            let next = read(s, p).first;
            if next == 0 {
                // The last waiter: the request is dropped.
                let mut rr = read(s, p);
                rr.carrier = 0;
                write(s, p, &rr);
                drop_record(s, p);
            } else {
                // The next waiter carries it, as a new arrival at its own
                // priority (K44).
                let mut rr = read(s, p);
                rr.carrier = next;
                write(s, p, &rr);
                if let Some(rec) = object::read(s, r.obj)
                    && let Some(ep) = endpoint(s, r.obj, &rec)
                {
                    s.send_request(next, &ep);
                } else {
                    // The endpoint went meanwhile: its unbind drops the
                    // request.
                }
            }
            Detached::Deadline
        }
        _ => Detached::Deadline,
    };
    if !r.state.undecided() && read(s, p).waiters == 0 {
        free_record(s, p);
    }
    s.write(t + T_PEND, 0);
    set_twait(
        s,
        t,
        match out {
            Detached::Unavailable => TWait::OwedUnavailable,
            Detached::Deadline => TWait::OwedDeadline,
            _ => TWait::None,
        },
    );
    out
}

/// The thread at `t` resumes from the decided record `r`: if its page is
/// resident, as a Supply left it, the fault's fetch was done, and its
/// attempt ends ([`crate::fault`], "The fault attempt"), so a retry that
/// finds the page mapped by another thread leaves no deadline behind. A
/// page dropped or evicted keeps the attempt, so a pager that evicts its
/// pending pages can't keep a fault from timing out (K45).
fn supplied<S: VmStore>(s: &mut S, r: &PendRec, t: u64) {
    let Some(rec) = object::read(s, r.obj) else {
        return;
    };
    if matches!(index::lookup(s, &rec.index, r.page), Entry::Resident { .. }) {
        crate::fault::clear(s, t);
    }
}

/// Records the cause of the page-deadline fault the thread at `t` is owed,
/// once donation ended its wait timed out or canceled. The kernel then
/// raises it ([`details`]).
pub fn owe<M: PhysWords>(mem: &mut M, t: u64, cause: Cause) {
    set_cause(mem, t, cause);
}

/// Ends the page wait of the thread at `t` at its fetch timeout or a cancel
/// with `cause`, raising what it is owed through
/// [`VmStore::end_page_wait`]: the host model's whole path. The kernel ends
/// a page wait through `ksched::donation` instead: its `cancel_other` runs
/// [`detach`], and the kernel raises what is owed from its owed list
/// (`kernel/src/vm/pager.rs`), the same steps in the same order. Returns
/// how it ended.
pub fn end_wait<S: VmStore>(s: &mut S, t: u64, cause: Cause) -> Detached {
    let d = detach(s, t);
    let end = match d {
        Detached::NotWaiting => return d,
        Detached::Resume => WaitEnd::Resume,
        Detached::Unavailable => WaitEnd::Unavailable,
        Detached::Deadline => {
            owe(s, t, cause);
            WaitEnd::Deadline(cause)
        }
    };
    set_twait(s, t, TWait::None);
    s.end_page_wait(t, end);
    d
}

/// The host model's cancel of the thread at `t` in a page wait: its fault
/// attempt is cleared first, as the kernel's `cancel_thread` clears it
/// before donation ends the wait (kernel specification, "When the attempt
/// ends"), so a resumed waiter repeats its access with a fresh attempt;
/// then [`end_wait`].
pub fn cancel<S: VmStore>(s: &mut S, t: u64) -> Detached {
    crate::fault::clear(s, t);
    end_wait(s, t, Cause::Canceled)
}

/// Canceling the pager endpoint's sends under the object's badge took the
/// carrier at `t` out of the queue (`kipc::endpoint::cancel_badged`): the
/// request it carried is dropped, and its waiters, the carrier among them,
/// repeat their access (module docs).
pub fn drop_request<S: VmStore>(s: &mut S, t: u64) {
    let Some(p) = waiting_on(s, t) else {
        return;
    };
    let mut r = read(s, p);
    if r.state != PState::Queued || r.carrier != t {
        return;
    }
    // It has left the queue already.
    r.carrier = 0;
    write(s, p, &r);
    drop_record(s, p);
}

/// One step of unsetting the object's pager endpoint, whose copy is in
/// `slot`, slot 1 of the object (module docs): the first marks the object,
/// so no new request is sent; each later one drops the first request not
/// yet received. [`Unbound::Done`] when none is left.
pub fn unbind_step<S: VmStore>(s: &mut S, slot: SlotRef) -> Unbound {
    let o = Obj(slot.0 - 0x20);
    let Some(mut f) = object::flags(s, o) else {
        return Unbound::Done(1);
    };
    if !f.pager_gone {
        f.pager_gone = true;
        object::set_flags(s, o, &f);
        return Unbound::More(1);
    }
    let head = s.read(object::queued_head(o));
    if head == 0 {
        return Unbound::Done(1);
    }
    drop_pending(s, Pend(head));
    Unbound::More(1)
}

// ---------------------------------------------------------------------------
// The pager's calls. Each needs the pager capability (ADR 0057, rule 5),
// checks its arguments first, then helps any long operation on the object
// first (K23), then runs a body of at most 64 pages with no preemption
// point.

/// The object a pager capability names, live (K30).
fn pager_object<S: VmStore>(s: &S, cap: &Cap) -> Result<(Obj, ObjRec), Status> {
    let ptr = match *cap {
        Cap::Pager { ptr, .. } => ptr,
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    let o = Obj(ptr);
    let r = object::read(s, o).ok_or(Status::ObjectDestroyed)?;
    object::live(&r)?;
    if r.flags.kind != Kind::PagerBacked {
        return Err(Status::WrongKind);
    }
    Ok((o, r))
}

/// What Supply, Fail and Read-ahead did: the status, then two masks of the
/// range's pages, bit i for page `first + i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Masks {
    /// Supplied, failed, or marked for read-ahead.
    pub done: u64,
    /// Supply and Fail: not pending, so left alone. Read-ahead: skipped,
    /// the object's job having no free memory.
    pub other: u64,
}

/// A pager call's result: a refusal changes nothing; otherwise the status
/// (ok, or where Supply stopped) and its masks.
pub type CallResult = Result<(Status, Masks), Status>;

/// Supply (K43): fills each pending page of `count` pages from `first` of
/// the object whose pager capability is `cap`, copying it from `src` on in
/// the pager's own address space `space`, found through its mapping
/// records. A source page with no live mapping stops the call with "not
/// mapped", one not resident in its object with "not resident", device
/// memory or memory outside the direct map with "not RAM"; the pages from
/// there on stay pending. Each supplied page becomes resident, clean and
/// not accessed, and its waiters are resumed from the work list. It maps
/// nothing and takes no memory.
pub fn supply<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    space: u64,
    first: u64,
    count: u64,
    src: u64,
    budget: &mut Budget<P>,
) -> Result<CallResult, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::pager_range(first, count, r.size)
        .and_then(|_| crate::args::supply_source(src, count))
    {
        return Ok(Err(e));
    }
    range::help(s, o, first, first + count, budget)?;
    let mut m = Masks::default();
    let mut status = Status::Ok;
    for i in 0..count {
        let page = first + i;
        let root = object::index_root(s, o);
        let Entry::Pending(pa) = index::lookup(s, &root, page) else {
            m.other |= 1 << i;
            continue;
        };
        let p = Pend(pa);
        let src_frame = match source(s, space, src + i * PAGE_SIZE) {
            Ok(f) => f,
            Err(e) => {
                status = e;
                break;
            }
        };
        let rec = read(s, p);
        s.copy_page(rec.frame, src_frame);
        let _ = index::update(s, &root, page, |_| Entry::Resident {
            frame: rec.frame,
            dirty: false,
            accessed: false,
            pins: 0,
        });
        object::add_resident(s, o, true);
        decide(s, p, PState::Resume);
        m.done |= 1 << i;
    }
    Ok(Ok((status, m)))
}

/// The frame a Supply copies from: the page at `va` of the pager's address
/// space `space`, through its mapping records, resident in its object
/// (kernel specification, "Access to user memory").
fn source<S: VmStore>(s: &S, space: u64, va: u64) -> Result<u64, Status> {
    let (m, r) = space::find(s, space, va).ok_or(Status::NotMapped)?;
    match mapping::target(s, m) {
        Some(Target::Object(so)) => {
            let rec = object::read(s, so).ok_or(Status::NotMapped)?;
            // A destroyed object's mappings are no live mappings: a fault on
            // one is an unmapped fault, and its entries may be gone already
            // (kernel specification, "Access to user memory", step 1).
            if object::live(&rec).is_err() {
                return Err(Status::NotMapped);
            }
            if rec.flags.outside_direct_map || rec.flags.non_cacheable {
                return Err(Status::NotRam);
            }
            // Its own page, a shared one, or its root's (kernel
            // specification, "Access to user memory").
            object::page_frame(s, &rec, r.page_at(va)).ok_or(Status::NotResident)
        }
        Some(Target::Device { .. }) => Err(Status::NotRam),
        None => Err(Status::NotMapped),
    }
}

/// Fail (K74): each pending page of the range gives its frame back to the
/// object's job and leaves the index, and its waiters take a
/// page-unavailable fault with `key`, the error key the arguments carried,
/// checked ([`crate::args::fail_key`]), from the work list.
pub fn fail<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    key: &[u8; 36],
    budget: &mut Budget<P>,
) -> Result<CallResult, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::pager_range(first, count, r.size) {
        return Ok(Err(e));
    }
    range::help(s, o, first, first + count, budget)?;
    let words = key_words(key);
    let mut m = Masks::default();
    for i in 0..count {
        let page = first + i;
        let mut root = object::index_root(s, o);
        let Entry::Pending(pa) = index::lookup(s, &root, page) else {
            m.other |= 1 << i;
            continue;
        };
        let p = Pend(pa);
        let rec = read(s, p);
        let _ = index::set(s, r.job, &mut root, page, Entry::Absent);
        object::set_index_root(s, o, &root);
        job::give_frame(s, r.job, rec.frame);
        for (j, w) in words.iter().enumerate() {
            s.write(p.0 + R_KEY + 8 * j as u64, *w);
        }
        decide(s, p, PState::Failed);
        m.done |= 1 << i;
    }
    Ok(Ok((Status::Ok, m)))
}

/// Read-ahead (ADR 0057, rule 7): each absent page of the range takes a
/// frame and a record from the object's job and is marked pending with no
/// request, for a later Supply; one its job can't pay for is skipped, and
/// no memory request is sent. Pages not absent are left alone.
pub fn read_ahead<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<CallResult, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::pager_range(first, count, r.size) {
        return Ok(Err(e));
    }
    range::help(s, o, first, first + count, budget)?;
    let badge = endpoint(s, o, &r).map_or(0, |ep| badge_of(&ep));
    let mut m = Masks::default();
    for i in 0..count {
        let page = first + i;
        let mut root = object::index_root(s, o);
        if !index::lookup(s, &root, page).is_absent() {
            continue;
        }
        let Some(frame) = job::take_frame(s, r.job) else {
            m.other |= 1 << i;
            continue;
        };
        let Some(pa) = slab::take(s, r.job, Class::C128) else {
            job::give_frame(s, r.job, frame);
            m.other |= 1 << i;
            continue;
        };
        if index::set(s, r.job, &mut root, page, Entry::Pending(pa)).is_err() {
            slab::give(s, pa);
            job::give_frame(s, r.job, frame);
            m.other |= 1 << i;
            continue;
        }
        object::set_index_root(s, o, &root);
        write(
            s,
            Pend(pa),
            &PendRec {
                frame,
                obj: o,
                page,
                state: PState::ReadAhead,
                waiters: 0,
                carrier: 0,
                first: 0,
                badge,
            },
        );
        list::push(s, object::held_head(o), pa, R_LINKS);
        m.done |= 1 << i;
    }
    Ok(Ok((Status::Ok, m)))
}

/// What Query reports, bit i for page `first + i` (K48).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueryMasks {
    pub dirty: u64,
    pub accessed: u64,
    pub resident: u64,
}

/// The masks of `count` pages from `first` of `o`'s index: what Query
/// reports, and with `clear` the accessed bits cleared in the index.
pub(crate) fn query_masks<S: VmStore>(
    s: &mut S,
    o: Obj,
    first: u64,
    count: u64,
    clear: bool,
) -> QueryMasks {
    let root = object::index_root(s, o);
    let mut q = QueryMasks::default();
    for i in 0..count.min(MAX_PAGER_PAGES) {
        if let Entry::Resident {
            dirty, accessed, ..
        } = index::lookup(s, &root, first + i)
        {
            q.resident |= 1 << i;
            q.dirty |= (dirty as u64) << i;
            q.accessed |= (accessed as u64) << i;
            if clear && accessed {
                let _ = index::update(s, &root, first + i, |e| match e {
                    Entry::Resident {
                        frame, dirty, pins, ..
                    } => Entry::Resident {
                        frame,
                        dirty,
                        accessed: false,
                        pins,
                    },
                    other => other,
                });
            }
        }
    }
    q
}

/// Query (K48): each page's dirty and accessed bits, and whether it is
/// resident. With `clear` the accessed bits are cleared, in the index and,
/// through a long operation, in every entry that maps the pages
/// ([`range::query_clear`]); a call made again finds that operation and
/// returns its stored accessed mask, with the dirty and resident masks read
/// as it returns.
pub fn query<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    clear: bool,
    budget: &mut Budget<P>,
) -> Result<Result<QueryMasks, Status>, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::pager_range(first, count, r.size) {
        return Ok(Err(e));
    }
    if clear {
        return range::query_clear(s, o, first, count, budget).map(Ok);
    }
    range::help(s, o, first, first + count, budget)?;
    Ok(Ok(query_masks(s, o, first, count, false)))
}

/// Evict (ADR 0057, rule 8; K45) of `count` pages from `first` of the
/// object whose pager capability is `cap`: a long operation
/// ([`range::evict`]), made again from its `SVC` after [`Preempted`]. It
/// frees clean pages only: a dirty one stays resident, so a pager Cleans
/// and writes back before it evicts.
pub fn evict<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::object_range(first, count, r.size) {
        return Ok(Err(e));
    }
    range::evict(s, o, first, first + count, budget).map(Ok)
}

/// Clean (ADR 0057, rule 8; K48) of `count` pages from `first`, as
/// [`evict`] is ([`range::clean`]).
pub fn clean<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let (o, r) = match pager_object(s, cap) {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    if let Err(e) = crate::args::object_range(first, count, r.size) {
        return Ok(Err(e));
    }
    range::clean(s, o, first, first + count, budget).map(Ok)
}

// ---------------------------------------------------------------------------
// The object's drain.

/// One unit of draining the object `o`'s pending-page records, when its
/// last capability is gone (kernel specification, "Ending a job"): an
/// undecided record is dropped, its waiters to repeat their access and
/// meet the destroyed object; a decided one resumes one waiter, as its
/// work-list unit would, and is freed with its last. Returns false when
/// none is left.
pub fn drain_unit<S: VmStore>(s: &mut S, o: Obj) -> bool {
    let q = s.read(object::queued_head(o));
    if q != 0 {
        drop_pending(s, Pend(q));
        return true;
    }
    let h = s.read(object::held_head(o));
    if h == 0 {
        return false;
    }
    let p = Pend(h);
    if read(s, p).state.undecided() {
        drop_pending(s, p);
        return true;
    }
    // A decided record: one waiter, as its unit would. The record leaves
    // the work list with its last.
    let r = read(s, p);
    let t = r.first;
    if t == 0 {
        free_record(s, p);
        return true;
    }
    work_unit(s, p);
    true
}

/// The units a work-list unit of `p` takes, for the batch (K24): ending one
/// waiter's wait, and raising its fault.
pub const UNIT_COST: u32 = 2;
