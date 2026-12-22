// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C16's calls, decoded (kernel specification, "The kernel interface
//! library"): the surface C17a's dispatch table (`crate::syscall`, block
//! 0x0c) and the test trap (`crate::testing::trap`, numbers 80 to 98) call,
//! with the same decoded arguments.
//!
//! Capabilities are named by their address in the calling thread's
//! capability space, as the IPC calls name them
//! (`crate::ipc::syscall::lookup`); a destination slot by its address at the
//! full 64 bits, and it must be empty. Each call writes its status in x0,
//! and its results in x1 to x3. A listing writes its descriptions into the
//! caller's IPC buffer, from its first buffer word, and JOB_LIST_THREADS
//! and JOB_LIST_CHILDREN read the path to the job they list from there
//! first: a count of at most 32, then a join number per level.
//!
//! JOB_CHILD (its retype), JOB_TAKE_BACK of a piece, JOB_SET_MEMORY_EP
//! (its deletion), JOB_STOP, JOB_RESUME, JOB_END and JOB_GIVE_ROOT (its
//! reset) are long: at a
//! preemption point they return [`Preempted`], having made progress, and
//! are made again from their `SVC` (K23).

use super::ops;
use crate::cap::DirectSlots;
use crate::ipc::endpoint::set_status;
use crate::ipc::syscall::lookup;
use crate::sched::object::Tcb;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Budget, Pending, Preempted};
use kipc::msg::{self, Status};
use kjob::op::Want;

/// The most threads or pieces one listing call describes.
pub const MAX_LISTED: usize = 16;
/// The most children one listing call describes.
pub const MAX_CHILDREN: usize = 8;

/// Writes `t`'s results: x0 its status, then x1 to x3.
fn results(t: Tcb, s: Status, r: [u64; 3]) {
    t.with(|b| b.ctx.x[1..4].copy_from_slice(&r));
    set_status(t, s);
}

/// Writes `t`'s status, or its results.
fn conclude(t: Tcb, r: Result<[u64; 3], Status>) {
    match r {
        Ok(v) => results(t, Status::Ok, v),
        Err(s) => set_status(t, s),
    }
}

/// The capability at `addr` in `t`'s space.
fn cap_at(t: Tcb, addr: u64) -> Result<Cap, Status> {
    lookup(t, addr).map(|(_, c)| c)
}

/// The empty slot at `addr` in `t`'s capability space: "invalid
/// capability" if it doesn't resolve, "busy" if it holds one.
fn dest(t: Tcb, addr: u64) -> Result<SlotRef, Status> {
    let s = kcap::lookup::lookup_slot(&DirectSlots, t.slot_cap(1), addr, 64)
        .map_err(|_| Status::InvalidCapability)?;
    if !kcap::slot::is_empty(&DirectSlots, s) {
        return Err(Status::Busy);
    }
    Ok(s)
}

/// The run of empty destination slots at `first` and the addresses after
/// it, into `out`: "invalid argument" for a run that wraps past the last
/// address, since address 0 means no run.
fn dest_run(t: Tcb, first: u64, out: &mut [SlotRef]) -> Result<(), Status> {
    for (i, s) in out.iter_mut().enumerate() {
        let addr = first.checked_add(i as u64).ok_or(Status::InvalidArgument)?;
        *s = dest(t, addr)?;
    }
    Ok(())
}

/// `pages`, or a piece made from the giver's untyped capability at
/// `giver`, with its process capability into the slot at `dst`: x2 of a
/// carve or a lend says which.
fn piece_arg(
    t: Tcb,
    kind: u64,
    giver: u64,
    dst: u64,
) -> Result<Option<(SlotRef, SlotRef)>, Status> {
    match kind {
        0 => Ok(None),
        1 => {
            let (g, _) = lookup(t, giver)?;
            Ok(Some((g, dest(t, dst)?)))
        }
        _ => Err(Status::InvalidArgument),
    }
}

/// The page of `t`'s IPC buffer, which a listing needs.
fn buffer_page(t: Tcb) -> Result<u64, Status> {
    match crate::ipc::object::ipc(t).buf_pa {
        0 => Err(Status::InvalidArgument),
        pa => Ok(pa),
    }
}

/// Word `i` of the buffer words of the buffer page at `pa`.
fn buffer_word(pa: u64, i: u64) -> u64 {
    crate::ipc::buffer::read_word(pa, msg::buffer::BUFFER_WORDS + i * msg::WORD)
}

/// Writes word `i` of the buffer words of the buffer page at `pa`.
fn set_buffer_word(pa: u64, i: u64, v: u64) {
    crate::ipc::buffer::write_word(pa, msg::buffer::BUFFER_WORDS + i * msg::WORD, v)
}

/// The path in `t`'s IPC buffer (module docs), into `out`: its length.
fn path(pa: u64, out: &mut [u64; kjob::MAX_DEPTH as usize]) -> Result<usize, Status> {
    let n = buffer_word(pa, 0);
    if n > kjob::MAX_DEPTH {
        return Err(Status::InvalidArgument);
    }
    for (i, w) in out.iter_mut().take(n as usize).enumerate() {
        *w = buffer_word(pa, 1 + i as u64);
    }
    Ok(n as usize)
}

/// JOB_CHILD (80): x0 the parent's job, x1 untyped memory of the parent, x2
/// the destination slot, x3 the limit in pages.
pub fn child<P: Pending>(t: Tcb, a: [u64; 4], budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = (|| -> Result<(Cap, SlotRef, SlotRef), Status> {
        let p = cap_at(t, a[0])?;
        let (ut, _) = lookup(t, a[1])?;
        Ok((p, ut, dest(t, a[2])?))
    })();
    match r {
        Ok((p, ut, d)) => match ops::make_child(&p, ut, d, a[3], budget)? {
            Ok(_) => set_status(t, Status::Ok),
            Err(s) => set_status(t, s),
        },
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// JOB_CARVE (81): x0 the parent's job (write), x1 the child's job, x2 0
/// for pages or 1 for a piece, x3 the pages or the piece's giver, an
/// untyped capability of the parent's of the piece's size, x4 the piece's
/// destination slot. x1 the pages moved.
pub fn carve(t: Tcb, a: [u64; 4], x4: u64) {
    conclude(
        t,
        (|| {
            let parent = cap_at(t, a[0])?;
            let child = cap_at(t, a[1])?;
            let p = piece_arg(t, a[2], a[3], x4)?;
            Ok([ops::carve(&parent, &child, p, a[3])?, 0, 0])
        })(),
    );
}

/// JOB_LEND (82): x0 the pool, x1 the target's job or job memory, x2 0 for
/// pages or 1 for a piece, x3 the pages or the piece's giver, the pool's
/// root-job untyped capability of the piece's size, x4 the piece's
/// destination slot. x1 the pages moved.
pub fn lend(t: Tcb, a: [u64; 4], x4: u64) {
    conclude(
        t,
        (|| {
            let pool = cap_at(t, a[0])?;
            let target = cap_at(t, a[1])?;
            let p = piece_arg(t, a[2], a[3], x4)?;
            Ok([ops::lend(&pool, &target, p, a[3])?, 0, 0])
        })(),
    );
}

/// JOB_TAKE_BACK (83): x0 the target's job or job memory, x1 0 for pages or
/// 1 for a piece, x2 the pages or the piece's base address. x1 the pages
/// moved, for pages; a piece is taken whole.
pub fn take_back<P: Pending>(t: Tcb, a: [u64; 4], budget: &mut Budget<P>) -> Result<(), Preempted> {
    let c = match cap_at(t, a[0]) {
        Ok(c) => c,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    match a[1] {
        0 => conclude(t, ops::take_back_pages(&c, a[2]).map(|n| [n, 0, 0])),
        1 => match ops::take_back_piece(&c, a[2], budget)? {
            Ok(()) => results(t, Status::Ok, [0; 3]),
            Err(s) => set_status(t, s),
        },
        _ => set_status(t, Status::InvalidArgument),
    }
    Ok(())
}

/// JOB_LIST_PIECES (84): x0 a job or job memory, x1 the cursor, a base
/// address. Two words a piece in the IPC buffer (`ops::piece_words`); x1
/// how many, x2 the next cursor, 0 at the end.
pub fn list_pieces(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let c = cap_at(t, a[0])?;
            let pa = buffer_page(t)?;
            let mut out = [[0u64; 2]; MAX_LISTED];
            let (n, next) = ops::list_pieces(&c, a[1], &mut out)?;
            for (i, d) in out[..n].iter().enumerate() {
                set_buffer_word(pa, 2 * i as u64, d[0]);
                set_buffer_word(pa, 2 * i as u64 + 1, d[1]);
            }
            crate::ipc::buffer::written(t);
            Ok([n as u64, next, 0])
        })(),
    );
}

/// JOB_GIVE_DEVICE (85): x0 the job, x1 a device untyped capability, x2
/// the destination slot of the process's copy.
pub fn give_device(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let c = cap_at(t, a[0])?;
            let (dev, _) = lookup(t, a[1])?;
            ops::give_device(&c, dev, dest(t, a[2])?)?;
            Ok([0; 3])
        })(),
    );
}

/// JOB_SET_LIMIT (86): x0 the parent's job (write), x1 the child's job,
/// x2 the limit in pages.
pub fn set_limit(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            ops::set_limit(&cap_at(t, a[0])?, &cap_at(t, a[1])?, a[2])?;
            Ok([0; 3])
        })(),
    );
}

/// JOB_SET_SHARE (87): x0 the parent's job (write), x1 the child's job, x2
/// the core, x3 the budget and x4 the period in microseconds; a period of
/// 0 is no share.
pub fn set_share(t: Tcb, a: [u64; 4], x4: u64) {
    conclude(
        t,
        (|| {
            ops::set_share(&cap_at(t, a[0])?, &cap_at(t, a[1])?, a[2], a[3], x4)?;
            Ok([0; 3])
        })(),
    );
}

/// JOB_SET_MEMORY_EP (88): x0 the job, x1 a badged endpoint capability, or
/// 0 to unset.
pub fn set_memory_endpoint<P: Pending>(
    t: Tcb,
    a: [u64; 4],
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| -> Result<(Cap, Option<SlotRef>), Status> {
        let j = cap_at(t, a[0])?;
        let ep = if a[1] == 0 {
            None
        } else {
            Some(lookup(t, a[1])?.0)
        };
        Ok((j, ep))
    })();
    match r {
        Ok((j, ep)) => match ops::set_memory_endpoint(&j, ep, budget)? {
            Ok(()) => set_status(t, Status::Ok),
            Err(s) => set_status(t, s),
        },
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// JOB_STOP (89), JOB_RESUME (90) and JOB_END (91): x0 the job.
pub fn run<P: Pending>(
    t: Tcb,
    want: Want,
    job: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    match cap_at(t, job).and_then(|c| contains_caller(t, &c, want).map(|()| c)) {
        Ok(c) => match ops::run(&c, want, budget)? {
            Ok(()) => set_status(t, Status::Ok),
            Err(s) => set_status(t, s),
        },
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// C17a (K23-d): JOB_STOP and JOB_END refuse a job that
/// contains their caller, the caller's own job or an ancestor of it,
/// "contains caller", before anything changes and before helping an
/// operation in progress. A thread that stopped or ended its own job would
/// stop itself partway through the operation, which then only another
/// caller could finish. The check walks the caller's job's ancestors,
/// bounded by `kjob::MAX_DEPTH`. JOB_RESUME isn't checked: a stopped
/// thread makes no call. The capability's own checks come first, so a
/// capability of the wrong kind, or without the write right, is refused as
/// before; the root job, which contains every thread, is refused "contains
/// caller".
fn contains_caller(t: Tcb, cap: &Cap, want: Want) -> Result<(), Status> {
    if !matches!(want, Want::Stop | Want::End) {
        return Ok(());
    }
    let target = ops::job_of(cap, ops::Need::Write)?;
    if super::same_or_descendant(super::of_thread(t.0), target) {
        return Err(Status::ContainsCaller);
    }
    Ok(())
}

/// JOB_LIST_THREADS (92): x0 the job (read, and write as well to yield
/// capabilities), x1 the cursor, a join number, x2 the first of a run of
/// [`MAX_LISTED`] empty destination slots, one a thread, or 0, x3 the first
/// of a second such run, one a thread's address space, or 0; the path in
/// the IPC buffer. Two words a thread (`ops::thread_words`); x1 how many,
/// x2 the next cursor, x3 the yields' status.
pub fn list_threads(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let c = cap_at(t, a[0])?;
            let pa = buffer_page(t)?;
            let mut p = [0u64; kjob::MAX_DEPTH as usize];
            let n = path(pa, &mut p)?;
            let mut slots = [SlotRef(0); MAX_LISTED];
            let mut spaces = [SlotRef(0); MAX_LISTED];
            // The two runs mustn't overlap: each thread's yields would
            // land in the other run's slots.
            if a[2] != 0 && a[3] != 0 && a[2].abs_diff(a[3]) < MAX_LISTED as u64 {
                return Err(Status::InvalidArgument);
            }
            for (first, run) in [(a[2], &mut slots), (a[3], &mut spaces)] {
                if first != 0 {
                    dest_run(t, first, run)?;
                }
            }
            let dsts = (a[2] != 0).then_some(&slots[..]);
            let sps = (a[3] != 0).then_some(&spaces[..]);
            let mut out = [[0u64; 2]; MAX_LISTED];
            let l = ops::list_threads(&c, &p[..n], a[1], &mut out, dsts, sps)?;
            for (i, d) in out[..l.count].iter().enumerate() {
                set_buffer_word(pa, 2 * i as u64, d[0]);
                set_buffer_word(pa, 2 * i as u64 + 1, d[1]);
            }
            crate::ipc::buffer::written(t);
            Ok([l.count as u64, l.next, l.yielded as u64])
        })(),
    );
}

/// JOB_LIST_CHILDREN (93): x0 the job (read, and write as well to yield
/// capabilities), x1 the cursor, a join number, x2 the first of a run of
/// [`MAX_CHILDREN`] empty destination slots, one a child's job capability,
/// or 0; the path in the IPC buffer. Seven words a child
/// (`ops::child_words`); x1 how many, x2 the next cursor, x3 the yields'
/// status (K41).
pub fn list_children(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let c = cap_at(t, a[0])?;
            let pa = buffer_page(t)?;
            let mut p = [0u64; kjob::MAX_DEPTH as usize];
            let n = path(pa, &mut p)?;
            let mut slots = [SlotRef(0); MAX_CHILDREN];
            if a[2] != 0 {
                dest_run(t, a[2], &mut slots)?;
            }
            let dsts = (a[2] != 0).then_some(&slots[..]);
            let mut out = [[0u64; 7]; MAX_CHILDREN];
            let l = ops::list_children(&c, &p[..n], a[1], &mut out, dsts)?;
            for (i, d) in out[..l.count].iter().enumerate() {
                for (j, &w) in d.iter().enumerate() {
                    set_buffer_word(pa, (7 * i + j) as u64, w);
                }
            }
            crate::ipc::buffer::written(t);
            Ok([l.count as u64, l.next, l.yielded as u64])
        })(),
    );
}

/// JOB_INFO (94): x0 a job or job memory. x1 its free pages, x2 its
/// reservation, x3 its borrowed pages, and in the caller's IPC buffer its
/// accounts, its children's largest limit, its flags and its shares:
/// free, frames, slab pages, tables, reserved pieces, borrowed pieces,
/// reserved, borrowed, limit, subtree, the largest child limit, the flags,
/// the root job's untyped memory bound as reserved and as borrowed pieces
/// (0 for other jobs), then each core's budget and period. The buffer
/// words are part of the result (`aspis.kernel.job/1`'s `info`, whose
/// `details` the library reads from the buffer after any success), so a
/// caller with no registered buffer is refused "invalid argument" before
/// anything is read, as every call with results in the buffer is.
pub fn info(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let pa = buffer_page(t)?;
            let i = ops::info(&cap_at(t, a[0])?)?;
            let ac = i.accounts;
            let words = [
                ac.free,
                ac.frames,
                ac.slab,
                ac.tables,
                ac.piece_reserved,
                ac.piece_borrowed,
                ac.reserved,
                ac.borrowed,
                ac.limit,
                ac.subtree,
                i.max_child_limit,
                i.flags,
                ac.bound_reserved,
                ac.bound_borrowed,
            ];
            for (k, &w) in words.iter().enumerate() {
                set_buffer_word(pa, k as u64, w);
            }
            for (c, &(b, p)) in i.shares.iter().enumerate() {
                set_buffer_word(pa, (words.len() + 2 * c) as u64, b);
                set_buffer_word(pa, (words.len() + 2 * c + 1) as u64, p);
            }
            crate::ipc::buffer::written(t);
            Ok([ac.free, ac.reserved, ac.borrowed])
        })(),
    );
}

/// JOB_DERIVE_MEMORY (95): x0 the job (write), x1 the destination slot.
pub fn derive_memory(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let (j, _) = lookup(t, a[0])?;
            ops::derive_memory(j, dest(t, a[1])?)?;
            Ok([0; 3])
        })(),
    );
}

/// MEM_ANSWER (96): x0 the paying job's job memory, x1 the request's
/// sequence number, x2 the answer: 1 lent, 2 freed, 3 refused.
pub fn answer(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            ops::answer(&cap_at(t, a[0])?, a[1], a[2])?;
            Ok([0; 3])
        })(),
    );
}

/// JOB_OWNS (97): x0 a job (read), x1 an untyped capability. x1 1 if the
/// untyped memory is the job's or a descendant's, else 0.
pub fn owns(t: Tcb, a: [u64; 4]) {
    conclude(
        t,
        (|| {
            let yes = ops::owns(&cap_at(t, a[0])?, &cap_at(t, a[1])?)?;
            Ok([u64::from(yes), 0, 0])
        })(),
    );
}

/// JOB_GIVE_ROOT (98): x0 the root job (write) or its job memory, x1 a RAM
/// untyped capability, a boot piece with nothing derived from it, which it
/// resets first if it was used.
pub fn give_root<P: Pending>(t: Tcb, a: [u64; 4], budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = match cap_at(t, a[0]).and_then(|j| Ok((j, lookup(t, a[1])?.0))) {
        Ok((j, ut)) => ops::give_root(&j, ut, budget)?,
        Err(s) => Err(s),
    };
    conclude(t, r.map(|()| [0; 3]));
    Ok(())
}
