// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stopping, resuming and ending a job, and taking a piece back, as long
//! operations; and threads joining and leaving a job (ADR 0058, rules 1
//! and 9; ADR 0061, rule 3; kernel specification, "Ending a job" and
//! "Suspending a thread", K23).
//!
//! **One op record per job**, as C15 keeps one per memory object
//! ([`crate::object::OP`]): its kind and phase, and its cursor. A call
//! does one unit, and its system call restarts until [`Unit::Done`]. A new
//! operation on a job helps the one in progress first, to its end, then
//! starts.
//!
//! **Stop and resume** are pre-order walks of the job's subtree. The first
//! unit sets or clears the job's stopped mark; each later unit visits one
//! thread and sets its job-stopped flag to the OR of the stopped marks of
//! its job and every ancestor, at most 32 steps, off the dispatch path. The
//! flag sits beside the thread's own suspended flag, and the scheduler runs
//! a thread only when both are clear, so a job's resume never resumes a
//! thread a debugger suspended (ADR 0061, rule 3), and its waits stay.
//! Walks on nested jobs that overlap can't undo each other: once no walk is
//! pending, every thread's flag is that OR. A thread made in a stopped job
//! starts stopped ([`join_thread`]). The cursor is a job and a thread join
//! number, so a thread leaving doesn't disturb it; a job leaving its
//! parent's tree first moves every ancestor's cursor that names it to the
//! job after it ([`advance`]).
//!
//! **Ending a job** marks it dying, which refuses gives, children,
//! retypes and untyped copies from its memory, and memory requests; stops
//! its subtree with the walk above; then ends each job of the subtree,
//! deepest first, iteratively, with the cursor in the top job's record, so
//! no end nests inside another. Each job's own end:
//!
//! 1. finishes its memory-request record ([`JobStore::finish_request`]);
//! 2. revokes each piece binding, device pieces included, one deletion a
//!    unit, deepest bindings first: each object's teardown returns its
//!    frames, slab pages and tables to the job's counts, and unregisters
//!    its IPC buffers; each binding's deletion runs its unbind step, which
//!    returns its pages to its giver's job ([`piece::unbind`]): a reserved
//!    piece to the parent's, a borrowed one to the pool's untyped memory;
//! 3. unbinds its memory endpoint's copy;
//! 4. checks it holds nothing but free pages, and moves its counts in
//!    O(1): borrowed pages to the pool, its reservation to its parent's
//!    ([`crate::accounts`]); releases its shares; moves any cursor that
//!    names it; leaves its parent's tree; and is marked ended;
//! 5. deletes its own zombie if a drain parked it in its park slot.
//!
//! A revoke by a holder of a piece's giver, or of anything above, may
//! delete a binding while the end runs: its unbind step does the same
//! work, and the end's step 2 finds the slot it was revoking empty and
//! picks the next piece. A dying job takes no new binding, so the slot
//! isn't reused meanwhile.
//!
//! **Taking a piece back** walks the binding's descendants, then revokes
//! them and deletes the binding, whose unbind step returns the piece to the
//! pool's untyped memory. An end that meets a take-back still walking drops
//! it, so a process can't hold its own job's end back by changing its
//! piece; one already revoking is helped to its end. The end settles any
//! take-back before its own end begins, so before step 2 reaps a dead
//! piece record, and no take-back's slot ever names a reaped record.
//!
//! A take-back is still the one that was started only while its slot holds
//! the borrowed piece at its base with the "taking" mark ([`taking`]). The
//! mark is set only by a take-back's start, and an unbind clears it, so a
//! new binding starts without it. A revoke by a holder of the pool's giver
//! may remove the piece meanwhile, and the memory server may lend the same
//! giver to the job again, into the same slot, before any call on the job
//! runs. A take-back whose piece has gone that way is *stale*: every call
//! on the job clears it first, touching nothing ([`clear_stale`]), so it
//! never acts on a piece that reuses its slot, and never reports success
//! for one.
//!
//! Its result doesn't depend on who finished it (K23): a take-back of a
//! page-aligned base where the job holds no piece succeeds at once, since
//! the piece is already back, by another call, the job's end, or a revoke,
//! whatever the job's state, dying or ended included. So success means no
//! piece of the job starts at that base, and a call made again after
//! another call, or the job's end, finished its take-back reports success.
//! The kernel can't tell a call made again from a new one, so when a new
//! piece has been lent at the same base meanwhile, the call takes that one
//! back.
//!
//! **The job's zombie.** Deleting a job's last capability, of either kind,
//! makes a zombie whose drain is the job's end, one unit per drain step
//! ([`drain`]). The end goes on the node's list of *deferred ends*, in the
//! root job's record, which every job operation and every job zombie's
//! drain helps first, one unit a call ([`help`]), so an end goes on even
//! when the deletion that began it stops. A drain met inside a job unit,
//! of this job's own end or another job's, answers "park": kcap moves the
//! zombie into the job's park slot, where step 5 deletes it, and the list
//! drives the end. A drain of an end that has nothing left but its zombie
//! (step 5) never parks: it finishes the end where the zombie is, since an
//! ancestor's end leaves a job it ended there, below itself on the list,
//! and the ancestor's revocation may be what reaches the zombie. So no
//! job's unit ever runs inside another's, and a job unit nests one level
//! above C15's deletions, however the jobs' last capabilities lie in each
//! other's memory. An end with deferred ends
//! still waiting helps them before it reports success.

use kcap::SlotRef;
use kcap::cap::{Cap, Piece, ZombieKind};
use kcap::mdb;
use kcap::slot::{self, Mem};

use crate::object::{self, *};
use crate::piece::{self, REVOKE, TAKING};
use crate::tree::{self, Which};
use crate::{Error, Job, JobStore, MAX_DEPTH, NIL, PAGE_SIZE, Unit, accounts, share};

/// No operation.
pub const NONE: u64 = 0;
/// A stop walk.
pub const STOP: u64 = 1;
/// A resume walk.
pub const RESUME: u64 = 2;
/// An end.
pub const END: u64 = 3;
/// A take-back of one piece.
pub const TAKE_BACK: u64 = 4;

/// An end's phases, in the kind word's second byte: its walk, then its
/// jobs' own ends.
pub const STOPPING: u64 = 1;
pub const ENDING: u64 = 2;

/// A take-back's first phase; it then removes the piece ([`REVOKE`]).
const WALK: u64 = 10;

/// A job's own end's phases, in its phase word while [`OWN_END`] is set;
/// [`REVOKE`] is the piece removal's.
const REQUEST: u64 = 1;
const NEXT: u64 = 2;
const ENDPOINT: u64 = 5;
const RELEASE: u64 = 6;
const PARK: u64 = 7;
const FINISHED: u64 = 8;

const W_KIND: u64 = OP;
const W_JOB: u64 = OP + 8;
const W_JOIN: u64 = OP + 16;
const W_PHASE: u64 = OP + 24;
const W_SLOT: u64 = OP + 32;
const W_CURSOR: u64 = OP + 40;

/// What a call asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// Stop the job's subtree.
    Stop,
    /// Resume it.
    Resume,
    /// End the job.
    End,
    /// Take back the borrowed piece at this base address.
    TakeBack(u64),
}

impl Want {
    const fn kind(self) -> u64 {
        match self {
            Want::Stop => STOP,
            Want::Resume => RESUME,
            Want::End => END,
            Want::TakeBack(_) => TAKE_BACK,
        }
    }
}

/// What one unit did, inside this module: [`Step::Park`] when it met the
/// job's own end on the path that called it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    More,
    Done,
    Park,
}

/// The kind of operation `job`'s record holds, [`NONE`] if none.
pub fn kind<M: Mem>(m: &M, job: Job) -> u64 {
    object::get(m, job, W_KIND) & 0xff
}

/// The phase of an end in `job`'s record ([`STOPPING`] or [`ENDING`]).
pub fn phase<M: Mem>(m: &M, job: Job) -> u64 {
    object::get(m, job, W_KIND) >> 8
}

/// Whether `job`'s record holds a take-back past its walk, removing its
/// piece: one that an end reaching the job helps to its end rather than
/// dropping (module docs, "Taking a piece back"). For the trace harness,
/// which leaves one there for an ancestor's end to find.
pub fn take_back_removing<M: Mem>(m: &M, job: Job) -> bool {
    kind(m, job) == TAKE_BACK && object::get(m, job, W_PHASE) == REVOKE
}

/// A walk's cursor in `job`'s record: the job it is at, [`Job::NONE`] once
/// it has passed the last, and the join number of the next thread there.
pub fn cursor<M: Mem>(m: &M, job: Job) -> (Job, u64) {
    (Job(object::get(m, job, W_JOB)), object::get(m, job, W_JOIN))
}

fn set_kind<M: Mem>(m: &mut M, job: Job, kind: u64, phase: u64) {
    object::set(m, job, W_KIND, kind | phase << 8)
}

/// One unit towards `want` on `job` (module docs): it helps the deferred
/// ends first, clears a stale take-back, then helps a different operation
/// in progress on `job`. Refused for the root job with [`Error::Invalid`];
/// a stop, resume or take-back on a dying job with [`Error::Dying`], but a
/// take-back of a page-aligned base where the job holds no piece, which
/// succeeds. An end of an ended job is done.
pub fn run<S: JobStore>(s: &mut S, root: Job, job: Job, want: Want) -> Result<Unit, Error> {
    run_units(s, root, job, want).map(|(u, _)| u)
}

/// [`run`], with the units the unit took: 1, or more when its deletion's
/// hooks did more, or its memory-request waiter cost more (kernel
/// specification, "The kernel lock and long operations"). The kernel's
/// budget counts these.
pub fn run_units<S: JobStore>(
    s: &mut S,
    root: Job,
    job: Job,
    want: Want,
) -> Result<(Unit, u32), Error> {
    if object::flags(s, job) & LIVE == 0 || object::is_root(s, job) {
        return Err(Error::Invalid);
    }
    if let Some(u) = help(s, root)? {
        return Ok((Unit::More, u));
    }
    clear_stale(s, job);
    // A piece that is already back, by another call, the job's end or a
    // revoke: the take-back's result, whoever finished it, and whatever
    // the job's state (module docs).
    if let Want::TakeBack(base) = want
        && base.is_multiple_of(PAGE_SIZE)
        && tree::find(s, job, Which::Pieces(job), base) == NIL
    {
        return Ok((Unit::Done, 1));
    }
    if object::flags(s, job) & ENDED != 0 {
        return if want == Want::End {
            Ok((Unit::Done, 1))
        } else {
            Err(Error::Dying)
        };
    }
    if want != Want::End && tree::dying(s, job) {
        return Err(Error::Dying);
    }
    if want == Want::End {
        abort_walk(s, job);
    }
    let k = kind(s, job);
    if k == NONE {
        start(s, job, want)?;
        return Ok((Unit::More, 1));
    }
    let same = k == want.kind()
        && match want {
            Want::TakeBack(base) => object::get(s, job, W_JOIN) == base,
            _ => true,
        };
    let mut units = 0;
    let r = step(s, root, job, &mut units);
    let units = units.max(1);
    match r {
        // An end that left deferred ends helps them before it reports:
        // made again, it finds its job ended and the list empty.
        Ok(Step::Done) if same && want == Want::End && object::get(s, root, DEFERRED) != 0 => {
            Ok((Unit::More, units))
        }
        Ok(Step::Done) if same => Ok((Unit::Done, units)),
        Ok(_) => Ok((Unit::More, units)),
        // A take-back helped first that found its piece in use has ended,
        // and the caller's own operation starts next unit.
        Err(Error::Busy) if !same => Ok((Unit::More, units)),
        Err(e) => Err(e),
    }
}

/// The unit that starts `want` on `job`, whose record holds no operation.
fn start<S: JobStore>(s: &mut S, job: Job, want: Want) -> Result<(), Error> {
    match want {
        Want::Stop | Want::Resume => {
            object::set_flag(s, job, STOPPED, want == Want::Stop);
            set_kind(s, job, want.kind(), 0);
        }
        Want::End => {
            object::set_flag(s, job, DYING | STOPPED, true);
            set_kind(s, job, END, STOPPING);
        }
        Want::TakeBack(base) => {
            let node = tree::find(s, job, Which::Pieces(job), base);
            if node == NIL
                || !matches!(
                    slot::cap(s, SlotRef(node)),
                    Cap::Untyped {
                        piece: Some(Piece::Borrowed),
                        ..
                    }
                )
            {
                return Err(Error::Invalid);
            }
            piece::set_meta(s, job, node, TAKING);
            set_kind(s, job, TAKE_BACK, 0);
            object::set(s, job, W_JOIN, base);
            object::set(s, job, W_SLOT, node);
            object::set(s, job, W_CURSOR, 0);
            object::set(s, job, W_PHASE, WALK);
            return Ok(());
        }
    }
    object::set(s, job, W_JOB, job.0);
    object::set(s, job, W_JOIN, 0);
    Ok(())
}

/// An end met a take-back of `job` still walking: it drops it, clearing
/// the piece's mark if the piece is still the one it marked, rather than
/// help it (module docs). A take-back that has begun revoking is helped to
/// its end instead.
fn abort_walk<M: Mem>(m: &mut M, job: Job) -> bool {
    if kind(m, job) != TAKE_BACK || object::get(m, job, W_PHASE) != WALK {
        return false;
    }
    if let Some(node) = taking(m, job) {
        piece::set_meta(m, job, node.0, 0);
    }
    set_kind(m, job, NONE, 0);
    true
}

/// Clears a stale take-back of `job`: one whose piece has gone another way,
/// by a revoke from above, even if a new binding has reused its slot
/// (module docs). It touches nothing else. O(1).
fn clear_stale<M: Mem>(m: &mut M, job: Job) {
    if kind(m, job) == TAKE_BACK && taking(m, job).is_none() {
        set_kind(m, job, NONE, 0);
    }
}

/// The slot of the piece `job`'s take-back marked, if it is still there:
/// the borrowed piece at the take-back's base, with the "taking" mark
/// (module docs). `None` once a revoke, or the take-back itself, removed
/// it, even if a new binding has reused the slot.
fn taking<M: Mem>(m: &M, job: Job) -> Option<SlotRef> {
    let node = SlotRef(object::get(m, job, W_SLOT));
    let marked = matches!(
        slot::cap(m, node),
        Cap::Untyped {
            base,
            job: j,
            piece: Some(Piece::Borrowed),
            ..
        } if base == object::get(m, job, W_JOIN) && j == job.0
    ) && piece::meta(m, job, node.0) & TAKING != 0;
    marked.then_some(node)
}

/// One unit of the operation `job`'s record holds, adding its units to
/// `units`.
fn step<S: JobStore>(s: &mut S, root: Job, job: Job, units: &mut u32) -> Result<Step, Error> {
    match (kind(s, job), phase(s, job)) {
        (NONE, _) => Ok(Step::Done),
        (STOP | RESUME, _) => {
            if walk_unit(s, job) == Unit::Done {
                set_kind(s, job, NONE, 0);
                return Ok(Step::Done);
            }
            Ok(Step::More)
        }
        (END, STOPPING) => {
            if walk_unit(s, job) == Unit::Done {
                set_kind(s, job, END, ENDING);
                object::set(s, job, W_JOB, job.0);
            }
            Ok(Step::More)
        }
        (END, _) => ending_unit(s, root, job, units),
        (TAKE_BACK, _) => take_back_unit(s, root, job, units),
        _ => Err(Error::Corrupt),
    }
}

/// One unit of a pre-order walk of `top`'s subtree that sets each thread's
/// job-stopped flag (module docs).
fn walk_unit<S: JobStore>(s: &mut S, top: Job) -> Unit {
    let c = Job(object::get(s, top, W_JOB));
    if c == Job::NONE {
        return Unit::Done;
    }
    let k = object::get(s, top, W_JOIN);
    let t = tree::lower_bound(s, c, Which::Threads, k);
    if t != NIL {
        set_thread_flag(s, t, tree::stopped(s, c));
        let join = s.read_word(t + THREAD_JOIN);
        object::set(s, top, W_JOIN, join + 1);
        return Unit::More;
    }
    match tree::preorder_next(s, top, c) {
        Some(n) => {
            object::set(s, top, W_JOB, n.0);
            object::set(s, top, W_JOIN, 0);
            Unit::More
        }
        None => {
            object::set(s, top, W_JOB, 0);
            Unit::Done
        }
    }
}

/// Sets the thread's job-stopped flag, telling the scheduler if it changed.
fn set_thread_flag<S: JobStore>(s: &mut S, t: u64, stopped: bool) {
    let f = s.read_word(t + THREAD_FLAGS);
    if (f & THREAD_STOPPED != 0) != stopped {
        s.write_word(
            t + THREAD_FLAGS,
            if stopped {
                f | THREAD_STOPPED
            } else {
                f & !THREAD_STOPPED
            },
        );
        s.stop_changed(t, stopped);
    }
}

/// One unit of an end's second half: descend to the deepest job left, one
/// level a unit, then one unit of its own end. Once `top`'s own end has
/// run its last unit, its record may be freed: nothing here reads it
/// after.
fn ending_unit<S: JobStore>(
    s: &mut S,
    root: Job,
    top: Job,
    units: &mut u32,
) -> Result<Step, Error> {
    let c = Job(object::get(s, top, W_JOB));
    if let Some(fc) = tree::first_child(s, c) {
        object::set(s, top, W_JOB, fc.0);
        return Ok(Step::More);
    }
    if object::flags(s, c) & BUSY != 0 {
        return Ok(Step::Park);
    }
    if own_end_unit(s, root, top, c, units)? == Unit::More {
        return Ok(Step::More);
    }
    if c == top {
        return Ok(Step::Done);
    }
    // c's last unit moved this cursor to c's parent ([`advance`]).
    Ok(Step::More)
}

/// One unit of `c`'s own end (module docs, steps 1 to 5), for the end of
/// `top`, `c` or an ancestor. `c` has no children left. Returns
/// [`Unit::Done`] once it has ended, from which its record may be freed.
fn own_end_unit<S: JobStore>(
    s: &mut S,
    root: Job,
    top: Job,
    c: Job,
    units: &mut u32,
) -> Result<Unit, Error> {
    if object::flags(s, c) & OWN_END == 0 {
        // A take-back in progress shares the words the own end uses. One
        // still walking is dropped; one revoking is helped to its end
        // first. One that finds its piece in use ends too. So no take-back
        // is left once the end can reap a dead piece record (module docs).
        if kind(s, c) == TAKE_BACK && !abort_walk(s, c) {
            return match take_back_unit(s, root, c, units) {
                Ok(_) | Err(Error::Busy) => Ok(Unit::More),
                Err(e) => Err(e),
            };
        }
        object::set_flag(s, c, DYING | OWN_END, true);
        object::set(s, c, W_PHASE, REQUEST);
        return Ok(Unit::More);
    }
    match object::get(s, c, W_PHASE) {
        REQUEST => {
            let (done, u) = s.finish_request(c);
            *units = units.saturating_add(u);
            if done {
                object::set(s, c, W_PHASE, NEXT);
            }
        }
        NEXT => {
            if piece::reap(s, c) {
                return Ok(Unit::More);
            }
            let n = tree::first(s, c, Which::Pieces(c));
            if n == NIL {
                object::set(s, c, W_PHASE, ENDPOINT);
            } else {
                object::set(s, c, W_SLOT, n);
                object::set(s, c, W_PHASE, REVOKE);
            }
        }
        REVOKE => {
            // A revoke by a holder of the piece's giver, or of anything
            // above, may have deleted the binding since: its unbind step
            // did the work, and c, dying, takes no new binding there.
            let node = SlotRef(object::get(s, c, W_SLOT));
            let held = matches!(
                slot::cap(s, node),
                Cap::Untyped { job, piece: Some(_), .. } if job == c.0
            );
            if !held || piece::remove_unit(s, root, c, node, units)? {
                object::set(s, c, W_PHASE, NEXT);
            }
        }
        ENDPOINT => {
            let ep = SlotRef(c.0).offset(kcap::cap::JOB_MEMORY_ENDPOINT_SLOT);
            if slot::is_empty(s, ep) {
                object::set(s, c, W_PHASE, RELEASE);
            } else {
                *units = units.saturating_add(piece::busy(s, root, c, ep));
            }
        }
        RELEASE => {
            if piece::reap(s, c) {
                return Ok(Unit::More);
            }
            if !accounts::empty(s, c) {
                return Err(Error::Corrupt);
            }
            share::release_all(s, c)?;
            accounts::release(s, root, c);
            advance(s, c);
            let p = object::parent(s, c);
            tree::remove(s, p, Which::Children, c.0);
            object::sub(s, p, CHILD_COUNT, 1);
            object::set_flag(s, c, ENDED, true);
            // An operation of c's own, which an ancestor's end has
            // overtaken, ends with it: its caller finds c ended.
            if c != top {
                set_kind(s, c, NONE, 0);
            }
            object::set(s, c, W_PHASE, PARK);
        }
        PARK => {
            let park = SlotRef(c.0);
            match slot::cap(s, park) {
                Cap::Zombie {
                    kind: ZombieKind::Job,
                    ptr,
                    n,
                } if ptr == c.0 => {
                    // Its zombie's last step finishes it and may free this
                    // record: the end's own last writes come first.
                    if n == 0 {
                        finish_end(s, root, c);
                    }
                    *units = units.saturating_add(piece::busy(s, root, c, park));
                    if n == 0 {
                        return Ok(Unit::Done);
                    }
                }
                _ => {
                    finish_end(s, root, c);
                    return Ok(Unit::Done);
                }
            }
        }
        FINISHED => return Ok(Unit::Done),
        _ => return Err(Error::Corrupt),
    }
    Ok(Unit::More)
}

/// The last writes of `c`'s end: its phase, its operation, and its place
/// on the list of deferred ends.
fn finish_end<M: Mem>(m: &mut M, root: Job, c: Job) {
    object::set(m, c, W_PHASE, FINISHED);
    set_kind(m, c, NONE, 0);
    unqueue(m, root, c);
}

/// Whether `job`'s end has run to its last unit.
fn finished<M: Mem>(m: &M, job: Job) -> bool {
    object::flags(m, job) & ENDED != 0 && object::get(m, job, W_PHASE) == FINISHED
}

/// `c` is about to leave its parent's tree, with no children: every
/// ancestor whose cursor names it moves on (module docs). At most 32
/// ancestors.
fn advance<M: Mem>(m: &mut M, c: Job) {
    let mut a = object::parent(m, c);
    for _ in 0..=MAX_DEPTH {
        if a == Job::NONE {
            return;
        }
        if object::get(m, a, W_JOB) == c.0 {
            match (kind(m, a), phase(m, a)) {
                (STOP | RESUME, _) | (END, STOPPING) => {
                    let n = tree::preorder_skip(m, a, c).map_or(0, |j| j.0);
                    object::set(m, a, W_JOB, n);
                    object::set(m, a, W_JOIN, 0);
                }
                (END, _) => object::set(m, a, W_JOB, object::parent(m, c).0),
                _ => {}
            }
        }
        a = object::parent(m, a);
    }
}

/// One unit of taking a borrowed piece back (kernel specification, "Job
/// memory"; [`piece`]): the walk of its binding's descendants, then the
/// revocation of its binding's subtree and the binding, whose unbind step
/// returns the piece to the pool's untyped memory. A descendant that isn't
/// an untyped capability, or is another piece's binding, ends it with
/// [`Error::Busy`], with nothing deleted. Once its piece has gone another
/// way, by a revoke from above, it ends with success, touching nothing
/// ([`taking`]).
fn take_back_unit<S: JobStore>(
    s: &mut S,
    root: Job,
    job: Job,
    units: &mut u32,
) -> Result<Step, Error> {
    let Some(node) = taking(s, job) else {
        set_kind(s, job, NONE, 0);
        return Ok(Step::Done);
    };
    if object::get(s, job, W_PHASE) == WALK {
        let b = slot::read(s, node);
        let cur = object::get(s, job, W_CURSOR);
        let at = if cur == 0 { node } else { SlotRef(cur) };
        let held = slot::read(s, at);
        if cur != 0
            && !(matches!(held.cap, Cap::Untyped { piece: None, .. })
                && mdb::derives_from(&b, &held))
        {
            // The cursor's slot no longer holds an untyped capability
            // below the binding: start again. While the piece is taken no
            // untyped capability inside it can be made, copied, moved or
            // transferred, though capabilities to other objects inside it
            // still can. So an untyped capability below the binding in the
            // cursor's slot is the one the walk visited, and anything else
            // there, such as a copy of an endpoint made after the visited
            // capability was deleted, sends the walk back to the start.
            // Each restart follows the deletion of an untyped capability
            // inside the piece, which no one can make again, so the walk
            // ends (kernel specification, "Job memory", take-back step 2).
            object::set(s, job, W_CURSOR, 0);
            return Ok(Step::More);
        }
        match held.next {
            Some(n) if mdb::derives_from(&b, &slot::read(s, n)) => {
                // Untyped capabilities only: whatever their watermarks,
                // nothing made from them is left (K06). A piece binding
                // below it is in use: no reserved piece is made from a
                // borrowed one (`piece::give`), so this never arises.
                if matches!(slot::cap(s, n), Cap::Untyped { piece: None, .. }) {
                    object::set(s, job, W_CURSOR, n.0);
                } else {
                    piece::set_meta(s, job, node.0, 0);
                    set_kind(s, job, NONE, 0);
                    return Err(Error::Busy);
                }
            }
            _ => object::set(s, job, W_PHASE, REVOKE),
        }
        return Ok(Step::More);
    }
    if piece::remove_unit(s, root, job, node, units)? {
        set_kind(s, job, NONE, 0);
        return Ok(Step::Done);
    }
    Ok(Step::More)
}

/// What one step of a job zombie's drain did ([`drain`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drained {
    /// The job has ended: the zombie goes on to its slots.
    Done,
    /// More units of the end are left.
    More,
    /// The step is nested inside a job unit: this job's own end's, or
    /// another job's. Park the zombie (`kcap::delete::Drain::Park`); the
    /// end is on the list of deferred ends.
    Park,
}

/// One unit of the drain of `job`'s zombie, with the units it took: of
/// the deferred ends, this job's among them (module docs). A drain nested
/// inside a job unit parks, its end deferred, so no job's unit runs inside
/// another's.
pub fn drain<S: JobStore>(s: &mut S, root: Job, job: Job) -> Result<(Drained, u32), Error> {
    let f = object::flags(s, job);
    if f & LIVE == 0 || object::is_root(s, job) || finished(s, job) {
        return Ok((Drained::Done, 1));
    }
    // Its end's last phase deletes the zombie parked in its park slot.
    if f & (ENDED | BUSY) == ENDED | BUSY && object::get(s, job, W_PHASE) == PARK {
        return Ok((Drained::Done, 1));
    }
    // An end with nothing left but its zombie finishes here, wherever the
    // zombie is, even nested in another job's unit: it writes only its
    // own record and the list. An ancestor's end leaves a job it ended in
    // this phase, below the ancestor on the list, so parking here would
    // wait on the ancestor, whose revocation is this very deletion.
    if f & ENDED != 0 && object::get(s, job, W_PHASE) == PARK {
        finish_end(s, root, job);
        return Ok((Drained::Done, 1));
    }
    queue(s, root, job);
    if f & BUSY != 0 || object::get(s, root, IN_UNIT) != 0 {
        return Ok((Drained::Park, 1));
    }
    let units = help(s, root)?.unwrap_or(1);
    let d = if finished(s, job) {
        Drained::Done
    } else {
        Drained::More
    };
    Ok((d, units))
}

/// Puts `job`'s end on the list of deferred ends, if it isn't there.
fn queue<M: Mem>(m: &mut M, root: Job, job: Job) {
    if object::flags(m, job) & QUEUED != 0 {
        return;
    }
    object::set_flag(m, job, QUEUED, true);
    let head = object::get(m, root, DEFERRED);
    object::set(m, job, QUEUE_NEXT, head);
    object::set(m, job, QUEUE_PREV, 0);
    if head != 0 {
        object::set(m, Job(head), QUEUE_PREV, job.0);
    }
    object::set(m, root, DEFERRED, job.0);
}

/// Takes `job`'s end off the list of deferred ends, if it is there. O(1).
fn unqueue<M: Mem>(m: &mut M, root: Job, job: Job) {
    if object::flags(m, job) & QUEUED == 0 {
        return;
    }
    object::set_flag(m, job, QUEUED, false);
    let (p, n) = (
        object::get(m, job, QUEUE_PREV),
        object::get(m, job, QUEUE_NEXT),
    );
    if p == 0 {
        object::set(m, root, DEFERRED, n);
    } else {
        object::set(m, Job(p), QUEUE_NEXT, n);
    }
    if n != 0 {
        object::set(m, Job(n), QUEUE_PREV, p);
    }
    object::set(m, job, QUEUE_NEXT, 0);
    object::set(m, job, QUEUE_PREV, 0);
}

/// One unit of the deferred end at the head of the list, with its units;
/// `None` when the list is empty. Every job operation and every job
/// zombie's drain calls it first, so the list empties (module docs).
pub fn help<S: JobStore>(s: &mut S, root: Job) -> Result<Option<u32>, Error> {
    let h = object::get(s, root, DEFERRED);
    if h == 0 {
        return Ok(None);
    }
    let j = Job(h);
    let mut units = 0;
    if object::flags(s, j) & ENDED != 0 {
        // Its last phase, which an ancestor's end may be driving too.
        own_end_unit(s, root, j, j, &mut units)?;
    } else {
        abort_walk(s, j);
        if kind(s, j) == NONE {
            start(s, j, Want::End)?;
        } else {
            match step(s, root, j, &mut units) {
                Ok(_) | Err(Error::Busy) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(Some(units.max(1)))
}

/// The thread at `t` joins `job`, as its retype makes it (ADR 0057, rule
/// 1: a thread's job is its untyped memory's). Returns its job-stopped
/// flag, set when the job or an ancestor is stopped. Refused with
/// [`Error::Dying`] for a dying job.
pub fn join_thread<M: Mem>(m: &mut M, job: Job, t: u64) -> Result<bool, Error> {
    if !object::is_live(m, job) || tree::dying(m, job) {
        return Err(Error::Dying);
    }
    let join = object::get(m, job, NEXT_THREAD).max(1);
    object::set(m, job, NEXT_THREAD, join + 1);
    m.write_word(t + THREAD_JOB, job.0);
    m.write_word(t + THREAD_JOIN, join);
    tree::insert(m, job, Which::Threads, t);
    object::add(m, job, THREAD_COUNT, 1);
    let stopped = tree::stopped(m, job);
    m.write_word(t + THREAD_FLAGS, stopped as u64 * THREAD_STOPPED);
    Ok(stopped)
}

/// The thread at `t` leaves its job, as its object is destroyed. A thread
/// that joined none is left alone.
pub fn leave_thread<M: Mem>(m: &mut M, t: u64) {
    let job = object::thread_job(m, t);
    if job == Job::NONE {
        return;
    }
    tree::remove(m, job, Which::Threads, t);
    object::sub(m, job, THREAD_COUNT, 1);
    for off in [THREAD_JOB, THREAD_JOIN, THREAD_FLAGS] {
        m.write_word(t + off, 0);
    }
}
