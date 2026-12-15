// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job record, and the bytes C16 keeps in a thread (ADR 0058, rule 1;
//! kernel specification, "Job capabilities", K07).
//!
//! A job is 2 KiB, aligned to its size, retyped from its parent's untyped
//! memory by the make-child operation alone (`kcap::ops::retype_job`); the
//! root job is a boot object. Retype leaves the record zero, which is no
//! job: [`crate::accounts::make_child`] writes it before the capability is
//! handed out. Its first 320 bytes are its ten capability slots, which kcap
//! clears as any object's (`kcap::cap::SlotArray::of_job`): slot 0 its
//! park slot, slot 1 its copy of its memory endpoint, slots 2 to 9 its
//! first eight piece bindings. The rest is this crate's:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x000 | 320 | Slots 0 to 9 |
//! | 0x140 | 8 | Its parent; 0 for the root job |
//! | 0x148 | 8 | Its depth, 0 to 32 |
//! | 0x150 | 8 | Flags ([`DYING`], [`ENDED`], [`STOPPED`], [`ROOT`], [`LIVE`], [`BUSY`], [`OWN_END`], [`QUEUED`]) |
//! | 0x158 | 8 | Its join number, its key in its parent's child tree |
//! | 0x160 | 32 | Its links in its parent's child tree |
//! | 0x180 | 8 | The largest limit in its subtree of that tree |
//! | 0x188 | 24 | Its children: tree root, next join number, count |
//! | 0x1a0 | 24 | Its threads: tree root, next join number, count |
//! | 0x1b8 | 8 | Its pieces' tree root |
//! | 0x1c0 | 80 | Its accounts, in pages ([`crate::accounts::Accounts`]) |
//! | 0x210 | 24 | The heads of its lists of partial slab pages, by class |
//! | 0x228 | 8 | Its pieces' count |
//! | 0x230 | 8 | Its dead piece records, to free ([`crate::piece::unbind`]) |
//! | 0x238 | 8 | Its anchor word, which kcap keeps (`kcap::cap::JOB_ANCHOR`; K41) |
//! | 0x240 | 64 | Its op record ([`crate::op`]) |
//! | 0x280 | 128 | Its memory-request record (`kvm::memreq`; K51) |
//! | 0x300 | 320 | The tree links and flags of its eight inline pieces |
//! | 0x440 | 448 | Its share and use of each of the 8 cores ([`crate::share`]) |
//! | 0x600 | 256 | The root job: the node's store ([`crate::store`]), its counts of bound untyped memory ([`BOUND_RESERVED`], [`BOUND_BORROWED`]) and the head of the deferred ends. Other jobs: their links in that list, then spare |
//! | 0x700 | 256 | Kept for later chunks |
//!
//! **A thread's C16 bytes** are the first 128 of its 320 kept bytes from
//! 0x6C0 (kernel specification K07): its anchor word, which kcap keeps
//! (`kcap::cap::THREAD_ANCHOR`), then its job, its join number, its links
//! in its job's thread tree and its job-stopped flag. The 192 bytes from
//! 0x740 hold C70's hardware debug state (kernel specification K70).

use kcap::slot::Mem;

use crate::Job;

/// The record's size, in bits: 2 KiB.
pub const BITS: u8 = kmem::untyped::JOB_BITS;
/// The record's size in bytes.
pub const SIZE: u64 = 1 << BITS;

/// Its parent.
pub const PARENT: u64 = 0x140;
/// Its depth.
pub const DEPTH: u64 = 0x148;
/// Its flags.
pub const FLAGS: u64 = 0x150;
/// Its join number in its parent's child tree.
pub const JOIN: u64 = 0x158;
/// Its links in its parent's child tree.
pub const CHILD_LINKS: u64 = 0x160;
/// The largest limit in its subtree of its parent's child tree.
pub const MAX_LIMIT: u64 = 0x180;
/// Its child tree's root.
pub const CHILDREN: u64 = 0x188;
/// The next child's join number.
pub const NEXT_CHILD: u64 = 0x190;
/// How many children it has.
pub const CHILD_COUNT: u64 = 0x198;
/// Its thread tree's root.
pub const THREADS: u64 = 0x1a0;
/// The next thread's join number.
pub const NEXT_THREAD: u64 = 0x1a8;
/// How many threads it has.
pub const THREAD_COUNT: u64 = 0x1b0;
/// Its piece tree's root.
pub const PIECES: u64 = 0x1b8;
/// Free pages: a count over the node's store.
pub const FREE: u64 = 0x1c0;
/// Pages charged as frames.
pub const FRAMES: u64 = 0x1c8;
/// Pages charged as slab pages.
pub const SLAB: u64 = 0x1d0;
/// Pages charged as translation tables.
pub const TABLES: u64 = 0x1d8;
/// Pages in its object pieces carved from its parent's reservation.
pub const PIECE_RESERVED: u64 = 0x1e0;
/// Pages in its object pieces lent from the pool.
pub const PIECE_BORROWED: u64 = 0x1e8;
/// Its reservation.
pub const RESERVED: u64 = 0x1f0;
/// What it borrowed from the pool and still holds.
pub const BORROWED: u64 = 0x1f8;
/// Its limit; `u64::MAX` for the root job.
pub const LIMIT: u64 = 0x200;
/// What its subtree holds: its own holding and its children's subtrees.
pub const SUBTREE: u64 = 0x208;
/// The heads of its lists of partial slab pages, by class.
pub const PARTIAL: u64 = 0x210;
/// How many pieces it holds.
pub const PIECE_COUNT: u64 = 0x228;
/// The head of its list of dead piece records.
pub const DEAD: u64 = 0x230;
/// Its anchor word: the slot of the first capability to it, which kcap
/// keeps and a listing of its parent places a job capability before
/// (`kcap::cap::JOB_ANCHOR`; kernel specification K41). This crate never
/// writes it.
pub const ANCHOR: u64 = kcap::cap::JOB_ANCHOR;
/// Its op record.
pub const OP: u64 = 0x240;
/// Its memory-request record, which `kvm::memreq` keeps (K51).
pub const REQUEST: u64 = 0x280;
/// The memory-request record's size.
pub const REQUEST_BYTES: u64 = 128;
/// The tree links and flags of its inline pieces, 40 bytes each.
pub const INLINE_META: u64 = 0x300;
/// Its share and use of each core, 56 bytes each.
pub const SHARES: u64 = 0x440;
/// The root job's store.
pub const STORE: u64 = 0x600;
/// Where the bytes kept for later chunks start.
pub const KEPT: u64 = 0x700;

/// A job other than the root: the next job in the list of deferred ends
/// ([`crate::op`]), 0 for none. The root job's store region is spare in
/// every other job.
pub const QUEUE_NEXT: u64 = STORE;
/// A job other than the root: the previous job in that list, 0 for none.
pub const QUEUE_PREV: u64 = STORE + 8;
/// The root job only: the pages of its untyped memory now bound as other
/// jobs' reserved pieces, B_r ([`crate::accounts`], invariants 2, 4 and 5).
/// Root-job untyped memory outside the store is outside the accounts, as
/// in seL4, until a piece of it is bound.
pub const BOUND_RESERVED: u64 = STORE + 8;
/// The root job only: the pages of its untyped memory, the pool's, now
/// bound as other jobs' borrowed pieces, B_b.
pub const BOUND_BORROWED: u64 = STORE + 0x10;
/// The root job only: the head of the list of deferred ends, after the
/// store's header ([`crate::store`]).
pub const DEFERRED: u64 = STORE + 0xa8;
/// The root job only: how many job units are running a deletion on this
/// path, 0 between units ([`crate::piece::busy`]).
pub const IN_UNIT: u64 = STORE + 0xb0;

const _: () = assert!(DEAD + 8 == ANCHOR && ANCHOR + 8 == OP);
const _: () = assert!(OP + 64 == REQUEST);
const _: () = assert!(REQUEST + REQUEST_BYTES == INLINE_META);
const _: () = assert!(INLINE_META + 8 * 40 == SHARES);
const _: () = assert!(SHARES + crate::CORES as u64 * 56 == STORE);
const _: () = assert!(STORE + 256 == KEPT);
const _: () = assert!(KEPT + 256 == SIZE);
const _: () = assert!(kcap::cap::JOB_SLOTS * 32 == PARENT);

/// The job, or an ancestor's end, has begun: it is refused gives, children,
/// retypes and memory requests (kernel specification, "Ending a job").
pub const DYING: u64 = 1;
/// Its end has run: it holds nothing and has left its parent's tree.
pub const ENDED: u64 = 1 << 1;
/// It is stopped: its threads and its descendants' don't run.
pub const STOPPED: u64 = 1 << 2;
/// The root job.
pub const ROOT: u64 = 1 << 3;
/// Its record is made.
pub const LIVE: u64 = 1 << 4;
/// A unit of its own end is running a deletion: a drain of its zombie met
/// on that path parks it rather than run inside itself ([`crate::op`]).
pub const BUSY: u64 = 1 << 5;
/// Its own end has begun: its op record's phase, slot and cursor words are
/// its own end's ([`crate::op`]).
pub const OWN_END: u64 = 1 << 6;
/// Its end is on the list of deferred ends, which any job operation or job
/// zombie's drain helps first ([`crate::op`]).
pub const QUEUED: u64 = 1 << 7;

/// The thread's job, 0 for none.
pub const THREAD_JOB: u64 = kcap::cap::THREAD_ANCHOR + 0x08;
/// The thread's join number in its job.
pub const THREAD_JOIN: u64 = kcap::cap::THREAD_ANCHOR + 0x10;
/// Its links in its job's thread tree.
pub const THREAD_LINKS: u64 = kcap::cap::THREAD_ANCHOR + 0x18;
/// Its job-stopped flag, bit 0.
pub const THREAD_FLAGS: u64 = kcap::cap::THREAD_ANCHOR + 0x38;
/// Where C16's thread bytes end: C70's hardware debug state takes the rest.
pub const THREAD_END: u64 = kcap::cap::THREAD_ANCHOR + 0x80;

const _: () = assert!(THREAD_FLAGS + 8 <= THREAD_END);

/// The thread's job-stopped flag ([`THREAD_FLAGS`]).
pub const THREAD_STOPPED: u64 = 1;

/// A word of `job`'s record.
pub fn get<M: Mem>(m: &M, job: Job, off: u64) -> u64 {
    m.read_word(job.0 + off)
}

/// Writes a word of `job`'s record.
pub fn set<M: Mem>(m: &mut M, job: Job, off: u64, v: u64) {
    m.write_word(job.0 + off, v)
}

/// Adds `d` to a count of `job`'s, which the caller has checked.
pub fn add<M: Mem>(m: &mut M, job: Job, off: u64, d: u64) {
    let v = get(m, job, off).wrapping_add(d);
    set(m, job, off, v)
}

/// Takes `d` from a count of `job`'s, which the caller has checked.
pub fn sub<M: Mem>(m: &mut M, job: Job, off: u64, d: u64) {
    let v = get(m, job, off).wrapping_sub(d);
    set(m, job, off, v)
}

/// `job`'s flags.
pub fn flags<M: Mem>(m: &M, job: Job) -> u64 {
    get(m, job, FLAGS)
}

/// Sets or clears `bit` of `job`'s flags.
pub fn set_flag<M: Mem>(m: &mut M, job: Job, bit: u64, on: bool) {
    let f = flags(m, job);
    set(m, job, FLAGS, if on { f | bit } else { f & !bit })
}

/// `job`'s parent, [`Job::NONE`] for the root job.
pub fn parent<M: Mem>(m: &M, job: Job) -> Job {
    Job(get(m, job, PARENT))
}

/// Whether `job` is the root job.
pub fn is_root<M: Mem>(m: &M, job: Job) -> bool {
    flags(m, job) & ROOT != 0
}

/// Whether `job`'s record is made and its end hasn't run.
pub fn is_live<M: Mem>(m: &M, job: Job) -> bool {
    flags(m, job) & (LIVE | ENDED) == LIVE
}

/// The thread's job, [`Job::NONE`] if it has joined none.
pub fn thread_job<M: Mem>(m: &M, thread: u64) -> Job {
    Job(m.read_word(thread + THREAD_JOB))
}

/// Whether the thread's job-stopped flag is set.
pub fn thread_stopped<M: Mem>(m: &M, thread: u64) -> bool {
    m.read_word(thread + THREAD_FLAGS) & THREAD_STOPPED != 0
}
