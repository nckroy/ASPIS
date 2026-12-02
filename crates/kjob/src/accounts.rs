// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A job's memory accounts: making a child, carving, lending, taking back,
//! limits, the pages faults and records take, and the counts that follow a
//! piece in and out (ADR 0058, rules 1 to 4; ADR 0048, rule 1; kernel
//! specification, "Job memory", K02, K03, K05, K56).
//!
//! **The counts**, in pages ([`Accounts`]): `free`, a count over the
//! node's store ([`crate::store`]); the pages charged, as frames, slab
//! pages and tables; the pages in its object pieces, reserved or borrowed;
//! `reserved`, its reservation; `borrowed`, what it holds from the pool;
//! its `limit`; and `subtree`, what it and its descendants hold. Its
//! **holding** is its free and charged pages and its pieces' pages. The
//! root job's free count is the pool's pages: the store's pages no other
//! job holds.
//!
//! **Pieces are counted net.** A job's reserved-piece count is the pages
//! of its reserved pieces, less those now bound as its children's reserved
//! pieces: a piece carved from a parent's piece moves its pages from the
//! parent's count to the child's, and its unbind moves them back
//! ([`bind_counts`], [`unbind_counts`]). Borrowed pieces never nest. The
//! root job also counts the pages of its untyped memory now bound as other
//! jobs' pieces, reserved (B_r) and borrowed (B_b). Root-job untyped memory
//! outside the store is outside the accounts until a piece of it is bound,
//! as in seL4.
//!
//! **Invariants** ([`crate::check::invariants`]), with G the store pages
//! given to the root job:
//!
//! 1. The store's size equals the sum of every job's `free`.
//! 2. The holdings of all jobs sum to G + B_r + B_b.
//! 3. Every non-root job's holding equals `reserved + borrowed`.
//! 4. The `reserved` counts of all jobs sum to G + B_r. The root's counts
//!    store pages only: it starts at G and falls only by carving pages. So
//!    the root's holding is its `reserved` less every other job's
//!    `borrowed - piece_borrowed`.
//! 5. The net reserved pieces of all jobs sum to B_r, and their borrowed
//!    pieces to B_b. For each job, the pages of its reserved bindings are
//!    its net count plus its children's reserved bindings' pages.
//! 6. Every `subtree` is at most its job's `limit`, and every child's
//!    `limit` at most its parent's.
//! 7. Every job's reserved pieces are within its reservation, and its lent
//!    pieces within what it borrowed: `piece_reserved <= reserved` and
//!    `piece_borrowed <= borrowed`. A reserved piece's giver lies in its
//!    parent's reserved piece, or in root-job memory.
//! 8. Every object piece's binding is in its job's piece tree, alone at its
//!    base; everything below it is untyped memory of its job or a
//!    descendant's; and it sits below its giver, or below what remains of
//!    the giver's ancestors ([`crate::check`]).
//!
//! **Carving** pages moves them from a parent's reservation into its
//! child's, and only while the parent has that many free pages and that
//! much reservation outside its reserved pieces, so a child's reservation
//! is never backed by borrowed memory, and every job's pieces stay within
//! what backs them (invariant 7). No kernel operation lowers a live job's
//! reservation but a carve into its own child, which stays in its subtree
//! (ADR 0058, rule 3); a revoke by a holder of an ancestor capability of a
//! reserved piece does, and every such holder is trusted not to while the
//! job runs. **Lending** moves pages from the pool, within the limit of the
//! job and of every ancestor (rule 4), counted as borrowed. **Taking back**
//! moves only free borrowed pages that no lent piece holds to the pool, so
//! it never touches a reservation (K05, K56).

use kcap::slot::Mem;

use crate::object::{self, *};
use crate::tree::{self, Which};
use kcap::cap::Piece;

use crate::{Error, Job, MAX_DEPTH, NIL, Use, share, store};

/// A job's counts, in pages (module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accounts {
    pub free: u64,
    pub frames: u64,
    pub slab: u64,
    pub tables: u64,
    pub piece_reserved: u64,
    pub piece_borrowed: u64,
    pub reserved: u64,
    pub borrowed: u64,
    pub limit: u64,
    pub subtree: u64,
    /// The root job only: its untyped memory bound as other jobs' reserved
    /// pieces, B_r; 0 for every other job.
    pub bound_reserved: u64,
    /// The root job only: its untyped memory bound as other jobs' borrowed
    /// pieces, B_b; 0 for every other job.
    pub bound_borrowed: u64,
}

impl Accounts {
    /// Pages charged, of every use.
    pub const fn charged(&self) -> u64 {
        self.frames + self.slab + self.tables
    }

    /// Pages in object pieces.
    pub const fn pieces(&self) -> u64 {
        self.piece_reserved + self.piece_borrowed
    }

    /// What the job itself holds: free, charged and piece pages.
    pub const fn holding(&self) -> u64 {
        self.free + self.charged() + self.pieces()
    }
}

/// `job`'s counts.
pub fn accounts<M: Mem>(m: &M, job: Job) -> Accounts {
    let g = |off| object::get(m, job, off);
    // The bound counts share their words with other jobs' links in the
    // list of deferred ends.
    let root = object::is_root(m, job);
    let r = |off| if root { g(off) } else { 0 };
    Accounts {
        free: g(FREE),
        frames: g(FRAMES),
        slab: g(SLAB),
        tables: g(TABLES),
        piece_reserved: g(PIECE_RESERVED),
        piece_borrowed: g(PIECE_BORROWED),
        reserved: g(RESERVED),
        borrowed: g(BORROWED),
        limit: g(LIMIT),
        subtree: g(SUBTREE),
        bound_reserved: r(BOUND_RESERVED),
        bound_borrowed: r(BOUND_BORROWED),
    }
}

const fn charge_off(usage: Use) -> u64 {
    match usage {
        Use::Frame => FRAMES,
        Use::Slab => SLAB,
        Use::Table => TABLES,
    }
}

/// Makes the root job's record, a boot object, with its store's slot page
/// at `slot_page`: unlimited, holding nothing until boot pieces are given,
/// with the whole of each core (kernel specification, "Job memory").
pub fn init_root<M: Mem>(m: &mut M, root: Job, slot_page: u64) {
    object::set(m, root, FLAGS, ROOT | LIVE);
    object::set(m, root, LIMIT, u64::MAX);
    object::set(m, root, NEXT_CHILD, 1);
    object::set(m, root, NEXT_THREAD, 1);
    store::init(m, root, slot_page);
    share::init_root(m, root);
}

/// Credits `pages` the store just took in ([`store::give`]) to the root
/// job: its free pages and its reservation (invariant 4).
pub fn give_root<M: Mem>(m: &mut M, root: Job, pages: u64) {
    object::add(m, root, FREE, pages);
    object::add(m, root, RESERVED, pages);
}

/// Makes `child`'s record, zero from its retype, a child of `parent` with
/// `limit`, holding nothing (ADR 0058, rule 1). Refused with
/// [`Error::Dying`] if `parent` is dying, [`Error::TooDeep`] past
/// [`MAX_DEPTH`], and [`Error::Invalid`] for a limit above the parent's.
pub fn make_child<M: Mem>(m: &mut M, parent: Job, child: Job, limit: u64) -> Result<(), Error> {
    if !object::is_live(m, parent) || tree::dying(m, parent) {
        return Err(Error::Dying);
    }
    let depth = object::get(m, parent, DEPTH) + 1;
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    if limit > object::get(m, parent, LIMIT) {
        return Err(Error::Invalid);
    }
    let join = object::get(m, parent, NEXT_CHILD).max(1);
    object::set(m, parent, NEXT_CHILD, join + 1);
    object::set(m, child, PARENT, parent.0);
    object::set(m, child, DEPTH, depth);
    object::set(m, child, FLAGS, LIVE);
    object::set(m, child, JOIN, join);
    object::set(m, child, LIMIT, limit);
    object::set(m, child, MAX_LIMIT, limit);
    object::set(m, child, NEXT_CHILD, 1);
    object::set(m, child, NEXT_THREAD, 1);
    tree::insert(m, parent, Which::Children, child.0);
    object::add(m, parent, CHILD_COUNT, 1);
    Ok(())
}

/// Adds `d` to the subtree counts of `job` and every ancestor below the
/// root job, whose subtree isn't kept.
fn subtree_add<M: Mem>(m: &mut M, job: Job, d: u64, up: bool) {
    let mut at = job;
    for _ in 0..=MAX_DEPTH {
        if at == Job::NONE || object::is_root(m, at) {
            return;
        }
        if up {
            object::add(m, at, SUBTREE, d);
        } else {
            object::sub(m, at, SUBTREE, d);
        }
        at = object::parent(m, at);
    }
}

/// Whether `pages` more fit within the limit of `job` and of every
/// ancestor (ADR 0058, rule 4). O(depth).
pub fn fits<M: Mem>(m: &M, job: Job, pages: u64) -> bool {
    limit_info(m, job, pages).is_none()
}

/// The nearest job, from `job` up, whose subtree would pass its limit with
/// `pages` more, and its generations up from `job`; `None` when every
/// limit allows them, so only the pool can be short (K54's `limit_up`).
pub fn limit_info<M: Mem>(m: &M, job: Job, pages: u64) -> Option<(Job, u8)> {
    let mut at = job;
    for up in 0..=MAX_DEPTH {
        if at == Job::NONE || object::is_root(m, at) {
            return None;
        }
        let sub = object::get(m, at, SUBTREE);
        if sub
            .checked_add(pages)
            .is_none_or(|v| v > object::get(m, at, LIMIT))
        {
            return Some((at, up as u8));
        }
        at = object::parent(m, at);
    }
    None
}

/// Checks a carve of `pages` into `child` from its parent: the child live,
/// the parent's free pages and its reservation outside its reserved
/// pieces each enough, the child's limit room enough. Returns the parent.
pub fn check_carve<M: Mem>(m: &M, child: Job, pages: u64) -> Result<Job, Error> {
    if object::is_root(m, child) {
        return Err(Error::Invalid);
    }
    if !object::is_live(m, child) || tree::dying(m, child) {
        return Err(Error::Dying);
    }
    let p = object::parent(m, child);
    let a = accounts(m, p);
    if pages > a.free.min(a.reserved.saturating_sub(a.piece_reserved)) {
        return Err(Error::Invalid);
    }
    let c = accounts(m, child);
    if c.subtree.checked_add(pages).is_none_or(|v| v > c.limit) {
        return Err(Error::AtLimit);
    }
    Ok(p)
}

/// Moves `pages` of its parent's reservation into `child`'s, as the
/// parent's free pages become the child's (kernel specification, "Job
/// memory"; ADR 0058, rule 3). The parent's subtree is unchanged.
pub fn carve_pages<M: Mem>(m: &mut M, child: Job, pages: u64) -> Result<(), Error> {
    let p = check_carve(m, child, pages)?;
    carve_counts(m, p, child, pages);
    object::add(m, child, FREE, pages);
    Ok(())
}

/// The counts of a carve of `pages` from `p` into `child`, but where they
/// land in the child: its free pages or a piece.
pub(crate) fn carve_counts<M: Mem>(m: &mut M, p: Job, child: Job, pages: u64) {
    object::sub(m, p, FREE, pages);
    object::sub(m, p, RESERVED, pages);
    object::add(m, child, RESERVED, pages);
    object::add(m, child, SUBTREE, pages);
}

/// Checks a lend of `pages` from the pool to `target`: not the root job,
/// live, the pool large enough, every limit room enough.
pub fn check_lend<M: Mem>(m: &M, root: Job, target: Job, pages: u64) -> Result<(), Error> {
    if object::is_root(m, target) {
        return Err(Error::Invalid);
    }
    if !object::is_live(m, target) || tree::dying(m, target) {
        return Err(Error::Dying);
    }
    if pages > object::get(m, root, FREE) {
        return Err(Error::Invalid);
    }
    if !fits(m, target, pages) {
        return Err(Error::AtLimit);
    }
    Ok(())
}

/// Lends `pages` from the pool to `target`, counted as borrowed (ADR 0058,
/// rule 4).
pub fn lend_pages<M: Mem>(m: &mut M, root: Job, target: Job, pages: u64) -> Result<(), Error> {
    check_lend(m, root, target, pages)?;
    lend_counts(m, root, target, pages);
    object::add(m, target, FREE, pages);
    Ok(())
}

pub(crate) fn lend_counts<M: Mem>(m: &mut M, root: Job, target: Job, pages: u64) {
    object::sub(m, root, FREE, pages);
    object::add(m, target, BORROWED, pages);
    subtree_add(m, target, pages, true);
}

/// Takes back up to `pages` of `target`'s free borrowed pages to the pool:
/// `min(pages, free, borrowed - piece_borrowed)`, so never a reserved page,
/// and never the borrowed count its lent pieces hold (K05, K56). Returns
/// the pages moved.
pub fn take_back_pages<M: Mem>(m: &mut M, root: Job, target: Job, pages: u64) -> u64 {
    if object::is_root(m, target) || !object::is_live(m, target) {
        return 0;
    }
    let a = accounts(m, target);
    let n = pages
        .min(a.free)
        .min(a.borrowed.saturating_sub(a.piece_borrowed));
    return_borrowed(m, root, target, n);
    object::sub(m, target, FREE, n);
    n
}

/// The counts of `n` borrowed pages going back to the pool from `target`,
/// but where they leave the target from.
pub(crate) fn return_borrowed<M: Mem>(m: &mut M, root: Job, target: Job, n: u64) {
    object::sub(m, target, BORROWED, n);
    object::add(m, root, FREE, n);
    subtree_add(m, target, n, false);
}

/// The job whose untyped memory a piece of `role` bound into `job` was
/// made from: its parent for a reserved piece (ADR 0058, rule 3), the root
/// job, whose untyped memory the pool's is, for a borrowed one (rule 4).
/// Neither changes while the piece is bound: a parent can't end before its
/// children. `None` for a device piece, which counts nowhere.
pub fn giver_job<M: Mem>(m: &M, root: Job, job: Job, role: Piece) -> Option<Job> {
    match role {
        Piece::Reserved => Some(object::parent(m, job)),
        Piece::Borrowed => Some(root),
        Piece::Device => None,
    }
}

/// The counts of a piece of `pages` bound into `job` in `role`, made from
/// untyped memory of its giver's job ([`giver_job`]): the caller has
/// checked the limits. A reserved piece moves the pages from the parent's
/// net reserved-piece count and its reservation into the child's, or,
/// from the root job's untyped memory, counts them bound (B_r); the
/// parent's subtree, and every ancestor's, is unchanged. A borrowed piece
/// counts them bound (B_b) and borrowed by the job, up its subtrees.
/// [`Error::Corrupt`], with nothing changed, if a parent's count is short.
pub(crate) fn bind_counts<M: Mem>(
    m: &mut M,
    root: Job,
    job: Job,
    role: Piece,
    pages: u64,
) -> Result<(), Error> {
    match role {
        Piece::Reserved => {
            let p = object::parent(m, job);
            if p == root {
                object::add(m, root, BOUND_RESERVED, pages);
            } else {
                let a = accounts(m, p);
                if a.piece_reserved < pages || a.reserved < pages {
                    return Err(Error::Corrupt);
                }
                object::sub(m, p, PIECE_RESERVED, pages);
                object::sub(m, p, RESERVED, pages);
            }
            object::add(m, job, RESERVED, pages);
            object::add(m, job, PIECE_RESERVED, pages);
            object::add(m, job, SUBTREE, pages);
        }
        Piece::Borrowed => {
            object::add(m, root, BOUND_BORROWED, pages);
            object::add(m, job, BORROWED, pages);
            object::add(m, job, PIECE_BORROWED, pages);
            subtree_add(m, job, pages, true);
        }
        Piece::Device => {}
    }
    Ok(())
}

/// The counts of `job`'s piece of `pages` in `role` going back to its
/// giver's job, as its binding unbinds ([`crate::piece::unbind`]): the
/// inverse of [`bind_counts`], so every path that deletes a binding moves
/// the same counts. [`Error::Corrupt`], with nothing changed, if a count is
/// short.
pub(crate) fn unbind_counts<M: Mem>(
    m: &mut M,
    root: Job,
    job: Job,
    role: Piece,
    pages: u64,
) -> Result<(), Error> {
    let a = accounts(m, job);
    match role {
        Piece::Reserved => {
            let p = object::parent(m, job);
            let bound = object::get(m, root, BOUND_RESERVED);
            if a.piece_reserved < pages
                || a.reserved < pages
                || a.subtree < pages
                || (p == root && bound < pages)
            {
                return Err(Error::Corrupt);
            }
            object::sub(m, job, PIECE_RESERVED, pages);
            object::sub(m, job, RESERVED, pages);
            object::sub(m, job, SUBTREE, pages);
            if p == root {
                object::sub(m, root, BOUND_RESERVED, pages);
            } else {
                object::add(m, p, PIECE_RESERVED, pages);
                object::add(m, p, RESERVED, pages);
            }
        }
        Piece::Borrowed => {
            let bound = object::get(m, root, BOUND_BORROWED);
            if a.piece_borrowed < pages || a.borrowed < pages || bound < pages {
                return Err(Error::Corrupt);
            }
            object::sub(m, job, PIECE_BORROWED, pages);
            object::sub(m, job, BORROWED, pages);
            subtree_add(m, job, pages, false);
            object::sub(m, root, BOUND_BORROWED, pages);
        }
        Piece::Device => {}
    }
    Ok(())
}

/// Sets `job`'s limit (ADR 0058, rule 4). Refused with [`Error::Invalid`]
/// for the root job, below what its subtree holds, above its parent's
/// limit, or below the largest of its children's limits, so limits nest
/// and hold as stored.
pub fn set_limit<M: Mem>(m: &mut M, job: Job, limit: u64) -> Result<(), Error> {
    if object::is_root(m, job) {
        return Err(Error::Invalid);
    }
    if !object::is_live(m, job) || tree::dying(m, job) {
        return Err(Error::Dying);
    }
    let parent = object::parent(m, job);
    if limit < object::get(m, job, SUBTREE)
        || limit > object::get(m, parent, LIMIT)
        || limit < tree::max_child_limit(m, job)
    {
        return Err(Error::Invalid);
    }
    object::set(m, job, LIMIT, limit);
    tree::limit_changed(m, job.0);
    Ok(())
}

/// A zeroed page from `job`'s free pages for `usage`, charged to it, or
/// `None` if it has none (the job seam's `take_page`). A dying job's
/// pages still serve, so its end's teardown can run.
pub fn take_page<M: Mem>(m: &mut M, root: Job, job: Job, usage: Use) -> Option<u64> {
    if object::get(m, job, FREE) == 0 {
        return None;
    }
    let pa = store::take_page(m, root)?;
    object::sub(m, job, FREE, 1);
    object::add(m, job, charge_off(usage), 1);
    Some(pa)
}

/// Returns the page at `pa`, taken for `usage`, to `job`'s free pages,
/// zeroed on its way into the store (the job seam's `give_page`).
pub fn give_page<M: Mem>(m: &mut M, root: Job, job: Job, usage: Use, pa: u64) {
    m.clear(pa, crate::PAGE_SIZE);
    store::push(m, root, pa);
    object::sub(m, job, charge_off(usage), 1);
    object::add(m, job, FREE, 1);
}

/// The head of `job`'s list of partial slab pages of class `index`.
pub fn partial<M: Mem>(m: &M, job: Job, index: u64) -> u64 {
    object::get(m, job, PARTIAL + 8 * index)
}

/// Sets that head.
pub fn set_partial<M: Mem>(m: &mut M, job: Job, index: u64, pa: u64) {
    object::set(m, job, PARTIAL + 8 * index, pa)
}

/// The job an untyped capability's objects are charged to (ADR 0057, rule
/// 1): its job field, 0 meaning the root job (K04).
pub fn job_of_untyped(cap: &kcap::cap::Cap, root: Job) -> Job {
    match cap.untyped_job() {
        Some(0) | None => root,
        Some(j) => Job(j),
    }
}

/// Whether `job` holds nothing and owns no child, thread or piece: what an
/// end checks before it moves the counts.
pub fn empty<M: Mem>(m: &M, job: Job) -> bool {
    let a = accounts(m, job);
    a.charged() == 0
        && a.pieces() == 0
        && a.free == a.reserved + a.borrowed
        && object::get(m, job, CHILD_COUNT) == 0
        && object::get(m, job, THREAD_COUNT) == 0
        && tree::root(m, job, Which::Pieces(job)) == NIL
}

/// Moves an emptied job's counts in O(1) (kernel specification, "Ending a
/// job", step d): its borrowed pages to the pool, its reservation to its
/// parent's, which stays in every ancestor's subtree, so only the borrowed
/// pages leave each ancestor's.
pub(crate) fn release<M: Mem>(m: &mut M, root: Job, job: Job) {
    let a = accounts(m, job);
    let p = object::parent(m, job);
    object::add(m, root, FREE, a.borrowed);
    object::add(m, p, FREE, a.reserved);
    object::add(m, p, RESERVED, a.reserved);
    subtree_add(m, p, a.borrowed, false);
    for off in [FREE, RESERVED, BORROWED, SUBTREE] {
        object::set(m, job, off, 0);
    }
}
