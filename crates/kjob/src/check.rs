// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The invariants the host tests check after every step, and the kernel's
//! debug checks and in-QEMU tests check (kernel specification, "Job
//! memory"; [`crate::accounts`] numbers them). `specs/Job.tla` states the
//! counting ones as `Conserved`, `HoldingMatches`, `ReservationsWithinRAM`,
//! `UntypedConserved`, `PiecesBacked`, `LimitsHold` and
//! `ChildLimitWithinParent`. Each check is O(n), over every job's pieces
//! and what derives from them, and for tests only.

use kcap::SlotRef;
use kcap::cap::{Cap, Piece};
use kcap::mdb;
use kcap::slot::{self, Mem, Slot};

use crate::accounts::accounts;
use crate::object::{self, *};
use crate::piece;
use crate::tree::{self, Which};
use crate::{Job, MAX_DEPTH, NIL, store};

/// Which invariant failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// 1: the store's size isn't the sum of the free counts.
    StoreSize,
    /// 2: the holdings don't sum to G + B_r + B_b.
    Holdings,
    /// 3: a job's holding isn't its reserved and borrowed pages.
    Holding(Job),
    /// 4: the reservations don't sum to G + B_r, or the root borrowed.
    Reserved,
    /// 5: the pieces don't sum to the root's bound counts, or a job's
    /// reserved bindings aren't its net count and its children's.
    Bound(Job),
    /// A subtree count isn't the sum of its holdings.
    Subtree(Job),
    /// 6: a subtree past its limit, or a child's limit past its parent's.
    Limit(Job),
    /// 7: pieces past the reservation or the loan that back them.
    Pieces(Job),
    /// 8: a piece's binding isn't where it belongs: in its job's tree,
    /// alone at its base, with only its job's untyped memory below it, and
    /// below its giver or what remains above it.
    Binding(Job),
    /// A tree, or a count of children, threads or pieces, is wrong.
    Tree(Job),
    /// A job's depth isn't its parent's plus one, or passes 32.
    Depth(Job),
    /// The store's list, its slot pages or its counts are corrupt
    /// ([`store::walk`], [`store::check`]).
    Store,
}

/// The most slots a check walks along the derivation list from one place.
const WALK_LIMIT: u64 = 1 << 24;

/// Checks the invariants over the root job and `jobs`, every other live
/// job of the node, and the store's list. Ended jobs hold nothing and
/// aren't listed.
pub fn invariants<M: Mem>(m: &mut M, root: Job, jobs: &[Job]) -> Result<(), Broken> {
    let g = store::given(m, root);
    // The list holds at most the pages given, so a cycle stops the walk.
    store::walk(m, root, g).map_err(|_| Broken::Store)?;
    counts(m, root, jobs)
}

/// [`invariants`] but for the walk of the store's list, which is O(free
/// pages): the store's size is then its own count of them. The test
/// kernel's audit checks these often, and the list only now and then (C71;
/// `kernel/src/testing/audit.rs`).
pub fn counts<M: Mem>(m: &mut M, root: Job, jobs: &[Job]) -> Result<(), Broken> {
    store::check(m, root).map_err(|_| Broken::Store)?;
    let g = store::given(m, root);
    let ra = accounts(m, root);
    let (br, bb) = (ra.bound_reserved, ra.bound_borrowed);
    let mut free = ra.free;
    let mut holdings = ra.holding();
    let mut reserved = ra.reserved;
    let (mut pr, mut pb) = (0, 0);
    if ra.borrowed != 0 || ra.pieces() != 0 {
        return Err(Broken::Reserved);
    }
    for &j in jobs {
        let a = accounts(m, j);
        free += a.free;
        holdings += a.holding();
        reserved += a.reserved;
        pr += a.piece_reserved;
        pb += a.piece_borrowed;
        if a.holding() != a.reserved + a.borrowed {
            return Err(Broken::Holding(j));
        }
        if a.piece_reserved > a.reserved || a.piece_borrowed > a.borrowed {
            return Err(Broken::Pieces(j));
        }
        // The subtree: its holding and its children's subtrees; and its
        // reserved bindings: its net count and its children's bindings.
        let mut sub = a.holding();
        let mut kids = 0;
        let mut kids_gross = 0;
        let mut c = tree::first(m, j, Which::Children);
        while c != NIL {
            sub += accounts(m, Job(c)).subtree;
            kids_gross += gross_reserved(m, Job(c));
            kids += 1;
            c = tree::next(m, Which::Children, c);
        }
        if sub != a.subtree {
            return Err(Broken::Subtree(j));
        }
        if gross_reserved(m, j) != a.piece_reserved + kids_gross {
            return Err(Broken::Bound(j));
        }
        let p = object::parent(m, j);
        let plimit = object::get(m, p, LIMIT);
        if a.subtree > a.limit || a.limit > plimit {
            return Err(Broken::Limit(j));
        }
        if object::get(m, j, CHILD_COUNT) != kids {
            return Err(Broken::Tree(j));
        }
        let d = object::get(m, j, DEPTH);
        if d != object::get(m, p, DEPTH) + 1 || d > MAX_DEPTH {
            return Err(Broken::Depth(j));
        }
    }
    for &j in jobs.iter().chain(core::iter::once(&root)) {
        let limit = 1 << 20;
        let threads = tree::check(m, j, Which::Threads, limit).map_err(|_| Broken::Tree(j))?;
        let pieces = tree::check(m, j, Which::Pieces(j), limit).map_err(|_| Broken::Tree(j))?;
        tree::check(m, j, Which::Children, limit).map_err(|_| Broken::Tree(j))?;
        if threads as u64 != object::get(m, j, THREAD_COUNT)
            || pieces as u64 != object::get(m, j, PIECE_COUNT)
        {
            return Err(Broken::Tree(j));
        }
    }
    for &j in jobs {
        bindings(m, root, j)?;
    }
    if free != store::size(m, root) {
        return Err(Broken::StoreSize);
    }
    if holdings != g + br + bb {
        return Err(Broken::Holdings);
    }
    if reserved != g + br {
        return Err(Broken::Reserved);
    }
    if pr != br || pb != bb {
        return Err(Broken::Bound(root));
    }
    Ok(())
}

/// The pages of `job`'s reserved bindings: its gross reserved pieces.
fn gross_reserved<M: Mem>(m: &M, job: Job) -> u64 {
    let w = Which::Pieces(job);
    let mut n = tree::first(m, job, w);
    let mut pages = 0;
    while n != NIL {
        if let Cap::Untyped {
            bits,
            piece: Some(Piece::Reserved),
            ..
        } = slot::cap(m, SlotRef(n))
        {
            pages += 1u64 << bits.saturating_sub(12);
        }
        n = tree::next(m, w, n);
    }
    pages
}

/// Invariant 8 for `job`'s bindings ([`crate::accounts`]):
///
/// - (a) every node of its piece tree holds a piece binding of the job,
///   keyed by its base, in increasing order, so each is alone at its base;
///   every binding in its inline slots is in the tree, and every dead
///   piece record's slot is empty;
/// - (b) for a piece of every role, every untyped capability below the
///   binding is of the job or a descendant, so a job's end, which revokes
///   its bindings, leaves no untyped memory naming it; a device piece's
///   binding too, since a revocation from above deletes it only after its
///   copy (`kcap::mdb::first_deletable_child`);
/// - (c) while the giver remains, the binding's parent is the giver:
///   untyped memory of the giver's job with the binding's range and a full
///   watermark, whose only child the binding is;
/// - (d) once the giver is deleted, the binding's parent, if it has one, is
///   untyped memory of the giver's job that holds its range, with a
///   watermark at or past the range's end.
///
/// The check tells (c) from (d) by whether the parent's range is the
/// binding's and its job the giver's.
fn bindings<M: Mem>(m: &M, root: Job, job: Job) -> Result<(), Broken> {
    let bad = Broken::Binding(job);
    let w = Which::Pieces(job);
    let mut n = tree::first(m, job, w);
    let mut last: Option<u64> = None;
    while n != NIL {
        let b = slot::read(m, SlotRef(n));
        let Cap::Untyped {
            base,
            job: bj,
            piece: Some(role),
            ..
        } = b.cap
        else {
            return Err(bad);
        };
        if bj != job.0 || tree::key(m, w, n) != base || last.is_some_and(|l| l >= base) {
            return Err(bad);
        }
        last = Some(base);
        let after = subtree(m, job, &b)?;
        if role != Piece::Device {
            object_binding(m, root, job, SlotRef(n), &b, role, after)?;
        }
        n = tree::next(m, w, n);
    }
    for i in 0..8 {
        let s = piece::inline_slot(job, i);
        if !slot::is_empty(m, s) {
            let Cap::Untyped { base, .. } = slot::cap(m, s) else {
                return Err(bad);
            };
            if piece::containing(m, job, base) != Some(s) {
                return Err(bad);
            }
        }
    }
    let mut r = object::get(m, job, DEAD);
    let mut seen = 0u64;
    while r != NIL {
        seen += 1;
        if seen > WALK_LIMIT || !slot::is_empty(m, SlotRef(r)) {
            return Err(bad);
        }
        r = m.read_word(r + 32);
    }
    Ok(())
}

/// Invariant 8's (b) for the binding `b` of `job`, of any role: walks the
/// binding's subtree and returns the slot after it.
fn subtree<M: Mem>(m: &M, job: Job, b: &Slot) -> Result<Option<SlotRef>, Broken> {
    let bad = Broken::Binding(job);
    let mut after = b.next;
    let mut walked = 0;
    while let Some(x) = after {
        let sx = slot::read(m, x);
        if !mdb::derives_from(b, &sx) {
            break;
        }
        if let Cap::Untyped { job: dj, .. } = sx.cap
            && (dj == 0 || !tree::same_or_descendant(m, Job(dj), job))
        {
            return Err(bad);
        }
        walked += 1;
        if walked > WALK_LIMIT {
            return Err(bad);
        }
        after = sx.next;
    }
    Ok(after)
}

/// Invariant 8's (c) and (d) for the object piece `job` binds in `node`,
/// whose subtree ends before `after`, and invariant 7's second half for a
/// reserved one.
fn object_binding<M: Mem>(
    m: &M,
    root: Job,
    job: Job,
    node: SlotRef,
    b: &Slot,
    role: Piece,
    after: Option<SlotRef>,
) -> Result<(), Broken> {
    let bad = Broken::Binding(job);
    let Cap::Untyped { base, bits, .. } = b.cap else {
        return Err(bad);
    };
    let end = base + (1u64 << bits);
    // Invariant 7's second half: a reserved piece below the root's
    // children lies inside one of its parent's reserved pieces, so no
    // reservation is backed by borrowed memory. The parent's binding
    // outlives the child's, which derives from it, even once the giver
    // is deleted.
    let giving = match role {
        Piece::Reserved if object::parent(m, job) != root => object::parent(m, job).0,
        _ => 0,
    };
    if giving != 0 {
        match piece::containing(m, Job(giving), base).map(|n| slot::cap(m, n)) {
            Some(Cap::Untyped {
                base: pb,
                bits: pbits,
                piece: Some(Piece::Reserved),
                ..
            }) if end <= pb + (1u64 << pbits) => {}
            _ => return Err(Broken::Pieces(job)),
        }
    }
    // (c) and (d): its parent.
    let Some(ps) = parent_of(m, node) else {
        // Nothing is left above it: its memory is lost to the node once it
        // unbinds, as in seL4 (K06).
        return Ok(());
    };
    let p = slot::read(m, ps);
    let Cap::Untyped {
        base: pbase,
        bits: pbits,
        watermark,
        job: pj,
        ..
    } = p.cap
    else {
        return Err(bad);
    };
    if pj != giving {
        return Err(bad);
    }
    if (pbase, pbits) == (base, bits) {
        // (c), or a full-size giver's own parent once it went: full, and
        // the binding its only child.
        let only = after.is_none_or(|x| !mdb::derives_from(&p, &slot::read(m, x)));
        if watermark != 1u64 << bits || mdb::first_child(m, ps) != Some(node) || !only {
            return Err(bad);
        }
    } else if !(pbase <= base && end <= pbase + (1u64 << pbits) && pbase + watermark >= end) {
        return Err(bad);
    }
    Ok(())
}

/// The parent of the capability in `s` in the derivation tree: the nearest
/// slot before it whose run it lies in, if any. O(n): for checks only.
fn parent_of<M: Mem>(m: &M, s: SlotRef) -> Option<SlotRef> {
    let me = slot::read(m, s);
    // The shallowest depth and barrier between a candidate and `s`, `s`
    // included: a candidate at that depth or deeper ends the run before
    // reaching `s`.
    let mut floor = me.depth.min(me.barrier.unwrap_or(u16::MAX));
    let mut at = me.prev;
    let mut walked = 0u64;
    while let Some(x) = at {
        if floor == 0 || walked > WALK_LIMIT {
            return None;
        }
        let sx = slot::read(m, x);
        if sx.depth < floor
            && mdb::derives_from(
                &sx,
                &Slot {
                    barrier: None,
                    ..me
                },
            )
        {
            return Some(x);
        }
        floor = floor.min(sx.depth).min(sx.barrier.unwrap_or(u16::MAX));
        at = sx.prev;
        walked += 1;
    }
    None
}
