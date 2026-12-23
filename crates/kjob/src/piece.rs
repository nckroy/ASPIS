// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Object pieces and device pieces (ADR 0058, rules 2 to 4; ADR 0047, rule
//! 3; kernel specification, "Job memory", K04 and K06).
//!
//! **An object piece** is untyped memory of 2^n bytes, n from 12 to 26,
//! that a job's process retypes objects from. It is made from its giver's
//! untyped capability, as seL4 copies one: a reserved piece from untyped
//! memory of the parent job, inside one of the parent's reserved pieces, or
//! root-job untyped memory for a child of the root job (ADR 0058, rule 3);
//! a borrowed piece from the pool's untyped memory, which is the root
//! job's (rule 4). The giver is exactly the piece's size, with nothing
//! derived from it. The kernel records the piece as a *piece binding*: a
//! full-size copy of the giver in one of the job's slots (inline slots 2 to
//! 9, then 128-byte piece records from the job's slab pages), the giver's
//! child, marked full, carrying its job and its role (`kcap::cap::Piece`;
//! `kcap::ops::bind_piece`). The process gets a child of the binding with
//! the giver's old watermark, and retypes from that: its first retype
//! resets it, as seL4 resets a copied untyped capability, so a give does
//! no reset.
//!
//! **While the piece is out** its giver has a child and a full watermark,
//! so seL4's own rules refuse to copy it or retype from it. **Once the
//! binding is deleted** the giver has no children, and its next retype
//! resets it, as seL4's `resetUntypedCap` does. The kernel never reuses a
//! returned piece itself: the memory server keeps the pool's untyped
//! memory in power-of-two pieces and reuses them with its own allocator
//! (C83; K04).
//!
//! **Pieces nest** along the job tree: a child's reserved piece may be
//! made from untyped memory of its parent's piece. A holder of an ancestor
//! capability can revoke a piece and everything made from it; every such
//! holder is trusted not to revoke a running job's reserved pieces (ADR
//! 0058, rule 3). A revocation deletes a binding only after everything
//! below it (`kcap::mdb::first_deletable_child`), so nested pieces unbind
//! innermost first.
//!
//! **Every deletion of a binding runs its unbind step** ([`unbind`]): the
//! job's end, a take-back, a revoke by a holder of the giver or any
//! ancestor. It takes the piece out of its job's tree and moves its pages
//! back to its giver's job ([`crate::accounts::unbind_counts`]), so the
//! accounts follow the piece out on every path.
//!
//! **A fault's memory** is the job's free pages, not pieces (K06): the
//! kernel never takes fault memory from a piece.
//!
//! **Taking a piece back** ([`crate::op`]) needs a borrowed piece that is
//! empty: every descendant of its binding an untyped capability that isn't
//! a binding, whatever its watermark, so nothing made from it is left. It
//! marks the piece "taking", which refuses retypes and untyped copies from
//! inside it, walks the descendants one per unit, then revokes the
//! binding's subtree and deletes the binding, whose unbind returns the
//! piece to the pool's untyped memory. The process's next retype then fails
//! its lookup, and it asks for memory again (K06).
//!
//! **A device piece** is device untyped memory of at most 2^26 bytes, with
//! no children, moved into a binding of the job with its place in the
//! derivation tree kept, so a holder of the region above it can still
//! revoke it. It is the root job's, or of an ancestor of the job, so device
//! pieces nest along the job tree too. Device memory counts against no reservation or limit (ADR
//! 0058, rule 2), so no count changes; the job's end revokes it with the
//! rest, so the job's device memory objects end with it.

use kcap::SlotRef;
use kcap::cap::{Cap, JOB_PIECE_SLOT, MAX_JOB_PIECE_BITS, Piece};
use kcap::mdb;
use kcap::ops::MAX_GIVER_DEPTH;
use kcap::slot::{self, Mem};

use crate::accounts;
use crate::object::{self, *};
use crate::tree::{self, Which};
use crate::{Error, Job, JobStore, NIL};

/// A piece's flag: it is being taken back.
pub const TAKING: u64 = 1;

/// The deepest a device capability given as a device piece may be: its
/// binding stays at its depth and the process's copy goes one below, which
/// a retype needs above kcap's deepest level ([`give_device`]).
pub const MAX_DEVICE_DEPTH: u16 = slot::MAX_DEPTH - 2;

/// Where a piece comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Carved from the parent's untyped memory, inside one of its reserved
    /// pieces, or from root-job untyped memory for a child of the root job
    /// (ADR 0058, rule 3).
    Carve,
    /// Lent from the pool's untyped memory, the root job's (ADR 0058, rule
    /// 4).
    Lend,
}

/// One piece, as a listing describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desc {
    pub base: u64,
    pub bits: u8,
    pub role: Piece,
    /// Its binding's whole subtree is one untyped copy with nothing made
    /// from it, or nothing: certainly empty. False means in use, or unknown, and
    /// only a take-back's walk decides.
    pub empty: bool,
}

/// The job's inline piece slot `i`, 0 to 7.
pub fn inline_slot(job: Job, i: u64) -> SlotRef {
    SlotRef(job.0).offset(JOB_PIECE_SLOT + i)
}

fn free_inline<M: Mem>(m: &M, job: Job) -> Option<SlotRef> {
    (0..8)
        .map(|i| inline_slot(job, i))
        .find(|&s| slot::is_empty(m, s))
}

/// Whether the binding slot `node` is one of `job`'s inline slots, rather
/// than a piece record.
pub fn is_inline(job: Job, node: u64) -> bool {
    node >= inline_slot(job, 0).0 && node <= inline_slot(job, 7).0
}

/// A piece's flags word.
pub fn meta<M: Mem>(m: &M, job: Job, node: u64) -> u64 {
    m.read_word(tree::piece_links(job, node) + 32)
}

/// Sets a piece's flags word.
pub fn set_meta<M: Mem>(m: &mut M, job: Job, node: u64, v: u64) {
    m.write_word(tree::piece_links(job, node) + 32, v)
}

/// The piece of `job` whose memory holds `pa`, if any. O(log n).
pub fn containing<M: Mem>(m: &M, job: Job, pa: u64) -> Option<SlotRef> {
    let n = tree::floor(m, job, Which::Pieces(job), pa);
    if n == NIL {
        return None;
    }
    match slot::cap(m, SlotRef(n)) {
        Cap::Untyped { base, bits, .. } if pa - base < 1 << bits => Some(SlotRef(n)),
        _ => None,
    }
}

/// The checks a retype or an untyped copy from `cap` makes first (kernel
/// specification, "Job memory"): refused with [`Error::Dying`] when its job
/// is dying, so an end's work stays bounded, and with [`Error::Busy`] from
/// inside a piece being taken back. The root job's untyped memory has no
/// pieces. O(depth + log n).
pub fn check_untyped<M: Mem>(m: &M, cap: &Cap) -> Result<(), Error> {
    let Cap::Untyped { base, job, .. } = *cap else {
        return Ok(());
    };
    if job == 0 {
        return Ok(());
    }
    let job = Job(job);
    if tree::dying(m, job) {
        return Err(Error::Dying);
    }
    match containing(m, job, base) {
        Some(n) if meta(m, job, n.0) & TAKING != 0 => Err(Error::Busy),
        _ => Ok(()),
    }
}

/// Whether the binding in `node` is certainly empty, in O(1): nothing
/// derives from it, or only one untyped copy, whatever its watermark, with
/// nothing derived from it.
pub fn is_empty<M: Mem>(m: &M, node: SlotRef) -> bool {
    let b = slot::read(m, node);
    let Some(d) = mdb::first_child(m, node) else {
        return true;
    };
    let ds = slot::read(m, d);
    if !matches!(ds.cap, Cap::Untyped { piece: None, .. }) {
        return false;
    }
    match ds.next {
        Some(n) => !mdb::derives_from(&b, &slot::read(m, n)),
        None => true,
    }
}

/// Lists `job`'s pieces from base address `cursor` on, calling `f` for at
/// most `max` of them. Returns the next cursor, or 0 at the end.
pub fn list<M: Mem>(m: &M, job: Job, cursor: u64, max: u64, mut f: impl FnMut(Desc)) -> u64 {
    let w = Which::Pieces(job);
    let mut n = tree::lower_bound(m, job, w, cursor);
    let mut done = 0;
    while n != NIL {
        if done == max {
            return tree::key(m, w, n);
        }
        if let Cap::Untyped {
            base,
            bits,
            piece: Some(role),
            ..
        } = slot::cap(m, SlotRef(n))
        {
            f(Desc {
                base,
                bits,
                role,
                empty: is_empty(m, SlotRef(n)),
            });
        }
        done += 1;
        n = tree::next(m, w, n);
    }
    0
}

/// A slot for a new binding of `job`: a free inline slot, else one of its
/// dead piece records ([`unbind`]), reused, else a piece record from its
/// slab pages.
fn binding_slot<S: JobStore>(s: &mut S, job: Job) -> Option<SlotRef> {
    if let Some(sl) = free_inline(s, job) {
        return Some(sl);
    }
    if let Some(r) = dead_record(s, job) {
        let next = s.read_word(r + 32);
        object::set(s, job, DEAD, next);
        // Its four slots' words, and no more: `Mem::clear` is for whole pages
        // of untyped memory, and other records lie around this one.
        for i in 0..4 {
            s.write(SlotRef(r).offset(i), [0; 4]);
        }
        return Some(SlotRef(r));
    }
    s.record(job).map(SlotRef)
}

/// The first of `job`'s dead piece records, if its slot is clear, as the
/// deletion that unbound it leaves it.
fn dead_record<M: Mem>(m: &M, job: Job) -> Option<u64> {
    let r = object::get(m, job, DEAD);
    (r != NIL && slot::is_empty(m, SlotRef(r))).then_some(r)
}

/// Whether a new binding of `job` takes a slot without a page: a free
/// inline slot, a dead record or a free record of its slab pages.
fn slot_ready<S: JobStore>(s: &S, job: Job) -> bool {
    free_inline(s, job).is_some() || dead_record(s, job).is_some() || s.record_ready(job)
}

/// Records the binding `node` of `job`: its tree, its count, its flags.
fn add<M: Mem>(m: &mut M, job: Job, node: SlotRef) {
    set_meta(m, job, node.0, 0);
    tree::insert(m, job, Which::Pieces(job), node.0);
    object::add(m, job, PIECE_COUNT, 1);
}

/// The giver checks of [`give`]: the giver's base, size in bits and pages,
/// and the job it must be of, the giving job's untyped memory.
fn check_giver<M: Mem>(
    m: &M,
    root: Job,
    job: Job,
    src: Source,
    giver: SlotRef,
) -> Result<(u64, u8, u64), Error> {
    let g = slot::read(m, giver);
    let Cap::Untyped {
        base,
        bits,
        device: false,
        piece: None,
        ..
    } = g.cap
    else {
        return Err(Error::Invalid);
    };
    if !(12..=MAX_JOB_PIECE_BITS).contains(&bits) || mdb::has_children(m, giver) {
        return Err(Error::Invalid);
    }
    // The binding goes one level below the giver and the process's copy
    // two, and a retype from the copy needs it above kcap's deepest level.
    if g.depth > MAX_GIVER_DEPTH {
        return Err(Error::TooDeep);
    }
    check_untyped(m, &g.cap)?;
    let giving = match src {
        Source::Carve => object::parent(m, job),
        Source::Lend => root,
    };
    if accounts::job_of_untyped(&g.cap, root) != giving {
        return Err(Error::Invalid);
    }
    // A reserved piece of a job below the root comes from the parent's
    // reserved pieces, never its borrowed ones: a child's reservation is
    // never backed by borrowed memory (invariant 7), and a take-back of the
    // parent's piece never meets a child's reserved piece.
    if giving != root {
        let size = 1u64 << bits;
        match containing(m, giving, base).map(|n| slot::cap(m, n)) {
            Some(Cap::Untyped {
                base: pb,
                bits: pbits,
                piece: Some(Piece::Reserved),
                ..
            }) if base + size <= pb + (1 << pbits) => {}
            _ => return Err(Error::Invalid),
        }
    }
    Ok((base, bits, 1u64 << (bits - 12)))
}

/// Gives `job` an object piece made from the giver's untyped capability in
/// `giver`, carved or lent as `src` says, and puts the process's untyped
/// capability to it in the empty slot `dst` (module docs). The piece is
/// the giver's size: 2^12 to 2^26 bytes. Returns the binding's slot.
///
/// The giver must be RAM untyped memory that isn't a binding, with nothing
/// derived from it, at most `kcap::ops::MAX_GIVER_DEPTH` deep, of the
/// giving job: for a carve, the job's parent, inside one of the parent's
/// reserved pieces unless the parent is the root job; for a lend, the root
/// job. It must not be from a dying job, nor inside a piece being taken
/// back.
///
/// When its eight inline slots are full and its slab pages have no free
/// record, one more page moves with the piece, as pages move, and becomes
/// the slab page that holds its record, within the same limit check: for a
/// carve from the parent's free pages and its reservation outside its
/// pieces, for a lend from the pool's free pages (kernel specification,
/// "Job memory"). The memory server gives a piece when the job has no free
/// pages, so the page can't come from the job.
///
/// Refused, with nothing changed: [`Error::Invalid`] for a bad giver or a
/// full `dst`, a root `job`, or a parent short of that page;
/// [`Error::TooDeep`] for a giver too deep; [`Error::Dying`] for a dying
/// job or giver; [`Error::Busy`] for a giver inside a piece being taken
/// back; [`Error::AtLimit`] past a limit.
pub fn give<S: JobStore>(
    s: &mut S,
    root: Job,
    job: Job,
    src: Source,
    giver: SlotRef,
    dst: SlotRef,
) -> Result<SlotRef, Error> {
    if object::is_root(s, job) || !slot::is_empty(s, dst) || giver == dst {
        return Err(Error::Invalid);
    }
    if !object::is_live(s, job) || tree::dying(s, job) {
        return Err(Error::Dying);
    }
    let (base, bits, p) = check_giver(s, root, job, src, giver)?;
    let extra = (!slot_ready(s, job)) as u64;
    let role = match src {
        Source::Carve => {
            // The record's page is carved as pages; the piece needs room
            // under the child's own limit only, since the parent's subtree
            // doesn't change.
            let a = accounts::accounts(s, job);
            if a.subtree.checked_add(p + extra).is_none_or(|v| v > a.limit) {
                return Err(Error::AtLimit);
            }
            if extra != 0 {
                accounts::carve_pages(s, job, extra)?;
            }
            Piece::Reserved
        }
        Source::Lend => {
            // The piece's untyped memory exists: only the record's page
            // comes from the pool.
            if extra > object::get(s, root, FREE) {
                return Err(Error::Invalid);
            }
            if !accounts::fits(s, job, p + extra) {
                return Err(Error::AtLimit);
            }
            if extra != 0 {
                accounts::lend_pages(s, root, job, extra)?;
            }
            Piece::Borrowed
        }
    };
    let node = binding_slot(s, job).ok_or(Error::Corrupt)?;
    // Checked above, so the binding can't be refused now.
    let watermark =
        kcap::ops::bind_piece(s, giver, node, job.0, role).map_err(|_| Error::Corrupt)?;
    accounts::bind_counts(s, root, job, role, p)?;
    add(s, job, node);
    let copy = Cap::Untyped {
        base,
        bits,
        device: false,
        watermark,
        job: job.0,
        piece: None,
    };
    mdb::insert_child(s, node, dst, copy).map_err(|_| Error::Corrupt)?;
    Ok(node)
}

/// Gives `job` the device untyped capability in `from`, of at most 2^26
/// bytes, with no children and a watermark of 0, as a device piece, and
/// puts the process's copy in the empty slot `dst` (module docs). No count
/// changes. Refused, with nothing changed: [`Error::Invalid`] for anything
/// else, for a device capability that is neither the root job's nor of an
/// ancestor of `job`, and for a base inside a piece the job already holds,
/// so no two of its bindings share a base in its tree; [`Error::TooDeep`] for a device
/// capability deeper than [`MAX_DEVICE_DEPTH`]; [`Error::Dying`] for a
/// dying job, or a device capability of a dying job, as every move of an
/// untyped capability is ([`check_untyped`]); and [`Error::NoMemory`]
/// when the job needs a piece record and has no free page. Returns the
/// binding.
pub fn give_device<S: JobStore>(
    s: &mut S,
    job: Job,
    from: SlotRef,
    dst: SlotRef,
) -> Result<SlotRef, Error> {
    let f = slot::read(s, from);
    let Cap::Untyped {
        base,
        bits,
        device: true,
        watermark: 0,
        job: dj,
        piece: None,
    } = f.cap
    else {
        return Err(Error::Invalid);
    };
    if bits > MAX_JOB_PIECE_BITS || mdb::has_children(s, from) || !slot::is_empty(s, dst) {
        return Err(Error::Invalid);
    }
    // The binding keeps the device capability's depth and the process's
    // copy goes one below, and a retype from the copy needs it above
    // kcap's deepest level.
    if f.depth > MAX_DEVICE_DEPTH {
        return Err(Error::TooDeep);
    }
    // A dying job's device copy moved into another job would grow the tree
    // its end is revoking.
    check_untyped(s, &f.cap)?;
    if object::is_root(s, job) {
        return Err(Error::Invalid);
    }
    if !object::is_live(s, job) || tree::dying(s, job) {
        return Err(Error::Dying);
    }
    // Device pieces nest along the job tree, as object pieces do: a job's
    // device copy goes only to the job's descendants, which end before it,
    // so no job's end meets a live job's device piece below its own.
    if !tree::same_or_descendant(s, job, Job(dj)) {
        return Err(Error::Invalid);
    }
    // A job's own device copy given back to it would put a second binding
    // at one base in its tree.
    if containing(s, job, base).is_some() {
        return Err(Error::Invalid);
    }
    if !slot_ready(s, job) && object::get(s, job, FREE) == 0 {
        return Err(Error::NoMemory);
    }
    let node = binding_slot(s, job).ok_or(Error::NoMemory)?;
    mdb::move_slot(s, from, node);
    let cap = Cap::piece(base, bits, job.0, Piece::Device).ok_or(Error::Corrupt)?;
    slot::set_cap(s, node, cap);
    add(s, job, node);
    let copy = Cap::Untyped {
        base,
        bits,
        device: true,
        watermark: 0,
        job: job.0,
        piece: None,
    };
    mdb::insert_child(s, node, dst, copy).map_err(|_| Error::Corrupt)?;
    Ok(node)
}

/// The unbind step of a piece's binding in `slot`, of every role, which is
/// being deleted (module docs): by its job's end, a take-back, or a revoke
/// of its giver or of anything above. The piece leaves its job's tree and
/// count, its flags are cleared, and its pages go back to its giver's job
/// ([`accounts::unbind_counts`]). A piece record can't be freed while kcap
/// still clears its slot, so it goes on the job's list of dead records,
/// linked through its tree links, which the slot's clearing doesn't touch,
/// and the next binding reuses it, or [`reap`] frees it at the job's end.
///
/// A binding is deleted only once nothing derives from it, so its giver's
/// job's pieces still hold it, and it never outlives its job's record nor
/// its tree entry: [`Error::Corrupt`] if it isn't in its job's tree there,
/// a kernel bug. Anything but a piece's binding is left alone.
pub fn unbind<M: Mem>(m: &mut M, root: Job, slot: SlotRef, cap: &Cap) -> Result<(), Error> {
    let Cap::Untyped {
        base,
        bits,
        job,
        piece: Some(role),
        ..
    } = *cap
    else {
        return Ok(());
    };
    let job = Job(job);
    if containing(m, job, base) != Some(slot) {
        return Err(Error::Corrupt);
    }
    let pages = 1u64 << bits.saturating_sub(12);
    accounts::unbind_counts(m, root, job, role, pages)?;
    tree::remove(m, job, Which::Pieces(job), slot.0);
    object::sub(m, job, PIECE_COUNT, 1);
    // A take-back's mark never survives into a binding that reuses the
    // slot.
    set_meta(m, job, slot.0, 0);
    if !is_inline(job, slot.0) {
        let head = object::get(m, job, DEAD);
        m.write_word(slot.0 + 32, head);
        object::set(m, job, DEAD, slot.0);
    }
    Ok(())
}

/// Frees one of `job`'s dead piece records ([`unbind`]), if it has
/// any. Returns whether it freed one.
pub fn reap<S: JobStore>(s: &mut S, job: Job) -> bool {
    let r = object::get(s, job, DEAD);
    if r == NIL {
        return false;
    }
    let next = s.read_word(r + 32);
    s.write_word(r + 32, 0);
    object::set(s, job, DEAD, next);
    s.free_record(job, r);
    true
}

/// A removal's phase, in a phase word ([`remove_unit`]).
pub(crate) const REVOKE: u64 = 3;

/// One unit of removing `job`'s piece whose binding is in `node`, adding
/// its units to `units`: it revokes the binding's subtree, one deletion a
/// unit, deepest bindings first (`kcap::mdb::first_deletable_child`), then
/// deletes the binding, whose unbind step ([`unbind`]) takes the piece out
/// and moves its pages back to its giver's job. Returns whether the piece
/// is gone. The caller checks that `node` still holds the piece it means.
pub(crate) fn remove_unit<S: JobStore>(
    s: &mut S,
    root: Job,
    job: Job,
    node: SlotRef,
    units: &mut u32,
) -> Result<bool, Error> {
    if let Some(d) = mdb::first_deletable_child(s, node) {
        *units = units.saturating_add(busy(s, root, job, d));
        return Ok(false);
    }
    // The ITS's shared tables are made only from the root job's memory
    // (`its_setup` refuses a job's), so nothing below a piece is one.
    if mdb::kept_children(s, node) != 0 {
        return Err(Error::Corrupt);
    }
    *units = units.saturating_add(busy(s, root, job, node));
    if !slot::is_empty(s, node) {
        return Err(Error::Corrupt);
    }
    Ok(true)
}

/// One deletion unit of `slot` on behalf of `job`'s own work, returning
/// its units: [`BUSY`] is set meanwhile, and the root job's count of job
/// units running a deletion raised, so a drain of any job's zombie met on
/// that path parks it and defers its end ([`crate::op::drain`]).
pub(crate) fn busy<S: JobStore>(s: &mut S, root: Job, job: Job, slot: SlotRef) -> u32 {
    let was = object::flags(s, job) & BUSY;
    object::set_flag(s, job, BUSY, true);
    object::add(s, root, IN_UNIT, 1);
    let units = s.delete_unit(slot);
    object::sub(s, root, IN_UNIT, 1);
    if was == 0 {
        object::set_flag(s, job, BUSY, false);
    }
    units
}
