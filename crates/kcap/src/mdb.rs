// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The derivation tree (ADR 0049, rule 4; kernel specification, "Derivation
//! and revocation").
//!
//! As in seL4's mapping database, the tree is a doubly linked list of slots
//! in depth-first order. Unlike seL4's, every derivation is a true child of
//! the capability it came from, as rule 4 requires: each slot records its
//! depth, and a new capability is inserted right after its parent, one level
//! deeper. seL4 instead marks some capabilities revocable and makes a plain
//! copy its source's sibling, so revoking a plain copy reaches nothing.
//! One kernel binding is inserted as its source's sibling instead, and C16
//! inserts a job listing's thread and child-job capabilities as siblings
//! of their objects' anchors ("Siblings" and "Anchors", below).
//!
//! **Descendants.** b descends from a when b lies in the contiguous run of
//! slots after a, each deeper than a, with no barrier at a's depth or
//! shallower, and related to a: inside a's range when a is untyped; an
//! interrupt handler, or a handler's zombie, when a is interrupt control,
//! as seL4's `sameRegionAs` relates `IRQControl` to every `IRQHandler`
//! (C13b); device control over a range within a's, when a is device control
//! (C20a); otherwise naming the same object, and carrying a's badge when
//! a is a badged endpoint (as seL4's `isMDBParentOf` checks badges). With
//! the depths and barriers kept as below, the run is exactly a's subtree;
//! the relation is a second check.
//!
//! **Deleting a slot that has children** leaves the children where they
//! are, at their depth, and records a *barrier* on the next slot: the
//! deleted slot's depth. A slot's barrier is the shallowest depth among the
//! capabilities deleted between it and the slot before it, while it was in
//! their runs. No capability that comes before it at the barrier's depth or
//! deeper is its ancestor, so a run stops there. So the children stay in
//! the run of every ancestor that remains, and join no other capability's
//! run: revoking a capability deletes exactly its descendants, never a
//! sibling's. Each delete does O(1) work: no depth is ever lowered.
//!
//! The cost is depth. A capability keeps the depth it was made at after its
//! ancestors go, so a chain of copies, each made from the last and the last
//! then deleted, deepens by one per link, and a derivation past
//! [`MAX_DEPTH`] is refused.
//!
//! **Siblings** (C15; kernel specification K78). [`insert_sibling`] puts a
//! capability right after one that has no children, at its depth, with no
//! barrier. Naming the same object, it lies in exactly the runs its sibling
//! lies in, so it descends from what its sibling descends from, and from
//! nothing else. A clone of a read-through clone keeps its copy of the
//! root's capability this way, beside the cloned clone's, and a chain of
//! clones keeps one depth however long it grows.
//!
//! **Siblings before** (C16; kernel specification K41).
//! [`insert_sibling_before`] puts a capability right before another, at its
//! depth, and moves that one's barrier onto it. A slot's barrier only
//! limits which earlier capabilities' runs it lies in, so the new one lies
//! in exactly the runs the other lay in, as the first of them, and
//! descends from what the other descends from; the other, now right after
//! a capability of its own depth with no barrier between, keeps its runs
//! and its descendants. The new one has none: the next slot is no deeper.
//! It is never refused for depth. A job's listing inserts its thread
//! capabilities this way, before each thread's anchor, and its child-job
//! capabilities before each child's, so the capabilities after the anchor,
//! the process's own to the thread or the manager's to the child job,
//! can't reach them, and revoking what the object came from still does
//! (ADR 0049, rule 4, and ADR 0047, rule 3, list them as the second
//! exception to "every copy is a child").
//!
//! **Every capability to one object is contiguous** in the list: an object's
//! first capability is inserted after the untyped it came from, every copy
//! after its source, and a sibling after the capability it follows or
//! before the anchor it precedes, and a removal keeps the rest together.
//! So a capability
//! is final, the last to its object, when neither neighbor names the same
//! object (seL4's `isFinalCapability`).
//!
//! **Anchors** (C16; kernel specification K41). Each thread keeps, in its
//! anchor word ([`THREAD_ANCHOR`]), the slot of the first capability to it
//! in the list's order, its zombie included: the first of its contiguous
//! run. Each job keeps one too ([`JOB_ANCHOR`]), for its job and
//! job-memory capabilities, which are one object and so one run, and its
//! zombie. Every function here that puts a capability into the list,
//! moves it or removes it keeps the word: a capability to an anchored
//! object whose predecessor isn't one is the first of the run, so the
//! insertions and moves write the word when the capability they placed is
//! that; a removal of the first passes the word to the next if it names
//! the object, else clears it. A copy goes after its source, so it never
//! changes the word. The word costs O(1) per change, and lets a job's
//! listing find a slot in the run without a lookup. The root job's word is
//! kept too, though no listing names it: it is no job's child.
//!
//! **Piece bindings go after their descendants** (C16; ADR 0047, rule 3;
//! kernel specification, "Derivation and revocation"). A job's reserved
//! or borrowed piece is a binding, the child of its giver's untyped
//! capability, and the process's copy is the binding's child, so a
//! revocation of the giver, or of anything above, reaches it. A child
//! job's reserved piece may be made from untyped memory of the parent's
//! piece, so these bindings nest along the job tree. seL4's `cteRevoke`
//! deletes in list order, which would delete an outer binding before an
//! inner one, and move the outer piece's pages back to its giver while the
//! inner piece still counts them. So a revocation's next deletion steps
//! into such a binding while it has descendants ([`first_deletable_child`]),
//! and deletes it only once it has none. What a revocation deletes doesn't
//! change, only the order. A device piece's binding is stepped into too:
//! its unbind moves no count, but it takes the piece out of its job's tree,
//! which the job's end walks, so a binding deleted before its copy would
//! let the job end while the copy, which names it, is still alive.

use crate::SlotRef;
use crate::cap::{Cap, JOB_ANCHOR, THREAD_ANCHOR, ZombieKind};
use crate::slot::{self, MAX_DEPTH, Mem, Slot};

/// The most descendants a revocation steps past: the ITS's three shared
/// tables (C13b; K40) and the SMMUv3's three (C20a; K85), which can't be
/// derived, so no more exist.
pub const MAX_KEPT: usize = 6;

/// The most piece bindings that nest, one inside the next, on a path down
/// the derivation tree (C16; module docs, "Piece bindings go after their
/// descendants"): one per level of the job tree below the root job, whose
/// depth `kjob` limits to 32. A borrowed piece's giver is the root job's
/// untyped memory, which never lies below a binding, so borrowed pieces
/// never nest; a reserved piece nests only inside its parent's reserved
/// piece; a device piece nests only inside a device piece of an ancestor
/// of its job, since `kjob` gives a job's device copy only to the job's
/// descendants and never back to the job. Device memory never derives from
/// RAM, so no path mixes the two. A deeper nest is a kernel bug.
pub const MAX_PIECE_NESTING: usize = 32;

/// Why an insertion failed. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertError {
    /// The new capability would sit deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The capability a sibling would follow has children, which would
    /// become the sibling's.
    HasChildren,
    /// The capability a sibling would precede names another object, or is
    /// a zombie (C16): the sibling wouldn't relate to everything as it does.
    Unrelated,
}

/// Whether `b`, deeper than `a` and in its run, is related to `a` so that it
/// descends from it.
fn related(a: &Cap, b: &Cap) -> bool {
    match *a {
        Cap::Untyped { base, bits, .. } => match b.object() {
            Some((ob, _)) => ob >= base && ob - base < 1 << bits,
            None => false,
        },
        // A handler's zombie too, so a revocation of interrupt control steps
        // a handler it made a zombie, or one a deferral left, to its end: no
        // untyped memory holds a handler (C13b).
        Cap::IrqControl => matches!(
            b,
            Cap::IrqHandler { .. }
                | Cap::Zombie {
                    kind: ZombieKind::IrqHandler,
                    ..
                }
        ),
        // A copy, or one narrowed to a range within this one's (C20a). The
        // devices minted from it aren't its descendants.
        Cap::DeviceControl { first, last } => match *b {
            Cap::DeviceControl {
                first: bf,
                last: bl,
            } => first <= bf && bl <= last,
            _ => false,
        },
        // The power capability doesn't copy, so nothing is its child (C72).
        Cap::Null | Cap::Zombie { .. } | Cap::Power => false,
        _ => {
            a.same_object(b)
                && match (a, b) {
                    (Cap::Endpoint { badge: ba, .. }, Cap::Endpoint { badge: bb, .. })
                        if *ba != 0 =>
                    {
                        ba == bb
                    }
                    _ => true,
                }
        }
    }
}

/// Whether slot contents `b`, the slot after `a` or after one of `a`'s
/// descendants, belong to the run of descendants of `a`.
pub fn derives_from(a: &Slot, b: &Slot) -> bool {
    b.depth > a.depth && b.barrier.is_none_or(|x| x > a.depth) && related(&a.cap, &b.cap)
}

/// The first descendant of `parent`, if it has any: the next slot, if that
/// derives from it.
pub fn first_child<M: Mem>(mem: &M, parent: SlotRef) -> Option<SlotRef> {
    let p = slot::read(mem, parent);
    let next = p.next?;
    derives_from(&p, &slot::read(mem, next)).then_some(next)
}

/// The first descendant of `parent` that a revocation deletes, `None` when
/// none is left (C13b; K40; C16):
///
/// - the first that isn't a hardware table, the ITS's or the SMMUv3's
///   ([`Cap::is_hardware_table`]), stepping past at most [`MAX_KEPT`] of
///   them; a run with more tables than that is a kernel bug, reported
///   through [`Mem::corrupt`], since stopping there would leave deletable
///   descendants behind a revocation that reports success;
/// - but if that is a piece's binding, of any role, with descendants of its
///   own, the first of those it deletes, found the same way, so a binding
///   goes only after everything below it (module docs, "Piece bindings go
///   after their descendants"). The steps are a loop, at most
///   [`MAX_PIECE_NESTING`] of them, each O([`MAX_KEPT`]), so the work under
///   the kernel lock stays bounded (ADR 0052, rule 2). A deeper nest, or a
///   binding whose only descendants are hardware tables, is reported through
///   [`Mem::corrupt`]: those tables are made only from the root job's
///   memory, and nothing below a binding is the root job's.
pub fn first_deletable_child<M: Mem>(mem: &M, parent: SlotRef) -> Option<SlotRef> {
    let mut at = first_deletable_in_run(mem, parent)?;
    for _ in 0..MAX_PIECE_NESTING {
        if slot::cap(mem, at).piece_role().is_none() || !has_children(mem, at) {
            return Some(at);
        }
        match first_deletable_in_run(mem, at) {
            Some(d) => at = d,
            None => mem.corrupt(at),
        }
    }
    if slot::cap(mem, at).piece_role().is_some() && has_children(mem, at) {
        mem.corrupt(at);
    }
    Some(at)
}

/// The first descendant of `parent` that isn't a hardware table, stepping past
/// at most [`MAX_KEPT`] of them; `None` when only those are left
/// ([`first_deletable_child`]).
fn first_deletable_in_run<M: Mem>(mem: &M, parent: SlotRef) -> Option<SlotRef> {
    let p = slot::read(mem, parent);
    let mut at = p.next?;
    for _ in 0..MAX_KEPT {
        let s = slot::read(mem, at);
        if !derives_from(&p, &s) {
            return None;
        }
        if !s.cap.is_hardware_table() {
            return Some(at);
        }
        at = s.next?;
    }
    let s = slot::read(mem, at);
    if !derives_from(&p, &s) {
        return None;
    }
    if s.cap.is_hardware_table() {
        mem.corrupt(at);
    }
    Some(at)
}

/// How many of `parent`'s descendants are hardware tables, among the first
/// [`MAX_KEPT`] + 1 of its run: after a revocation, the run holds only
/// them, and this is the number it kept (C13b; K40; C20a).
pub fn kept_children<M: Mem>(mem: &M, parent: SlotRef) -> usize {
    let p = slot::read(mem, parent);
    let mut at = p.next;
    let mut kept = 0;
    for _ in 0..=MAX_KEPT {
        let Some(x) = at else { break };
        let s = slot::read(mem, x);
        if !derives_from(&p, &s) {
            break;
        }
        if s.cap.is_hardware_table() {
            kept += 1;
        }
        at = s.next;
    }
    kept
}

/// Whether anything derives from the capability in `slot`.
pub fn has_children<M: Mem>(mem: &M, slot: SlotRef) -> bool {
    first_child(mem, slot).is_some()
}

/// Whether the capability in `slot` is the last one to its object. A zombie
/// always is.
pub fn is_final<M: Mem>(mem: &M, slot: SlotRef) -> bool {
    let s = slot::read(mem, slot);
    if s.cap.is_zombie() {
        return true;
    }
    let same = |n: Option<SlotRef>| match n {
        Some(n) => s.cap.same_object(&slot::read(mem, n).cap),
        None => false,
    };
    !same(s.prev) && !same(s.next)
}

/// Inserts `cap` into the empty slot `new`, as a child of the capability in
/// `parent`: right after it in the list, one level deeper.
pub fn insert_child<M: Mem>(
    mem: &mut M,
    parent: SlotRef,
    new: SlotRef,
    cap: Cap,
) -> Result<(), InsertError> {
    let mut p = slot::read(mem, parent);
    if p.depth == MAX_DEPTH {
        return Err(InsertError::TooDeep);
    }
    let next = p.next;
    slot::write(
        mem,
        new,
        &Slot {
            cap,
            prev: Some(parent),
            next,
            depth: p.depth + 1,
            barrier: None,
        },
    );
    p.next = Some(new);
    slot::write(mem, parent, &p);
    if let Some(n) = next {
        let mut ns = slot::read(mem, n);
        ns.prev = Some(new);
        slot::write(mem, n, &ns);
    }
    note_placed(mem, new);
    Ok(())
}

/// Inserts `cap` into the empty slot `new` as a sibling of the capability
/// in `sib`: right after it in the list, at its depth, with no barrier
/// (module docs, "Siblings"). It then descends from exactly what `sib`
/// descends from, and from nothing else, and has no descendants. `sib`
/// must have no children, which would otherwise become `cap`'s. `cap` must
/// name `sib`'s object, with its kind and badge, so that it relates to
/// every capability as `sib` does. It is never deeper than `sib`, so it
/// is never refused for depth.
pub fn insert_sibling<M: Mem>(
    mem: &mut M,
    sib: SlotRef,
    new: SlotRef,
    cap: Cap,
) -> Result<(), InsertError> {
    if has_children(mem, sib) {
        return Err(InsertError::HasChildren);
    }
    let mut s = slot::read(mem, sib);
    let next = s.next;
    slot::write(
        mem,
        new,
        &Slot {
            cap,
            prev: Some(sib),
            next,
            depth: s.depth,
            barrier: None,
        },
    );
    s.next = Some(new);
    slot::write(mem, sib, &s);
    if let Some(n) = next {
        let mut ns = slot::read(mem, n);
        ns.prev = Some(new);
        slot::write(mem, n, &ns);
    }
    note_placed(mem, new);
    Ok(())
}

/// Inserts `cap` into the empty slot `new` as a sibling of the capability
/// in `at`, right before it in the list, at its depth (module docs,
/// "Siblings before"; C16). `new` takes over `at`'s barrier, and `at` is
/// left with none, so `new` lies in exactly the runs `at` lay in, and
/// descends from exactly what `at` descends from; `at` keeps its runs and
/// its descendants, and `new` has none. `cap` must name `at`'s object, with
/// its badge if an endpoint, so that it relates to every capability as `at`
/// does, and `at` hold no zombie, else [`InsertError::Unrelated`] with
/// nothing changed. It is never deeper than `at`, so it is never refused
/// for depth. When `at` is a thread's or a job's anchor, `new` becomes it:
/// C16's job listing is its one caller ([`crate::ops::list_thread`],
/// [`crate::ops::list_job`]).
pub fn insert_sibling_before<M: Mem>(
    mem: &mut M,
    at: SlotRef,
    new: SlotRef,
    cap: Cap,
) -> Result<(), InsertError> {
    let mut a = slot::read(mem, at);
    let other_badge = matches!(
        (a.cap, cap),
        (Cap::Endpoint { badge: x, .. }, Cap::Endpoint { badge: y, .. }) if x != y
    );
    if a.cap.is_zombie() || !a.cap.same_object(&cap) || other_badge {
        return Err(InsertError::Unrelated);
    }
    let prev = a.prev;
    slot::write(
        mem,
        new,
        &Slot {
            cap,
            prev,
            next: Some(at),
            depth: a.depth,
            barrier: a.barrier,
        },
    );
    a.prev = Some(new);
    a.barrier = None;
    slot::write(mem, at, &a);
    if let Some(p) = prev {
        let mut ps = slot::read(mem, p);
        ps.next = Some(new);
        slot::write(mem, p, &ps);
    }
    note_placed(mem, new);
    Ok(())
}

/// Puts `cap` into the empty slot `new` as a root of the tree, with no
/// parent: the kernel's boot capabilities.
pub fn insert_root<M: Mem>(mem: &mut M, new: SlotRef, cap: Cap) {
    slot::write(mem, new, &Slot::unlinked(cap, 0));
    note_placed(mem, new);
}

/// The anchor word of the object whose run of capabilities `cap` belongs
/// to, if that object keeps one (module docs, "Anchors"): a thread's, for a
/// thread capability or a thread's zombie; a job's, for a job or job-memory
/// capability or a job's zombie (C16). The word's address names the object.
const fn anchor_word(cap: &Cap) -> Option<u64> {
    match *cap {
        Cap::Thread { ptr, .. }
        | Cap::Zombie {
            kind: ZombieKind::Thread,
            ptr,
            ..
        } => Some(ptr + THREAD_ANCHOR),
        Cap::Job { ptr, .. }
        | Cap::JobMemory { ptr }
        | Cap::Zombie {
            kind: ZombieKind::Job,
            ptr,
            ..
        } => Some(ptr + JOB_ANCHOR),
        _ => None,
    }
}

/// Whether the slot `s`, if any, holds a capability whose object keeps the
/// anchor word at `word`.
fn holds_anchored<M: Mem>(mem: &M, s: Option<SlotRef>, word: u64) -> bool {
    s.is_some_and(|s| anchor_word(&slot::read(mem, s).cap) == Some(word))
}

fn read_anchor<M: Mem>(mem: &M, word: u64) -> Option<SlotRef> {
    slot::decode_link(mem.read_word(word) & ((1 << 44) - 1))
}

/// The slot of the first capability to the thread whose record is at
/// `thread`, in the list's order, its zombie included, or `None` when it
/// has none (module docs, "Anchors"; C16). The caller checks the slot
/// holds what it expects: the word belongs to the thread, and kcap alone
/// writes it.
pub fn anchor<M: Mem>(mem: &M, thread: u64) -> Option<SlotRef> {
    read_anchor(mem, thread + THREAD_ANCHOR)
}

/// The slot of the first capability to the job whose record is at `job`,
/// a job or job-memory capability or its zombie, in the list's order, or
/// `None` when it has none (module docs, "Anchors"; C16; K41). The caller
/// checks the slot holds what it expects, as for [`anchor`].
pub fn job_anchor<M: Mem>(mem: &M, job: u64) -> Option<SlotRef> {
    read_anchor(mem, job + JOB_ANCHOR)
}

fn set_anchor<M: Mem>(mem: &mut M, word: u64, anchor: Option<SlotRef>) {
    mem.write_word(word, slot::encode_link(anchor));
}

/// Keeps the anchor word once the capability in `s` has been placed or
/// moved there with its links: if its object keeps one, and the slot before
/// it isn't the same object's, it is the first of the object's run (module
/// docs, "Anchors").
fn note_placed<M: Mem>(mem: &mut M, s: SlotRef) {
    let sl = slot::read(mem, s);
    if let Some(w) = anchor_word(&sl.cap)
        && !holds_anchored(mem, sl.prev, w)
    {
        set_anchor(mem, w, Some(s));
    }
}

/// Removes a slot from the tree and empties it. Its children stay where they
/// are, and the next slot takes a barrier (module docs).
pub fn unlink<M: Mem>(mem: &mut M, slot: SlotRef) {
    let s = slot::read(mem, slot);
    // The first of a thread's or a job's run passes the anchor on, or
    // clears it (module docs, "Anchors").
    if let Some(w) = anchor_word(&s.cap)
        && !holds_anchored(mem, s.prev, w)
    {
        let next = s.next.filter(|&n| holds_anchored(mem, Some(n), w));
        set_anchor(mem, w, next);
    }
    if let Some(p) = s.prev {
        let mut ps = slot::read(mem, p);
        ps.next = s.next;
        slot::write(mem, p, &ps);
    }
    if let Some(n) = s.next {
        let mut ns = slot::read(mem, n);
        ns.prev = s.prev;
        ns.barrier = barrier_after(&s, &ns);
        slot::write(mem, n, &ns);
    }
    slot::write(mem, slot, &Slot::EMPTY);
}

/// The barrier of `next` once `gone`, the slot before it, is removed: the
/// shallowest of its own, `gone`'s, and `gone`'s depth, among those
/// shallower than `next`. A deleted capability deeper than or as deep as
/// `next` had `next` in no run, and leaves no barrier.
fn barrier_after(gone: &Slot, next: &Slot) -> Option<u16> {
    [next.barrier, gone.barrier, Some(gone.depth)]
        .into_iter()
        .flatten()
        .filter(|&b| b < next.depth)
        .min()
}

/// Moves the contents of slots along a permutation of at most three slots:
/// the contents of `moves[i].0` go to `moves[i].1`. The sources and the
/// destinations must be the same set of distinct slots. An empty slot moves
/// as nothing. Each capability keeps its place in the tree, with its links,
/// as seL4's `cteMove` and `cteSwap` do, and the neighbors' links follow it,
/// even when the moved slots are each other's neighbors.
pub fn permute<M: Mem>(mem: &mut M, moves: &[(SlotRef, SlotRef)]) {
    let n = moves.len().min(3);
    let moves = &moves[..n];
    let map = |s: Option<SlotRef>| {
        s.map(|s| {
            moves
                .iter()
                .find(|(from, _)| *from == s)
                .map_or(s, |&(_, to)| to)
        })
    };
    let mut olds = [Slot::EMPTY; 3];
    for (i, &(from, _)) in moves.iter().enumerate() {
        olds[i] = slot::read(mem, from);
    }
    // The neighbors outside the permutation, each once.
    let mut outside = [SlotRef(0); 6];
    let mut count = 0;
    for old in olds.iter().take(n) {
        if old.is_empty() {
            continue;
        }
        for nb in [old.prev, old.next].into_iter().flatten() {
            let moved = moves.iter().any(|(from, _)| *from == nb);
            if !moved && !outside[..count].contains(&nb) {
                outside[count] = nb;
                count += 1;
            }
        }
    }
    for (i, &(_, to)) in moves.iter().enumerate() {
        let old = olds[i];
        let new = if old.is_empty() {
            Slot::EMPTY
        } else {
            Slot {
                cap: old.cap,
                prev: map(old.prev),
                next: map(old.next),
                depth: old.depth,
                barrier: old.barrier,
            }
        };
        slot::write(mem, to, &new);
    }
    for &nb in &outside[..count] {
        let mut s = slot::read(mem, nb);
        s.prev = map(s.prev);
        s.next = map(s.next);
        slot::write(mem, nb, &s);
    }
    // The order is unchanged, so each anchored object's first capability
    // is the same one, perhaps in another slot (module docs, "Anchors").
    for &(_, to) in moves {
        note_placed(mem, to);
    }
}

/// Moves the capability in `from` into the empty slot `to`, with its place
/// in the tree.
pub fn move_slot<M: Mem>(mem: &mut M, from: SlotRef, to: SlotRef) {
    if from != to {
        permute(mem, &[(from, to), (to, from)]);
    }
}

/// Swaps the contents of two slots, each with its place in the tree.
pub fn swap_slots<M: Mem>(mem: &mut M, a: SlotRef, b: SlotRef) {
    if a != b {
        permute(mem, &[(a, b), (b, a)]);
    }
}

/// What [`verify`] found wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// A slot links to an empty slot.
    LinkToEmpty(SlotRef),
    /// A slot's neighbor doesn't link back to it.
    OneWayLink(SlotRef),
    /// The list has a cycle, or slots that no list head reaches.
    Cycle,
}

/// Checks the tree's links over `slots`, which must include every slot that
/// any of them links to: every link is two-way and leads to a full slot, and
/// following the lists from their heads reaches each full slot exactly once.
/// The tests and the kernel's own checks use it.
pub fn verify<M: Mem, I>(mem: &M, slots: I) -> Result<(), VerifyError>
where
    I: Iterator<Item = SlotRef> + Clone,
{
    let mut full = 0u64;
    for s in slots.clone() {
        let sl = slot::read(mem, s);
        if sl.is_empty() {
            continue;
        }
        full += 1;
        if let Some(p) = sl.prev {
            let ps = slot::read(mem, p);
            if ps.is_empty() {
                return Err(VerifyError::LinkToEmpty(s));
            }
            if ps.next != Some(s) {
                return Err(VerifyError::OneWayLink(s));
            }
        }
        if let Some(n) = sl.next {
            let ns = slot::read(mem, n);
            if ns.is_empty() {
                return Err(VerifyError::LinkToEmpty(s));
            }
            if ns.prev != Some(s) {
                return Err(VerifyError::OneWayLink(s));
            }
        }
    }
    let mut reached = 0u64;
    for s in slots {
        let sl = slot::read(mem, s);
        if sl.is_empty() || sl.prev.is_some() {
            continue;
        }
        let mut at = Some(s);
        while let Some(x) = at {
            reached += 1;
            if reached > full {
                return Err(VerifyError::Cycle);
            }
            at = slot::read(mem, x).next;
        }
    }
    if reached == full {
        Ok(())
    } else {
        Err(VerifyError::Cycle)
    }
}
