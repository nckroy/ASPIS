// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Copy-on-write clones (ADR 0057, rule 4; kernel specification,
//! "Copy-on-write clones", K46, K47).
//!
//! Cloning a range of a memory object makes a new anonymous object, the
//! clone, of the job whose untyped memory it is made from. What it shares
//! depends on what it clones:
//!
//! - **A snapshot** of an anonymous object, a clone included: the call
//!   needs the write right on it, and the clone's job must be its job or a
//!   descendant ([`crate::job::may_snapshot`]). The clone copies the
//!   source's entries for the range: each page the source owns becomes
//!   shared through a share record charged to the source's job, the job
//!   that pays for the frame ([`crate::share`]); each page it already
//!   shares gains a sharer; a page pinned as an IPC buffer is copied into
//!   a frame of the clone's job at once, since a pinned page is never
//!   shared. Absent pages stay absent: the clone reads zeros there, or
//!   reads through to the source's root. The clone joins its source's
//!   list of snapshot clones, so destroying the source kills it
//!   ([`crate::destroy`]).
//! - **A read-through clone** of a pager-backed or immutable contiguous
//!   boot object: the call needs only the read right, and the clone may
//!   be of any job. A mutable boot object, the root server's image or its
//!   start area, is refused with "invalid argument".
//!   It copies nothing: each page it hasn't written reads its root's page
//!   as it is now ([`crate::object::held`]). It keeps a read-only copy of
//!   the capability presented in its slot 1, a binding in the read-through
//!   role, as a child of the presented capability, and joins its root's
//!   list of readers, so Evict reaches its mappings, and revoking the
//!   presented capability, or anything it derives from, cuts the
//!   read-through ([`crate::reader`]; K78).
//!
//! A clone of a clone does both: it shares the cloned clone's pages as a
//! snapshot, and reads through to the same root, at the composed offset,
//! so no lookup passes more than one level (K47). It keeps its copy of the
//! root's capability beside the cloned clone's, at the same depth and with
//! the same ancestors, so a revocation that reaches the cloned clone's
//! copy reaches it too, and a chain of clones never deepens the derivation
//! tree, so it has no length limit (K78).
//!
//! **The long part.** A snapshot is a long operation on the source, in its
//! op record ([`crate::range::Kind::Clone`]): first the walk of the
//! source's mappings, making the range read-only, so no page is written
//! between its copy and the end; then the copy of its entries, one a unit,
//! over the index nodes present. Faults and operations on the source in the
//! range help it first. The clone is "being made" until the op ends: every
//! operation on it is "busy", and it can't be mapped.
//!
//! **Made again** ([`continue_clone`]). A Clone stopped at a preemption
//! point is made again from its `SVC`, and finds its destination holding
//! the clone it made: a clone of the same source, offset and length. It
//! re-checks every right and lookup, as seL4 re-decodes, then runs the op
//! to its end and returns its result, whoever started it or helped it.
//!
//! **No memory.** A Clone whose source's job can't pay for a share record,
//! or whose clone's job can't pay for an index node or a pinned page's
//! copy, marks the clone destroyed, drops the op, and returns "no memory";
//! the caller deletes the clone, whose drain releases what it took.

use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;

use crate::index::{self, Entry};
use crate::job;
use crate::object::{self, Kind, ObjRec, Op};
use crate::range;
use crate::reader;
use crate::store::VmStore;
use crate::{Job, Obj, PhysWords, Share, Status, list, share};

/// What a clone of a source shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// A snapshot of an anonymous source's pages.
    Snapshot,
    /// Read-through to a pager-backed or immutable contiguous source.
    ReadThrough,
}

/// Where a clone's copy of its root's capability goes (K78).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFrom {
    /// A child of the capability presented: a read-through clone of a
    /// pager-backed or immutable boot object.
    Child(SlotRef),
    /// Beside the cloned clone's own copy, in its slot 1: a clone of a
    /// clone that reads through. Never deeper, so never refused for depth.
    Beside(SlotRef),
}

/// What a Clone call checked: the source, what the clone shares, and the
/// clone's root and the offset into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub source: Obj,
    pub sharing: Sharing,
    /// The clone's read-through root, 0 for none.
    pub root: u64,
    pub root_offset: u64,
    /// The source's root is destroyed, so the clone's is too (K46).
    pub root_destroyed: bool,
    /// Where the clone's copy of its root's capability goes: a child of
    /// the capability presented, for a read-through clone; beside the
    /// source's own copy, in its slot 1, for a clone of a clone that reads
    /// through; `None` when the clone reads through to no root (K78).
    pub copy: Option<CopyFrom>,
}

/// Every check of cloning `pages` pages from `offset` of the object whose
/// capability is in the slot `src`, into a clone of `job` (module docs),
/// before anything changes:
///
/// 1. the capability: a memory object's with the read right; a pager
///    capability or a device memory object can't be cloned;
/// 2. the source: live; then the range ([`crate::args::object_range`]),
///    which needs its size; never the seed's page or a non-cacheable
///    object, which the kernel never touches ("not RAM");
/// 4. a snapshot needs the write right, and the clone's job must be the
///    source's or a descendant of it ("invalid argument" otherwise);
/// 5. a read-through clone's presented capability isn't at the deepest
///    level of the derivation tree, where it could have no child, as for
///    any binding ("invalid argument"; K78). A clone of a clone keeps its
///    copy beside the cloned clone's, at its depth, so no chain of clones
///    is refused.
pub fn check<S: VmStore>(
    s: &S,
    src: SlotRef,
    job: Job,
    offset: u64,
    pages: u64,
) -> Result<Plan, Status> {
    let slots = s.slots();
    let plan = plan(s, src, &kcap::slot::cap(&slots, src), job, offset, pages)?;
    if let Some(CopyFrom::Child(from)) = plan.copy
        && kcap::slot::read(&slots, from).depth == kcap::slot::MAX_DEPTH
    {
        return Err(Status::InvalidArgument);
    }
    Ok(plan)
}

/// Checks 1 to 4 of [`check`], with the capability in `src`.
fn plan<S: VmStore>(
    s: &S,
    src: SlotRef,
    cap: &Cap,
    job: Job,
    offset: u64,
    pages: u64,
) -> Result<Plan, Status> {
    let (ptr, rights) = match *cap {
        Cap::MemoryObject {
            ptr,
            rights,
            binding: None,
            ..
        } => (ptr, rights),
        Cap::Null => return Err(Status::InvalidCapability),
        _ => return Err(Status::WrongKind),
    };
    if !rights.contains(Rights::READ) {
        return Err(Status::MissingRight);
    }
    let o = Obj(ptr);
    let r = object::read(s, o).ok_or(Status::ObjectDestroyed)?;
    object::live(&r)?;
    crate::args::object_range(offset, pages, r.size)?;
    if r.flags.outside_direct_map || r.flags.non_cacheable {
        return Err(Status::NotRam);
    }
    match r.flags.kind {
        Kind::Anonymous => {
            if !rights.contains(Rights::WRITE) {
                return Err(Status::MissingRight);
            }
            if !job::may_snapshot(s, job, r.job) {
                return Err(Status::InvalidArgument);
            }
            // A source that reads through holds its root's copy in its
            // slot 1, beside which the clone keeps its own (K78).
            let reads = r.root != 0 && !r.flags.root_destroyed;
            Ok(Plan {
                source: o,
                sharing: Sharing::Snapshot,
                root: if reads { r.root } else { 0 },
                root_offset: r.root_offset + offset,
                root_destroyed: r.flags.root_destroyed,
                copy: reads.then_some(CopyFrom::Beside(reader::slot_of(o))),
            })
        }
        // A mutable boot object, the root server's image or its start
        // area (C17b), is neither pager-backed nor immutable, so no rule
        // gives a clone of it: its pages change under a reader, and its
        // IPC buffer is never shared (ADR 0057, rule 4).
        Kind::Contiguous if !r.flags.immutable => Err(Status::InvalidArgument),
        Kind::PagerBacked | Kind::Contiguous => Ok(Plan {
            source: o,
            sharing: Sharing::ReadThrough,
            root: o.0,
            root_offset: offset,
            root_destroyed: false,
            copy: Some(CopyFrom::Child(src)),
        }),
    }
}

/// Makes the record at `x`, which retype left zero, the clone `plan` and
/// `offset` and `pages` describe, of `job` (module docs), and runs a
/// snapshot's op under `budget`. On [`Preempted`] the call is made again,
/// and goes on through [`continue_clone`]. The source's op in progress, if
/// any, runs to its end first, so the snapshot is the only op on it.
///
/// Before its first preemption point it writes the record, keeps the copy
/// of the root's capability in the clone's slot 1, and joins the root's
/// readers, so the list and the slot agree at every preemption point
/// (K78).
pub fn start<S: VmStore, P: Pending>(
    s: &mut S,
    x: Obj,
    plan: &Plan,
    job: Job,
    offset: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> Result<Status, Preempted> {
    let src = plan.source;
    let mut r = ObjRec::new(Kind::Anonymous, pages, job);
    r.source = src.0;
    r.source_offset = offset;
    r.root = plan.root;
    r.root_offset = if plan.root == 0 { 0 } else { plan.root_offset };
    r.flags.root_destroyed = plan.root_destroyed;
    r.flags.snapshot = plan.sharing == Sharing::Snapshot;
    r.flags.being_made = plan.sharing == Sharing::Snapshot;
    object::write(s, x, &r);
    if plan.root != 0 {
        // The copy first: a reader holds one (K78). [`check`] passed, so
        // it can't fail: a presented slot holds a memory object with the
        // read right below the deepest level; the slot a copy goes beside
        // holds a read-through copy, which has no children; and the
        // clone's slot 1 is empty, as retype left it. Were it to fail, the
        // clone would read through to nothing, as a cut clone does.
        let dst = reader::slot_of(x);
        let bound = plan.copy.map(|copy| match copy {
            CopyFrom::Child(from) => kcap::ops::bind_read_through(&mut s.slots(), from, dst),
            CopyFrom::Beside(sib) => kcap::ops::bind_read_through_beside(&mut s.slots(), sib, dst),
        });
        debug_assert!(
            matches!(bound, Some(Ok(_))),
            "the copy of {:#x}: {bound:?}",
            plan.root
        );
        if matches!(bound, Some(Ok(_))) {
            list::push(
                s,
                object::readers_head(Obj(plan.root)),
                x.0,
                object::READER_LINKS_AT,
            );
        } else {
            r.root = 0;
            r.root_offset = 0;
            r.flags.root_destroyed = true;
            object::write(s, x, &r);
        }
    }
    if plan.sharing == Sharing::ReadThrough {
        return Ok(Status::Ok);
    }
    list::push(s, object::clones_head(src), x.0, object::CLONE_LINKS_AT);
    // The clone is made once any op on the source is done: until then it
    // waits as "being made", with no op of its own to continue, so a call
    // made again starts it ([`continue_clone`]).
    finish_or_go_on(s, src, x, offset, pages, budget)
}

/// Whether the object `x`, in a Clone's destination, is the clone of
/// `pages` pages from `offset` of `src` that an earlier attempt of the
/// same call made (module docs).
pub fn is_clone_of<M: PhysWords>(mem: &M, x: Obj, src: Obj, offset: u64, pages: u64) -> bool {
    object::read(mem, x).is_some_and(|r| {
        r.flags.kind == Kind::Anonymous
            && r.source == src.0
            && r.source_offset == offset
            && r.size == pages
    })
}

/// Goes on with the Clone that made `x` (module docs): the call made again
/// re-checked every right and lookup ([`check`]) and found [`is_clone_of`].
/// Runs the op to its end, and returns the result: "no memory" for a clone
/// that ran out of memory, "ok" once it is made.
pub fn continue_clone<S: VmStore, P: Pending>(
    s: &mut S,
    src: Obj,
    x: Obj,
    offset: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> Result<Status, Preempted> {
    finish_or_go_on(s, src, x, offset, pages, budget)
}

fn finish_or_go_on<S: VmStore, P: Pending>(
    s: &mut S,
    src: Obj,
    x: Obj,
    offset: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> Result<Status, Preempted> {
    let Some(xr) = object::read(s, x) else {
        return Ok(Status::NoMemory);
    };
    if xr.flags.destroyed {
        return Ok(Status::NoMemory);
    }
    if !xr.flags.being_made {
        return Ok(Status::Ok);
    }
    let op = object::op(s, src);
    let ours = matches!(range::decode(&op), Some((range::Kind::Clone, _))) && op.arg == x.0;
    if !ours {
        // Any other op on the source first; then this clone's.
        range::run(s, src, budget)?;
        range::begin(s, src, range::Kind::Clone, offset, offset + pages, x.0);
        budget.tick(1)?;
    }
    range::run(s, src, budget)?;
    Ok(match object::flags(s, x) {
        Some(f) if !f.destroyed => Status::Ok,
        _ => Status::NoMemory,
    })
}

/// The units one copy unit's index walk visits before it counts them.
const VISITS: u32 = 16;

/// One unit of a snapshot's copy of `src`'s entries into its clone (module
/// docs, the op's second phase): the next entry of the range, or up to
/// [`VISITS`] index nodes on the way to it. Returns its units. A clone
/// whose drain has begun ends the op; a job that can't pay ends it too,
/// with the clone destroyed (module docs, "No memory").
pub(crate) fn copy_unit<S: VmStore>(s: &mut S, src: Obj, op: &mut Op) -> u32 {
    let x = Obj(op.arg);
    let Some(mut xr) = object::read(s, x) else {
        *op = Op::default();
        return 1;
    };
    if xr.flags.destroyed {
        *op = Op::default();
        return 1;
    }
    let Some(sr) = object::read(s, src) else {
        *op = Op::default();
        return 1;
    };
    let n = index::next(s, &sr.index, op.cursor_at, op.end, VISITS);
    let units = n.visits.max(1);
    let Some((page, e)) = n.found else {
        if n.resume >= op.end {
            // Every entry copied: the clone is made.
            xr.flags.being_made = false;
            object::write(s, x, &xr);
            *op = Op::default();
        } else {
            op.cursor_at = n.resume;
        }
        return units;
    };
    op.cursor_at = page + 1;
    let xp = page - op.first;
    if copy_entry(s, src, &sr, x, &mut xr, page, xp, e).is_err() {
        xr.flags.destroyed = true;
        xr.flags.being_made = false;
        object::write(s, x, &xr);
        *op = Op::default();
    }
    units + 1
}

/// Copies the entry `e` of page `page` of the source `src` into page `xp`
/// of the clone `x` (module docs): `Err` if a job can't pay, with nothing
/// changed for this page.
#[allow(clippy::too_many_arguments)]
fn copy_entry<S: VmStore>(
    s: &mut S,
    src: Obj,
    sr: &ObjRec,
    x: Obj,
    xr: &mut ObjRec,
    page: u64,
    xp: u64,
    e: Entry,
) -> Result<(), Status> {
    match e {
        Entry::Resident { frame, pins: 0, .. } => {
            // Shared through a record charged to the frame's job, the
            // source's: the record first, then the clone's entry, then the
            // source's, which needs no node.
            let sh = share::make(s, frame, sr.job, 2).ok_or(Status::NoMemory)?;
            if index::set(s, xr.job, &mut xr.index, xp, Entry::Shared(sh.0)).is_err() {
                crate::slab::give(s, sh.0);
                return Err(Status::NoMemory);
            }
            object::set_index_root(s, x, &xr.index);
            index::update(s, &sr.index, page, |_| Entry::Shared(sh.0));
            object::add_resident(s, src, false);
        }
        Entry::Resident { frame, .. } => {
            // A pinned page is never shared: a copy, of the clone's job.
            let f = job::take_frame(s, xr.job).ok_or(Status::NoMemory)?;
            s.copy_page(f, frame);
            let own = Entry::Resident {
                frame: f,
                dirty: true,
                accessed: true,
                pins: 0,
            };
            if index::set(s, xr.job, &mut xr.index, xp, own).is_err() {
                job::give_frame(s, xr.job, f);
                return Err(Status::NoMemory);
            }
            object::set_index_root(s, x, &xr.index);
            xr.resident += 1;
            object::write(s, x, xr);
        }
        Entry::Shared(sh) => {
            if index::set(s, xr.job, &mut xr.index, xp, Entry::Shared(sh)).is_err() {
                return Err(Status::NoMemory);
            }
            object::set_index_root(s, x, &xr.index);
            share::add(s, Share(sh));
        }
        // An anonymous source has no pending page; absent ones stay absent.
        Entry::Pending(_) | Entry::Absent => {}
    }
    Ok(())
}

/// What [`own_page`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owned {
    /// The page was the object's own already.
    Already,
    /// The object was the last sharer, of the frame's own job: the frame is
    /// its own again, with no copy. Entries that map it read-only stay, and
    /// a mapping with no entry for the page yet maps it on its next fault.
    TakenBack,
    /// The page was copied into this frame, of the object's job, which no
    /// entry maps yet.
    Copied(u64),
}

/// Why [`own_page`] made no page the object's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotOwned {
    /// The object's job has no free page: for the frame, or for an index
    /// node. Nothing changed (K51). The paying job is the writer's
    /// object's.
    Memory(crate::fault::Short),
    /// The object is destroyed.
    Gone,
    /// The page isn't resident where the object reads it: its root's page
    /// isn't, or it reads through to a destroyed root.
    NotResident,
}

/// Makes page `p` of the anonymous object `o` its own (module docs; K47):
/// the copy-on-write break of a write, or of an IPC buffer's registration
/// (K29). Any op on the object runs to its end first. Then:
///
/// - a page it shares as the last sharer, of the job its frame is charged
///   to, becomes its own, with no copy;
/// - a page it shares otherwise, or reads through from its root, is copied
///   into a frame of its job, which becomes its own page; the old frame
///   leaves every mapping of the object, and then its share is dropped.
///   When `only` names the space and address of the object's one mapping
///   of the page, the entry there goes at once; otherwise a copy-on-write
///   op walks every mapping of the object
///   ([`range::Kind::CowBreak`]), and on [`Preempted`] the caller is
///   made again and helps it to its end.
pub fn own_page<S: VmStore, P: Pending>(
    s: &mut S,
    o: Obj,
    p: u64,
    only: Option<(u64, u64)>,
    budget: &mut Budget<P>,
) -> Result<Result<Owned, NotOwned>, Preempted> {
    use crate::fault::{Need, Short};
    use crate::object::Held;
    // One op an object: any other runs first.
    range::run(s, o, budget)?;
    let Some(rec) = object::read(s, o) else {
        return Ok(Err(NotOwned::Gone));
    };
    if rec.flags.destroyed {
        return Ok(Err(NotOwned::Gone));
    }
    let (old, sh) = match object::held(s, &rec, p) {
        Held::Own(Entry::Resident { .. }) => return Ok(Ok(Owned::Already)),
        Held::Own(Entry::Shared(sh)) if share::may_take_back(s, Share(sh), rec.job) => {
            let frame = share::take_back(s, Share(sh));
            index::update(s, &rec.index, p, |_| Entry::Resident {
                frame,
                dirty: true,
                accessed: true,
                pins: 0,
            });
            object::add_resident(s, o, true);
            return Ok(Ok(Owned::TakenBack));
        }
        Held::Own(Entry::Shared(sh)) => (share::read(s, Share(sh)).frame, sh),
        Held::Root {
            entry: Entry::Resident { frame, .. },
            ..
        } => (frame, 0),
        _ => return Ok(Err(NotOwned::NotResident)),
    };
    let Some(frame) = job::take_frame(s, rec.job) else {
        let short = Short::page(s, Need::Frame, rec.job, &rec.index, p, 0);
        return Ok(Err(NotOwned::Memory(short)));
    };
    s.copy_page(frame, old);
    let mut root = rec.index;
    let own = Entry::Resident {
        frame,
        dirty: true,
        accessed: true,
        pins: 0,
    };
    if index::set(s, rec.job, &mut root, p, own).is_err() {
        job::give_frame(s, rec.job, frame);
        let short = Short::page(s, Need::Record, rec.job, &rec.index, p, 0);
        return Ok(Err(NotOwned::Memory(short)));
    }
    object::set_index_root(s, o, &root);
    object::add_resident(s, o, true);
    match only {
        Some((space, va)) if rec.mappings.count <= 1 => {
            // Only this mapping maps the page: its entry goes, then the
            // share.
            let t = s.tables();
            let cleared =
                crate::space::tables::<S>(&t, space).unmap(va, crate::PAGE_SIZE, &mut |_, _| {});
            // Every user leaf is one page (`crate::fault::map_page`), so
            // the unmap of its page can't be refused.
            debug_assert!(cleared.is_ok(), "the entry at {va:#x}: {cleared:?}");
            s.invalidate(space, va);
            if sh != 0 {
                share::release(s, Share(sh));
            }
        }
        _ if rec.mappings.count == 0 => {
            if sh != 0 {
                share::release(s, Share(sh));
            }
        }
        _ => {
            // The old frame leaves every mapping of the object first.
            range::begin(s, o, range::Kind::CowBreak, p, p + 1, sh);
            let mut op = object::op(s, o);
            op.result[0] = old;
            object::set_op(s, o, &op);
            range::run(s, o, budget)?;
        }
    }
    Ok(Ok(Owned::Copied(frame)))
}

/// Decommit (ADR 0057, rule 8; kernel specification, "Decommit"; K45) of
/// `count` pages from `first` of the anonymous object, a clone included,
/// whose capability is `cap`, which needs the write right: a long
/// operation ([`range::decommit`]), made again from its `SVC` after
/// [`Preempted`]. A pager-backed or boot object is "wrong kind": its pager
/// evicts instead.
pub fn decommit<S: VmStore, P: Pending>(
    s: &mut S,
    cap: &Cap,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let (ptr, rights) = match *cap {
        Cap::MemoryObject {
            ptr,
            rights,
            binding: None,
            ..
        } => (ptr, rights),
        Cap::Null => return Ok(Err(Status::InvalidCapability)),
        _ => return Ok(Err(Status::WrongKind)),
    };
    if !rights.contains(Rights::WRITE) {
        return Ok(Err(Status::MissingRight));
    }
    let o = Obj(ptr);
    let Some(r) = object::read(s, o) else {
        return Ok(Err(Status::ObjectDestroyed));
    };
    if let Err(e) = object::live(&r) {
        return Ok(Err(e));
    }
    if r.flags.kind != Kind::Anonymous {
        return Ok(Err(Status::WrongKind));
    }
    if let Err(e) = crate::args::object_range(first, count, r.size) {
        return Ok(Err(e));
    }
    range::decommit(s, o, first, first + count, budget).map(Ok)
}
