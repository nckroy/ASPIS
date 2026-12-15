// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A debugger's reads and writes of an address space's memory (C70; ADR
//! 0061, rule 3; kernel specification, "Debugger access to threads and
//! memory", K69, K71): `aspis.kernel.address_space`'s `read_memory` and
//! `write_memory`, beside the fault path's touch, sharing its help and its
//! copy-on-write break ([`crate::clone::own_page`]).
//!
//! An access is 1 to [`MAX_LENGTH`] octets below 2^48, so it lies on one
//! page or two. It never waits, and never maps anything: it reads and
//! writes the pages through the direct map ([`VmStore::read_octets`],
//! [`VmStore::write_octets`]). It runs in three phases, so a refusal
//! changes nothing:
//!
//! 1. **Help.** If a long operation covers either page's object, or the
//!    root a clone reads that page through, the access helps it under the
//!    caller's budget, as a fault does ([`crate::fault`], "Help first"),
//!    and returns [`Step::Helped`]: the call is made again, preempted or
//!    not, and no octet has been copied. So every check below sees no
//!    operation pending.
//! 2. **Check both pages.** The mapping ("not mapped"); its object live
//!    ("object destroyed", "busy"); device memory, the seed's page and the
//!    framebuffer refused ("not RAM"), as word waits refuse them; the write
//!    right ([`may_write`]); the page resident in its object, or in the
//!    root it reads through to ("not resident": a debugger's access asks
//!    no pager for a page, K69); and, for a write, the frames and the
//!    page-index nodes the copy-on-write breaks need, taken from each
//!    paying job and given straight back, so a job without them fails "no
//!    memory" with nothing changed. A call never asks for memory: only the
//!    fault path sends a memory request.
//! 3. **Act**, with no preemption point between phases 2 and 3, so nothing
//!    checked can change: a write first breaks copy-on-write or a share for
//!    each page its object doesn't own, through the fault path's break, from
//!    the written object's own job, every page's break before any octet.
//!    A break of a page the object maps more than once is a long
//!    operation over every mapping ([`crate::range::Kind::CowBreak`]),
//!    run under the caller's budget: preempted, the access returns
//!    [`Step::Helped`] with no octet written, and the call made again
//!    helps the break to its end in phase 1 and finds the page owned in
//!    phase 2. Then it copies the octets; marks a pager-backed or
//!    anonymous page dirty; and makes the written octets' instructions
//!    coherent ([`VmStore::sync_icache_range`]), whatever maps them, since
//!    another mapping or another space may hold an executable entry for the
//!    same frame. A broken page's new frame is mapped by the next fault,
//!    which syncs it before it maps it executable.
//!
//! **The write right** (ADR 0061, rule 3). A write goes through a mapping
//! with the write right. The one exception is rule 3's private clone of
//! code: the mapping is executable without the write right, its object is
//! a mutable read-through clone of an immutable object, and the caller
//! presents a capability to that same object with the write right. Every
//! other write fails "missing right" before anything is copied: an
//! immutable object, the library's code, a read-only data mapping even
//! with its object's write capability, a presented capability to another
//! object. The kernel compares the presented capability's object with the
//! mapping's only here (K11).
//!
//! **Trace validation** (`specs/Pager.tla`, `specs/PagerShare.tla`). Only a
//! thread's touch breaks copy-on-write in the specs, and it maps the page
//! for that thread; a debugger maps nothing. So the trace harnesses trace a
//! debugger's help as its own step, and its access only when the access
//! leaves the spec's state unchanged (a read, a write to a page its object
//! owns, a refusal). A debugger's write that breaks copy-on-write or a
//! share is covered by the host tests (`tests/debug.rs`), not by TLC.

use kcap::cap::Cap;
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;

use crate::index::{self, Entry};
use crate::job::{self, Class};
use crate::mapping::{self, MapRec, Target};
use crate::object::{self, Held, Kind, ObjRec};
use crate::store::VmStore;
use crate::{Job, Obj, PAGE_SIZE, Status, USER_TOP, range, share, slab, space};

/// The most octets one call reads or writes.
pub const MAX_LENGTH: usize = 512;

/// The most pages one access touches: [`MAX_LENGTH`] is below a page.
const MAX_PIECES: usize = 2;

const _: () = assert!(MAX_LENGTH as u64 <= PAGE_SIZE);

/// What an access did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// It read or wrote every octet.
    Done,
    /// It wrote no octet, and the call is made again: it helped a long
    /// operation first (module docs, phase 1), or a copy-on-write or share
    /// break of its own was preempted, perhaps after an earlier page's
    /// break was done, which the next call finds the object's own (phase
    /// 3).
    Helped,
}

/// What a write needs of one page before its octets can be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Nothing: the object owns the page, or is contiguous.
    InPlace,
    /// The last sharer takes its shared frame back as its own: no memory.
    TakeBack,
    /// A copy into a frame of the object's job, and the page-index nodes
    /// its entry needs.
    Copy { nodes: usize },
}

/// One page of the access, as phase 2 found it.
#[derive(Clone, Copy, Debug)]
struct Piece {
    /// The address and the octets on this page, from the access's start.
    va: u64,
    len: usize,
    from: usize,
    /// Its object and page, unless it is a contiguous object's.
    obj: Obj,
    page: u64,
    kind: Kind,
    job: Job,
    /// The frame it reads now.
    frame: u64,
    need: Need,
}

/// The pages of the access at `va`, `len` octets: the address, the length
/// and the offset into the caller's data of each.
fn pieces(va: u64, len: usize) -> [(u64, usize, usize); MAX_PIECES] {
    let to_end = (PAGE_SIZE - (va & (PAGE_SIZE - 1))) as usize;
    let first = len.min(to_end);
    [(va, first, 0), (va + first as u64, len - first, first)]
}

/// Checks the access's range: 1 to [`MAX_LENGTH`] octets, ending at or
/// below 2^48, without wrapping.
pub const fn range_ok(va: u64, len: u64) -> Result<(), Status> {
    if len == 0 || len > MAX_LENGTH as u64 {
        return Err(Status::InvalidArgument);
    }
    match va.checked_add(len) {
        Some(end) if end <= USER_TOP => Ok(()),
        _ => Err(Status::InvalidArgument),
    }
}

/// Reads `out.len()` octets from `va` of the address space `space` into
/// `out` (module docs). `out` is left as it was unless every octet was
/// read.
pub fn read<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    va: u64,
    out: &mut [u8],
    budget: &mut Budget<P>,
) -> Result<Step, Status> {
    range_ok(va, out.len() as u64)?;
    if help(s, space, va, out.len(), false, budget) {
        return Ok(Step::Helped);
    }
    let found = check(s, space, va, out.len(), None)?;
    let mut done = 0;
    for p in found.iter().flatten() {
        let mut buf = [0u8; MAX_LENGTH];
        s.read_octets(p.frame + (p.va & (PAGE_SIZE - 1)), &mut buf[..p.len]);
        out[p.from..p.from + p.len].copy_from_slice(&buf[..p.len]);
        done += p.len;
    }
    debug_assert_eq!(done, out.len());
    Ok(Step::Done)
}

/// Writes `data` at `va` of the address space `space` (module docs).
/// `presented` is the memory capability the caller passed for rule 3's
/// private clone of code, if any. Nothing is written unless every octet
/// is.
pub fn write<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    va: u64,
    data: &[u8],
    presented: Option<&Cap>,
    budget: &mut Budget<P>,
) -> Result<Step, Status> {
    range_ok(va, data.len() as u64)?;
    if help(s, space, va, data.len(), true, budget) {
        return Ok(Step::Helped);
    }
    let found = check(s, space, va, data.len(), Some(presented))?;
    reserve(s, &found)?;
    // Phase 3: nothing below can fail for memory. Every copy-on-write
    // break first, which changes no octets the process sees, so a break
    // that failed or was preempted after another leaves the contents as
    // they were; then the octets. A break of a page mapped more than once
    // is a long operation that walks every mapping of the object, under
    // the call's budget (ADR 0052, rule 2): preempted, the call is made
    // again with no octet written, phase 1 helps the break to its end, and
    // phase 2 finds the page the object's own.
    let mut frames = [0u64; MAX_PIECES];
    for (f, p) in frames.iter_mut().zip(&found) {
        let Some(p) = p else { continue };
        *f = match p.need {
            Need::InPlace => p.frame,
            Need::TakeBack | Need::Copy { .. } => {
                let only = Some((space, space::page_of(p.va)));
                match crate::clone::own_page(s, p.obj, p.page, only, budget) {
                    Err(Preempted) => return Ok(Step::Helped),
                    Ok(Ok(crate::clone::Owned::Copied(f))) => f,
                    Ok(Ok(_)) => match object::read(s, p.obj)
                        .and_then(|r| object::page_frame(s, &r, p.page))
                    {
                        Some(f) => f,
                        None => return Err(broken(p)),
                    },
                    // Phase 2 checked the page and reserved its memory, and
                    // nothing ran between, so the break can't fail; were it
                    // to, no octet is written yet.
                    _ => return Err(broken(p)),
                }
            }
        };
    }
    for (&frame, p) in frames.iter().zip(&found) {
        let Some(p) = p else { continue };
        let at = frame + (p.va & (PAGE_SIZE - 1));
        s.write_octets(at, &data[p.from..p.from + p.len]);
        if matches!(p.kind, Kind::PagerBacked | Kind::Anonymous)
            && let Some(rec) = object::read(s, p.obj)
        {
            index::update(s, &rec.index, p.page, |e| crate::fault::mark(e, true));
        }
        s.sync_icache_range(at, p.len as u64);
    }
    Ok(Step::Done)
}

/// A break phase 2 promised that failed: "no memory", in a debug build a
/// panic (module docs).
fn broken(p: &Piece) -> Status {
    debug_assert!(false, "a checked copy-on-write break failed: {p:?}");
    Status::NoMemory
}

/// Phase 1: helps the first long operation that covers a page of the
/// access, if any, under `budget`, as the fault path does. A write also
/// helps any operation on a page's object, as the copy-on-write break runs
/// one first ([`crate::clone::own_page`]), so phase 3's break finds none.
/// Returns whether it helped.
fn help<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    va: u64,
    len: usize,
    write: bool,
    budget: &mut Budget<P>,
) -> bool {
    for (at, n, _) in pieces(va, len) {
        if n == 0 {
            continue;
        }
        let Some((m, r)) = space::find(s, space, at) else {
            continue;
        };
        let Some(Target::Object(o)) = mapping::target(s, m) else {
            continue;
        };
        let owner = match crate::fault::helps(s, o, r.page_at(at)) {
            Some(owner) => Some(owner),
            None if write && range::busy(s, o) => Some(o),
            None => None,
        };
        if let Some(owner) = owner {
            // Preempted or not, the call is made again, and finds the op's
            // end or helps again.
            let _ = range::run(s, owner, budget);
            return true;
        }
    }
    false
}

/// Phase 2: every check, for both pages, before anything changes. `write`
/// is `None` for a read, and for a write the capability the caller
/// presented, if any.
fn check<S: VmStore>(
    s: &S,
    space: u64,
    va: u64,
    len: usize,
    write: Option<Option<&Cap>>,
) -> Result<[Option<Piece>; MAX_PIECES], Status> {
    let mut out = [None; MAX_PIECES];
    for (slot, (at, n, from)) in out.iter_mut().zip(pieces(va, len)) {
        if n == 0 {
            continue;
        }
        let (m, r) = space::find(s, space, at).ok_or(Status::NotMapped)?;
        let o = match mapping::target(s, m) {
            Some(Target::Object(o)) => o,
            Some(Target::Device { .. }) => return Err(Status::NotRam),
            None => return Err(Status::NotMapped),
        };
        let rec = object::read(s, o).ok_or(Status::ObjectDestroyed)?;
        object::live(&rec)?;
        // The seed's page and the framebuffer are outside the direct map,
        // or mapped non-cacheable: the kernel never reads them.
        if rec.flags.outside_direct_map || rec.flags.non_cacheable {
            return Err(Status::NotRam);
        }
        if rec.root != 0
            && object::read(s, Obj(rec.root))
                .is_some_and(|root| root.flags.outside_direct_map || root.flags.non_cacheable)
        {
            return Err(Status::NotRam);
        }
        if let Some(presented) = write
            && !may_write(s, &r, o, &rec, presented)
        {
            return Err(Status::MissingRight);
        }
        let page = r.page_at(at);
        let frame = object::page_frame(s, &rec, page).ok_or(Status::NotResident)?;
        let need = match write {
            None => Need::InPlace,
            Some(_) => need_of(s, &rec, page)?,
        };
        *slot = Some(Piece {
            va: at,
            len: n,
            from,
            obj: o,
            page,
            kind: rec.flags.kind,
            job: rec.job,
            frame,
            need,
        });
    }
    Ok(out)
}

/// Whether a debugger may write through the mapping `r` of the object `o`,
/// whose record is `rec`, presenting `presented` (module docs, "The write
/// right").
fn may_write<S: VmStore>(s: &S, r: &MapRec, o: Obj, rec: &ObjRec, presented: Option<&Cap>) -> bool {
    if rec.flags.immutable || rec.flags.library {
        return false;
    }
    if r.flags.write {
        return true;
    }
    // Rule 3's private clone of code: an executable mapping, of a mutable
    // read-through clone of an immutable object, and that same object
    // presented with the write right.
    let clone_of_code = r.flags.exec
        && rec.flags.kind == Kind::Anonymous
        && rec.root != 0
        && !rec.flags.root_destroyed
        && object::read(s, Obj(rec.root)).is_some_and(|root| root.flags.immutable);
    let named = matches!(
        presented,
        Some(Cap::MemoryObject { ptr, rights, binding: None, .. })
            if *ptr == o.0 && rights.contains(Rights::WRITE)
    );
    clone_of_code && named
}

/// What a write to page `page` of the object `rec` needs (module docs,
/// phase 2): a page the object doesn't own needs a copy-on-write break.
fn need_of<S: VmStore>(s: &S, rec: &ObjRec, page: u64) -> Result<Need, Status> {
    if rec.flags.kind != Kind::Anonymous {
        return Ok(Need::InPlace);
    }
    Ok(match object::held(s, rec, page) {
        Held::Own(Entry::Resident { .. }) => Need::InPlace,
        Held::Own(Entry::Shared(sh)) if share::may_take_back(s, crate::Share(sh), rec.job) => {
            Need::TakeBack
        }
        // The entry is there: replacing it takes no node.
        Held::Own(Entry::Shared(_)) => Need::Copy { nodes: 0 },
        Held::Root {
            entry: Entry::Resident { .. },
            ..
        } => Need::Copy {
            nodes: index::nodes_for(s, &rec.index, page),
        },
        _ => return Err(Status::NotResident),
    })
}

/// The most frames and page-index nodes one access reserves: a frame and
/// a full path of nodes for each of its two pages.
const MAX_RESERVED: usize = MAX_PIECES * (1 + 2 * index::MAX_HEIGHT as usize);

/// Takes every frame and page-index node the breaks of `found` need from
/// their paying jobs, then gives them all back: "no memory", with nothing
/// changed, if a job is short (module docs, phase 2). Taken together, two
/// pages of one job are counted against it together. Each page's need is
/// counted on its own, against the index as it is before either break, so
/// two pages of one object may count nodes their paths share, and two
/// addresses that alias one object page count two frames. This
/// over-reservation is deliberate: it is at most one path of nodes and one
/// frame, and a job that close to its limit fails "no memory" with
/// nothing changed rather than partway through.
fn reserve<S: VmStore>(s: &mut S, found: &[Option<Piece>; MAX_PIECES]) -> Result<(), Status> {
    // What was taken: a frame of a job, or a node.
    let mut frames = [(Job::NONE, 0u64); MAX_PIECES];
    let mut nodes = [0u64; MAX_RESERVED];
    let (mut nf, mut nn) = (0, 0);
    let mut short = false;
    'pages: for p in found.iter().flatten() {
        let Need::Copy { nodes: want } = p.need else {
            continue;
        };
        match job::take_frame(s, p.job) {
            Some(f) => {
                frames[nf] = (p.job, f);
                nf += 1;
            }
            None => {
                short = true;
                break;
            }
        }
        for _ in 0..want {
            match slab::take(s, p.job, Class::C512) {
                Some(n) if nn < MAX_RESERVED => {
                    nodes[nn] = n;
                    nn += 1;
                }
                Some(n) => {
                    slab::give(s, n);
                    short = true;
                    break 'pages;
                }
                None => {
                    short = true;
                    break 'pages;
                }
            }
        }
    }
    for &n in nodes[..nn].iter().rev() {
        slab::give(s, n);
    }
    for &(j, f) in frames[..nf].iter().rev() {
        job::give_frame(s, j, f);
    }
    if short { Err(Status::NoMemory) } else { Ok(()) }
}
