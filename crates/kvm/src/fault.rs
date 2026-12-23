// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fault path: what a translation, access-flag or permission fault
//! from EL0 does (ADR 0057, rules 1 and 3; ADR 0056, rules 1, 3 and 4;
//! kernel specification, "Fault delivery", "Waiting for a page", K51).
//!
//! Map is lazy, so the first access to each page of a mapping faults, and
//! the fault maps that one page ([`resolve`]):
//!
//! 1. The address is looked up in the space's tree of mapping records. No
//!    record, a dying one, or an access its rights don't allow: an
//!    unmapped fault.
//! 2. An entry that already allows the access is a spurious fault, as
//!    another core's fault may have made it: the entry is invalidated, in
//!    case a stale one was cached, and the access retried. An entry whose
//!    access flag is clear has it set (kernel specification K48). A write
//!    to a page the object doesn't own breaks copy-on-write (step 3).
//! 3. The page: a device memory object's page; a contiguous boot object's
//!    page at its base; an anonymous object's own page, or a zeroed frame
//!    from the object's job when it has none and reads through to no root;
//!    a pager-backed object's resident page. A pager-backed page that
//!    isn't resident needs a page request ([`Outcome::Request`]), the pager
//!    protocol's. A clone's page (ADR 0057, rule 4; K47):
//!    - shared with a snapshot clone: mapped read-only; a write copies it
//!      into a frame of the object's own job, or, when the object is the
//!      last sharer and of the job the frame is charged to, takes the
//!      frame back as its own ([`crate::share::may_take_back`]);
//!    - not held, read through from its root: the root's resident frame
//!      mapped read-only, a page request to the root's pager if it isn't
//!      resident there, charged to the root's job, or a page-unavailable
//!      fault with the key `original_destroyed` once its root is destroyed
//!      for it: its copy of the root's capability is being unbound, or is
//!      gone, checked before anything of the root's is mapped (K46, K78); a
//!      write copies the root's page into the clone, from the clone's job.
//!
//!    A copy-on-write break replaces the old frame in every mapping of the
//!    object before the new one is mapped writable: at once when the
//!    faulting mapping is the object's only one, and otherwise through a
//!    long operation on the object ([`crate::range::Kind::CowBreak`]),
//!    which drops the object's share of the old frame at its end.
//! 4. The entry: through `kmem`, so it is never writable and executable,
//!    with the memory type the object chooses, never the caller (ADR 0048,
//!    rule 6). Its tables come from the space's job. A page mapped
//!    executable first has its instructions made coherent.
//!
//! Every page a fault takes comes from the job responsible, the paying job
//! (ADR 0058, rule 6): the frame from the object's job, the index nodes
//! too, the tables from the space's, a copy-on-write's frame from the
//! writer's object's. If that job has no free page, the fault asks for
//! memory ([`Outcome::Memory`], with a [`Short`] that names the paying
//! job, the use and the pages): it waits on the paying job's memory
//! request ([`crate::memreq`]; K51), or takes a memory fault at once when
//! the job has no memory endpoint, is dying, or the fault's deadline has
//! passed. Nothing taken for a fault that fails is kept, but a frame that
//! became the object's page stays its page.
//!
//! **The fault attempt** ([`Attempt`]). A fault's fetch timeout is armed at
//! its first attempt, in the thread's kept bytes, with its PC and
//! `FAR_EL1`, and kept while the same access faults again, so helping a
//! pager-backed object's operations can't keep a fault from timing out
//! (ADR 0056, rule 4). The attempt is cleared when the fault resolves or is
//! raised, when its page wait ends with the page supplied
//! ([`crate::pager::work_unit`]), on a write of the thread's registers or a
//! cancel, and at the thread's next entry to the kernel that isn't an abort,
//! unless it is an interrupt taken at the attempt's own PC, as one is before
//! a preempted help's retry (the kernel's entry). An access that succeeds
//! on its retry with no entry between, and then faults again at the same
//! PC and address with no entry between either, keeps the old deadline: a
//! tight loop over a page another core evicts can take one page-deadline
//! fault early (kernel specification K52).
//!
//! **Help first** (K23). A fault on a page that a long operation covers
//! helps it, under its budget, and the access is retried. Every first
//! attempt helps; a retry whose deadline has passed takes a page-deadline
//! fault instead, if the operation is a pager-backed object's, so a
//! pager's stream of Cleans or Evicts can't hold a fault for ever. An
//! anonymous object's operations have no pager behind them: a fault always
//! helps them, its own copy-on-write break included.

use kcap::cap::{Binding, Cap};
use kmem::desc::{self, UserAttrs, UserMem, UserPerm};
use kmem::table::{FrameSource, MapError, Walk};

use kcap::preempt::{Budget, Pending};

use kcap::preempt::{Never, Preempted};

use crate::index::{self, Entry};
use crate::job::{Class, Use};
use crate::mapping::{self, MapRec, Target};
use crate::object::{self, Held, Kind, PageError};
use crate::store::{Records, VmStore};
use crate::{Map, Obj, PAGE_SIZE, PhysWords, Share, pager, range, share, slab, space};

/// The access that faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Exec,
}

/// What memory a fault lacked (ADR 0058, rules 6 and 7): the uses of
/// `aspis.kernel.memory_request/1`'s `memory_use`. A memory fault's
/// `memory_need` (`aspis.kernel.fault/1`) says "kernel memory" for both a
/// record and a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// A frame for the page.
    Frame,
    /// A slab page for kernel records: index nodes, a pending-page record.
    Record,
    /// Translation tables of the address space.
    Table,
}

/// What a fault that found no free page asks for (K51, K54): the paying
/// job, what for, and how many pages the fault needs in all, 1 to 4: what it
/// takes and then gives back, because one more is missing, counts too. A
/// memory server lends only to a job that has fewer free pages than that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short {
    pub need: Need,
    pub job: crate::Job,
    pub pages: u64,
}

impl Short {
    /// One page of `need`, paid by `job`.
    pub const fn one(need: Need, job: crate::Job) -> Short {
        Short {
            need,
            job,
            pages: 1,
        }
    }

    /// What a fault needs that makes page `page` of an object, with the index
    /// `root`, its own: a frame, the index nodes that are missing, and `more`
    /// slab pages for other records.
    pub(crate) fn page<S: Records>(
        s: &S,
        need: Need,
        job: crate::Job,
        root: &index::Root,
        page: u64,
        more: u64,
    ) -> Short {
        let nodes = index::nodes_for(s, root, page) as u64;
        let pages = 1 + slab::pages_for(s, job, Class::C512, nodes) + more;
        Short { need, job, pages }
    }
}

/// What a fault came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The page is mapped, or its entry changed: the access is retried.
    Mapped,
    /// The entry already allowed the access: it was invalidated, and the
    /// access is retried.
    Spurious,
    /// No live mapping allows the access: an unmapped fault.
    Unmapped,
    /// The paying job has no free page: a memory request, or a memory
    /// fault at once (module docs; K51).
    Memory(Short),
    /// A pager-backed page that isn't resident: the pager protocol's page
    /// request, for page `page` of `obj`, through the mapping `map`. For a
    /// clone's page read through, `obj` is its root.
    Request { obj: Obj, page: u64, map: Map },
    /// A clone's page read through from a root whose drain has begun: a
    /// page-unavailable fault with the key `original_destroyed` (K46).
    OriginalDestroyed,
}

/// The pages of tables one entry may need: levels 1 to 3.
const MAX_TABLES: usize = 3;

/// Tables taken from the space's job before any is linked, so a fault
/// that finds no memory changes nothing.
struct Taken {
    pages: [u64; MAX_TABLES],
    n: usize,
}

impl FrameSource for Taken {
    fn table(&mut self) -> Option<u64> {
        let i = self.pages.iter().position(|&p| p != 0)?;
        let p = self.pages[i];
        self.pages[i] = 0;
        self.n -= 1;
        Some(p)
    }
}

/// Resolves a fault of `access` at `va` in the address space `space`
/// (module docs), with no preemption point: a copy-on-write break of a page
/// in several mappings runs to its end.
pub fn resolve<S: VmStore>(s: &mut S, space: u64, va: u64, access: Access) -> Outcome {
    match resolve_with(s, space, va, access, &mut Budget::new(Never)) {
        Ok(o) => o,
        Err(Preempted) => Outcome::Mapped,
    }
}

/// [`resolve`] under `budget`: a copy-on-write break stopped at a
/// preemption point returns [`Preempted`], and the access is retried.
pub fn resolve_with<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    va: u64,
    access: Access,
    budget: &mut Budget<P>,
) -> Result<Outcome, Preempted> {
    let va = space::page_of(va);
    // 1. The mapping.
    let Some((m, r)) = space::find(s, space, va) else {
        return Ok(Outcome::Unmapped);
    };
    let allowed = match access {
        Access::Read => true,
        Access::Write => r.flags.write,
        Access::Exec => r.flags.exec,
    };
    if !allowed {
        return Ok(Outcome::Unmapped);
    }
    // 2. An entry that is there already.
    let t = s.tables();
    let walk = space::tables::<S>(&t, space).walk(va);
    if let Walk::Leaf { leaf, .. } = walk {
        let allows = leaf.el0_read
            && match access {
                Access::Read => true,
                Access::Write => leaf.el0_write,
                Access::Exec => !leaf.uxn,
            };
        if allows && leaf.access_flag {
            s.invalidate(space, va);
            return Ok(Outcome::Spurious);
        }
        return match raise(s, space, m, &r, va, access) {
            Raised::Done(o) => Ok(o),
            Raised::Cow(o, p) => cow(s, space, m, &r, va, o, p, budget),
        };
    }
    // 3. The page.
    let (pa, mem) = match page(s, m, &r, va, access) {
        Page::At(pa, mem) => (pa, mem),
        Page::Out(o) => return Ok(o),
        Page::Cow(o, p) => return cow(s, space, m, &r, va, o, p, budget),
    };
    // 4. The entry.
    let perm = UserPerm {
        write: r.flags.write && !matches!(mem, Placed::ReadOnly(_)),
        exec: r.flags.exec,
    };
    Ok(map_page(s, space, va, pa, perm, mem.mem()))
}

/// Where a page lies, and how it maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placed {
    /// With the mapping's rights.
    Full(UserMem),
    /// Read-only for now, whatever the mapping allows: a pager-backed page
    /// read before it is written, so its first write marks it dirty, or a
    /// page the object doesn't own, so a write copies it.
    ReadOnly(UserMem),
}

impl Placed {
    const fn mem(self) -> UserMem {
        match self {
            Placed::Full(m) | Placed::ReadOnly(m) => m,
        }
    }
}

/// What [`page`] found.
enum Page {
    /// The frame, and how it maps.
    At(u64, Placed),
    /// No frame: the fault comes to this.
    Out(Outcome),
    /// A write to page `.1` of the anonymous object `.0`, which doesn't own
    /// it: a copy-on-write break.
    Cow(Obj, u64),
}

/// The frame that the page at `va` of mapping `m` maps, taking an
/// anonymous object's from its job if it has none (module docs, step 3).
fn page<S: VmStore>(s: &mut S, m: Map, r: &MapRec, va: u64, access: Access) -> Page {
    let p = r.page_at(va);
    match mapping::copy_of(s, m) {
        Cap::DeviceMemory {
            base,
            non_cacheable,
            binding: Some(Binding::Mapping),
            ..
        } => {
            let mem = if non_cacheable {
                UserMem::NonCacheable
            } else {
                UserMem::Device
            };
            Page::At(base + p * PAGE_SIZE, Placed::Full(mem))
        }
        Cap::MemoryObject {
            ptr,
            binding: Some(Binding::Mapping),
            ..
        } => {
            let o = Obj(ptr);
            let Some(rec) = object::read(s, o) else {
                return Page::Out(Outcome::Unmapped);
            };
            if rec.flags.destroyed {
                return Page::Out(Outcome::Unmapped);
            }
            match rec.flags.kind {
                Kind::Contiguous => {
                    let mem = if rec.flags.non_cacheable {
                        UserMem::NonCacheable
                    } else {
                        UserMem::Normal
                    };
                    Page::At(rec.param + p * PAGE_SIZE, Placed::Full(mem))
                }
                Kind::Anonymous => anonymous(s, m, o, &rec, p, access),
                Kind::PagerBacked => {
                    let root = rec.index;
                    match index::lookup(s, &root, p) {
                        Entry::Resident { frame, .. } => {
                            // Software dirty state (K48): a read maps it
                            // read-only, so the first write faults and
                            // marks it dirty.
                            let write = access == Access::Write;
                            index::update(s, &root, p, |e| mark(e, write));
                            let placed = if write {
                                Placed::Full(UserMem::Normal)
                            } else {
                                Placed::ReadOnly(UserMem::Normal)
                            };
                            Page::At(frame, placed)
                        }
                        _ => Page::Out(Outcome::Request {
                            obj: o,
                            page: p,
                            map: m,
                        }),
                    }
                }
            }
        }
        _ => Page::Out(Outcome::Unmapped),
    }
}

/// The page `p` of the anonymous object `o`, a clone's included (module
/// docs, step 3).
fn anonymous<S: VmStore>(
    s: &mut S,
    m: Map,
    o: Obj,
    rec: &object::ObjRec,
    p: u64,
    access: Access,
) -> Page {
    let write = access == Access::Write;
    match object::held(s, rec, p) {
        Held::Own(Entry::Resident { frame, .. }) => Page::At(frame, Placed::Full(UserMem::Normal)),
        Held::Own(Entry::Shared(_)) if write => Page::Cow(o, p),
        Held::Own(Entry::Shared(sh)) => Page::At(
            share::read(s, Share(sh)).frame,
            Placed::ReadOnly(UserMem::Normal),
        ),
        // An anonymous object has no pending page of its own.
        Held::Own(Entry::Pending(_) | Entry::Absent) => Page::Out(Outcome::Unmapped),
        Held::Absent => match object::anonymous_page(s, o, rec.job, p) {
            Ok(frame) => Page::At(frame, Placed::Full(UserMem::Normal)),
            Err(PageError::NotOwned) => Page::Out(Outcome::Unmapped),
            Err(e @ (PageError::NoFrame | PageError::NoNodes)) => {
                let need = if e == PageError::NoFrame {
                    Need::Frame
                } else {
                    Need::Record
                };
                let short = Short::page(s, need, rec.job, &rec.index, p, 0);
                Page::Out(Outcome::Memory(short))
            }
        },
        // K46: checked before anything of the root's is mapped.
        Held::RootDestroyed => Page::Out(Outcome::OriginalDestroyed),
        Held::Root {
            entry: Entry::Resident { .. },
            ..
        } if write => Page::Cow(o, p),
        Held::Root {
            root,
            page,
            entry: Entry::Resident { frame, .. },
        } => {
            // The root's accessed bit shows its readers' traffic (K48).
            let rr = object::index_root(s, root);
            index::update(s, &rr, page, |e| mark(e, false));
            Page::At(frame, Placed::ReadOnly(UserMem::Normal))
        }
        // Not resident in the root: a request to the root's pager, charged
        // to the root's job (ADR 0057, rule 4).
        Held::Root { root, page, .. } => Page::Out(Outcome::Request {
            obj: root,
            page,
            map: m,
        }),
    }
}

/// A resident entry with its accessed bit set, and its dirty bit if
/// `dirty`.
pub(crate) const fn mark(e: Entry, dirty: bool) -> Entry {
    match e {
        Entry::Resident {
            frame,
            dirty: d,
            pins,
            ..
        } => Entry::Resident {
            frame,
            dirty: d || dirty,
            accessed: true,
            pins,
        },
        other => other,
    }
}

/// What [`raise`] came to.
enum Raised {
    Done(Outcome),
    /// A write to page `.1` of `.0`, which doesn't own it.
    Cow(Obj, u64),
}

/// An entry is there, but doesn't allow the access, or has its access flag
/// clear: the mapping allows the access, so the entry is raised to what the
/// mapping and the object allow (module docs, step 2). For a pager-backed
/// page a write marks it dirty, and any access marks it accessed. A write
/// to a page an anonymous object doesn't own breaks copy-on-write instead;
/// such a page stays read-only.
fn raise<S: VmStore>(s: &mut S, space: u64, m: Map, r: &MapRec, va: u64, access: Access) -> Raised {
    let mut write = r.flags.write;
    if let Cap::MemoryObject { ptr, .. } = mapping::copy_of(s, m)
        && let Some(rec) = object::read(s, Obj(ptr))
    {
        if rec.flags.destroyed {
            return Raised::Done(Outcome::Unmapped);
        }
        let p = r.page_at(va);
        match rec.flags.kind {
            Kind::PagerBacked => {
                let dirty = access == Access::Write;
                if index::update(s, &rec.index, p, |e| mark(e, dirty)).is_none() {
                    return Raised::Done(Outcome::Unmapped);
                }
                // A page not yet written stays read-only.
                let d = matches!(
                    index::lookup(s, &rec.index, p),
                    Entry::Resident { dirty: true, .. }
                );
                write = write && d;
            }
            Kind::Anonymous => match object::held(s, &rec, p) {
                Held::Own(Entry::Resident { .. }) => {}
                Held::Own(Entry::Shared(_)) | Held::Root { .. } if access == Access::Write => {
                    return Raised::Cow(Obj(ptr), p);
                }
                Held::Own(Entry::Shared(_)) => write = false,
                Held::Root { root, page, .. } => {
                    let rr = object::index_root(s, root);
                    index::update(s, &rr, page, |e| mark(e, false));
                    write = false;
                }
                // The entry maps a frame the object no longer reads: it
                // goes, and the access is retried.
                Held::RootDestroyed | Held::Absent | Held::Own(_) => {
                    let t = s.tables();
                    let cleared =
                        space::tables::<S>(&t, space).unmap(va, PAGE_SIZE, &mut |_, _| {});
                    // A user leaf is one page (`map_page`): never refused.
                    debug_assert!(cleared.is_ok(), "the entry at {va:#x}: {cleared:?}");
                    s.invalidate(space, va);
                    return Raised::Done(Outcome::Mapped);
                }
            },
            Kind::Contiguous => {}
        }
    }
    let perm = UserPerm {
        write,
        exec: r.flags.exec,
    };
    let t = s.tables();
    let changed = space::tables::<S>(&t, space)
        .change(va, |old, level| desc::user_reperm(old, level, perm, true));
    Raised::Done(match changed {
        Ok(_) => {
            s.invalidate(space, va);
            Outcome::Mapped
        }
        Err(_) => Outcome::Unmapped,
    })
}

/// The copy-on-write break of a write to page `p` of the anonymous object
/// `o`, through the mapping `m` at `va` of `space` (module docs, step 3;
/// K47): the page becomes `o`'s own ([`crate::clone::own_page`]), then is
/// mapped writable. A job with no free memory is a memory fault, with
/// nothing changed.
#[allow(clippy::too_many_arguments)]
fn cow<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    m: Map,
    r: &MapRec,
    va: u64,
    o: Obj,
    p: u64,
    budget: &mut Budget<P>,
) -> Result<Outcome, Preempted> {
    match crate::clone::own_page(s, o, p, Some((space, va)), budget)? {
        Ok(crate::clone::Owned::Copied(frame)) => {
            let perm = UserPerm {
                write: r.flags.write,
                exec: r.flags.exec,
            };
            Ok(map_page(s, space, va, frame, perm, UserMem::Normal))
        }
        // The frame is the object's own now. An entry at `va` (the fault
        // came through step 2) is raised; with none (step 3, a first touch,
        // as a forked child's first write is), the access is retried, and
        // step 3 maps the page the object now owns with the mapping's
        // rights.
        Ok(crate::clone::Owned::TakenBack) => {
            let leaf = {
                let t = s.tables();
                matches!(space::tables::<S>(&t, space).walk(va), Walk::Leaf { .. })
            };
            if !leaf {
                return Ok(Outcome::Mapped);
            }
            Ok(match raise(s, space, m, r, va, Access::Write) {
                Raised::Done(out) => out,
                Raised::Cow(..) => Outcome::Mapped,
            })
        }
        // Owned already, or changed meanwhile: the access is retried.
        Ok(crate::clone::Owned::Already) => Ok(Outcome::Mapped),
        Err(crate::clone::NotOwned::Memory(n)) => Ok(Outcome::Memory(n)),
        Err(crate::clone::NotOwned::Gone) => Ok(Outcome::Unmapped),
        Err(crate::clone::NotOwned::NotResident) => Ok(Outcome::Mapped),
    }
}

/// Maps the page at `pa` at `va` of `space` (module docs, step 4), with the
/// tables it needs taken from the space's job first.
fn map_page<S: VmStore>(
    s: &mut S,
    space: u64,
    va: u64,
    pa: u64,
    perm: UserPerm,
    mem: UserMem,
) -> Outcome {
    let job = space::job(s, space);
    let need = {
        let t = s.tables();
        match space::tables::<S>(&t, space).walk(va) {
            Walk::Invalid { level } => (3 - level.min(3)) as usize,
            Walk::Leaf { .. } => 0,
        }
    };
    let mut taken = Taken {
        pages: [0; MAX_TABLES],
        n: 0,
    };
    for i in 0..need {
        match s.take_page(job, Use::Table) {
            Some(p) => {
                taken.pages[i] = p;
                taken.n += 1;
            }
            None => {
                give_back(s, job, &mut taken);
                return Outcome::Memory(Short {
                    need: Need::Table,
                    job,
                    pages: need as u64,
                });
            }
        }
    }
    if perm.exec && mem == UserMem::Normal {
        // Before the entry is stored, so no core fetches from the page
        // before its instructions are coherent.
        s.sync_icache(pa);
    }
    let attrs = UserAttrs {
        mem,
        access_flag: true,
    };
    // The frame's contents, and any new table's zeroes, before the entry
    // that maps them: a zero fill or a copy-on-write copy made in this same
    // hold of the lock would otherwise reach another core's walker late.
    s.before_entries();
    let t = s.tables();
    let r = space::tables::<S>(&t, space).map(
        va,
        pa,
        PAGE_SIZE,
        &mut |p, level| desc::user_leaf_with(p, level, perm, attrs),
        &mut taken,
    );
    give_back(s, job, &mut taken);
    match r {
        Ok(()) => {
            s.entries_stored();
            Outcome::Mapped
        }
        // Mapped meanwhile: nothing is lost, and the access is retried.
        Err(MapError::Occupied) => Outcome::Spurious,
        // The tables were taken first, so this isn't reached; were it,
        // one table is short.
        Err(MapError::NoMemory) => Outcome::Memory(Short::one(Need::Table, job)),
        Err(_) => Outcome::Unmapped,
    }
}

fn give_back<S: VmStore>(s: &mut S, job: crate::Job, taken: &mut Taken) {
    for p in taken.pages.iter_mut().filter(|p| **p != 0) {
        s.give_page(job, Use::Table, *p);
        *p = 0;
    }
    taken.n = 0;
}

/// Where a thread's fault attempt lives in its kept bytes (kernel
/// specification K07: C15's part of a thread starts at 0x5C0).
pub const ATTEMPT: u64 = 0x628;

/// A fault's first attempt (module docs): its deadline, PC and `FAR_EL1`.
/// A deadline of 0 is no attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    pub deadline: u64,
    pub pc: u64,
    pub far: u64,
}

/// The fault attempt of the thread at `tcb`.
pub fn attempt<M: PhysWords>(mem: &M, tcb: u64) -> Attempt {
    Attempt {
        deadline: mem.read(tcb + ATTEMPT),
        pc: mem.read(tcb + ATTEMPT + 8),
        far: mem.read(tcb + ATTEMPT + 16),
    }
}

/// Arms the fault attempt of the thread at `tcb` for a fault at `pc` and
/// `far`, unless that fault's attempt is armed already: the deadline is
/// `now` plus the mapping's timeout, which is at most 2^62, so it never
/// overflows (K52). Returns the attempt's deadline.
pub fn arm<M: PhysWords>(mem: &mut M, tcb: u64, pc: u64, far: u64, now: u64, timeout: u64) -> u64 {
    let a = attempt(mem, tcb);
    if a.deadline != 0 && a.pc == pc && a.far == far {
        return a.deadline;
    }
    let deadline = now.saturating_add(timeout).max(1);
    mem.write(tcb + ATTEMPT, deadline);
    mem.write(tcb + ATTEMPT + 8, pc);
    mem.write(tcb + ATTEMPT + 16, far);
    deadline
}

/// Clears the fault attempt of the thread at `tcb`.
pub fn clear<M: PhysWords>(mem: &mut M, tcb: u64) {
    for i in 0..3 {
        mem.write(tcb + ATTEMPT + 8 * i, 0);
    }
}

/// What [`fault`] came to, for the kernel to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The page is mapped, or the entry raised or invalidated, or the
    /// fault helped a long operation: the access is retried at EL0.
    Retry,
    /// No live mapping allows the access: an unmapped fault.
    Unmapped,
    /// A memory fault at once, with what it needed and why: the paying
    /// job has no memory endpoint, is dying, or the fault's deadline has
    /// passed (K51).
    Memory(Need, crate::memreq::Cause),
    /// The thread waits on a page ([`crate::pager`]) or on memory
    /// ([`crate::memreq`]): the kernel has started its wait already,
    /// through the store.
    Wait,
    /// A page-unavailable fault at once, with the key in the thread's
    /// page-fault details ([`crate::pager::details`]).
    PageUnavailable,
    /// A page-deadline fault at once, timed out: the fetch timeout is 0,
    /// or the fault's first attempt's deadline has passed, and the fault
    /// would wait for a pager or help a pager-backed object's op again
    /// (K52; ADR 0056, rule 4).
    PageDeadline,
}

/// A fault from EL0 by the thread at `tcb`, whose address space is
/// `space`, at `pc` with syndrome `esr` and address `far` (module docs;
/// ADR 0056, rule 4; K23, K52):
///
/// 1. an access the mapping's rights don't allow is an unmapped fault;
///    otherwise the fault attempt is armed with the mapping's fetch
///    timeout, unless this access's is armed already;
/// 2. if a long operation on the mapping's object covers the page, the
///    fault helps it under `budget`, and the access is retried, unless it
///    is a pager-backed object's op and the deadline of an attempt armed
///    before this fault has passed: then a page-deadline fault;
/// 3. the fault is resolved ([`resolve`]); a pager-backed page that isn't
///    resident fails at once if the deadline has passed or the timeout is
///    0, and otherwise waits on a page request ([`crate::pager::request`]);
///    a paying job with no free page is asked for memory
///    ([`crate::memreq::request`]), which waits, helps a decided request's
///    work and retries, or fails at once.
///
/// The attempt is cleared unless the access is retried after a help or
/// waits. `key_interface` is `aspis.kernel.fault`'s ID, for the kernel's
/// own keys.
#[allow(clippy::too_many_arguments)]
pub fn fault<S: VmStore, P: Pending>(
    s: &mut S,
    tcb: u64,
    space: u64,
    pc: u64,
    esr: u64,
    far: u64,
    access: Access,
    key_interface: &[u8; 32],
    budget: &mut Budget<P>,
) -> Fault {
    let Some((m, r)) = space::find(s, space, far) else {
        clear(s, tcb);
        return Fault::Unmapped;
    };
    // 1. The mapping's rights, before anything is armed or helped: a
    // mapping without the right is an unmapped fault, whatever an op does
    // (ADR 0056, rule 3). No op changes a mapping's rights.
    let allowed = match access {
        Access::Read => true,
        Access::Write => r.flags.write,
        Access::Exec => r.flags.exec,
    };
    if !allowed {
        clear(s, tcb);
        return Fault::Unmapped;
    }
    let now = s.now();
    let before = attempt(s, tcb);
    let fresh = !(before.deadline != 0 && before.pc == pc && before.far == far);
    let deadline = arm(s, tcb, pc, far, now, r.timeout);
    let passed = deadline <= now;
    let page = r.page_at(space::page_of(far));
    // 2. Help first: an op on the mapping's object over the page, or, for a
    // clone's page read through, on its root over the root's page (module
    // docs). A first attempt always helps, so a timeout of 0 fails at once
    // only where the fault would wait for a pager.
    if let Some(Target::Object(o)) = mapping::target(s, m)
        && let Some(owner) = helps(s, o, page)
    {
        let badge = pager::endpoint_badge(s, owner);
        if passed && !fresh && pager_backed(s, owner) {
            return deadline_now(s, tcb, esr, far, access, badge);
        }
        // Preempted or not, the access is retried: it finds the op's end,
        // or helps again with the same deadline.
        let _ = range::run(s, owner, budget);
        return Fault::Retry;
    }
    // 3. Resolve.
    let resolved = match resolve_with(s, space, far, access, budget) {
        Ok(o) => o,
        // A copy-on-write break stopped at a preemption point: the access
        // is retried, and helps it to its end, with the same deadline.
        Err(Preempted) => return Fault::Retry,
    };
    let out = match resolved {
        Outcome::Mapped | Outcome::Spurious => Fault::Retry,
        Outcome::Unmapped => Fault::Unmapped,
        Outcome::Memory(short) => match memory(s, tcb, short, esr, far, deadline) {
            // The attempt stays armed: its deadline is the wait's, or the
            // retry's.
            f @ (Fault::Wait | Fault::Retry) => return f,
            f => f,
        },
        Outcome::OriginalDestroyed => {
            let site = pager::Site {
                esr,
                far,
                access,
                length: 0,
            };
            pager::unavailable_site(s, tcb, &site, key_interface, pager::ORIGINAL_DESTROYED_CODE);
            Fault::PageUnavailable
        }
        Outcome::Request { obj, page, map } => {
            if passed {
                let badge = pager::endpoint_badge(s, obj);
                return deadline_now(s, tcb, esr, far, access, badge);
            }
            let mr = mapping::read(s, map);
            let mapped = mr.page_at(space::page_of(far));
            let length = (mr.offset + mr.pages - mapped).min(crate::MAX_PAGER_PAGES);
            let site = pager::Site {
                esr,
                far,
                access,
                length,
            };
            match pager::request(s, tcb, obj, page, &site, deadline, key_interface) {
                // The attempt stays armed: its deadline is the wait's.
                pager::Requested::Wait => return Fault::Wait,
                pager::Requested::Unavailable => Fault::PageUnavailable,
                pager::Requested::Memory(short) => {
                    match memory(s, tcb, short, esr, far, deadline) {
                        f @ (Fault::Wait | Fault::Retry) => return f,
                        f => f,
                    }
                }
                pager::Requested::Retry => Fault::Retry,
            }
        }
    };
    clear(s, tcb);
    out
}

/// A fault that found no free page in the paying job asks for memory
/// ([`crate::memreq::request`]): it waits on the job's memory request, or
/// helps a decided one's work and is retried, or takes a memory fault at
/// once.
fn memory<S: VmStore>(
    s: &mut S,
    tcb: u64,
    short: Short,
    esr: u64,
    far: u64,
    deadline: u64,
) -> Fault {
    match crate::memreq::request(s, tcb, short, esr, far, deadline) {
        crate::memreq::Requested::Wait => Fault::Wait,
        crate::memreq::Requested::Retry => Fault::Retry,
        crate::memreq::Requested::Fault(cause) => Fault::Memory(short.need, cause),
    }
}

/// The object whose op a fault on page `page` of `o` helps first, if any:
/// `o`'s, over the page, or for a page `o` reads through, its root's over
/// the root's page (K23).
pub(crate) fn helps<M: PhysWords>(mem: &M, o: Obj, page: u64) -> Option<Obj> {
    if range::covers(mem, o, page) {
        return Some(o);
    }
    let rec = object::read(mem, o)?;
    match object::held(mem, &rec, page) {
        Held::Root { root, page, .. } if range::covers(mem, root, page) => Some(root),
        _ => None,
    }
}

/// Whether `o` is a pager-backed object.
fn pager_backed<M: PhysWords>(mem: &M, o: Obj) -> bool {
    object::read(mem, o).is_some_and(|r| r.flags.kind == Kind::PagerBacked)
}

/// A page-deadline fault, timed out, at once: the thread's details say so,
/// with `badge`, the badge of the object's endpoint copy (0 for an object
/// with none), and its attempt is cleared.
fn deadline_now<S: VmStore>(
    s: &mut S,
    tcb: u64,
    esr: u64,
    far: u64,
    access: Access,
    badge: u64,
) -> Fault {
    pager::deadline_site(s, tcb, esr, far, access, badge);
    clear(s, tcb);
    Fault::PageDeadline
}
