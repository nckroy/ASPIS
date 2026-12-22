// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! IPC buffers on memory objects (ADR 0054, rule 3; ADR 0048, rule 5;
//! kernel specification, "IPC buffers", K29).
//!
//! A thread registers one page of its address space as its IPC buffer,
//! presenting the memory object's capability with the write right. The
//! thread keeps a copy in its slot 7, a binding with the IPC-buffer role
//! whose second word is the page's offset in the object (`kcap`), and the
//! kernel reaches the page only through the direct map, at the frame it
//! found at registration. Registration pins the page in the object's
//! index, a count up to 255, so eviction, decommit and clones leave or
//! copy it, and links the thread into the object's list of registrations,
//! through its kept bytes, so destroying the object can unregister each
//! buffer first. The copy keeps the object alive: no IPC buffer's frame is
//! freed while a thread can still reach it.
//!
//! The page is found through the space's mapping records, never through
//! its page tables ([`crate::space::find`]), and must be resident in the
//! object: "not resident" otherwise. A page the object doesn't own, shared
//! with a snapshot clone or read through from a root, is first copied into
//! a frame of the object's job ([`prepare`]), since a pinned page is never
//! shared (ADR 0057, rule 4): "no memory" if the job can't pay.
//!
//! **A killed clone's buffers** ([`unregister`]). Destroying an anonymous
//! original kills its snapshot clones, which may still have capabilities
//! and IPC buffers (ADR 0057, rule 4). The kill unregisters each buffer
//! first, in place, before any page is freed: the page is unpinned, the
//! thread leaves the list, and the kernel stops reaching the page
//! ([`crate::store::VmStore::buffer_unregistered`]). The thread's copy
//! stays in slot 7, a capability to a destroyed object, until the thread
//! registers another buffer or is destroyed; its unbind then finds it
//! detached already. The exception is a copy that derives from one of the
//! clone's mapping copies, a buffer registered with a capability a listing
//! yielded (K42) or one derived from it: the kill's caps phase deletes it
//! with the mapping copy's other descendants ([`crate::destroy`], phase
//! 10), and its unbind finds it detached too. That deletion nests no drain,
//! since the mapping copy is still there.
//!
//! **The job check.** The object's job must be the thread's or an
//! ancestor's (K29), through the job seam, which C16's job tree answers
//! (`JobMem::same_or_descendant`). A boot object counts as every job's.
//!
//! **A contiguous object** (C17b; K29). Only a mutable one in the direct
//! map can back a buffer: the root server's two such boot objects, its
//! start area, which the kernel registers the root server's buffer on at
//! boot, and its image object, through a writable mapping. The framebuffer's
//! and the seed's objects are refused "not RAM", and an immutable one
//! "invalid argument". Its page `p` is always the frame at its base plus
//! `p` pages, resident, never evicted, decommitted, reclaimed or moved,
//! and it can't be cloned (`crate::clone`). So it has no index to pin or
//! mark: registration keeps only the record's count of pinned pages and
//! the list of registrations, and the kernel's writes mark nothing.

use kcap::cap::{Binding, Cap};
use kcap::rights::Rights;

use kcap::preempt::{Budget, Pending, Preempted};

use crate::index::{self, Entry};
use crate::job;
use crate::mapping::{self, Target};
use crate::object::{self, Kind};
use crate::store::VmStore;
use crate::{Obj, PAGE_SIZE, PhysWords, Status, list, space};

/// Where a thread's links in its IPC buffer's object's list of
/// registrations are, in its kept bytes (kernel specification K07).
pub const LINKS: u64 = 0x680;

/// What registering a page would pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub obj: Obj,
    /// The page's offset in the object, in pages.
    pub page: u64,
    /// The frame that holds it, which the kernel reaches through its
    /// direct map.
    pub frame: u64,
}

/// The first checks of registering a buffer backed by `cap`: its kind and
/// its write right, as C14's were. Returns the object's record address.
pub const fn check_cap(cap: &Cap) -> Result<u64, Status> {
    match *cap {
        Cap::MemoryObject {
            ptr,
            rights,
            binding: None,
            ..
        } if rights.contains(Rights::WRITE) => Ok(ptr),
        Cap::MemoryObject { binding: None, .. } => Err(Status::MissingRight),
        Cap::DeviceMemory { .. } => Err(Status::NotRam),
        Cap::Null => Err(Status::InvalidCapability),
        _ => Err(Status::WrongKind),
    }
}

/// Every check of registering the page at `va` of the address space
/// `space` as the IPC buffer of the thread at `tcb`, backed by `cap`, the
/// capability presented, before anything changes (module docs). The
/// refusals are C14's: the capability's kind and rights first
/// ([`check_cap`]), then the address, the mapping, the object, the job and
/// the page.
pub fn check<S: VmStore>(
    s: &S,
    space: u64,
    tcb: u64,
    va: u64,
    cap: &Cap,
) -> Result<Registration, Status> {
    let (obj, o, page) = check_target(s, space, tcb, va, cap)?;
    if o.flags.kind == Kind::Contiguous {
        // Resident at a fixed frame, with no index (module docs).
        let frame = object::resident_frame(s, &o, page).ok_or(Status::NotResident)?;
        return Ok(Registration { obj, page, frame });
    }
    match index::lookup(s, &o.index, page) {
        Entry::Resident { pins, .. } if pins == index::MAX_PINS => Err(Status::Busy),
        Entry::Resident { frame, .. } => Ok(Registration { obj, page, frame }),
        _ => Err(Status::NotResident),
    }
}

/// [`check`]'s checks up to the page itself: the object, its record and
/// the page's offset in it.
fn check_target<S: VmStore>(
    s: &S,
    space: u64,
    tcb: u64,
    va: u64,
    cap: &Cap,
) -> Result<(Obj, object::ObjRec, u64), Status> {
    let ptr = check_cap(cap)?;
    if !va.is_multiple_of(PAGE_SIZE) {
        return Err(Status::InvalidArgument);
    }
    let (m, r) = space::find(s, space, va).ok_or(Status::NotMapped)?;
    match mapping::target(s, m) {
        Some(Target::Object(o)) if o.0 == ptr => {}
        _ => return Err(Status::InvalidArgument),
    }
    if !r.flags.write {
        return Err(Status::MissingRight);
    }
    let obj = Obj(ptr);
    let o = object::read(s, obj).ok_or(Status::ObjectDestroyed)?;
    object::live(&o)?;
    if o.flags.outside_direct_map || o.flags.non_cacheable {
        return Err(Status::NotRam);
    }
    // A contiguous object only if it is mutable (module docs): the
    // framebuffer's and the seed's were refused just above.
    if o.flags.kind == Kind::Contiguous && o.flags.immutable {
        return Err(Status::InvalidArgument);
    }
    if !job::may_register(s, s.job_of_thread(tcb), o.job) {
        return Err(Status::InvalidArgument);
    }
    let page = r.page_at(va);
    Ok((obj, o, page))
}

/// Whether the object `o` is contiguous: its pages have no index to pin
/// or mark (module docs).
fn contiguous<M: PhysWords>(mem: &M, o: Obj) -> bool {
    object::flags(mem, o).is_some_and(|f| f.kind == Kind::Contiguous)
}

/// Counts a pin of a page of the object `o` up or down in its record, with
/// the pin in its index ([`index::pin`]): a registration's here, and a DMA
/// mapping's in [`crate::dma`].
pub(crate) fn add_pinned<M: PhysWords>(mem: &mut M, o: Obj, up: bool) {
    if let Some(mut r) = object::read(mem, o) {
        r.pinned = if up {
            r.pinned + 1
        } else {
            r.pinned.saturating_sub(1)
        };
        object::write(mem, o, &r);
    }
}

/// Pins the page `reg` names and links the thread at `tcb` into its
/// object's registrations, once the thread's copy in slot 7 is kept. The
/// page is checked again, since deleting the old buffer's copy came
/// between: "not resident" or "busy" leave nothing pinned.
pub fn attach<S: VmStore>(s: &mut S, tcb: u64, reg: &Registration) -> Result<(), Status> {
    if !contiguous(s, reg.obj) {
        let root = object::index_root(s, reg.obj);
        index::pin(s, &root, reg.page, true)?;
    }
    add_pinned(s, reg.obj, true);
    list::push(s, object::buffers_head(reg.obj), tcb, LINKS);
    Ok(())
}

/// Makes the page at `va` of the address space `space` its object's own,
/// if it is a page an anonymous object shares or reads through, before a
/// registration checks it (module docs; K29; [`crate::clone::own_page`]).
/// It acts only once every check but the page's own has passed, so a
/// refusal copies nothing; every other case is left to [`check`]. On
/// [`Preempted`] the call is made again from its `SVC`.
pub fn prepare<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    tcb: u64,
    va: u64,
    cap: &Cap,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    let Ok((o, rec, page)) = check_target(s, space, tcb, va, cap) else {
        return Ok(Ok(()));
    };
    if rec.flags.kind != Kind::Anonymous {
        return Ok(Ok(()));
    }
    match object::held(s, &rec, page) {
        // Owned, but an op on the object may still cover it. Run to its
        // end, it may have changed the page: a Clone's second phase shares
        // it with the clone. So the page is looked at again, once: no op
        // is left to run.
        object::Held::Own(Entry::Resident { .. }) => {
            crate::range::run(s, o, budget)?;
            let Some(rec) = object::read(s, o) else {
                return Ok(Ok(()));
            };
            match object::held(s, &rec, page) {
                object::Held::Own(Entry::Shared(_)) | object::Held::Root { .. } => {}
                _ => return Ok(Ok(())),
            }
        }
        // Shared, or read through: copied below.
        object::Held::Own(Entry::Shared(_)) | object::Held::Root { .. } => {}
        // Not resident at all: [`check`] says so, and nothing is copied.
        _ => return Ok(Ok(())),
    }
    Ok(match crate::clone::own_page(s, o, page, None, budget)? {
        Ok(_) => Ok(()),
        Err(crate::clone::NotOwned::Memory(_)) => Err(Status::NoMemory),
        Err(crate::clone::NotOwned::Gone) => Err(Status::ObjectDestroyed),
        Err(crate::clone::NotOwned::NotResident) => Err(Status::NotResident),
    })
}

/// Whether the thread at `tcb` is on the object `o`'s list of
/// registrations.
fn listed<M: PhysWords>(mem: &M, o: Obj, tcb: u64) -> bool {
    mem.read(tcb + LINKS) != 0 || mem.read(object::buffers_head(o)) == tcb
}

/// Unregisters, in place, the IPC buffer of the thread at `tcb`, which is
/// on the list of the object `o`, being killed (module docs): the page is
/// unpinned, the thread leaves the list, and the kernel stops reaching it.
/// Its copy in slot 7 stays.
pub fn unregister<S: VmStore>(s: &mut S, o: Obj, tcb: u64) {
    let slot = kcap::cap::SlotArray::of(kcap::cap::ZombieKind::Thread, tcb)
        .map(|a| a.slot(Binding::IpcBuffer.thread_slot()));
    if let Some(slot) = slot
        && let Cap::MemoryObject {
            ptr,
            page,
            binding: Some(Binding::IpcBuffer),
            ..
        } = kcap::slot::cap(&s.slots(), slot)
        && ptr == o.0
    {
        if !contiguous(s, o) {
            let root = object::index_root(s, o);
            let _ = index::pin(s, &root, page, false);
        }
        add_pinned(s, o, false);
    }
    list::remove(s, object::buffers_head(o), tcb, LINKS);
    s.buffer_unregistered(tcb);
}

/// The thread at `tcb`'s copy in slot 7, `cap`, is being deleted (its
/// unbind step): the page is unpinned and the thread leaves its object's
/// list. The object is still whole: the copy is unbound before its object
/// can be finished. A copy whose buffer a kill unregistered already
/// ([`unregister`]) has nothing left to undo.
pub fn detach<S: VmStore>(s: &mut S, tcb: u64, cap: &Cap) {
    let Cap::MemoryObject {
        ptr,
        page,
        binding: Some(Binding::IpcBuffer),
        ..
    } = *cap
    else {
        return;
    };
    let obj = Obj(ptr);
    if !listed(s, obj, tcb) {
        return;
    }
    if !contiguous(s, obj) {
        let root = object::index_root(s, obj);
        let _ = index::pin(s, &root, page, false);
    }
    add_pinned(s, obj, false);
    list::remove(s, object::buffers_head(obj), tcb, LINKS);
}

/// The kernel wrote into the IPC buffer that the copy `cap` registers: the
/// page is marked dirty, so its pager's Clean and Query see the write
/// (kernel specification K29). A contiguous object has no pager and no
/// index, so nothing is marked (module docs).
pub fn written<S: VmStore>(s: &mut S, cap: &Cap) {
    if let Cap::MemoryObject {
        ptr,
        page,
        binding: Some(Binding::IpcBuffer),
        ..
    } = *cap
        && !contiguous(s, Obj(ptr))
    {
        let root = object::index_root(s, Obj(ptr));
        index::update(s, &root, page, |e| match e {
            Entry::Resident {
                frame,
                accessed,
                pins,
                ..
            } => Entry::Resident {
                frame,
                dirty: true,
                accessed,
                pins,
            },
            other => other,
        });
    }
}
