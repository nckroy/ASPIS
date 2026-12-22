// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C15's calls, decoded (kernel specification, "The kernel interface
//! library"): the surface C17a's dispatch table (`crate::syscall`) and the
//! test trap (`crate::testing::trap`) call, with the same decoded
//! arguments.
//!
//! Capabilities are named by their address in the calling thread's
//! capability space, as the IPC calls name them
//! (`crate::ipc::syscall::lookup`); a destination slot by its address at
//! the full 64 bits, and it must be empty. Every argument is checked
//! (`kvm::args`), with checked arithmetic, before any effect. The ones that
//! need no object, alignment, the user-half bound, flags, rights words,
//! timeouts, the Fail key and sizes, are checked before any lookup; a
//! range inside an object, once the capability and the object are found,
//! since it needs the object's size.
//! Each call writes its status in x0, and its results in x1 to x3.
//!
//! [`unmap`], [`clone`], [`decommit`], Clean and Evict
//! ([`clean_or_evict`]) and [`query`] with clearing have a long part: at a
//! preemption point they return [`Preempted`], having made progress, and
//! are made again from their `SVC` (K23). [`mo_create`], [`pager_create`]
//! and [`device_create`] retype, whose reset of the untyped memory is long
//! the same way. [`supply`], [`fail`], [`read_ahead`] and [`query`] without
//! clearing first help a long operation on their range, and return
//! [`Preempted`] only from that help, before any effect of their own.

#[cfg(aspis_test_build)]
use super::pool;
use super::store::KStore;
use crate::cap::DirectSlots;
use crate::ipc::endpoint::set_status;
use crate::ipc::syscall::lookup;
use crate::sched::object::Tcb;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::ops::{self, Error};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kipc::msg::Status;
use kmem::untyped::{ObjectType, RetypeError};
use kvm::Obj;
use kvm::job::JobMem;
use kvm::mapping::{self, Description, MAX_LISTED, MapArgs};
use kvm::object::{self, Kind};

/// Writes `t`'s results: x0 its status, then x1 to x3.
fn results(t: Tcb, s: Status, r: [u64; 3]) {
    t.with(|b| {
        b.ctx.x[1..4].copy_from_slice(&r);
    });
    set_status(t, s);
}

/// The empty slot at `addr` in `t`'s capability space: "invalid
/// capability" if it doesn't resolve, "busy" if it holds one.
fn dest(t: Tcb, addr: u64) -> Result<SlotRef, Status> {
    let s = kcap::lookup::lookup_slot(&DirectSlots, t.slot_cap(1), addr, 64)
        .map_err(|_| Status::InvalidCapability)?;
    if !kcap::slot::is_empty(&DirectSlots, s) {
        return Err(Status::Busy);
    }
    Ok(s)
}

/// A retype's refusal, as a status: an untyped piece without room is "no
/// memory".
pub(crate) const fn retype_status(e: Error) -> Status {
    match e {
        Error::Empty => Status::InvalidCapability,
        Error::WrongKind => Status::WrongKind,
        Error::DestNotEmpty => Status::Busy,
        Error::Retype(RetypeError::NoRoom | RetypeError::TooBig) => Status::NoMemory,
        Error::Retype(RetypeError::DeviceMemory | RetypeError::NotDevice) => Status::NotRam,
        _ => Status::InvalidArgument,
    }
}

/// Retypes one object of type `ty` from the untyped capability at `ut`
/// into the empty slot `dst`, under `budget`: a one-slot view of the slot
/// stands for the CNode that holds it, since the lookup found the slot.
pub(crate) fn retype_into<P: Pending>(
    ut: SlotRef,
    ty: ObjectType,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Result<(), Status>, Preempted> {
    // C16: untyped memory of a dying job, or inside a piece being taken
    // back, makes nothing (kernel specification, "Job memory").
    if let Err(s) = crate::job::check_untyped(&crate::cap::cap(ut)) {
        return Ok(Err(s));
    }
    let view = Cap::CNode {
        ptr: dst.0,
        radix: 0,
        guard_size: 0,
        guard: 0,
    };
    match ops::retype(&mut DirectSlots, ut, ty, &view, 0, 1, budget) {
        Ok(()) => Ok(Ok(())),
        Err(Error::Preempted) => Err(Preempted),
        Err(e) => Ok(Err(retype_status(e))),
    }
}

/// POOL_GIVE: gives the node's store, the root job's, the RAM untyped
/// capability at `ut` (`super::pool::give_piece`): JOB_GIVE_ROOT without
/// its check of the root job's capability, which C15's tests keep using.
/// Long, as JOB_GIVE_ROOT is: it resets a used piece first. The test
/// trap's only.
#[cfg(aspis_test_build)]
pub fn pool_give<P: Pending>(t: Tcb, ut: u64, budget: &mut Budget<P>) -> Result<(), Preempted> {
    let r = match lookup(t, ut) {
        Ok((s, _)) => pool::give_piece(s, budget)?,
        Err(e) => Err(e),
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}

/// POOL_INFO: the root job's free pages, the pool, and the frames and slab
/// pages charged to it: the root job's JOB_INFO, in C15's shape, read with
/// no capability. The test trap's only.
#[cfg(aspis_test_build)]
pub fn pool_info(t: Tcb) {
    let c = KStore.charged(pool::root_job());
    results(t, Status::Ok, [pool::free_pages(), c.frames, c.slab_pages]);
}

/// PHYSICAL, for tests only: the physical address of page `page` of the
/// untyped memory or the memory object at `a` (`crate::testing::trap`).
#[cfg(aspis_test_build)]
pub fn physical(t: Tcb, a: u64, page: u64) {
    let r = lookup(t, a).and_then(|(_, c)| match c {
        Cap::Untyped { base, bits, .. } if page < 1 << (bits - 12) => {
            Ok(base + page * kmem::PAGE_SIZE)
        }
        Cap::MemoryObject { ptr, .. } => object::read(&KStore, Obj(ptr))
            .and_then(|r| object::resident_frame(&KStore, &r, page))
            .ok_or(Status::InvalidArgument),
        Cap::Untyped { .. } => Err(Status::InvalidArgument),
        _ => Err(Status::WrongKind),
    });
    let status = r.err().unwrap_or(Status::Ok);
    results(t, status, [r.unwrap_or(0), 0, 0]);
}

/// MO_CREATE: an anonymous memory object of `pages` pages, made from the
/// RAM untyped capability at `ut`, into the empty slot at `dst` (ADR 0057,
/// rule 1). Its frames come from the job of the untyped memory.
pub fn mo_create<P: Pending>(
    t: Tcb,
    ut: u64,
    pages: u64,
    dst: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| -> Result<(SlotRef, SlotRef, u64), Status> {
        let pages = kvm::args::object_size(pages)?;
        let (us, _) = lookup(t, ut)?;
        Ok((us, dest(t, dst)?, pages))
    })();
    let (us, ds, pages) = match r {
        Ok(x) => x,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    if let Err(s) = retype_into(us, ObjectType::MemoryObject, ds, budget)? {
        set_status(t, s);
        return Ok(());
    }
    let ucap = crate::cap::cap(us);
    if let Some((ptr, _)) = crate::cap::cap(ds).object() {
        let job = KStore.job_of_untyped(&ucap);
        object::create(&mut KStore, Obj(ptr), Kind::Anonymous, pages, job);
    }
    set_status(t, Status::Ok);
    Ok(())
}

/// DEVICE_CREATE: a device memory object of `2^bits` bytes, made from the
/// device untyped capability at `ut`, into the empty slot at `dst`. It has
/// no record (ADR 0057, rule 1; kernel specification K07).
pub fn device_create<P: Pending>(
    t: Tcb,
    ut: u64,
    bits: u64,
    dst: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| -> Result<(SlotRef, SlotRef, u8), Status> {
        let (us, ucap) = lookup(t, ut)?;
        let Cap::Untyped {
            bits: ub,
            device: true,
            ..
        } = ucap
        else {
            return Err(match ucap {
                Cap::Untyped { .. } => Status::NotRam,
                _ => Status::WrongKind,
            });
        };
        // The size only: room is the retype's, after its reset.
        let bits = kvm::args::device_object(bits, ub)?;
        Ok((us, dest(t, dst)?, bits))
    })();
    let (us, ds, bits) = match r {
        Ok(x) => x,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    let s = retype_into(us, ObjectType::DeviceMemory(bits), ds, budget)?;
    set_status(t, s.err().unwrap_or(Status::Ok));
    Ok(())
}

/// MAP: maps `pages` pages of the memory object, or device memory object,
/// at `mo`, from page `offset`, at `va` of the address space at `space`,
/// with the rights word and the fetch timeout word given
/// (`kvm::mapping::map`). Lazy: no entry is written.
pub fn map(t: Tcb, mo: u64, space: u64, a: &MapArgs) {
    let r = (|| -> Result<(), Status> {
        // The arguments come first, before any lookup.
        kvm::args::address_range(a.va, a.pages)?;
        kvm::args::map_rights(a.rights)?;
        kvm::args::fetch_timeout(a.timeout)?;
        let (src, _) = lookup(t, mo)?;
        let (_, sp) = lookup(t, space)?;
        mapping::map(&mut KStore, src, &sp, a).map(|_| ())
    })();
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// UNMAP: unmaps every mapping inside `pages` pages from `va` of the
/// address space at `space` (`kvm::mapping::unmap`). Long: on
/// [`Preempted`] it is made again from its `SVC`.
pub fn unmap<P: Pending>(
    t: Tcb,
    space: u64,
    va: u64,
    pages: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    if let Err(s) = kvm::args::address_range(va, pages) {
        set_status(t, s);
        return Ok(());
    }
    let sp = match lookup(t, space) {
        Ok((_, c)) => c,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    let r = mapping::unmap(&mut KStore, &sp, va, pages, budget);
    super::reap();
    let r = r?;
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}

/// LIST: the mappings of the address space at `space`, whose capability
/// needs the read right, from the address `cursor` on, as many as one
/// message holds, written into `t`'s IPC buffer from its first message
/// word, six words each (K41): x1 the count, x2 the next cursor, 0 at the
/// end; a call may list none and still return a cursor. With `dst` an
/// empty slot's address and the write right on the space too, the first
/// listed mapping's object comes back there (K42), and x3 is that yield's
/// status: 0 when it was made, or when there was none to make, else why
/// not ("object destroyed" or "busy" for an object destroyed or being
/// made, "invalid argument" for a mapping's copy at the deepest level, or
/// for the space's executable library mapping, `kvm::mapping::yield_cap`).
/// A thread without an IPC buffer can't list: "invalid argument".
pub fn list(t: Tcb, space: u64, cursor: u64, dst: u64) {
    let r = (|| -> Result<(u64, u64, u64), Status> {
        let (_, sp) = lookup(t, space)?;
        let (base, rights) = match sp {
            Cap::AddressSpace { base, rights } => (base, rights),
            _ => return Err(Status::WrongKind),
        };
        // ADR 0049's rights for address spaces: read lists descriptions.
        if !rights.contains(Rights::READ) {
            return Err(Status::MissingRight);
        }
        let pa = crate::ipc::object::ipc(t).buf_pa;
        if pa == 0 {
            return Err(Status::InvalidArgument);
        }
        let d = if dst == 0 {
            None
        } else if !rights.contains(Rights::WRITE) {
            return Err(Status::MissingRight);
        } else {
            Some(dest(t, dst)?)
        };
        let mut out: [Description; MAX_LISTED] = [[0; 6]; MAX_LISTED];
        let l = mapping::list(&KStore, base, cursor, &mut out);
        // A mapping whose object is destroyed or being made yields none,
        // and says so in its flags; every refusal is reported in x3.
        let yielded = match (d, l.first) {
            (Some(d), Some(m)) => match mapping::yield_cap(&mut KStore, m, d) {
                Ok(()) => Status::Ok,
                Err(e) => e,
            },
            _ => Status::Ok,
        };
        for (i, desc) in out[..l.count].iter().enumerate() {
            for (j, &w) in desc.iter().enumerate() {
                let off = kipc::msg::buffer::BUFFER_WORDS + ((i * 6 + j) as u64) * kipc::msg::WORD;
                super::super::ipc::buffer::write_word(pa, off, w);
            }
        }
        super::super::ipc::buffer::written(t);
        Ok((l.count as u64, l.next, yielded as u64))
    })();
    match r {
        Ok((n, next, y)) => results(t, Status::Ok, [n, next, y]),
        Err(s) => set_status(t, s),
    }
}

/// MO_INFO: the memory object at `mo`, by a memory-object or pager
/// capability: x1 its size in pages, x2 its flags word, x3 its resident
/// pages.
pub fn mo_info(t: Tcb, mo: u64) {
    let r = (|| -> Result<[u64; 3], Status> {
        let ptr = match lookup(t, mo)?.1 {
            Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } => ptr,
            _ => return Err(Status::WrongKind),
        };
        let o = object::read(&KStore, Obj(ptr)).ok_or(Status::ObjectDestroyed)?;
        object::live(&o)?;
        Ok([o.size, o.flags.encode(), o.resident])
    })();
    match r {
        Ok(v) => results(t, Status::Ok, v),
        Err(s) => set_status(t, s),
    }
}

// ---------------------------------------------------------------------------
// The pager protocol (ADR 0057, rules 5 to 8; kernel specification, "The
// pager protocol"). Offsets and lengths are in pages.

/// The address space of `t`, the calling pager, where Supply finds its
/// source pages through its mapping records (K43).
fn own_space(t: Tcb) -> Result<u64, Status> {
    match t.slot_cap(2) {
        Cap::AddressSpace { base, .. } => Ok(base),
        _ => Err(Status::InvalidArgument),
    }
}

/// PAGER_CREATE: a pager-backed memory object of `pages` pages, made from
/// the RAM untyped capability at `ut`, backed by the endpoint at `ep`,
/// which needs the write right, with the default fetch timeout `timeout`
/// (at most 2^62 counts) and `flags` (bit 0 immutable), into the empty
/// slot at `dst` (ADR 0057, rule 5): the pager capability. Its frames come
/// from the job of the untyped memory; its slot 1 keeps a copy of the
/// endpoint's capability, the pager endpoint.
#[allow(clippy::too_many_arguments)]
pub fn pager_create<P: Pending>(
    t: Tcb,
    ut: u64,
    ep: u64,
    pages: u64,
    timeout: u64,
    flags: u64,
    dst: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| -> Result<(SlotRef, SlotRef, SlotRef, u64, u64, bool), Status> {
        let pages = kvm::args::object_size(pages)?;
        let timeout = kvm::args::default_timeout(timeout)?;
        let immutable = kvm::args::pager_flags(flags)?;
        let (us, _) = lookup(t, ut)?;
        let (es, ecap) = lookup(t, ep)?;
        match ecap {
            Cap::Endpoint { ptr, rights, .. } if rights.contains(Rights::WRITE) => {
                // A page request is no call, so a calls-only endpoint takes
                // none (C18; ADR 0057, rule 5).
                if crate::ipc::endpoint::is_calls_only(ptr) {
                    return Err(Status::InvalidArgument);
                }
            }
            Cap::Endpoint { .. } => return Err(Status::MissingRight),
            _ => return Err(Status::WrongKind),
        }
        // The endpoint's copy in slot 1 is a child of it: one at the
        // deepest level can have none, so the call is refused before the
        // retype, with nothing made (K30), as C12's endpoint bindings are.
        if kcap::slot::read(&DirectSlots, es).depth == kcap::slot::MAX_DEPTH {
            return Err(mapping::cap_status(kcap::ops::Error::TooDeep));
        }
        Ok((us, es, dest(t, dst)?, pages, timeout, immutable))
    })();
    let (us, es, ds, pages, timeout, immutable) = match r {
        Ok(x) => x,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    if let Err(s) = retype_into(us, ObjectType::PagerObject, ds, budget)? {
        set_status(t, s);
        return Ok(());
    }
    let ucap = crate::cap::cap(us);
    let Some((ptr, _)) = crate::cap::cap(ds).object() else {
        set_status(t, Status::InvalidArgument);
        return Ok(());
    };
    let o = Obj(ptr);
    let job = KStore.job_of_untyped(&ucap);
    object::create(&mut KStore, o, Kind::PagerBacked, pages, job);
    if let Some(mut r) = object::read(&KStore, o) {
        r.param = timeout;
        r.flags.immutable = immutable;
        object::write(&mut KStore, o, &r);
    }
    // An immutable object's pager capability has no write right, so none
    // derived from it has (ADR 0057, rule 1).
    if immutable && let Cap::Pager { ptr, .. } = crate::cap::cap(ds) {
        kcap::slot::set_cap(
            &mut DirectSlots,
            ds,
            Cap::Pager {
                ptr,
                rights: Rights::READ,
            },
        );
    }
    let bound = ops::bind_copy(
        &mut DirectSlots,
        es,
        SlotRef(ptr + 0x20),
        kcap::cap::Binding::PagerEndpoint,
    );
    // Every way the bind can fail was checked before the retype.
    debug_assert!(bound.is_ok(), "the pager endpoint's copy: {bound:?}");
    set_status(
        t,
        match bound {
            Ok(_) => Status::Ok,
            Err(e) => mapping::cap_status(e),
        },
    );
    Ok(())
}

/// MO_DERIVE: a memory-object capability derived from the pager capability
/// at `pc`, with its rights masked by `rights` (bit 0 read, bit 1 write),
/// into the empty slot at `dst` (ADR 0057, rule 5; a derive only drops
/// rights, ADR 0049, rule 2).
pub fn mo_derive(t: Tcb, pc: u64, dst: u64, rights: u64) {
    let r = (|| -> Result<(), Status> {
        if rights & !3 != 0 {
            return Err(Status::InvalidArgument);
        }
        let (ps, _) = lookup(t, pc)?;
        let ds = dest(t, dst)?;
        ops::derive_memory_object(&mut DirectSlots, ps, ds, Rights::from_bits(rights as u8))
            .map(|_| ())
            .map_err(mapping::cap_status)
    })();
    set_status(t, r.err().unwrap_or(Status::Ok));
}

/// The pager capability at `pc`.
fn pager_cap(t: Tcb, pc: u64) -> Result<Cap, Status> {
    lookup(t, pc).map(|(_, c)| c)
}

/// A pager call's result: x0 its status, x1 and x2 its masks.
fn masks(t: Tcb, r: kvm::pager::CallResult) {
    match r {
        Ok((s, m)) => results(t, s, [m.done, m.other, 0]),
        Err(s) => set_status(t, s),
    }
}

/// SUPPLY: fills the pending pages of `count` pages from `first` of the
/// object whose pager capability is at `pc`, from the caller's own pages at
/// `src` (K43): x1 the pages supplied, x2 the pages not pending, as masks.
/// It helps a long operation on the range first, and is made again from
/// its `SVC` only if that help is preempted.
pub fn supply<P: Pending>(
    t: Tcb,
    pc: u64,
    first: u64,
    count: u64,
    src: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = pager_cap(t, pc).and_then(|c| own_space(t).map(|s| (c, s)));
    match r {
        Ok((cap, space)) => masks(
            t,
            kvm::pager::supply(&mut KStore, &cap, space, first, count, src, budget)?,
        ),
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// FAIL: fails the pending pages of the range with the error key in
/// `key`, five big-endian words of eight octets (K74): x1 the pages
/// failed, x2 the pages not pending.
pub fn fail<P: Pending>(
    t: Tcb,
    pc: u64,
    first: u64,
    count: u64,
    key: &[u64; 5],
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let k = match kvm::args::fail_key(key, &kmsg::FAULT_INTERFACE) {
        Ok(k) => k,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    match pager_cap(t, pc) {
        Ok(cap) => masks(
            t,
            kvm::pager::fail(&mut KStore, &cap, first, count, &k, budget)?,
        ),
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// READ_AHEAD: marks the range's absent pages pending, with no request,
/// for a later Supply (ADR 0057, rule 7): x1 the pages marked, x2 the
/// pages skipped for want of memory.
pub fn read_ahead<P: Pending>(
    t: Tcb,
    pc: u64,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    match pager_cap(t, pc) {
        Ok(cap) => masks(
            t,
            kvm::pager::read_ahead(&mut KStore, &cap, first, count, budget)?,
        ),
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// QUERY: x1 the dirty, x2 the accessed and x3 the resident pages of the
/// range, as masks; with `flags` bit 0, the accessed bits are cleared, a
/// long operation whose result a call made again collects (K48).
pub fn query<P: Pending>(
    t: Tcb,
    pc: u64,
    first: u64,
    count: u64,
    flags: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let clear = match kvm::args::query_flags(flags) {
        Ok(c) => c,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    match pager_cap(t, pc) {
        Ok(cap) => match kvm::pager::query(&mut KStore, &cap, first, count, clear, budget)? {
            Ok(q) => results(t, Status::Ok, [q.dirty, q.accessed, q.resident]),
            Err(s) => set_status(t, s),
        },
        Err(s) => set_status(t, s),
    }
    Ok(())
}

/// CLEAN and EVICT: the long operations on a range of the object whose
/// pager capability is at `pc` (ADR 0057, rule 8; K45, K48), made again
/// from their `SVC` after [`Preempted`].
pub fn clean_or_evict<P: Pending>(
    t: Tcb,
    evict: bool,
    pc: u64,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let cap = match pager_cap(t, pc) {
        Ok(c) => c,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    let r = if evict {
        kvm::pager::evict(&mut KStore, &cap, first, count, budget)?
    } else {
        kvm::pager::clean(&mut KStore, &cap, first, count, budget)?
    };
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}

/// CLONE: a copy-on-write clone of `pages` pages from `offset` of the
/// memory object at `src`, made from the RAM untyped capability at `ut`,
/// into the slot at `dst` (ADR 0057, rule 4; K47): a snapshot of an
/// anonymous object, which needs the write right and the untyped memory of
/// its job or a descendant's, or a read-through clone of a pager-backed or
/// boot object, which needs the read right and keeps a read-only copy of
/// the capability at `src` in the clone's slot 1, so revoking it cuts the
/// read-through (K78). Every check comes first. A
/// snapshot's copy of the source's entries is long: made again from its
/// `SVC`, the call finds its destination holding the clone it made, checks
/// everything again, and goes on (`kvm::clone::continue_clone`). A clone
/// whose jobs can't pay is left destroyed, with "no memory", for the
/// caller to delete.
pub fn clone<P: Pending>(
    t: Tcb,
    src: u64,
    ut: u64,
    offset: u64,
    pages: u64,
    dst: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let r = (|| -> Result<(SlotRef, Cap, SlotRef, kvm::clone::Plan), Status> {
        // The presented slot, whose capability the clone's copy of its
        // root's derives from, for a clone of a pager-backed or boot
        // object (K78).
        let (ss, _) = lookup(t, src)?;
        let (us, ucap) = lookup(t, ut)?;
        if !matches!(ucap, Cap::Untyped { device: false, .. }) {
            return Err(Status::WrongKind);
        }
        let job = KStore.job_of_untyped(&ucap);
        let plan = kvm::clone::check(&KStore, ss, job, offset, pages)?;
        let ds = kcap::lookup::lookup_slot(&DirectSlots, t.slot_cap(1), dst, 64)
            .map_err(|_| Status::InvalidCapability)?;
        Ok((us, ucap, ds, plan))
    })();
    let (us, ucap, ds, plan) = match r {
        Ok(x) => x,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    let status = match crate::cap::cap(ds) {
        // Made again: the clone this call made, checked again above.
        Cap::MemoryObject {
            ptr, binding: None, ..
        } if kvm::clone::is_clone_of(&KStore, Obj(ptr), plan.source, offset, pages) => {
            kvm::clone::continue_clone(&mut KStore, plan.source, Obj(ptr), offset, pages, budget)?
        }
        Cap::Null => {
            if let Err(s) = retype_into(us, ObjectType::MemoryObject, ds, budget)? {
                set_status(t, s);
                return Ok(());
            }
            let Some((ptr, _)) = crate::cap::cap(ds).object() else {
                set_status(t, Status::InvalidArgument);
                return Ok(());
            };
            let job = KStore.job_of_untyped(&ucap);
            kvm::clone::start(&mut KStore, Obj(ptr), &plan, job, offset, pages, budget)?
        }
        _ => Status::Busy,
    };
    set_status(t, status);
    Ok(())
}

/// DECOMMIT: drops `count` pages from `first` of the anonymous memory
/// object at `mo`, a clone included, which needs the write right (ADR
/// 0057, rule 8; K45): a long operation, made again from its `SVC`.
pub fn decommit<P: Pending>(
    t: Tcb,
    mo: u64,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Preempted> {
    let cap = match lookup(t, mo) {
        Ok((_, c)) => c,
        Err(s) => {
            set_status(t, s);
            return Ok(());
        }
    };
    let r = kvm::clone::decommit(&mut KStore, &cap, first, count, budget)?;
    super::reap();
    set_status(t, r.err().unwrap_or(Status::Ok));
    Ok(())
}
