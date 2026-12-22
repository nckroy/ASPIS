// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the in-QEMU tests share for memory objects (test builds only):
//! feeding the root job's pool, making memory objects in a [`Scratch`],
//! mapping them, and faulting their pages in from the kernel's side, as a
//! thread's first access would.
//!
//! The pool, the root job's free pages, is fed once, with one free RAM
//! piece of 8 MiB or more given to the node's store, which stays in it for
//! good, as the root server's JOB_GIVE_ROOT would (C16). Each scratch
//! records the pool's charges when it is made and checks, when it
//! finishes, that every page went back.

use super::pool;
use super::store::KStore;
use crate::cap::testkit::{Scratch, base, free_piece};
use crate::cap::{self, budget};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::preempt::Preempted;
use kipc::msg::Status;
use kmem::untyped::ObjectType;
use kvm::fault::{Access, Outcome};
use kvm::job::{Charges, JobMem};
use kvm::mapping::MapArgs;
use kvm::object::{self, Kind};
use kvm::{Obj, space};

/// The size of the piece the pool is fed: 2^23 bytes.
pub const POOL_BITS: u8 = 23;

/// Read, read-write, read-execute: Map's rights words.
pub const R: u64 = 1;
pub const RW: u64 = 3;
pub const RX: u64 = 5;

/// The fetch timeout the tests' mappings name: the largest.
pub const TIMEOUT: u64 = kvm::MAX_TIMEOUT;

/// Feeds the pool, if nothing has yet. Since C17b the boot gives the store
/// one piece of at least 2^23 bytes when there is a root server, as a test
/// image always has (K04), so the tests share it, and compare the root
/// job's accounts against a baseline, never an absolute count.
pub fn ensure_pool() {
    if pool::pieces() == 0 {
        let p = free_piece(false, POOL_BITS);
        let given = loop {
            match pool::give_piece(p, &mut budget()) {
                Ok(r) => break r,
                Err(Preempted) => continue,
            }
        };
        given.unwrap_or_else(|e| panic!("can't feed the pool: {e:?}"));
    }
}

/// What is charged to the root job now.
pub fn charges() -> Charges {
    KStore.charged(pool::root_job())
}

/// Makes one object of type `ty` from `ut` into the empty slot `s`.
fn retype_one(ut: SlotRef, ty: ObjectType, s: SlotRef) -> Result<(), Status> {
    loop {
        match super::syscall::retype_into(ut, ty, s, &mut budget()) {
            Ok(r) => return r,
            Err(Preempted) => continue,
        }
    }
}

/// An anonymous memory object of `pages` pages, made from the scratch's
/// RAM piece, of the root job, with every right.
pub fn anonymous(sc: &mut Scratch, pages: u64) -> SlotRef {
    let s = sc.take();
    retype_one(sc.ram, ObjectType::MemoryObject, s)
        .unwrap_or_else(|e| panic!("can't make a memory object: {e:?}"));
    object::create(
        &mut KStore,
        Obj(base(s)),
        Kind::Anonymous,
        pages,
        pool::root_job(),
    );
    s
}

/// A device memory object of `2^bits` bytes, from the scratch's device
/// piece.
pub fn device(sc: &mut Scratch, bits: u8) -> SlotRef {
    let s = sc.take();
    let d = sc.dev();
    retype_one(d, ObjectType::DeviceMemory(bits), s)
        .unwrap_or_else(|e| panic!("can't make a device memory object: {e:?}"));
    s
}

/// Maps `pages` pages of the object in `mo`, from page `offset`, at `va` of
/// the space in `space`, with `rights` and the largest fetch timeout.
pub fn map(
    mo: SlotRef,
    space: SlotRef,
    va: u64,
    offset: u64,
    pages: u64,
    rights: u64,
) -> Result<(), Status> {
    let a = MapArgs {
        va,
        offset,
        pages,
        rights,
        timeout: TIMEOUT,
    };
    kvm::mapping::map(&mut KStore, mo, &cap::cap(space), &a).map(|_| ())
}

/// Unmaps `pages` pages from `va` of the space in `space`, to the end.
pub fn unmap(space: SlotRef, va: u64, pages: u64) -> Result<(), Status> {
    let c = cap::cap(space);
    loop {
        let r = kvm::mapping::unmap(&mut KStore, &c, va, pages, &mut budget());
        super::reap();
        if let Ok(r) = r {
            return r;
        }
    }
}

/// The address space's object, from its capability's slot.
pub fn space_of(space: SlotRef) -> u64 {
    match cap::cap(space) {
        Cap::AddressSpace { base, .. } => base,
        c => panic!("{c:x?} isn't an address space"),
    }
}

/// Faults `access` at `va` of the space in `space` from the kernel's side,
/// as a thread's first access there would (`kvm::fault::resolve`).
pub fn touch(space: SlotRef, va: u64, access: Access) -> Outcome {
    kvm::fault::resolve(&mut KStore, space_of(space), va, access)
}

/// [`touch`], which must map the page.
pub fn fault_in(space: SlotRef, va: u64, access: Access) {
    match touch(space, va, access) {
        Outcome::Mapped | Outcome::Spurious => {}
        o => panic!("the fault at {va:#x} came to {o:?}"),
    }
}

/// The frame of page `page` of the anonymous object in `mo`, taking it
/// from the pool if the object has none yet.
pub fn page(mo: SlotRef, page: u64) -> u64 {
    let o = Obj(base(mo));
    object::anonymous_page(&mut KStore, o, pool::root_job(), page)
        .unwrap_or_else(|e| panic!("no frame for page {page}: {e:?}"))
}

/// The resident frame of page `page` of the object in `mo`, if any.
pub fn frame(mo: SlotRef, page: u64) -> Option<u64> {
    let o = Obj(base(mo));
    let r = object::read(&KStore, o)?;
    object::resident_frame(&KStore, &r, page)
}

/// How many live mappings the space in `space` holds.
pub fn mappings(space: SlotRef) -> usize {
    let sp = space_of(space);
    let mut n = 0;
    let mut at = space::first(&KStore, sp);
    while let Some(m) = at {
        if !kvm::mapping::read(&KStore, m).flags.dying {
            n += 1;
        }
        at = space::next(&KStore, m);
    }
    n
}

/// Checks the space in `space` with `kvm::check`.
pub fn check(space: SlotRef) {
    kvm::check::space(&KStore, space_of(space))
        .unwrap_or_else(|e| panic!("space {:#x}: {e:?}", space_of(space)));
}

/// A pager-backed memory object of `pages` pages of the root job, backed
/// by the endpoint in `ep`, with the default fetch timeout `timeout`: the
/// slot of its pager capability (ADR 0057, rule 5).
pub fn pager_object(sc: &mut Scratch, pages: u64, ep: SlotRef, timeout: u64) -> SlotRef {
    let s = sc.take();
    retype_one(sc.ram, ObjectType::PagerObject, s)
        .unwrap_or_else(|e| panic!("can't make a pager-backed object: {e:?}"));
    let o = Obj(base(s));
    object::create(&mut KStore, o, Kind::PagerBacked, pages, pool::root_job());
    let mut r = object::read(&KStore, o).expect("made");
    r.param = timeout;
    object::write(&mut KStore, o, &r);
    kcap::ops::bind_copy(
        &mut crate::cap::DirectSlots,
        ep,
        SlotRef(o.0 + 0x20),
        kcap::cap::Binding::PagerEndpoint,
    )
    .unwrap_or_else(|e| panic!("can't bind the pager endpoint: {e:?}"));
    s
}

/// A memory-object capability derived from the pager capability in `pc`,
/// with every right it has.
pub fn derive(sc: &mut Scratch, pc: SlotRef) -> SlotRef {
    let s = sc.take();
    kcap::ops::derive_memory_object(
        &mut crate::cap::DirectSlots,
        pc,
        s,
        kcap::rights::Rights::ALL,
    )
    .unwrap_or_else(|e| panic!("can't derive a memory object: {e:?}"));
    s
}

/// [`map`], with the fetch timeout `timeout`.
pub fn map_t(
    mo: SlotRef,
    space: SlotRef,
    va: u64,
    offset: u64,
    pages: u64,
    rights: u64,
    timeout: u64,
) -> Result<(), Status> {
    let a = MapArgs {
        va,
        offset,
        pages,
        rights,
        timeout,
    };
    kvm::mapping::map(&mut KStore, mo, &cap::cap(space), &a).map(|_| ())
}

/// The memory object a capability in `s` names.
pub fn obj(s: SlotRef) -> Obj {
    Obj(base(s))
}

/// [`anonymous`], made from the untyped capability in `ut`.
pub fn anonymous_from(sc: &mut Scratch, ut: SlotRef, pages: u64) -> SlotRef {
    let s = sc.take();
    retype_one(ut, ObjectType::MemoryObject, s)
        .unwrap_or_else(|e| panic!("can't make a memory object: {e:?}"));
    object::create(
        &mut KStore,
        Obj(base(s)),
        Kind::Anonymous,
        pages,
        pool::root_job(),
    );
    s
}

/// The capability address, from the root CNode, of the untyped piece in
/// `s`, a slot of one of the boot untyped CNodes (as a scratch's `ram`
/// and `dev` are), for a decoded call that names it.
pub fn untyped_address(s: SlotRef) -> u64 {
    use crate::cap::boot as cboot;
    for r in cboot::FIRST_UNTYPED_CNODE..cboot::FIRST_UNTYPED_CNODE + cboot::UNTYPED_CNODES as u64 {
        let Cap::CNode { ptr, radix, .. } = cap::cap(cboot::root_slot(r)) else {
            continue;
        };
        let end = ptr + (kcap::SLOT_SIZE << radix);
        if (ptr..end).contains(&s.0) {
            return cboot::address(r, (s.0 - ptr) >> kcap::SLOT_BITS);
        }
    }
    panic!("slot {:#x} isn't in a boot untyped CNode", s.0)
}
