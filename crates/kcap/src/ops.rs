// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability operations C11 provides to the kernel: copy, mint,
//! mutate, move, retype through untyped capabilities, the kernel's frame
//! bindings and identify, and C15's memory-object bindings, a read-through
//! clone's copy of its root's capability among them, and its clones'
//! copies beside it (K78), and the derive of memory-object capabilities
//! from a pager capability (ADR 0049; kernel specification, "Capability
//! spaces and lookup", "Derivation and revocation", "Kernel bindings that
//! hold capabilities").
//!
//! C11 has no threads, so no system call reaches these yet. C12 and C14
//! decode invocations and call them with slots found by [`crate::lookup`].
//! C13b adds the interrupt handler's capability, and the ITS's tables and
//! devices, which only the kernel makes. C16 adds the job, which only the
//! kernel's make-child operation makes ([`retype_job`]); a job's untyped
//! piece, a binding made from its giver's untyped capability as seL4
//! copies one ([`bind_piece`]); and the thread and child-job capabilities
//! a job's listing yields, siblings inserted before the object's anchor
//! ([`list_thread`], [`list_job`]). C17a adds the mapping copy of the
//! kernel interface library's code, kept under the library's original
//! rather than under the capability presented to Map
//! ([`bind_mapping_copy_under`]).
//! C20a adds the SMMUv3's tables and devices, which only the kernel makes, and
//! a narrower copy of a device-control capability
//! ([`narrow_device_control`]).
//! Each checks everything before it changes anything, except where it says
//! otherwise.

use kmem::untyped::{ObjectType, RetypeError, Untyped};

use crate::cap::{
    Binding, Cap, FrameSize, ItsRole, Kind, LOG_BADGE_BITS, MAX_JOB_PIECE_BITS, Piece, SmmuRole,
    guard_ok,
};
use crate::derive::{DeriveError, derive};
use crate::mdb::{self, InsertError};
use crate::preempt::{Budget, Pending, Preempted};
use crate::rights::Rights;
use crate::slot::{self, Mem};
use crate::{RETYPE_FAN_OUT, SlotRef};

/// Why an operation failed. Unless it is [`Error::Preempted`], nothing was
/// changed. Names are internal until K30.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The source slot is empty.
    Empty,
    /// The destination slot isn't empty.
    DestNotEmpty,
    /// The source and the destination are the same slot.
    SameSlot,
    /// The capability can't be derived (a zombie, or untyped memory with
    /// children), or derived beside a capability that has children, or
    /// moved (a zombie or a binding).
    NotDerivable,
    /// The capability would sit deeper than the tree allows.
    TooDeep,
    /// Data that the capability's kind doesn't take, or out of range: a
    /// badge on anything but an unbadged endpoint, a badge of 0, a guard
    /// that doesn't fit.
    InvalidData,
    /// The capability is of the wrong kind for the operation.
    WrongKind,
    /// Retype can't make that type through a capability: a page table, or
    /// an ITS table or ITS device, which only the kernel makes (C13b).
    BadType,
    /// Destination slots outside the CNode, or more than the fan-out limit.
    BadRange,
    /// A right the operation needs is missing.
    MissingRight,
    /// The untyped memory isn't where the operation needs it.
    BadRegion,
    /// Something still derives from the untyped capability, so its piece
    /// can't be reset.
    InUse,
    /// The untyped memory refused the retype.
    Retype(RetypeError),
    /// Stopped at a preemption point, with progress recorded. Call again.
    Preempted,
}

impl From<DeriveError> for Error {
    fn from(e: DeriveError) -> Error {
        match e {
            DeriveError::Empty => Error::Empty,
            DeriveError::NotDerivable => Error::NotDerivable,
        }
    }
}

impl From<InsertError> for Error {
    fn from(e: InsertError) -> Error {
        match e {
            InsertError::TooDeep => Error::TooDeep,
            InsertError::HasChildren => Error::NotDerivable,
            InsertError::Unrelated => Error::WrongKind,
        }
    }
}

impl From<RetypeError> for Error {
    fn from(e: RetypeError) -> Error {
        Error::Retype(e)
    }
}

impl From<Preempted> for Error {
    fn from(_: Preempted) -> Error {
        Error::Preempted
    }
}

/// The data a mint may change, as seL4's `updateCapData`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintData {
    /// Nothing but the rights.
    None,
    /// A badge for a copy of an unbadged endpoint or, since C19a, of an
    /// unbadged log-ring capability, where it is below
    /// 2^[`LOG_BADGE_BITS`]. A badge is set once (ADR 0049, rule 3), and 0
    /// means unbadged, so it must not be 0.
    Badge(u64),
    /// A CNode's guard.
    Guard(Guard),
}

/// A CNode capability's guard: `size` bits of `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guard {
    pub size: u8,
    pub value: u64,
}

fn check_dest<M: Mem>(mem: &M, src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    if src == dst {
        return Err(Error::SameSlot);
    }
    if !slot::is_empty(mem, dst) {
        return Err(Error::DestNotEmpty);
    }
    Ok(())
}

fn check_depth<M: Mem>(mem: &M, parent: SlotRef) -> Result<(), Error> {
    if slot::read(mem, parent).depth == slot::MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    Ok(())
}

/// Inserts a derived capability as a child of the one in `src`. A copy of
/// untyped memory marks its source full, as seL4's `setUntypedCapAsFull`, so
/// two capabilities to one piece never hand out the same memory.
pub(crate) fn insert_derived<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    new: Cap,
) -> Result<(), Error> {
    mdb::insert_child(mem, src, dst, new)?;
    let source = slot::cap(mem, src);
    if let Cap::Untyped { bits, .. } = source
        && source.same_object(&new)
    {
        slot::set_cap(mem, src, source.with_watermark(1 << bits));
    }
    Ok(())
}

/// Copies the capability in `src` into the empty slot `dst`, with every
/// right it has, as a child of it.
pub fn copy<M: Mem>(mem: &mut M, src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    mint(mem, src, dst, Rights::ALL, MintData::None)
}

/// Copies the capability in `src` into the empty slot `dst`, as a child of
/// it, with its rights masked by `rights` (ADR 0049, rule 2: a copy may drop
/// rights, never add them) and `data` applied.
pub fn mint<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    rights: Rights,
    data: MintData,
) -> Result<(), Error> {
    check_dest(mem, src, dst)?;
    let cap = slot::cap(mem, src);
    let new = derive(&cap, mdb::has_children(mem, src))?.masked(rights);
    let new = match (data, new) {
        (MintData::None, c) => c,
        (
            MintData::Badge(b),
            Cap::Endpoint {
                ptr,
                rights,
                badge: 0,
                binding,
            },
        ) if b != 0 => Cap::Endpoint {
            ptr,
            rights,
            badge: b,
            binding,
        },
        (MintData::Badge(b), Cap::LogRing { rights, badge: 0 })
            if b != 0 && b >> LOG_BADGE_BITS == 0 =>
        {
            Cap::LogRing { rights, badge: b }
        }
        (MintData::Guard(g), c) => with_guard(c, g)?,
        _ => return Err(Error::InvalidData),
    };
    check_depth(mem, src)?;
    insert_derived(mem, src, dst, new)
}

fn with_guard(cap: Cap, g: Guard) -> Result<Cap, Error> {
    match cap {
        Cap::CNode { ptr, radix, .. } if guard_ok(radix, g.size, g.value) => Ok(Cap::CNode {
            ptr,
            radix,
            guard_size: g.size,
            guard: g.value,
        }),
        _ => Err(Error::InvalidData),
    }
}

/// Moves the CNode capability in `src` into the empty slot `dst`, with a new
/// guard, keeping its place in the tree. As in seL4, mutate changes only
/// data that preserving a capability allows: a CNode's guard. A badge is set
/// only by [`mint`].
pub fn mutate<M: Mem>(mem: &mut M, src: SlotRef, dst: SlotRef, guard: Guard) -> Result<(), Error> {
    check_dest(mem, src, dst)?;
    let new = match slot::cap(mem, src) {
        Cap::Null => return Err(Error::Empty),
        c @ Cap::CNode { .. } => with_guard(c, guard)?,
        _ => return Err(Error::InvalidData),
    };
    mdb::move_slot(mem, src, dst);
    slot::set_cap(mem, dst, new);
    Ok(())
}

/// Moves the capability in `src` into the empty slot `dst`, keeping its
/// place in the tree. A zombie and a binding never move (module docs of
/// [`crate::delete`]), and neither does an ITS table or an SMMU
/// table, which the kernel finds in its own slot (C13b, K40; C20a, K85).
pub fn move_cap<M: Mem>(mem: &mut M, src: SlotRef, dst: SlotRef) -> Result<(), Error> {
    check_dest(mem, src, dst)?;
    let cap = slot::cap(mem, src);
    if cap.is_null() {
        return Err(Error::Empty);
    }
    if cap.is_zombie() || cap.is_binding() || cap.is_hardware_table() {
        return Err(Error::NotDerivable);
    }
    mdb::move_slot(mem, src, dst);
    Ok(())
}

/// The kind and rights of a capability, for identify (ADR 0047, rule 3). An
/// empty slot and a zombie are [`Kind::Null`]; untyped and CNode
/// capabilities carry no rights. It reports no badge and no ID (ADR 0050,
/// rule 1).
pub const fn identify(cap: &Cap) -> (Kind, Rights) {
    (cap.kind(), cap.rights())
}

/// The capability retype gives an object of type `ty` at `pa`: every right,
/// no badge, no guard, an empty watermark. A smaller untyped piece is of
/// `job`, its parent's job (C16).
fn new_cap(ty: ObjectType, pa: u64, device: bool, job: u64) -> Option<Cap> {
    let frame = |size| Cap::Frame {
        base: pa,
        size,
        device,
        rights: Rights::ALL,
        binding: None,
    };
    Some(match ty {
        // A piece larger than a job's names none, and is the root job's:
        // only the root job holds one (C16; K04).
        ObjectType::Untyped(bits) => Cap::Untyped {
            base: pa,
            bits,
            device,
            watermark: 0,
            job: if bits <= MAX_JOB_PIECE_BITS { job } else { 0 },
            piece: None,
        },
        ObjectType::Frame4K => frame(FrameSize::Small),
        ObjectType::Frame2M => frame(FrameSize::Large),
        ObjectType::Frame1G => frame(FrameSize::Huge),
        ObjectType::AddressSpace => Cap::AddressSpace {
            base: pa,
            rights: Rights::ALL,
        },
        ObjectType::CNode(radix) => Cap::CNode {
            ptr: pa,
            radix,
            guard_size: 0,
            guard: 0,
        },
        ObjectType::Endpoint => Cap::Endpoint {
            ptr: pa,
            rights: Rights::ALL,
            badge: 0,
            binding: None,
        },
        ObjectType::Thread => Cap::Thread {
            ptr: pa,
            rights: Rights::ALL,
        },
        ObjectType::SchedContext(bits) => Cap::SchedContext {
            ptr: pa,
            bits,
            binding: None,
        },
        ObjectType::Reply => Cap::Reply {
            ptr: pa,
            rights: Rights::ALL,
        },
        ObjectType::Eventcount => Cap::Eventcount {
            ptr: pa,
            rights: Rights::ALL,
            binding: None,
            set_bits: 0,
        },
        ObjectType::WaitSet(bits) => Cap::WaitSet {
            ptr: pa,
            bits,
            rights: Rights::ALL,
        },
        // C15: an anonymous memory object; a pager-backed object, whose
        // retype yields the pager capability, with read and write as the
        // ceiling of what it derives (ADR 0057, rule 5); a device memory
        // object, which names device memory and has no record.
        ObjectType::MemoryObject => Cap::MemoryObject {
            ptr: pa,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        },
        ObjectType::PagerObject => Cap::Pager {
            ptr: pa,
            rights: Rights::READ.union(Rights::WRITE),
        },
        ObjectType::DeviceMemory(bits) => Cap::DeviceMemory {
            base: pa,
            bits,
            rights: Rights::ALL,
            non_cacheable: false,
            pages: 0,
            binding: None,
        },
        // Only the kernel makes these, and gives them their capabilities
        // itself: `retype_its_table` and `retype_its_device` (C13b),
        // `retype_job` (C16), and `retype_smmu_table` and
        // `retype_dma_device` (C20a).
        ObjectType::PageTable
        | ObjectType::ItsTable(_)
        | ObjectType::ItsDevice(_)
        | ObjectType::SmmuTable(_)
        | ObjectType::DmaDevice(_)
        | ObjectType::Job => {
            return None;
        }
    })
}

/// Whether a retype through a capability can make `ty`: everything but a
/// page table, an ITS or SMMU table, an ITS device and a device (C20a),
/// which only the kernel makes, and a job, which only the
/// kernel's make-child operation makes, so that every job but the root has
/// a parent (C16; ADR 0058, rule 1).
const fn retypable(ty: ObjectType) -> bool {
    !matches!(
        ty,
        ObjectType::PageTable
            | ObjectType::ItsTable(_)
            | ObjectType::ItsDevice(_)
            | ObjectType::SmmuTable(_)
            | ObjectType::DmaDevice(_)
            | ObjectType::Job
    )
}

fn untyped_of<M: Mem>(mem: &M, s: SlotRef) -> Result<Untyped, Error> {
    match slot::cap(mem, s) {
        Cap::Untyped {
            base,
            bits,
            device,
            watermark,
            ..
        } => match Untyped::from_parts(base, bits, device, watermark) {
            Some(u) => Ok(u),
            None => mem.corrupt(s),
        },
        Cap::Null => Err(Error::Empty),
        _ => Err(Error::WrongKind),
    }
}

/// Writes `u`'s watermark back into the untyped capability in `s`, keeping
/// its job and its piece role (C16).
fn store_watermark<M: Mem>(mem: &mut M, s: SlotRef, u: &Untyped) {
    let cap = slot::cap(mem, s).with_watermark(u.watermark());
    slot::set_cap(mem, s, cap);
}

/// The chunk a reset clears between preemption checks: 64 KiB, which counts
/// as 16 units.
pub const RESET_CHUNK: u64 = 64 * 1024;

/// Makes `count` objects of type `ty` from the untyped capability in `ut`,
/// and puts their capabilities in slots `first` to `first + count - 1` of
/// the CNode `dest`, each a child of `ut`: seL4's `Untyped_Retype`.
///
/// If nothing derives from `ut`, the piece is reset first and objects are
/// made from its start, as seL4 does. The reset clears from the top down in
/// [`RESET_CHUNK`]s and writes the lowered watermark back into the
/// capability after each, so a preempted retype resumes the reset where it
/// stopped ([`Error::Preempted`]). Otherwise objects are made from the
/// watermark. Everything is checked before the reset, so no other error
/// leaves a change behind.
pub fn retype<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    ty: ObjectType,
    dest: &Cap,
    first: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<(), Error> {
    untyped_of(mem, ut)?;
    if !retypable(ty) {
        return Err(Error::BadType);
    }
    let Cap::CNode { ptr, radix, .. } = *dest else {
        return Err(Error::WrongKind);
    };
    if count == 0 {
        return Err(Error::Retype(RetypeError::ZeroCount));
    }
    let end = first.checked_add(count).ok_or(Error::BadRange)?;
    if count > RETYPE_FAN_OUT || end > 1 << radix {
        return Err(Error::BadRange);
    }
    let slots = (first..end).map(|i| SlotRef(ptr).offset(i));
    let job = slot::cap(mem, ut).untyped_job().unwrap_or(0);
    retype_slots(mem, ut, ty, slots, count, budget, |pa, device| {
        new_cap(ty, pa, device, job)
    })
}

/// Retype's work once its type and destination are checked: makes `count`
/// objects of type `ty` from `ut` into the empty slots `slots`, with the
/// capabilities `make` gives for each object's address, each a child of
/// `ut`.
fn retype_slots<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    ty: ObjectType,
    slots: impl Iterator<Item = SlotRef> + Clone,
    count: u64,
    budget: &mut Budget<P>,
    make: impl Fn(u64, bool) -> Option<Cap>,
) -> Result<(), Error> {
    let mut u = untyped_of(mem, ut)?;
    for s in slots.clone() {
        if s == ut || !slot::is_empty(mem, s) {
            return Err(Error::DestNotEmpty);
        }
    }
    check_depth(mem, ut)?;
    let reset = !mdb::has_children(mem, ut);
    // Check that the objects fit, as they will after any reset.
    let mut trial = if reset {
        Untyped::new(u.base(), u.bits(), u.is_device()).ok_or(Error::BadRegion)?
    } else {
        u
    };
    trial.retype(ty, count)?;
    if reset {
        u = reset_piece(mem, ut, u, budget)?;
    }
    let base = u.retype(ty, count)?;
    store_watermark(mem, ut, &u);
    let size = 1u64 << ty.size_bits();
    for (i, s) in slots.enumerate() {
        let Some(cap) = make(base + i as u64 * size, u.is_device()) else {
            return Err(Error::BadType);
        };
        insert_derived(mem, ut, s, cap)?;
    }
    Ok(())
}

/// Makes one of the ITS's shared tables, of `2^bits` bytes, from the
/// untyped capability in `ut`, into the empty slot `dst` of the kernel's
/// own page, which no lookup reaches, as a child of `ut` (C13b; K38 and
/// K40). It is a retype like any other: it resets the piece first if
/// nothing derives from `ut`, and may stop at a preemption point with its
/// progress in the watermark. A revocation steps past the table, so the
/// piece is never reset while the ITS uses it. Returns its capability.
pub fn retype_its_table<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    role: ItsRole,
    bits: u8,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Cap, Error> {
    let ty = ObjectType::ItsTable(bits);
    retype_slots(
        mem,
        ut,
        ty,
        core::iter::once(dst),
        1,
        budget,
        |ptr, device| (!device).then_some(Cap::ItsTable { ptr, bits, role }),
    )?;
    Ok(slot::cap(mem, dst))
}

/// Makes an ITS device of `2^bits` bytes from the untyped capability in
/// `ut` into the empty slot `dst`, as a child of `ut` (C13b), for an MSI
/// request through the ITS. Returns its capability.
pub fn retype_its_device<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    bits: u8,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Cap, Error> {
    let ty = ObjectType::ItsDevice(bits);
    retype_slots(
        mem,
        ut,
        ty,
        core::iter::once(dst),
        1,
        budget,
        |ptr, device| (!device).then_some(Cap::ItsDevice { ptr, bits }),
    )?;
    Ok(slot::cap(mem, dst))
}

/// Makes one of the SMMUv3's shared tables, of `2^bits` bytes, from the
/// untyped capability in `ut`, into the empty slot `dst` of the kernel's
/// own page, as [`retype_its_table`] makes one of the ITS's (C20a; ADR 0075,
/// rule 2; K85): a child of `ut`, which a revocation steps past. Returns its
/// capability.
pub fn retype_smmu_table<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    role: SmmuRole,
    bits: u8,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Cap, Error> {
    let ty = ObjectType::SmmuTable(bits);
    retype_slots(
        mem,
        ut,
        ty,
        core::iter::once(dst),
        1,
        budget,
        |ptr, device| (!device).then_some(Cap::SmmuTable { ptr, bits, role }),
    )?;
    Ok(slot::cap(mem, dst))
}

/// Makes a device of `2^bits` bytes from the untyped capability in `ut` into
/// the empty slot `dst`, as a child of `ut` (C20a; ADR 0075, rule 3). The
/// kernel has checked the requester ID against a device-control capability;
/// the device isn't that capability's child. Its slots are zero, so empty.
/// Returns its capability.
pub fn retype_dma_device<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    bits: u8,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Cap, Error> {
    let ty = ObjectType::DmaDevice(bits);
    retype_slots(
        mem,
        ut,
        ty,
        core::iter::once(dst),
        1,
        budget,
        |ptr, device| (!device).then_some(Cap::Device { ptr, bits }),
    )?;
    Ok(slot::cap(mem, dst))
}

/// Copies the device-control capability in `src` into the empty slot `dst`,
/// as a child of it, for the requester IDs `first` to `last` alone (C20a;
/// ADR 0075, rule 3). The range must lie within the source's, so a holder
/// only ever gives away less than it has. Returns the new capability.
pub fn narrow_device_control<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    first: u32,
    last: u32,
) -> Result<Cap, Error> {
    check_dest(mem, src, dst)?;
    match slot::cap(mem, src) {
        Cap::DeviceControl { first: f, last: l } => {
            if first > last || first < f || last > l {
                return Err(Error::InvalidData);
            }
        }
        Cap::Null => return Err(Error::Empty),
        _ => return Err(Error::WrongKind),
    }
    check_depth(mem, src)?;
    let cap = Cap::DeviceControl { first, last };
    insert_derived(mem, src, dst, cap)?;
    Ok(cap)
}

/// Makes a job's 2 KiB record from the untyped capability in `ut` into the
/// empty slot `dst`, as a child of `ut`, with every right (C16; ADR 0058,
/// rule 1): the make-child operation's retype, which the kernel calls once
/// it has checked that `ut` is the parent job's. It is a retype like any
/// other: it resets the piece first if nothing derives from `ut`, and may
/// stop at a preemption point with its progress in the watermark. Device
/// memory never holds a record. Returns its capability.
pub fn retype_job<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    dst: SlotRef,
    budget: &mut Budget<P>,
) -> Result<Cap, Error> {
    retype_slots(
        mem,
        ut,
        ObjectType::Job,
        core::iter::once(dst),
        1,
        budget,
        |ptr, device| {
            (!device).then_some(Cap::Job {
                ptr,
                rights: Rights::ALL,
            })
        },
    )?;
    Ok(slot::cap(mem, dst))
}

/// Puts a capability to the interrupt handler whose entry is at `entry`
/// into the empty slot `dst`, as a child of the interrupt control
/// capability in `control` (C13b; ADR 0055, rule 1), as seL4's
/// `IRQControl_Get` inserts its handler capability. The kernel has checked
/// the interrupt, and its entry is free or, on the ITS path, already live;
/// an SPI's or a GICv2m handler's entry is written live by the caller once
/// the capability is issued, so a refusal leaves it free. Nothing of the
/// entry but its address is read. Returns the capability.
pub fn issue_handler<M: Mem>(
    mem: &mut M,
    control: SlotRef,
    entry: u64,
    dst: SlotRef,
) -> Result<Cap, Error> {
    check_dest(mem, control, dst)?;
    match slot::cap(mem, control) {
        Cap::IrqControl => {}
        Cap::Null => return Err(Error::Empty),
        _ => return Err(Error::WrongKind),
    }
    let cap = Cap::IrqHandler { ptr: entry };
    if !cap.is_valid() {
        return Err(Error::InvalidData);
    }
    check_depth(mem, control)?;
    mdb::insert_child(mem, control, dst, cap)?;
    Ok(cap)
}

/// Clears what was retyped from the piece `u`, whose capability is in `ut`,
/// from the top down in [`RESET_CHUNK`]s, writing the lowered watermark back
/// into the capability after each, as seL4's `resetUntypedCap` does.
fn reset_piece<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    mut u: Untyped,
    budget: &mut Budget<P>,
) -> Result<Untyped, Error> {
    u.begin_reset();
    store_watermark(mem, ut, &u);
    while let Some((pa, len)) = u.reset_step(RESET_CHUNK) {
        mem.clear(pa, len);
        store_watermark(mem, ut, &u);
        budget.tick(len.div_ceil(kmem::PAGE_SIZE) as u32)?;
    }
    Ok(u)
}

/// Resets the piece of the untyped capability in `ut` without making
/// anything: its used part is cleared and its watermark drops to 0, as the
/// reset at the start of [`retype`] does. It is refused with
/// [`Error::InUse`] while anything derives from `ut`.
///
/// seL4 has no such call: there a reset happens only inside a retype. In
/// ASPIS a give to the node's store is the one system call that reaches
/// this one (C19a; ADR 0074, rule 1): the store takes only untouched
/// memory, so the kernel resets a boot original with a raised watermark
/// first. The kernel's tests use it too, to leave a piece as the boot left
/// it, free and zero. C16 doesn't use it when a job's piece comes back: the
/// giver's next retype resets it, as seL4's `resetUntypedCap` does
/// ([`bind_piece`]).
///
/// On [`Error::Preempted`], call again to go on: the progress is in the
/// watermark and nowhere else, so between two calls the piece is an
/// ordinary one, partly reset, which may be retyped, moved or deleted. The
/// caller looks it up and checks it again each time.
pub fn reset<M: Mem, P: Pending>(
    mem: &mut M,
    ut: SlotRef,
    budget: &mut Budget<P>,
) -> Result<(), Error> {
    let u = untyped_of(mem, ut)?;
    if mdb::has_children(mem, ut) {
        return Err(Error::InUse);
    }
    reset_piece(mem, ut, u, budget).map(|_| ())
}

/// Takes a zeroed 4 KiB page for a translation table from the watermark of
/// the untyped capability in `ut`, with no capability of its own: C11's
/// `TableSource` (kernel specification, "Mapping and unmapping").
///
/// The piece must contain `inside`, the address space the table is for,
/// so the address space descends from it: the piece can't then be reset
/// while the address space lives, and once the address space is destroyed
/// nothing reaches the table. So tables come from the memory of whoever made
/// the address space (ADR 0048, rule 1). The kernel no longer calls it:
/// from C15 an address space's tables come from its job's free pages, and
/// from C16 those are a count over the node's store (`kjob`; kernel
/// specification, "Job memory").
pub fn take_page<M: Mem>(mem: &mut M, ut: SlotRef, inside: u64) -> Result<u64, Error> {
    let mut u = untyped_of(mem, ut)?;
    if u.is_device() || inside < u.base() || inside - u.base() >= u.size() {
        return Err(Error::BadRegion);
    }
    if !mdb::has_children(mem, ut) {
        return Err(Error::BadRegion);
    }
    let pa = u.retype(ObjectType::PageTable, 1)?;
    store_watermark(mem, ut, &u);
    Ok(pa)
}

/// Keeps a copy of the capability in `src` in a thread's slot `dst`, as the
/// thread's binding in role `role`, as a child of `src` (ADR 0049, rule 4;
/// kernel specification, "Kernel bindings that hold capabilities"): seL4's
/// `cteInsert` of a derived capability into a TCB slot. The capability must
/// be of the role's kind, and `dst` empty. The kernel checks the rights the
/// role needs first, and that `dst` is the role's slot of a thread. Returns
/// the binding.
pub fn bind_copy<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    role: Binding,
) -> Result<Cap, Error> {
    bind_as(mem, src, dst, |c| c.with_binding(role))
}

/// Keeps a copy of the eventcount capability in `src` in the empty slot
/// `dst` of a wait set of `2^set_bits` bytes, as an entry's binding, a child
/// of `src` (C14; ADR 0053, rule 4). The kernel checks the read right and
/// that `dst` is an entry's slot of the set first. Returns the binding.
pub fn bind_entry<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    set_bits: u8,
) -> Result<Cap, Error> {
    bind_as(mem, src, dst, |c| c.as_wait_set_entry(set_bits))
}

/// Keeps a copy of the memory-object or device-memory capability in `src`
/// in the empty slot `dst`, the first 32 bytes of a mapping record, as the
/// mapping's binding, a child of `src` (C15; ADR 0057, rule 3; kernel
/// specification K07). The kernel checks the rights the mapping needs
/// first. Returns the binding.
pub fn bind_mapping_copy<M: Mem>(mem: &mut M, src: SlotRef, dst: SlotRef) -> Result<Cap, Error> {
    bind_as(mem, src, dst, |c| c.with_binding(Binding::Mapping))
}

/// Keeps a copy of the memory-object capability in `parent`, with its
/// rights masked by `rights`, in the empty slot `dst`, the first 32 bytes
/// of a mapping record, as the mapping's binding, a child of `parent`
/// rather than of the capability presented to Map (C17a; ADR 0059, rule 3;
/// ADR 0049, rule 4).
///
/// The kernel calls it only for an address space's executable mapping of
/// the kernel interface library, with `parent` the library's original,
/// which the kernel holds in a slot no lookup reaches, and `rights` the
/// presented capability's. So no revocation a process can make reaches the
/// copy, and only the address space's destruction removes the mapping, as
/// rule 3 requires: the third of ADR 0049, rule 4's recorded exceptions.
/// Masking only drops rights (ADR 0049, rule 2). Fails as
/// [`bind_mapping_copy`] does, with nothing changed. Returns the binding.
pub fn bind_mapping_copy_under<M: Mem>(
    mem: &mut M,
    parent: SlotRef,
    rights: Rights,
    dst: SlotRef,
) -> Result<Cap, Error> {
    bind_as(mem, parent, dst, |c| {
        c.masked(rights).with_binding(Binding::Mapping)
    })
}

/// Keeps a copy of the memory-object capability in `src` in a thread's
/// slot 7, `dst`, as its IPC buffer's binding, with the buffer's page
/// `page` in the object, a child of `src` (C15; kernel specification K29).
/// Returns the binding.
pub fn bind_ipc_buffer<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    page: u64,
) -> Result<Cap, Error> {
    bind_as(mem, src, dst, |c| c.as_ipc_buffer(page))
}

/// Keeps a read-only copy of the memory-object capability in `src` in the
/// empty slot `dst`, slot 1 of a read-through clone, as the clone's
/// binding to its root, a child of `src` at one level deeper (C15; ADR
/// 0049, rule 4; ADR 0057, rule 4; kernel specification K78). `src` is the
/// capability presented to Clone. Fails with [`Error::WrongKind`] for
/// anything but a memory object with the read right,
/// [`Error::DestNotEmpty`] or [`Error::TooDeep`], with nothing changed.
/// Returns the binding.
pub fn bind_read_through<M: Mem>(mem: &mut M, src: SlotRef, dst: SlotRef) -> Result<Cap, Error> {
    bind_as(mem, src, dst, Cap::as_read_through)
}

/// Keeps another read-only copy of a read-through clone's copy, the one in
/// `sib`, in the empty slot `dst`, slot 1 of a clone of that clone, as its
/// sibling: at its depth, descending from what it descends from (C15; ADR
/// 0049, rule 4; ADR 0047, rule 3; kernel specification K78). So revoking
/// anything the first clone's copy derives from reaches it, deleting `sib`
/// leaves it in place, and a chain of clones never deepens the tree. Fails
/// with [`Error::Empty`] for an empty `sib`, [`Error::WrongKind`] for
/// anything but a read-through copy, [`Error::DestNotEmpty`], or
/// [`Error::NotDerivable`] if `sib` has children, with nothing changed.
/// Returns the binding.
pub fn bind_read_through_beside<M: Mem>(
    mem: &mut M,
    sib: SlotRef,
    dst: SlotRef,
) -> Result<Cap, Error> {
    check_dest(mem, sib, dst)?;
    let cap = slot::cap(mem, sib);
    match cap {
        Cap::Null => return Err(Error::Empty),
        Cap::MemoryObject {
            binding: Some(Binding::ReadThrough),
            ..
        } => {}
        _ => return Err(Error::WrongKind),
    }
    let binding = derive(&cap, false)?
        .as_read_through()
        .ok_or(Error::WrongKind)?;
    mdb::insert_sibling(mem, sib, dst, binding)?;
    Ok(binding)
}

/// Puts a capability to the thread whose record is at `thread`, with
/// `rights`, into the empty slot `dst`, as the sibling of the thread's
/// anchor, inserted before it ([`mdb::insert_sibling_before`]; C16; ADR
/// 0049, rule 4; ADR 0047, rule 3; kernel specification K41). The kernel
/// calls it for a job listing with the write right, which is the authority
/// for `rights` (ADR 0058, rule 9), as a retype's is for a new object's.
///
/// The capability lies in exactly the runs the anchor lay in, so revoking
/// anything the thread's first capability derives from reaches it, and
/// revoking or deleting any of the process's own capabilities to the
/// thread doesn't. It becomes the thread's anchor.
///
/// Fails with [`Error::Empty`] when the thread has no anchor, or its
/// anchor holds its zombie: the thread is being destroyed. Fails with
/// [`Error::DestNotEmpty`] for a full `dst`. Nothing is changed then.
pub fn list_thread<M: Mem>(
    mem: &mut M,
    thread: u64,
    dst: SlotRef,
    rights: Rights,
) -> Result<Cap, Error> {
    let Some(anchor) = mdb::anchor(mem, thread) else {
        return Err(Error::Empty);
    };
    if !matches!(slot::cap(mem, anchor), Cap::Thread { ptr, .. } if ptr == thread) {
        return Err(Error::Empty);
    }
    check_dest(mem, anchor, dst)?;
    let cap = Cap::Thread {
        ptr: thread,
        rights,
    };
    mdb::insert_sibling_before(mem, anchor, dst, cap)?;
    Ok(cap)
}

/// Puts a capability to the job whose record is at `job`, with `rights`
/// masked by its anchor's, into the empty slot `dst`, as the sibling of
/// the job's anchor, inserted before it ([`mdb::insert_sibling_before`];
/// C16; ADR 0049, rule 4; ADR 0047, rule 3; kernel specification K41). The
/// kernel calls it for a listing of the job's parent, with the listing
/// capability's rights as `rights`, so the new capability carries no right
/// that both the listing capability and the job's first capability lack.
///
/// The anchor is the first capability to the job, normally the one the
/// make-child operation returned, a child of the parent's untyped memory
/// the record came from. The new capability lies in exactly the runs the
/// anchor lay in, so revoking anything the anchor derives from reaches it,
/// and revoking the capabilities after it doesn't, the listing capability
/// among them. It becomes the job's anchor. It adds no depth, so it is
/// never refused for depth.
///
/// Fails with [`Error::Empty`] when the job has no anchor, or its anchor
/// holds its zombie, and with [`Error::WrongKind`] when the anchor is a
/// job-memory capability: a job capability placed before that narrower
/// one would widen what the run's first capability allows (K41). Fails
/// with [`Error::DestNotEmpty`] for a full `dst`. Nothing is changed then.
pub fn list_job<M: Mem>(mem: &mut M, job: u64, dst: SlotRef, rights: Rights) -> Result<Cap, Error> {
    let Some(anchor) = mdb::job_anchor(mem, job) else {
        return Err(Error::Empty);
    };
    let ar = match slot::cap(mem, anchor) {
        Cap::Job { ptr, rights } if ptr == job => rights,
        Cap::JobMemory { ptr } if ptr == job => return Err(Error::WrongKind),
        _ => return Err(Error::Empty),
    };
    check_dest(mem, anchor, dst)?;
    let cap = Cap::Job {
        ptr: job,
        rights: rights & ar,
    };
    mdb::insert_sibling_before(mem, anchor, dst, cap)?;
    Ok(cap)
}

/// The deepest a giver may sit for [`bind_piece`]: the binding goes one
/// level below it, the process's copy two, and a retype from the copy
/// needs the copy above [`slot::MAX_DEPTH`], so the job can retype from
/// every piece it is given.
pub const MAX_GIVER_DEPTH: u16 = slot::MAX_DEPTH - 3;

/// Makes a job's reserved or borrowed piece from the giver's untyped
/// capability in `giver`, as seL4 copies an untyped capability: a
/// full-size copy, marked as the piece's binding of the job whose record
/// is at `job`, in role `role`, inserted into the empty slot `node`, a
/// job's piece slot, as the giver's child (C16; ADR 0058, rules 3 and 4;
/// ADR 0047, rule 3; kernel specification, "Job memory"). Returns the
/// giver's watermark before the copy.
///
/// The insertion marks the giver full, as seL4's `setUntypedCapAsFull`
/// does. So while the binding exists the giver has a child and no room:
/// a copy, mint or transfer of it fails, since [`derive`] refuses untyped
/// memory with children, and a retype from it fails for room, as in seL4.
/// Once the binding is deleted the giver has no children, and its next
/// retype resets it from the full watermark ([`retype`]), clearing what
/// the job left.
///
/// The giver's memory below its old watermark may hold what was made from
/// it before; the caller gives the process's copy, the binding's child,
/// that watermark, so the copy's first retype resets it, as seL4 does for
/// a copied untyped capability, and no reset happens here.
///
/// The kernel checks the giver's job, and that the job may take the piece,
/// first. Fails, with nothing changed, with:
///
/// - [`Error::Empty`] for an empty `giver`;
/// - [`Error::WrongKind`] for anything but RAM untyped memory that isn't
///   itself a piece's binding: device memory is given as a device piece,
///   by a move;
/// - [`Error::InvalidData`] for a device role, or a `job` no piece can
///   name;
/// - [`Error::BadRegion`] for a giver larger than [`MAX_JOB_PIECE_BITS`]
///   (untyped memory is never smaller than a page, 2^12 bytes);
/// - [`Error::NotDerivable`] for a giver with children, as seL4's
///   `ensureNoChildren`;
/// - [`Error::TooDeep`] for a giver deeper than [`MAX_GIVER_DEPTH`];
/// - [`Error::SameSlot`] or [`Error::DestNotEmpty`] for `node`.
pub fn bind_piece<M: Mem>(
    mem: &mut M,
    giver: SlotRef,
    node: SlotRef,
    job: u64,
    role: Piece,
) -> Result<u64, Error> {
    check_dest(mem, giver, node)?;
    let (base, bits, watermark) = match slot::cap(mem, giver) {
        Cap::Null => return Err(Error::Empty),
        Cap::Untyped {
            base,
            bits,
            device: false,
            watermark,
            piece: None,
            ..
        } => (base, bits, watermark),
        _ => return Err(Error::WrongKind),
    };
    if role == Piece::Device {
        return Err(Error::InvalidData);
    }
    if bits > MAX_JOB_PIECE_BITS {
        return Err(Error::BadRegion);
    }
    let binding = Cap::piece(base, bits, job, role).ok_or(Error::InvalidData)?;
    if mdb::has_children(mem, giver) {
        return Err(Error::NotDerivable);
    }
    if slot::read(mem, giver).depth > MAX_GIVER_DEPTH {
        return Err(Error::TooDeep);
    }
    insert_derived(mem, giver, node, binding)?;
    Ok(watermark)
}

/// Makes a job-memory capability from the job capability in `job`, which
/// must have the write right, in the empty slot `dst`, as its child (C16;
/// ADR 0058, rule 9; kernel specification K53). It names the same record,
/// so revoking the job capability it was made from revokes it, and it sits
/// right after its source, so the job's capabilities stay one contiguous
/// run. Fails with [`Error::WrongKind`] for anything but a job capability,
/// [`Error::MissingRight`] without the write right, [`Error::DestNotEmpty`]
/// or [`Error::TooDeep`], with nothing changed.
pub fn derive_job_memory<M: Mem>(mem: &mut M, job: SlotRef, dst: SlotRef) -> Result<Cap, Error> {
    check_dest(mem, job, dst)?;
    let cap = match slot::cap(mem, job) {
        Cap::Null => return Err(Error::Empty),
        c @ Cap::Job { .. } => c,
        _ => return Err(Error::WrongKind),
    };
    let new = cap.job_memory_of().ok_or(Error::MissingRight)?;
    check_depth(mem, job)?;
    insert_derived(mem, job, dst, new)?;
    Ok(new)
}

/// Makes a memory-object capability from the pager capability in `pager`,
/// with its rights masked by `rights`, in the empty slot `dst`, as a child
/// of the pager capability (C15; ADR 0057, rule 5). A derive only drops
/// rights (ADR 0049, rule 2). The new capability names the same object,
/// and sits right after the pager capability, so the object's capabilities
/// stay one contiguous run in the tree.
pub fn derive_memory_object<M: Mem>(
    mem: &mut M,
    pager: SlotRef,
    dst: SlotRef,
    rights: Rights,
) -> Result<Cap, Error> {
    check_dest(mem, pager, dst)?;
    let cap = match slot::cap(mem, pager) {
        Cap::Null => return Err(Error::Empty),
        c @ Cap::Pager { .. } => c,
        _ => return Err(Error::WrongKind),
    };
    let new = cap.memory_object_of_pager(rights).ok_or(Error::WrongKind)?;
    check_depth(mem, pager)?;
    insert_derived(mem, pager, dst, new)?;
    Ok(new)
}

/// Derives the capability in `src`, gives the copy its role with `role`,
/// and inserts it into `dst` as a child of `src`.
fn bind_as<M: Mem>(
    mem: &mut M,
    src: SlotRef,
    dst: SlotRef,
    role: impl Fn(Cap) -> Option<Cap>,
) -> Result<Cap, Error> {
    check_dest(mem, src, dst)?;
    let cap = slot::cap(mem, src);
    let derived = derive(&cap, mdb::has_children(mem, src))?;
    let binding = role(derived).ok_or(Error::WrongKind)?;
    check_depth(mem, src)?;
    insert_derived(mem, src, dst, binding)?;
    Ok(binding)
}
