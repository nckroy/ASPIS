// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot capability space (kernel specification, "What the root server
//! receives"; ADR 0048, rule 2): the root CNode, and the untyped CNodes that
//! hold an untyped capability to every piece of boot memory but the one the
//! root job's store takes when there is a root server.
//!
//! `mm::seal` takes the CNodes' pages from the boot allocator before it
//! seals it, and builds the space with [`BootSpace`]. The CNodes are boot
//! objects: they belong to no job, are never destroyed, and no untyped
//! capability covers their memory (ADR 0048, rule 2).
//!
//! **Originals.** The kernel keeps the original capability to each boot
//! CNode in a page of its own, the originals page, which no CNode
//! capability names, so no lookup reaches it. Each original is a root of
//! the derivation tree, and the root CNode holds a copy of it, as its
//! child. A delete or a revoke through the root CNode therefore never
//! removes the last capability to a boot CNode, so none is ever destroyed
//! (ADR 0048, rule 2; ADR 0049, rule 4). The originals page holds the root
//! CNode's original in slot 0 and the untyped CNodes' in slots 1 to 16.
//! From C12 it also holds the scheduler's boot objects' originals: the
//! scheduling-control CNode's in slot 17, the first thread's in slot 18 and
//! its scheduling context's in slot 19 ([`place_scheduling`]). From C15 it
//! holds the boot memory objects' originals in slots 24 to 28, from C73 the
//! panic region's in slot 38, and from C22 the disk key's in slot 39
//! and the slot key's in slot 40 ([`place_boot_memory`]). From C16 it holds the root job's in slot 20
//! ([`place_root_job`]), and from C17a the kernel interface library's in
//! slot 21 ([`place_library`]) and the log ring's in slot 22
//! ([`place_log_ring`]). From C24 slot 23 holds the boot framebuffer's
//! kernel object's, if the machine has one ([`place_boot_framebuffer`]).
//! From C17b it holds the root server's objects'
//! originals: its address space's in slot 29, its image object's in slot
//! 30 and its start area's in slot 31 ([`place_root_server`]); and slot 32
//! is the scratch slot through which the root job's store takes its boot
//! piece ([`give_store_piece`]), empty again once it has. From C20a slot 33
//! holds an interrupt control of the kernel's own, the parent of the
//! handlers that devices ask for (`crate::irq::msi`), slots 34
//! to 36 hold the SMMUv3's shared tables, once the root server sets it up
//! (`crate::smmu`), and slot 37 device control's original
//! ([`place_device_control`]).
//!
//! **The root CNode** is one page: radix 7, 128 slots. Its capability has a
//! 50-bit guard of zeros, so that a 64-bit capability address is the root
//! index shifted left by 7, then the index in the CNode found there. Root
//! slot `r` itself is named at depth 57 by `r`.
//!
//! | Root slots | Hold |
//! |---|---|
//! | 0 | Nothing |
//! | 1 | A copy of the root CNode's capability |
//! | 2 | The first thread (C12), suspended, at priority and maximum controlled priority 255 |
//! | 3 | The root server's address space (C17b; `crate::root`), with read and write: a copy of its original |
//! | 4 | The scheduling-control CNode (C12): slot n holds core n's scheduling control |
//! | 5 | The first thread's scheduling context (C12), bound to it |
//! | 6 | Interrupt control (C13b), a root of the tree: it doesn't copy, as in seL4 |
//! | 7 | The root job (C16), with every right: a copy of its original |
//! | 8 to 12 | The boot memory objects (C15; `crate::vm::boot`): the initial image, the device tree, the boot information, the framebuffer and the seed's page |
//! | 13 | The kernel interface library's memory object (C17a; `crate::library`), with the read right only: a copy of its original |
//! | 14 | The log ring (C17a; `crate::log_ring`), with read and, since C19a, write, and no badge: a copy of its original |
//! | 15 | The boot framebuffer's kernel object (C24; `crate::framebuffer`), with read and write: a copy of its original. Empty on a machine with no framebuffer |
//! | 16 to 31 | Copies of the untyped CNodes' capabilities; each CNode is one page of 128 slots |
//! | 32 | The root server's image object (C17b), with read and write: a copy of its original |
//! | 33 | The root server's start area (C17b), with read and write: a copy of its original |
//! | 34 | The bridge (C17b): a copy of the root CNode's capability with no guard, so the address `34 << 7 \| r`, at depth 64, names root slot `r` itself, CNodes included |
//! | 35 | Device control over every PCIe requester ID (C20a): a copy of its original |
//! | 36 | The power capability (C72), a root of the tree: it doesn't copy |
//! | 37 | The panic region's memory object (C73; `crate::vm::boot`), with read and write: a copy of its original. Empty if the firmware didn't give the region |
//! | 38 | The memory object of the page with the disk's key (C22; `crate::vm::boot`), with read and write: a copy of its original. Empty if the initial image has no storage server |
//! | 39 | The memory object of the page with the genesis slot's key (C25; `crate::vm::boot`), with read and write: a copy of its original. Empty if the initial image has no key service. The startup block has no room to name it, so the root server knows the slot by its constant (`aspis_startup_block::root_server`) |
//! | 40 to 127 | Free: the tests use them now, and later the root server |
//!
//! Root slots 3 and 32 to 34 are empty when the initial image has no root
//! server (K80).
//!
//! **The untyped CNodes** hold an untyped capability to each boot piece but
//! the one the root job's store takes when there is a root server
//! ([`give_store_piece`]), RAM pieces then device pieces, each in address
//! order, from slot 0 of the first CNode on, with no gap where the store's
//! piece was. Each is a root of the derivation tree, with no parent.
//! There are always 16, which hold [`MAX_PIECES`], the most the kernel
//! makes. Taking their pages from the free set can split it into more
//! pieces, so a fixed count is what always fits.
//!
//! **Interrupt control** (C13b; ADR 0055, rule 1) names no memory, so it
//! has no original: root slot 6 holds it as a root of the tree
//! ([`place_interrupt_control`]). It can't be copied, as seL4's `deriveCap`
//! refuses `IRQControl`, but it can be moved. Every handler descends from
//! it.
//!
//! **The power capability** (C72; ADR 0081, rule 1) is kept the same way, in
//! root slot 36 ([`place_power`]): it names no memory, can be moved and not
//! copied, and the kernel keeps none itself, since it needs none.
//!
//! C19: the root server receives the root CNode's capability, and the
//! layout of root slots 2 to 15 and 32 to 37. Its startup block names them
//! (`crate::root`).

use super::DirectSlots;
use crate::mm::untyped::MAX_PIECES;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::mdb;
use kcap::ops;
use kmem::untyped::Untyped;

/// The radix of every boot CNode: one page of 32-byte slots.
pub const RADIX: u8 = 7;
/// Slots in each boot CNode.
pub const SLOTS: u64 = 1 << RADIX;
/// The root CNode capability's guard: zeros, so that two levels of radix 7
/// use up a 64-bit address.
pub const ROOT_GUARD_BITS: u8 = 64 - 2 * RADIX;
/// The depth that names a root slot itself.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub const ROOT_DEPTH: u32 = (ROOT_GUARD_BITS + RADIX) as u32;
/// The root slot that holds the root CNode's own capability.
pub const ROOT_SELF: u64 = 1;
/// The root slot of the first untyped CNode.
pub const FIRST_UNTYPED_CNODE: u64 = 16;
/// The number of untyped CNodes.
pub const UNTYPED_CNODES: usize = 16;
/// The first free root slot.
pub const FIRST_FREE: u64 = 40;
/// The root server's address space (C17b).
pub const ROOT_SPACE: u64 = 3;
/// The root server's image object (C17b).
pub const ROOT_IMAGE: u64 = 32;
/// The root server's start area (C17b).
pub const ROOT_START: u64 = 33;
/// The bridge: the root CNode's capability with no guard (C17b; module
/// docs).
pub const ROOT_BRIDGE: u64 = 34;
/// Device control (C20a; ADR 0075, rule 3).
pub const DEVICE_CONTROL: u64 = 35;
/// The power capability (C72; ADR 0081, rule 1).
pub const POWER: u64 = 36;
/// The originals of the root server's address space, image object and
/// start area (C17b).
pub const ORIGINAL_ROOT_SPACE: u64 = 29;
pub const ORIGINAL_ROOT_IMAGE: u64 = 30;
pub const ORIGINAL_ROOT_START: u64 = 31;
/// The scratch original through which the store takes its boot piece
/// (C17b): empty but for that one call.
pub const ORIGINAL_SCRATCH: u64 = 32;
/// The kernel's own interrupt control (C20a), a root of the tree: the parent
/// of the MSI handlers that device capabilities ask for (`crate::irq::msi`).
pub const ORIGINAL_IRQ_CONTROL: u64 = 33;
/// The first of the SMMUv3's shared tables' slots (C20a; `crate::smmu`): the
/// stream table's, then the command queue's and the event queue's. They hold
/// the tables' only capabilities, each a child of the untyped memory the
/// root server gave, and no lookup reaches them (K85).
pub const ORIGINAL_SMMU_TABLES: u64 = 34;
/// How many there are.
pub const SMMU_TABLES: u64 = 3;
/// Device control's original (C20a), over every requester ID.
pub const ORIGINAL_DEVICE_CONTROL: u64 = 37;
/// The root slot of the first thread (C12).
pub const FIRST_THREAD: u64 = 2;
/// The root slot of the scheduling-control CNode (C12).
pub const SCHED_CONTROL: u64 = 4;
/// The root slot of the first thread's scheduling context (C12).
pub const FIRST_CONTEXT: u64 = 5;
/// The root slot of interrupt control (C13b).
pub const IRQ_CONTROL: u64 = 6;
/// The originals of the scheduler's boot objects (C12).
pub const ORIGINAL_SCHED_CONTROL: u64 = 17;
pub const ORIGINAL_FIRST_THREAD: u64 = 18;
pub const ORIGINAL_FIRST_CONTEXT: u64 = 19;
/// The root slots of the boot memory objects (C15; `crate::vm::boot`, whose
/// table has their originals' slots too).
pub const INITIAL_IMAGE: u64 = 8;
pub const DEVICE_TREE: u64 = 9;
pub const BOOT_INFO: u64 = 10;
pub const FRAMEBUFFER: u64 = 11;
pub const SEED: u64 = 12;
/// The panic region's (C73).
pub const PANIC_REGION: u64 = 37;
/// The page's with the disk's key (C22).
pub const DISK_KEY: u64 = 38;
/// The page's with the genesis slot's key (C25), which CAPS doesn't name.
pub const SLOT_KEY: u64 = 39;
/// The root slot of the root job (C16).
pub const ROOT_JOB: u64 = 7;
/// The root job's original (C16).
pub const ORIGINAL_ROOT_JOB: u64 = 20;
/// The root slot of the kernel interface library's memory object (C17a).
pub const LIBRARY: u64 = 13;
/// The library's original (C17a): the parent of every address space's
/// executable mapping of its code (`kvm::mapping`).
pub const ORIGINAL_LIBRARY: u64 = 21;
/// The root slot of the log ring (C17a).
pub const LOG_RING: u64 = 14;
/// The log ring's original (C17a), with every right.
pub const ORIGINAL_LOG_RING: u64 = 22;
/// The root slot of the boot framebuffer's kernel object (C24).
pub const BOOT_FRAMEBUFFER: u64 = 15;
/// The boot framebuffer's original (C24), with every right.
pub const ORIGINAL_BOOT_FRAMEBUFFER: u64 = 23;

const _: () = assert!(UNTYPED_CNODES as u64 * SLOTS >= MAX_PIECES as u64);
const _: () = assert!(FIRST_UNTYPED_CNODE + UNTYPED_CNODES as u64 <= ROOT_IMAGE);
const _: () = assert!(
    ROOT_SPACE > FIRST_THREAD
        && ROOT_SPACE < SCHED_CONTROL
        && ROOT_IMAGE + 1 == ROOT_START
        && ROOT_START + 1 == ROOT_BRIDGE
        && ROOT_BRIDGE + 1 == DEVICE_CONTROL
        && DEVICE_CONTROL + 1 == POWER
        && POWER + 1 == PANIC_REGION
        && PANIC_REGION + 1 == DISK_KEY
        && DISK_KEY + 1 == SLOT_KEY
        && SLOT_KEY + 1 == FIRST_FREE
        && FIRST_FREE < SLOTS
);
const _: () = assert!(
    ORIGINAL_ROOT_SPACE + 1 == ORIGINAL_ROOT_IMAGE
        && ORIGINAL_ROOT_IMAGE + 1 == ORIGINAL_ROOT_START
        && ORIGINAL_ROOT_START + 1 == ORIGINAL_SCRATCH
        && ORIGINAL_SCRATCH < SLOTS
);
const _: () = assert!(
    ORIGINAL_SCRATCH < ORIGINAL_IRQ_CONTROL
        && ORIGINAL_IRQ_CONTROL < ORIGINAL_SMMU_TABLES
        && ORIGINAL_SMMU_TABLES + SMMU_TABLES == ORIGINAL_DEVICE_CONTROL
        && ORIGINAL_DEVICE_CONTROL < SLOTS
);
// The boot memory objects' slots are nobody else's: their root slots lie
// between the root job's and the library's or are the panic region's and those
// of the pages with keys, and their originals between the framebuffer's kernel
// object's and the root server's or after device control's, the last.
const _: () = {
    let rows = crate::vm::boot::OBJECTS;
    let mut i = 0;
    while i < rows.len() {
        let (r, o) = (rows[i].root, rows[i].original);
        assert!(r > ROOT_JOB && r < LIBRARY || matches!(r, PANIC_REGION | DISK_KEY | SLOT_KEY));
        assert!(
            o > ORIGINAL_BOOT_FRAMEBUFFER && o < ORIGINAL_ROOT_SPACE
                || o > ORIGINAL_DEVICE_CONTROL && o < SLOTS
        );
        i += 1;
    }
};
const _: () = assert!(ORIGINAL_ROOT_JOB < ORIGINAL_LIBRARY);
const _: () = assert!(
    LIBRARY < LOG_RING
        && LOG_RING < BOOT_FRAMEBUFFER
        && BOOT_FRAMEBUFFER < FIRST_UNTYPED_CNODE
        && ORIGINAL_LIBRARY < ORIGINAL_LOG_RING
        && ORIGINAL_LOG_RING < ORIGINAL_BOOT_FRAMEBUFFER
);

/// The root CNode's physical address with bit 0 set, once
/// [`BootSpace::new`] has run; 0 before. The bit keeps a root CNode at
/// physical address 0, as RAM starts on the Raspberry Pi 4, apart from
/// "not built".
static ROOT: AtomicU64 = AtomicU64::new(0);
/// The originals page's physical address, with bit 0 set once built.
static ORIGINALS: AtomicU64 = AtomicU64::new(0);

/// The root CNode's capability, from which the kernel looks capabilities up
/// until threads have root CNodes of their own (C12).
pub fn root() -> Cap {
    Cap::CNode {
        ptr: root_ptr(),
        radix: RADIX,
        guard_size: ROOT_GUARD_BITS,
        guard: 0,
    }
}

fn root_ptr() -> u64 {
    let v = ROOT.load(Ordering::Relaxed);
    assert_ne!(v, 0, "the boot capability space isn't built");
    v & !1
}

/// Slot `i` of the originals page, where the kernel keeps the original of
/// each boot CNode's capability. No lookup reaches it.
pub fn original(i: u64) -> SlotRef {
    assert!(i < SLOTS, "original {i} is out of range");
    let v = ORIGINALS.load(Ordering::Relaxed);
    assert_ne!(v, 0, "the boot capability space isn't built");
    SlotRef(v & !1).offset(i)
}

/// Root slot `i`.
pub fn root_slot(i: u64) -> SlotRef {
    assert!(i < SLOTS, "root slot {i} is out of range");
    SlotRef(root_ptr()).offset(i)
}

/// The capability address of slot `index` of the CNode in root slot `r`.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub const fn address(r: u64, index: u64) -> u64 {
    r << RADIX | index
}

/// The boot capability space while `mm::seal` builds it.
pub struct BootSpace {
    cnodes: [u64; UNTYPED_CNODES],
    count: usize,
}

impl BootSpace {
    /// Starts the space in zeroed pages: the root CNode at `root`, the
    /// originals page at `originals`, the untyped CNodes at `cnodes`. Each
    /// original is a root of the tree, and the root CNode holds a copy of
    /// each, as its child.
    pub fn new(root: u64, originals: u64, cnodes: [u64; UNTYPED_CNODES]) -> BootSpace {
        assert!(
            ROOT.swap(root | 1, Ordering::Relaxed) == 0
                && ORIGINALS.swap(originals | 1, Ordering::Relaxed) == 0,
            "the boot capability space is built twice"
        );
        let mem = &mut DirectSlots;
        mdb::insert_root(mem, original(0), self::root());
        for (i, &pa) in cnodes.iter().enumerate() {
            let cnode = Cap::CNode {
                ptr: pa,
                radix: RADIX,
                guard_size: 0,
                guard: 0,
            };
            mdb::insert_root(mem, original(1 + i as u64), cnode);
        }
        let place = |from: u64, to: u64| {
            if let Err(e) = ops::copy(&mut DirectSlots, original(from), root_slot(to)) {
                panic!("can't copy boot CNode {from} into root slot {to}: {e:?}");
            }
        };
        place(0, ROOT_SELF);
        for i in 0..UNTYPED_CNODES as u64 {
            place(1 + i, FIRST_UNTYPED_CNODE + i);
        }
        BootSpace { cnodes, count: 0 }
    }

    /// Puts an untyped capability to `piece` in the next slot of the
    /// untyped CNodes. `mm::untyped::build` gives at most [`MAX_PIECES`].
    pub fn add_untyped(&mut self, piece: &Untyped) {
        let Some(&cnode) = self.cnodes.get(self.count / SLOTS as usize) else {
            panic!("more than {MAX_PIECES} untyped pieces");
        };
        let slot = SlotRef(cnode).offset(self.count as u64 % SLOTS);
        let cap = Cap::Untyped {
            base: piece.base(),
            bits: piece.bits(),
            device: piece.is_device(),
            watermark: 0,
            // Boot memory is the root job's (C16; K04).
            job: 0,
            piece: None,
        };
        mdb::insert_root(&mut DirectSlots, slot, cap);
        self.count += 1;
    }

    /// How many untyped capabilities the space holds.
    pub fn untyped_count(&self) -> usize {
        self.count
    }

    /// The slot of the `k`th untyped capability, in the order they were
    /// added: slot `k % 128` of the `k / 128`th untyped CNode.
    pub fn untyped_slot(&self, k: usize) -> SlotRef {
        let Some(&cnode) = self.cnodes.get(k / SLOTS as usize) else {
            panic!("untyped slot {k} is past the untyped CNodes");
        };
        SlotRef(cnode).offset(k as u64 % SLOTS)
    }
}

/// Places the scheduler's boot objects (C12; `crate::sched::boot`), in
/// zeroed boot pages that `mm::seal` took before it sealed the allocator:
/// each original is a root of the tree in the originals page, and the root
/// CNode holds a copy of each. The first thread's context is one page, of
/// 2^12 bytes.
pub fn place_scheduling(p: crate::sched::boot::Pages) {
    let mem = &mut DirectSlots;
    let cnode = Cap::CNode {
        ptr: p.control,
        radix: RADIX,
        guard_size: 0,
        guard: 0,
    };
    let thread = Cap::Thread {
        ptr: p.thread,
        rights: kcap::rights::Rights::ALL,
    };
    let context = Cap::SchedContext {
        ptr: p.context,
        bits: kmem::untyped::MAX_SCHED_CONTEXT_BITS,
        binding: None,
    };
    for (o, r, c) in [
        (ORIGINAL_SCHED_CONTROL, SCHED_CONTROL, cnode),
        (ORIGINAL_FIRST_THREAD, FIRST_THREAD, thread),
        (ORIGINAL_FIRST_CONTEXT, FIRST_CONTEXT, context),
    ] {
        mdb::insert_root(mem, original(o), c);
        if let Err(e) = ops::copy(&mut DirectSlots, original(o), root_slot(r)) {
            panic!("can't copy boot object {o} into root slot {r}: {e:?}");
        }
    }
}

/// Places interrupt control in root slot [`IRQ_CONTROL`], as a root of the
/// derivation tree (C13b; module docs), and the kernel's own in the
/// originals page, slot 33, another root (C20a): what the holder of the
/// first revokes doesn't reach a device's handlers, and what it deletes
/// doesn't stop a device from asking for them.
pub fn place_interrupt_control() {
    mdb::insert_root(&mut DirectSlots, root_slot(IRQ_CONTROL), Cap::IrqControl);
    let own = original(ORIGINAL_IRQ_CONTROL);
    mdb::insert_root(&mut DirectSlots, own, Cap::IrqControl);
}

/// Places device control over every requester ID (C20a; ADR 0075, rule 3):
/// its original a root of the derivation tree in the originals page, slot
/// 37, and a copy in root slot 35. It names no memory, and copies and
/// narrower ones are children, so a revocation through the root CNode takes
/// back what was given and never the original. It is there on a machine with
/// no SMMU too, where a device uses bus addresses.
pub fn place_device_control() {
    let c = Cap::DeviceControl {
        first: 0,
        last: u32::MAX,
    };
    mdb::insert_root(&mut DirectSlots, original(ORIGINAL_DEVICE_CONTROL), c);
    if let Err(e) = ops::copy(
        &mut DirectSlots,
        original(ORIGINAL_DEVICE_CONTROL),
        root_slot(DEVICE_CONTROL),
    ) {
        panic!("can't copy device control into root slot {DEVICE_CONTROL}: {e:?}");
    }
}

/// Places the power capability in root slot [`POWER`], the only one there
/// ever is: a root of the derivation tree, with no original, as interrupt
/// control is (C72; module docs).
pub fn place_power() {
    mdb::insert_root(&mut DirectSlots, root_slot(POWER), Cap::Power);
}

/// Places a boot memory object's capability `c` (C15; `crate::vm::boot`):
/// its original a root of the tree in the originals page, slot `o`, and a
/// copy in root slot `r`. A kind the boot didn't give leaves its slots empty.
pub fn place_boot_memory(o: u64, r: u64, c: Cap) {
    mdb::insert_root(&mut DirectSlots, original(o), c);
    if let Err(e) = ops::copy(&mut DirectSlots, original(o), root_slot(r)) {
        panic!("can't copy boot memory object {o} into root slot {r}: {e:?}");
    }
}

/// Places the root job's capability (C16; `crate::job`), its record at
/// `job`: its original, with every right, a root of the tree in the
/// originals page, slot 20, and a copy in root slot 7, so no delete or
/// revoke through the root CNode removes its last capability, and the root
/// job is never destroyed (ADR 0058, rule 1).
pub fn place_root_job(job: u64) {
    let c = Cap::Job {
        ptr: job,
        rights: kcap::rights::Rights::ALL,
    };
    mdb::insert_root(&mut DirectSlots, original(ORIGINAL_ROOT_JOB), c);
    if let Err(e) = ops::copy(
        &mut DirectSlots,
        original(ORIGINAL_ROOT_JOB),
        root_slot(ROOT_JOB),
    ) {
        panic!("can't copy the root job into root slot {ROOT_JOB}: {e:?}");
    }
}

/// Places the kernel interface library's capability (C17a;
/// `crate::library`), `cap`, which carries the read right only: its
/// original a root of the tree in the originals page, slot 21, so no copy
/// derived from it can carry more, and a copy with the read right in root
/// slot 13. No lookup reaches the original, so no delete or revoke through
/// the root CNode removes it, and every executable mapping of the
/// library's code, a child of the original, outlives any revocation a
/// process can make (ADR 0059, rule 3).
pub fn place_library(cap: Cap) {
    mdb::insert_root(&mut DirectSlots, original(ORIGINAL_LIBRARY), cap);
    if let Err(e) = ops::mint(
        &mut DirectSlots,
        original(ORIGINAL_LIBRARY),
        root_slot(LIBRARY),
        kcap::rights::Rights::READ,
        ops::MintData::None,
    ) {
        panic!("can't copy the library into root slot {LIBRARY}: {e:?}");
    }
}

/// Places the log ring's capability (C17a; `crate::log_ring`), `cap`: its
/// original, with every right, a root of the tree in the originals page,
/// slot 22, and a copy with the read and write rights and no badge in root
/// slot 14, from which the root server makes each writer's badged copy
/// (C19a). No lookup
/// reaches the original, so no delete or revoke through the root CNode
/// reaches it, and every capability to the ring derives from a boot root
/// (kernel specification, "What the root server receives"). Nothing hands
/// the original out again: once the root server has deleted every copy it
/// holds, the ring can't be read until the next boot.
pub fn place_log_ring(cap: Cap) {
    mdb::insert_root(&mut DirectSlots, original(ORIGINAL_LOG_RING), cap);
    if let Err(e) = ops::mint(
        &mut DirectSlots,
        original(ORIGINAL_LOG_RING),
        root_slot(LOG_RING),
        kcap::rights::Rights::READ.union(kcap::rights::Rights::WRITE),
        ops::MintData::None,
    ) {
        panic!("can't copy the log ring into root slot {LOG_RING}: {e:?}");
    }
}

/// Places the boot framebuffer's capability (C24; `crate::framebuffer`),
/// `cap`, as [`place_log_ring`] places the ring's: its original, with every
/// right, in originals slot 23, and a copy with the read and write rights
/// in root slot 15.
pub fn place_boot_framebuffer(cap: Cap) {
    let from = original(ORIGINAL_BOOT_FRAMEBUFFER);
    mdb::insert_root(&mut DirectSlots, from, cap);
    if let Err(e) = ops::mint(
        &mut DirectSlots,
        from,
        root_slot(BOOT_FRAMEBUFFER),
        kcap::rights::Rights::READ.union(kcap::rights::Rights::WRITE),
        ops::MintData::None,
    ) {
        panic!("can't copy the boot framebuffer into root slot {BOOT_FRAMEBUFFER}: {e:?}");
    }
}

/// Places the root server's objects (C17b; `crate::root`; kernel
/// specification, "What the root server receives"): each original, with
/// every right a capability of its kind carries, a root of the tree in the
/// originals page, slots 29 to 31, and a copy in root slots 3, 32 and 33,
/// so no delete or revoke through the root CNode removes its last
/// capability, and none is ever destroyed (ADR 0048, rule 2). Then the
/// bridge in root slot 34: the root CNode's capability, minted from its
/// original with a guard of size 0, so its radix 7 resolves the 7 bits an
/// address has left after the root slot (module docs). Without it, a CNode
/// in a root slot can't be invoked at depth 64.
pub fn place_root_server(space: Cap, image: Cap, start: Cap) {
    for (o, r, c) in [
        (ORIGINAL_ROOT_SPACE, ROOT_SPACE, space),
        (ORIGINAL_ROOT_IMAGE, ROOT_IMAGE, image),
        (ORIGINAL_ROOT_START, ROOT_START, start),
    ] {
        mdb::insert_root(&mut DirectSlots, original(o), c);
        if let Err(e) = ops::copy(&mut DirectSlots, original(o), root_slot(r)) {
            panic!("can't copy the root server's object {o} into root slot {r}: {e:?}");
        }
    }
    if let Err(e) = ops::mint(
        &mut DirectSlots,
        original(0),
        root_slot(ROOT_BRIDGE),
        kcap::rights::Rights::ALL,
        ops::MintData::Guard(ops::Guard { size: 0, value: 0 }),
    ) {
        panic!("can't mint the bridge into root slot {ROOT_BRIDGE}: {e:?}");
    }
}

/// Gives the root job's store the RAM boot piece `piece` (C17b; ADR
/// 0048, rule 1), zeroed, for the root server's first tables and mapping
/// records: an untyped capability to it, a root of the tree, in the scratch
/// original [`ORIGINAL_SCRATCH`], which `crate::vm::pool::give_piece` moves
/// into the store's slots, as JOB_GIVE_ROOT does. The scratch slot is
/// empty again after, and the piece never takes a slot of the untyped
/// CNodes.
pub fn give_store_piece(piece: &Untyped) {
    let s = original(ORIGINAL_SCRATCH);
    assert!(super::cap(s).is_null(), "the scratch original isn't empty");
    mdb::insert_root(
        &mut DirectSlots,
        s,
        Cap::Untyped {
            base: piece.base(),
            bits: piece.bits(),
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        },
    );
    // Its watermark is 0, so there is nothing to reset, and no preemption
    // point to stop at.
    let given = loop {
        match crate::vm::pool::give_piece(s, &mut super::budget()) {
            Ok(r) => break r,
            Err(kcap::preempt::Preempted) => continue,
        }
    };
    if let Err(e) = given {
        panic!(
            "can't give the root job's store its boot piece at {:#x}: {e:?}",
            piece.base()
        );
    }
    assert!(super::cap(s).is_null(), "the store left its piece behind");
}

/// Calls `f` with the slot and capability of every untyped capability in
/// the untyped CNodes, in slot order, as they are now.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn for_each_untyped(mut f: impl FnMut(SlotRef, Cap)) {
    for r in FIRST_UNTYPED_CNODE..FIRST_UNTYPED_CNODE + UNTYPED_CNODES as u64 {
        let Cap::CNode { ptr, radix, .. } = super::cap(root_slot(r)) else {
            continue;
        };
        for i in 0..1u64 << radix {
            let s = SlotRef(ptr).offset(i);
            if let c @ Cap::Untyped { .. } = super::cap(s) {
                f(s, c);
            }
        }
    }
}
