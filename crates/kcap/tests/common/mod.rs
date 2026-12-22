// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Helpers shared by the tests: fake slot memory, hooks that record what
//! they are asked to do, a small world with a boot capability space, the
//! three ways of preempting, a consistency check, and a fixed-seed
//! pseudo-random generator.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use kcap::SlotRef;
use kcap::cap::{Binding, Cap, SlotArray, ZombieKind};
use kcap::delete::{self, Hooks, Unbound};
use kcap::mdb;
use kcap::ops::{self, Error};
use kcap::preempt::{Budget, Pending, Preempted};
use kcap::rights::Rights;
use kcap::slot::{self, Mem};
use kmem::untyped::ObjectType;

/// Sparse slot memory: slots never written read as empty. It panics on a
/// misaligned slot, as the kernel would on corrupt memory.
#[derive(Default, Clone)]
pub struct FakeMem {
    slots: BTreeMap<u64, [u64; 4]>,
    /// Every range a reset cleared, in order.
    pub cleared: Vec<(u64, u64)>,
    /// Ranges that hold no slots, such as an endpoint's or an eventcount's
    /// words (C14): reading or writing a slot there panics, so a test sees
    /// any deletion that treats a queue object's words as slots.
    pub poisoned: BTreeMap<u64, u64>,
    /// Words of objects' records outside their slots: threads' and jobs'
    /// anchor words (C16). Never written reads as 0.
    pub words: BTreeMap<u64, u64>,
}

impl FakeMem {
    fn check_poison(&self, s: SlotRef) {
        if let Some((&b, &l)) = self.poisoned.range(..=s.0).next_back()
            && s.0 - b < l
        {
            panic!(
                "slot {:#x} lies in the object at {b:#x}+{l:#x}, which has no slots",
                s.0
            );
        }
    }

    /// Marks `[base, base + len)` as holding no slots.
    pub fn poison(&mut self, base: u64, len: u64) {
        self.poisoned.insert(base, len);
    }

    /// Every slot that holds something.
    pub fn full(&self) -> Vec<SlotRef> {
        self.slots.keys().map(|&a| SlotRef(a)).collect()
    }

    /// The raw words of every full slot, to compare end states.
    pub fn snapshot(&self) -> BTreeMap<u64, [u64; 4]> {
        self.slots.clone()
    }
}

impl Mem for FakeMem {
    fn read(&self, s: SlotRef) -> [u64; 4] {
        assert_eq!(s.0 % 32, 0, "slot {:#x} misaligned", s.0);
        self.check_poison(s);
        self.slots.get(&s.0).copied().unwrap_or_default()
    }

    fn write(&mut self, s: SlotRef, w: [u64; 4]) {
        assert_eq!(s.0 % 32, 0, "slot {:#x} misaligned", s.0);
        self.check_poison(s);

        if w == [0; 4] {
            self.slots.remove(&s.0);
        } else {
            self.slots.insert(s.0, w);
        }
    }

    fn clear(&mut self, pa: u64, len: u64) {
        assert_eq!(pa % 4096, 0);
        assert_eq!(len % 32, 0);
        let gone: Vec<u64> = self.slots.range(pa..pa + len).map(|(&a, _)| a).collect();
        for a in gone {
            self.slots.remove(&a);
        }
        // The memory may be retyped into anything now.
        self.poisoned.retain(|&b, _| !(b >= pa && b - pa < len));
        self.words.retain(|&a, _| !(a >= pa && a - pa < len));

        self.cleared.push((pa, len));
    }

    fn corrupt(&self, s: SlotRef) -> ! {
        panic!("corrupt slot {:#x}: {:x?}", s.0, self.read(s))
    }

    fn read_word(&self, pa: u64) -> u64 {
        assert_eq!(pa % 8, 0, "word {pa:#x} misaligned");
        self.words.get(&pa).copied().unwrap_or(0)
    }

    fn write_word(&mut self, pa: u64, value: u64) {
        assert_eq!(pa % 8, 0, "word {pa:#x} misaligned");
        if value == 0 {
            self.words.remove(&pa);
        } else {
            self.words.insert(pa, value);
        }
    }
}

/// An object's identity for the tests: its kind, base and size.
pub type ObjKey = (u8, u64, u64);

/// The identity of the object a capability or zombie names.
pub fn key(cap: &Cap) -> ObjKey {
    let code = match cap {
        Cap::Untyped { .. } => 1,
        Cap::CNode { .. }
        | Cap::Zombie {
            kind: ZombieKind::CNode { .. },
            ..
        } => 2,
        Cap::Frame { .. } => 3,
        Cap::AddressSpace { .. }
        | Cap::Zombie {
            kind: ZombieKind::AddressSpace,
            ..
        } => 4,
        Cap::Thread { .. }
        | Cap::Zombie {
            kind: ZombieKind::Thread,
            ..
        } => 6,
        Cap::SchedContext { .. } => 7,
        Cap::SchedControl { core } => return (8, *core as u64, 0),
        Cap::Reply { .. } => 9,
        Cap::Endpoint { .. }
        | Cap::Zombie {
            kind: ZombieKind::Endpoint,
            ..
        } => 5,
        Cap::Eventcount { .. }
        | Cap::Zombie {
            kind: ZombieKind::Eventcount,
            ..
        } => 10,
        Cap::WaitSet { .. }
        | Cap::Zombie {
            kind: ZombieKind::WaitSet { .. },
            ..
        } => 11,
        // A pager capability and a memory-object capability on one record
        // are one object (C15).
        Cap::MemoryObject { .. }
        | Cap::Pager { .. }
        | Cap::Zombie {
            kind: ZombieKind::MemoryObject,
            ..
        } => 12,
        Cap::DeviceMemory { .. } => 13,
        Cap::IrqControl => return (14, 0, 0),
        Cap::IrqHandler { .. }
        | Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            ..
        } => 15,
        Cap::ItsTable { .. } => 16,
        Cap::ItsDevice { .. } => 17,
        // A job capability and a job-memory capability on one record are
        // one object (C16).
        Cap::Job { .. }
        | Cap::JobMemory { .. }
        | Cap::Zombie {
            kind: ZombieKind::Job,
            ..
        } => 18,
        // There is one log ring (C17a).
        Cap::LogRing { .. } => return (19, 0, 0),
        // And one boot framebuffer (C24). 23 is C72's.
        Cap::BootFramebuffer { .. } => return (24, 0, 0),
        // C20a's: device control names a range of requester IDs, not memory.
        Cap::DeviceControl { first, last } => return (20, *first as u64, *last as u64),
        Cap::Device { .. }
        | Cap::Zombie {
            kind: ZombieKind::Device { .. },
            ..
        } => 21,
        Cap::SmmuTable { .. } => 22,
        Cap::Power => return (23, 0, 0),
        Cap::Null => 0,
    };
    let (base, size) = cap.object().unwrap_or((0, 0));
    (code, base, size)
}

/// Hooks that record each call, and check that every object made is
/// finished exactly once.
#[derive(Default, Clone)]
pub struct Log {
    /// Every finish, in order.
    pub finished: Vec<Cap>,
    /// Every unbind, in order.
    pub unbound: Vec<(SlotRef, Cap)>,
    /// Every object made a zombie, in order (C12).
    pub zombified: Vec<Cap>,
    /// Every hook call, in order: 'z' zombify, 'u' unbind, 'f' finish, 'd'
    /// a drain step that released a waiter.
    pub order: Vec<char>,
    /// Objects made and not yet finished.
    pub live: BTreeSet<ObjKey>,
    /// Waiters still queued on each endpoint or eventcount, by address
    /// (C14): each drain step releases one.
    pub waiters: BTreeMap<u64, u64>,
    /// Drain steps that released a waiter.
    pub drained: u64,
    /// The units each wait set's zombify reports, by address: 1 plus the
    /// entries it unlinks (C14).
    pub zombify_units: BTreeMap<u64, u32>,
    /// The units each finish reports, by object address: more than 1 for a
    /// take-back that ends a holder's wait (C14). 1 if absent.
    pub finish_units: BTreeMap<u64, u32>,
    /// The units each binding's unbind reports, by the address of the
    /// object it names. 1 if absent.
    pub unbind_units: BTreeMap<u64, u32>,
    /// The steps each binding's unbind has left before its last, by its
    /// slot's address (C15): each is an [`Unbound::More`]. 0 if absent.
    pub unbind_steps: BTreeMap<u64, u32>,
    /// Steps of multi-step unbinds that weren't the last (C15).
    pub unbind_more: u64,
    /// Drain steps of zombies that drain first, by the object's address,
    /// that found an item (C15).
    pub drained_first: BTreeMap<u64, u64>,
}

impl Hooks for Log {
    fn finish(&mut self, cap: &Cap) -> u32 {
        let k = key(cap);
        assert!(
            self.live.remove(&k),
            "finished {cap:x?}, which isn't live: finished twice, or never made"
        );
        self.finished.push(*cap);
        self.order.push('f');
        let (base, _) = cap.object().unwrap_or((0, 0));
        self.finish_units.get(&base).copied().unwrap_or(1)
    }

    fn zombify(&mut self, cap: &Cap) -> u32 {
        assert!(
            cap.has_slots() || cap.has_queue(),
            "zombify of {cap:x?}, which has neither slots nor a queue"
        );
        self.zombified.push(*cap);
        self.order.push('z');
        let (base, _) = cap.object().unwrap_or((0, 0));
        self.zombify_units.get(&base).copied().unwrap_or(1)
    }

    fn drain(&mut self, zombie: &Cap) -> bool {
        let Cap::Zombie { kind, ptr, n } = *zombie else {
            panic!("drain of {zombie:x?}, which isn't a zombie");
        };
        match SlotArray::of(kind, ptr) {
            // A zombie that drains first, in its drain phase (C15).
            Some(a) => assert!(
                kind.drains_first() && n == a.count + 1,
                "drain of {zombie:x?}, which isn't draining"
            ),
            None => assert!(
                kind.is_queue() && n == 1,
                "drain of {zombie:x?}, which isn't a queue zombie with waiters"
            ),
        }
        if kind.drains_first() && self.waiters.get(&ptr).is_some_and(|&w| w > 0) {
            *self.drained_first.entry(ptr).or_default() += 1;
        }
        assert!(
            self.live.contains(&key(zombie)),
            "drain of {zombie:x?}, which isn't live"
        );
        match self.waiters.get_mut(&ptr) {
            Some(w) if *w > 0 => {
                *w -= 1;
                self.drained += 1;
                self.order.push('d');
                *w == 0
            }
            _ => true,
        }
    }

    fn unbind_step(&mut self, slot: SlotRef, cap: &Cap) -> Unbound {
        if let Some(left) = self.unbind_steps.get_mut(&slot.0)
            && *left > 0
        {
            *left -= 1;
            self.unbind_more += 1;
            self.order.push('m');
            return Unbound::More(1);
        }
        Unbound::Done(self.unbind(slot, cap))
    }

    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        assert!(
            cap.is_binding(),
            "unbind of {cap:x?}, which isn't a binding"
        );
        match cap.binding() {
            // A mapping record's copy, in the record's first 32 bytes (C15).
            Some(Binding::Mapping) => {
                assert_eq!(slot.0 % 128, 0, "{cap:x?} isn't at a record's start");
            }
            // A memory object's copy of its pager's endpoint, in its slot 1
            // (C15).
            // A read-through clone's copy of its root's capability, in its
            // slot 1 too, read only (C15; K78).
            Some(Binding::PagerEndpoint | Binding::ReadThrough) => {
                let array = SlotArray::of_memory_object(slot.0 & !0x1ff);
                assert_eq!(slot, array.slot(1), "{cap:x?}");
            }
            // A job's copy of its memory endpoint, in its slot 1 (C16).
            Some(Binding::MemoryEndpoint) => {
                let array = SlotArray::of_job(slot.0 & !0x7ff);
                assert_eq!(slot, array.slot(1), "{cap:x?}");
            }
            // A DMA mapping's copy, in one of its device's slots 1 to 63
            // (C20a). The device's size isn't in the copy, so the tests
            // find the slot by the smallest device's alignment.
            Some(Binding::Dma) => {
                let array = SlotArray::of_device(slot.0 & !0x1fff);
                assert!(array.contains(slot) && slot != array.park(), "{cap:x?}");
            }
            // A device piece's binding, in a job's piece slot (C16).
            None if matches!(cap, Cap::Untyped { .. }) => {}
            // Every other binding has a role since C16 took C11's frame
            // mappings, and the slots they used, out of the address
            // space's record (kernel specification K07).
            None => panic!("{cap:x?} is a binding without a role"),
            // A wait-set entry's copy sits in an entry's slot of its set,
            // which it finds from its own encoding (C14).
            Some(Binding::WaitSetEntry) => {
                let Cap::Eventcount { set_bits, .. } = *cap else {
                    panic!("an entry's binding isn't an eventcount: {cap:x?}");
                };
                let array = SlotArray::of_wait_set(slot.0 & !((1 << set_bits) - 1), set_bits);
                assert!(array.contains(slot) && slot != array.park(), "{cap:x?}");
            }
            // A thread's binding sits in its role's slot of the thread.
            Some(role) => {
                let array = SlotArray::of_thread(slot.0 & !0x7ff);
                assert_eq!(slot, array.slot(role.thread_slot()), "{cap:x?}");
            }
        }
        self.unbound.push((slot, *cap));
        self.order.push('u');
        let (base, _) = cap.object().unwrap_or((0, 0));
        self.unbind_units.get(&base).copied().unwrap_or(1)
    }
}

/// How a test preempts long operations.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// Never.
    Never,
    /// At every check, after every unit.
    Every,
    /// At random checks, after every unit, from a seed.
    Random(u64),
}

pub const MODES: [Mode; 3] = [Mode::Never, Mode::Every, Mode::Random(0x5eed)];

/// A pending-interrupt source for a mode.
#[derive(Clone, Debug)]
pub struct Pend {
    mode: Mode,
    rng: Lcg,
}

impl Pending for Pend {
    fn pending(&mut self) -> bool {
        match self.mode {
            Mode::Never => false,
            Mode::Every => true,
            Mode::Random(_) => self.rng.below(3) == 0,
        }
    }
}

/// A budget for a mode: checks every unit, except when it never preempts.
pub fn budget(mode: Mode) -> Budget<Pend> {
    let rng = Lcg(match mode {
        Mode::Random(s) => s,
        _ => 0,
    });
    let p = Pend { mode, rng };
    match mode {
        Mode::Never => Budget::new(p),
        _ => Budget::with_threshold(p, 1),
    }
}

/// Where the tests put the boot root CNode: outside every untyped piece, as
/// the kernel's boot CNodes are.
pub const BOOT: u64 = 0x1000_0000;
/// The boot root CNode's radix: 256 slots.
pub const BOOT_RADIX: u8 = 8;
/// The RAM piece the tests make objects from.
pub const RAM: u64 = 0x4000_0000;
pub const RAM_BITS: u8 = 26;
/// A device piece.
pub const DEV: u64 = 0x0900_0000;
pub const DEV_BITS: u8 = 21;
/// Where the tests keep mapping records (C15): 128-byte records, each with
/// its memory object's copy in its first 32 bytes, as the kernel's slab
/// pages hold them. Outside every untyped piece.
pub const SLAB: u64 = 0x2000_0000;
pub const SLAB_LEN: u64 = 1 << 20;

/// Mapping record `i`'s slot.
pub fn record(i: u64) -> SlotRef {
    SlotRef(SLAB + i * 128)
}

/// Slot `i` of the boot root CNode.
pub fn sl(i: u64) -> SlotRef {
    SlotRef(BOOT).offset(i)
}

/// The boot root CNode's capability.
pub fn root() -> Cap {
    Cap::CNode {
        ptr: BOOT,
        radix: BOOT_RADIX,
        guard_size: 64 - BOOT_RADIX,
        guard: 0,
    }
}

/// The boot RAM piece's slot.
pub fn ram() -> SlotRef {
    sl(16)
}

/// Keeps a copy of the frame capability in `frame` in slot 7 of the
/// thread whose capability is in `thread`, as its IPC buffer's binding, a
/// child of `frame`: the binding the tests give a frame, since C16 took
/// C11's frame mappings, and the binding slots they used, out of the
/// address space's record (kernel specification K07). Returns the slot.
pub fn bind_frame(w: &mut World, frame: SlotRef, thread: SlotRef) -> Result<SlotRef, Error> {
    let (ptr, _) = w.cap(thread).object().expect("a thread");
    let s = SlotArray::of_thread(ptr).slot(Binding::IpcBuffer.thread_slot());
    ops::bind_copy(&mut w.mem, frame, s, Binding::IpcBuffer).map(|_| s)
}

/// The boot device piece's slot.
pub fn dev() -> SlotRef {
    sl(17)
}

/// Where the tests put the kernel's interrupt table (C13b): outside every
/// untyped piece, as the kernel's boot memory is. Entry i is a handler's
/// 128 bytes at `IRQ_TABLE + 128 i`.
pub const IRQ_TABLE: u64 = 0x2200_0000;
/// The entries the tests' table holds.
pub const IRQ_ENTRIES: u64 = 64;
/// The kernel page whose slots hold the ITS's shared tables (C13b; K40) and
/// the SMMUv3's (C20a; K85): eight slots, which no lookup reaches.
pub const ITS_HEADER: u64 = 0x2100_0000;
/// The first of that page's slots for the SMMUv3's tables.
pub const SMMU_SLOT: u64 = 3;
/// Root slot 6 holds interrupt control, as the kernel's does (C13b).
pub const CONTROL: u64 = 6;

/// Entry i of the tests' interrupt table.
pub fn entry(i: u64) -> u64 {
    assert!(i < IRQ_ENTRIES);
    IRQ_TABLE + i * 128
}

/// Slot i of the kernel's ITS header page.
pub fn its_slot(i: u64) -> SlotRef {
    SlotRef(ITS_HEADER).offset(i)
}

/// A boot capability space: a root CNode of 256 slots, whose slot 1 holds
/// its own capability, slot 16 a RAM piece and slot 17 a device piece, all
/// roots of the tree. A 56-bit guard of zeros makes a slot's address its
/// index.
#[derive(Clone)]
pub struct World {
    pub mem: FakeMem,
    pub log: Log,
    pub root: Cap,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> World {
        let root = root();
        let mut w = World {
            mem: FakeMem::default(),
            log: Log::default(),
            root,
        };
        let (s1, s16, s17) = (w.slot(1), w.ram(), w.dev());
        mdb::insert_root(&mut w.mem, s1, root);
        let ram = Cap::Untyped {
            base: RAM,
            bits: RAM_BITS,
            device: false,
            watermark: 0,
            job: 0,
            piece: None,
        };
        let dev = Cap::Untyped {
            base: DEV,
            bits: DEV_BITS,
            device: true,
            watermark: 0,
            job: 0,
            piece: None,
        };
        mdb::insert_root(&mut w.mem, s16, ram);
        mdb::insert_root(&mut w.mem, s17, dev);
        for c in [root, ram, dev] {
            w.log.live.insert(key(&c));
        }
        w
    }

    /// Slot `i` of the boot root CNode.
    pub fn slot(&self, i: u64) -> SlotRef {
        SlotRef(BOOT).offset(i)
    }

    pub fn ram(&self) -> SlotRef {
        self.slot(16)
    }

    pub fn dev(&self) -> SlotRef {
        self.slot(17)
    }

    pub fn cap(&self, s: SlotRef) -> Cap {
        slot::cap(&self.mem, s)
    }

    pub fn depth(&self, s: SlotRef) -> u16 {
        slot::read(&self.mem, s).depth
    }

    pub fn empty(&self, s: SlotRef) -> bool {
        slot::is_empty(&self.mem, s)
    }

    /// Retypes into the CNode `dest`, never preempted, and records the new
    /// objects as live.
    pub fn retype_into(
        &mut self,
        ut: SlotRef,
        ty: ObjectType,
        dest: Cap,
        first: u64,
        count: u64,
    ) -> Result<(), Error> {
        let mut b = budget(Mode::Never);
        ops::retype(&mut self.mem, ut, ty, &dest, first, count, &mut b)?;
        self.note_made(dest, first, count);
        Ok(())
    }

    /// Records the objects whose capabilities a retype just put in `dest`.
    pub fn note_made(&mut self, dest: Cap, first: u64, count: u64) {
        let Cap::CNode { ptr, .. } = dest else {
            panic!("not a CNode")
        };
        for i in first..first + count {
            let c = self.cap(SlotRef(ptr).offset(i));
            self.log.live.insert(key(&c));
            // An endpoint's or an eventcount's words are never slots.
            if c.has_queue()
                && let Some((b, l)) = c.object()
            {
                self.mem.poison(b, l);
            }
        }
    }

    /// Retypes into the boot root CNode.
    pub fn retype(
        &mut self,
        ut: SlotRef,
        ty: ObjectType,
        first: u64,
        count: u64,
    ) -> Result<(), Error> {
        self.retype_into(ut, ty, self.root, first, count)
    }

    /// Retypes one object into root slot `i`, and returns its slot.
    pub fn make(&mut self, ty: ObjectType, i: u64) -> SlotRef {
        let ut = self.ram();
        self.retype(ut, ty, i, 1)
            .unwrap_or_else(|e| panic!("retype {ty:?} into {i}: {e:?}"));
        self.slot(i)
    }

    /// Deletes a slot under a mode, restarting until it is done. Returns the
    /// number of restarts.
    pub fn delete_mode(&mut self, s: SlotRef, mode: Mode) -> usize {
        let mut b = budget(mode);
        let mut restarts = 0;
        while delete::delete(&mut self.mem, &mut self.log, s, &mut b) == Err(Preempted) {
            restarts += 1;
            assert!(restarts < 10_000_000, "delete never ends");
        }
        restarts
    }

    /// Puts interrupt control in root slot 6, a root of the tree, as the
    /// kernel's boot does (C13b).
    pub fn with_control(mut self) -> World {
        let s = self.slot(CONTROL);
        mdb::insert_root(&mut self.mem, s, Cap::IrqControl);
        self.log.live.insert(key(&Cap::IrqControl));
        self
    }

    /// Makes a handler for entry `i` into root slot `dst`, a child of
    /// interrupt control, and records it as live (C13b).
    pub fn handler(&mut self, i: u64, dst: u64) -> SlotRef {
        let d = self.slot(dst);
        let c = self.slot(CONTROL);
        let cap = ops::issue_handler(&mut self.mem, c, entry(i), d)
            .unwrap_or_else(|e| panic!("handler {i} into {dst}: {e:?}"));
        self.log.live.insert(key(&cap));
        d
    }

    /// Revokes a slot under a mode, restarting until it is done. Returns the
    /// number of restarts.
    pub fn revoke_mode(&mut self, s: SlotRef, mode: Mode) -> usize {
        let mut b = budget(mode);
        let mut restarts = 0;
        while delete::revoke(&mut self.mem, &mut self.log, s, &mut b) == Err(Preempted) {
            restarts += 1;
            assert!(restarts < 10_000_000, "revoke never ends");
        }
        restarts
    }

    pub fn delete(&mut self, s: SlotRef) {
        self.delete_mode(s, Mode::Never);
    }

    pub fn revoke(&mut self, s: SlotRef) {
        self.revoke_mode(s, Mode::Never);
    }

    /// The consistency check, after every step of the random test:
    ///
    /// - the tree's links are sound ([`mdb::verify`]);
    /// - every zombie's object lies in a live untyped piece, and slots `n`
    ///   and up of a Zombie(o, n) are empty, but for the zombie's own slot,
    ///   so a zombie never leaves behind a slot it has already swept;
    /// - every full slot lies in the boot root CNode, or among the slots of
    ///   a CNode or address space that a capability or zombie still names,
    ///   so no slot of a finished object holds anything;
    /// - a thread's binding lies only in its role's slot of a thread, and a
    ///   wait-set entry's only in an entry's slot of a wait set;
    /// - a queue zombie (C14) holds no slots, and nothing is ever read from
    ///   its object as a slot;
    /// - an ITS table or an SMMU table lies only in the kernel's header page,
    ///   a DMA mapping's copy only in a device's slots (C20a), and a handler's
    ///   zombie only in the interrupt table (C13b);
    /// - a job's memory-endpoint copy lies only in a job's slot 1 (C16);
    /// - every thread's and every job's anchor word names the first
    ///   capability to it in the list's order, its zombie included (C16;
    ///   `kcap::mdb`, "Anchors");
    /// - a job's piece binding, of any role, lies only in a job's piece
    ///   slots, and an object piece's binding is the only child of its
    ///   parent, a RAM untyped capability of its range, when that parent
    ///   is one (C16; `kcap::ops::bind_piece`).
    pub fn check(&self) {
        let full = self.mem.full();
        if let Err(e) = mdb::verify(&self.mem, full.iter().copied()) {
            panic!("tree broken: {e:?}");
        }
        let caps: Vec<(SlotRef, Cap)> = full.iter().map(|&s| (s, self.cap(s))).collect();
        let pieces: Vec<(u64, u64)> = caps
            .iter()
            .filter_map(|(_, c)| match c {
                Cap::Untyped { .. } => c.object(),
                _ => None,
            })
            .collect();
        // (base, count, kind): 0 a CNode, 1 an address-space record, 2 a
        // thread, 3 a wait set, 4 a memory object, 5 the mapping records, 6
        // an interrupt handler's entry, 7 the kernel's ITS header page, 8 a
        // job (C16), 9 a device (C20a).
        let mut arrays: Vec<(u64, u64, u8)> = vec![
            (BOOT, 1 << BOOT_RADIX, 0),
            (SLAB, SLAB_LEN / 32, 5),
            (ITS_HEADER, 8, 7),
        ];
        for (s, c) in &caps {
            if let Cap::Zombie { kind, ptr, n } = c {
                let (b, _) = c.object().unwrap_or((0, 0));
                // A handler's entry lies in the kernel's boot memory.
                let in_table = *kind == ZombieKind::IrqHandler
                    && (IRQ_TABLE..IRQ_TABLE + IRQ_ENTRIES * 128).contains(&b);
                assert!(
                    pieces.iter().any(|&(pb, ps)| b >= pb && b - pb < ps)
                        || *ptr == BOOT
                        || in_table,
                    "zombie at {:#x} lies in no untyped piece",
                    s.0
                );
                let Some(a) = SlotArray::of(*kind, *ptr) else {
                    assert!(kind.is_queue() && *n <= 1, "{c:x?}");
                    continue;
                };
                for i in *n..a.count {
                    let x = a.slot(i);
                    assert!(
                        x == *s || self.empty(x),
                        "zombie {c:x?} at {:#x} has swept slot {i} ({:#x}), which holds {:x?}",
                        s.0,
                        x.0,
                        self.cap(x)
                    );
                }
                let k = match kind {
                    ZombieKind::CNode { .. } => 0,
                    ZombieKind::AddressSpace => 1,
                    ZombieKind::Thread => 2,
                    ZombieKind::WaitSet { .. } => 3,
                    ZombieKind::MemoryObject => 4,
                    ZombieKind::IrqHandler => 6,
                    ZombieKind::Job => 8,
                    ZombieKind::Device { .. } => 9,
                    ZombieKind::Endpoint | ZombieKind::Eventcount => continue,
                };
                arrays.push((a.base, a.count, k));
            }
            if let Cap::CNode { ptr, radix, .. } = c {
                arrays.push((*ptr, 1 << radix, 0));
            }
            if let Cap::AddressSpace { base, .. } = c {
                let a = SlotArray::of_address_space(*base);
                arrays.push((a.base, a.count, 1));
            }
            if let Cap::Thread { ptr, .. } = c {
                let a = SlotArray::of_thread(*ptr);
                arrays.push((a.base, a.count, 2));
            }
            if let Cap::WaitSet { ptr, bits, .. } = c {
                let a = SlotArray::of_wait_set(*ptr, *bits);
                arrays.push((a.base, a.count, 3));
            }
            if let Cap::IrqHandler { ptr } = c {
                let a = SlotArray::of_handler(*ptr);
                arrays.push((a.base, a.count, 6));
            }
            if let Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } = c {
                let a = SlotArray::of_memory_object(*ptr);
                arrays.push((a.base, a.count, 4));
            }
            if let Cap::Job { ptr, .. } | Cap::JobMemory { ptr } = c {
                let a = SlotArray::of_job(*ptr);
                arrays.push((a.base, a.count, 8));
            }
            if let Cap::Device { ptr, .. } = c {
                let a = SlotArray::of_device(*ptr);
                arrays.push((a.base, a.count, 9));
            }
        }
        self.check_anchors(&caps);
        arrays.sort();
        arrays.dedup();
        for (s, c) in &caps {
            let home = arrays
                .iter()
                .find(|&&(b, n, _)| s.0 >= b && s.0 - b < n * 32)
                .unwrap_or_else(|| panic!("slot {:#x} ({c:x?}) lies in no live object", s.0));
            // A hardware table lives only in the kernel's header page.
            if c.is_hardware_table() {
                assert_eq!(home.2, 7, "table {c:x?} outside the kernel's page");
            }
            if c.is_binding() {
                match c.binding() {
                    // A piece's binding (C16), in a job's piece slots.
                    None if matches!(c, Cap::Untyped { .. }) => {
                        assert!(
                            home.2 == 8
                                && s.0 >= home.0 + 32 * kcap::cap::JOB_PIECE_SLOT
                                && s.0 < home.0 + 32 * kcap::cap::JOB_SLOTS,
                            "piece {c:x?} at {:#x} isn't in a job's piece slots",
                            s.0
                        );
                        self.check_piece(*s, c);
                    }
                    None => {
                        assert_eq!(home.2, 1, "binding at {:#x} isn't in an address space", s.0)
                    }
                    Some(Binding::WaitSetEntry) => {
                        assert_eq!(home.2, 3, "entry {c:x?} isn't in a wait set")
                    }
                    Some(Binding::Mapping) => assert!(
                        home.2 == 5 && s.0 % 128 == 0,
                        "mapping copy {c:x?} isn't at a mapping record's start"
                    ),
                    Some(Binding::PagerEndpoint) => assert_eq!(
                        (home.2, s.0),
                        (4, home.0 + 32),
                        "pager endpoint {c:x?} isn't in a memory object's slot 1"
                    ),
                    Some(Binding::ReadThrough) => {
                        assert_eq!(
                            (home.2, s.0),
                            (4, home.0 + 32),
                            "read-through copy {c:x?} isn't in a memory object's slot 1"
                        );
                        assert_eq!(c.rights(), Rights::READ, "{c:x?} reads only");
                    }
                    Some(Binding::MemoryEndpoint) => assert_eq!(
                        (home.2, s.0),
                        (8, home.0 + 32),
                        "memory endpoint {c:x?} isn't in a job's slot 1"
                    ),
                    Some(Binding::Dma) => assert_eq!(
                        home.2, 9,
                        "DMA mapping's copy {c:x?} isn't in a device's slot"
                    ),
                    Some(role) => assert_eq!(
                        (home.2, s.0),
                        (2, home.0 + role.thread_slot() * 32),
                        "binding {c:x?} isn't in its slot of a thread"
                    ),
                }
                // Mapping records have no park slot (C15).
                if home.2 != 5 {
                    assert_ne!(s.0, home.0, "binding at {:#x} is in a park slot", s.0);
                }
            }
        }
    }

    /// Checks an object piece's binding in `s` (C16): if its parent is a
    /// RAM untyped capability of its range, its giver, the binding is that
    /// giver's only child, and the giver is marked full
    /// (`kcap::ops::bind_piece`). Every descendant of the binding names its
    /// range's memory.
    pub fn check_piece(&self, s: SlotRef, c: &Cap) {
        if !c.is_object_piece() {
            return;
        }
        let Some((base, size)) = c.object() else {
            panic!("{c:x?}")
        };
        if let Some(p) = slot::read(&self.mem, s).prev
            && let Cap::Untyped {
                base: pb,
                bits,
                watermark,
                piece: None,
                ..
            } = self.cap(p)
            && (pb, 1u64 << bits) == (base, size)
            && mdb::derives_from(&slot::read(&self.mem, p), &slot::read(&self.mem, s))
        {
            assert_eq!(watermark, size, "the giver of {c:x?} isn't full");
            assert_eq!(
                self.descendants(p).first(),
                Some(&s),
                "{c:x?} isn't its giver's first child"
            );
            let after = self.descendants(s).len() + 1;
            assert_eq!(
                self.descendants(p).len(),
                after,
                "the giver of {c:x?} has another child"
            );
        }
    }

    /// Checks every thread's and every job's anchor word: the first
    /// capability to it in the list's order, its zombie included, and no
    /// word for an object with no capability left (C16).
    pub fn check_anchors(&self, caps: &[(SlotRef, Cap)]) {
        use kcap::cap::{JOB_ANCHOR, THREAD_ANCHOR};
        // The anchor word's address, and whether it is a job's.
        let anchor_of = |c: &Cap| match *c {
            Cap::Thread { ptr, .. }
            | Cap::Zombie {
                kind: ZombieKind::Thread,
                ptr,
                ..
            } => Some((ptr + THREAD_ANCHOR, false)),
            Cap::Job { ptr, .. }
            | Cap::JobMemory { ptr }
            | Cap::Zombie {
                kind: ZombieKind::Job,
                ptr,
                ..
            } => Some((ptr + JOB_ANCHOR, true)),
            _ => None,
        };
        let mut words = BTreeSet::new();
        for (s, c) in caps {
            let Some((w, job)) = anchor_of(c) else {
                continue;
            };
            words.insert(w);
            let prev = slot::read(&self.mem, *s).prev;
            let first = prev.is_none_or(|p| anchor_of(&self.cap(p)) != Some((w, job)));
            if first {
                let a = if job {
                    mdb::job_anchor(&self.mem, w - JOB_ANCHOR)
                } else {
                    mdb::anchor(&self.mem, w - THREAD_ANCHOR)
                };
                assert_eq!(
                    a,
                    Some(*s),
                    "the anchor at {w:#x} isn't its object's first capability, at {:#x}",
                    s.0
                );
            }
        }
        for (&pa, &word) in self.mem.words.iter() {
            assert!(
                words.contains(&pa),
                "the anchor word at {pa:#x} is {word:#x}, but its object has no capability"
            );
        }
    }

    /// The descendants of a slot, in list order.
    pub fn descendants(&self, s: SlotRef) -> Vec<SlotRef> {
        let a = slot::read(&self.mem, s);
        let mut out = Vec::new();
        let mut at = a.next;
        while let Some(x) = at {
            let b = slot::read(&self.mem, x);
            if !mdb::derives_from(&a, &b) {
                break;
            }
            out.push(x);
            at = b.next;
        }
        out
    }
}

/// A fixed-seed pseudo-random generator, as kmem's tests use.
#[derive(Clone, Debug)]
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    /// A value in `[0, n)`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}
