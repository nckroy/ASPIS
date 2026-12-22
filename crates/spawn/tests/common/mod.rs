// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of the kernel, as much as the spawn engine calls, behind
//! aspis-rt's host backend.
//!
//! - **Capabilities** live in the spawner's capability space (addresses
//!   at depth 64, as a child's: radix 8, guard 56, root CNode at 1), in
//!   CNode objects' slots, in mappings and in threads' bindings. Or, with
//!   [`World::root_server`], in the root server's two-level space (kernel
//!   specification, "What the root server receives"), whose every address
//!   the model resolves as `kcap::lookup` does. Each
//!   records its parent, so revoke removes every descendant and delete
//!   moves a capability's children to its parent (`kcap`).
//! - **Untyped memory** keeps a watermark in each capability, as `kcap`
//!   and `kmem` do: retype resets a capability nothing derives from,
//!   aligns to each object's size, and fails with `no_memory` past the
//!   end; copying an untyped capability marks its source capability full,
//!   and not the copy (seL4's `setUntypedCapAsFull`).
//! - **Objects** are destroyed when their last capability goes, and a
//!   destroyed CNode, address space or thread deletes the capabilities it
//!   holds.
//! - **Windows.** A mapping into the spawner's own address space copies
//!   the object's octets into the host memory at the mapping's address,
//!   and an unmap copies them back, so the engine's volatile reads and
//!   writes through its windows reach the objects.
//!
//! - **Jobs** ([`JobModel`]): the untyped capabilities each owns, by the
//!   spawner's slot, whether it is stopped, and its children's join
//!   numbers. A thread belongs to the job whose untyped memory it was
//!   retyped from: the first of its untyped's ancestors that a job owns,
//!   with a join number from that job. `job/list_threads` lists them with
//!   an empty path, and yields their capabilities and address spaces as
//!   the kernel does (K41).
//! - **A debugger's thread state**: suspended, a fault out, single steps
//!   and hardware debug slots, as `aspis.kernel.thread` 1.1 reads and sets
//!   them (K70), and K50's withdrawal of a queued fault when the fault
//!   endpoint is unset or replaced.
//!
//! [`World::fail_at`] makes one call fail, by its index, for the tests
//! of the cleanup after a failure at each call.

#![allow(dead_code, clippy::new_without_default, clippy::large_enum_variant)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use aspis_kil_format::word::Error as Word;
use aspis_rt::abi::{
    address_space_v1, cnode_v1, eventcount_v1, job_v1, memory_v1, sched_control_v1, thread_v1,
    untyped_v1,
};
use aspis_rt::buffer::{Page, install_buffer};
use aspis_rt::host::{Call, set_backend};
use aspis_rt::interfaces::thread::v1 as thread;
use idl_rt::kernel::buffer::{BUFFER_WORDS, ROOM};

/// Own error codes.
pub const INVALID_CAPABILITY: u16 = 4;
pub const WRONG_KIND: u16 = 5;
pub const MISSING_RIGHT: u16 = 6;
pub const INVALID_ARGUMENT: u16 = 7;
pub const BUSY: u16 = 8;
pub const NO_MEMORY: u16 = 17;
/// `contains_caller`: a stop of the caller's own job.
pub const CONTAINS_CALLER: u16 = 23;
/// `not_resident`: a buffer's page that was never touched (`kipc`'s
/// `msg::Status`).
pub const NOT_RESIDENT: u16 = 15;

/// What the model fills a window onto an untouched page with, when it
/// tracks residency ([`World::residency`]).
pub const POISON: u8 = 0xa5;

/// Kinds, as the interfaces number them.
pub mod kind {
    pub const ENDPOINT: u16 = 0x0100;
    pub const EVENTCOUNT: u16 = 0x0103;
    pub const THREAD: u16 = 0x0104;
    pub const SCHED_CONTEXT: u16 = 0x0105;
    pub const SCHED_CONTROL: u16 = 0x0106;
    pub const CNODE: u16 = 0x0107;
    pub const UNTYPED: u16 = 0x0108;
    pub const ADDRESS_SPACE: u16 = 0x0109;
    pub const MEMORY: u16 = 0x010a;
    pub const JOB: u16 = 0x010c;
}

/// Rights.
pub const R: u8 = 1;
pub const W: u8 = 2;
pub const G: u8 = 4;
pub const ALL: u8 = 15;

/// `memory/info`'s flags.
pub const IMMUTABLE: u64 = 1 << 8;

pub type ObjId = usize;
pub type CapId = usize;

/// Where a capability is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Loc {
    /// A slot of the spawner's space, by its address.
    Spawner(u64),
    /// A slot of a CNode object.
    Child(ObjId, u64),
    /// A mapping's copy.
    Mapping,
    /// A thread's binding: its CNode, space, fault endpoint.
    Binding(ObjId),
}

#[derive(Clone, Debug)]
pub struct Cap {
    pub obj: ObjId,
    pub kind: u16,
    pub rights: u8,
    pub badge: u64,
    /// A CNode capability's guard size.
    pub guard: u8,
    /// An untyped capability's watermark, in octets from the piece's
    /// start.
    pub watermark: u64,
    pub parent: Option<CapId>,
    pub loc: Loc,
}

#[derive(Clone, Debug, Default)]
pub struct ThreadState {
    pub mcp: u8,
    pub priority: u8,
    pub cnode: Option<CapId>,
    pub space: Option<CapId>,
    pub fault: Option<CapId>,
    /// Its timeout endpoint's binding.
    pub timeout: Option<CapId>,
    pub ipc: Option<(ObjId, u64)>,
    pub sc: Option<ObjId>,
    pub registers: Option<thread::plain::Registers>,
    pub resumed: bool,
    pub suspended: bool,
    /// The job it was made in, and its join number there.
    pub job: Option<ObjId>,
    pub join: u64,
    /// Its fault out: 0 none, 1 queued, 2 delivered (`fault_state`).
    pub fault_out: u8,
    /// Whether `thread/cancel` ended a delivered fault's wait.
    pub canceled: bool,
    /// Whether a queued fault was withdrawn (K50).
    pub withdrawn: bool,
    /// Its single-step interval, 0 for none.
    pub stepping: u64,
    /// Its hardware breakpoint and watchpoint slots' addresses.
    pub breakpoints: [Option<u64>; 6],
    pub watchpoints: [Option<u64>; 4],
}

/// One job, as the model keeps it.
#[derive(Clone, Debug, Default)]
pub struct JobModel {
    /// The spawner slots of the untyped memory that is its own, not a
    /// descendant's.
    pub memory: BTreeSet<u64>,
    /// Its parent, when the model keeps it.
    pub parent: Option<ObjId>,
    pub stopped: bool,
    /// Whether it holds the caller: `job/stop` is "contains caller".
    pub holds_caller: bool,
    /// Its children's join numbers.
    pub children: Vec<u64>,
    /// The next thread's join number.
    pub next_join: u64,
}

#[derive(Clone, Debug)]
pub enum Obj {
    Untyped {
        bits: u8,
    },
    Memory {
        pages: u64,
        flags: u64,
        data: Vec<u8>,
    },
    CNode {
        radix: u8,
    },
    AddressSpace,
    Thread(ThreadState),
    SchedContext {
        configured: Option<(u64, u64)>,
    },
    Eventcount {
        count: u64,
    },
    Endpoint,
    Job,
    SchedControl,
    Destroyed,
}

/// One mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub space: ObjId,
    pub address: u64,
    pub object: ObjId,
    pub offset: u64,
    pub pages: u64,
    pub rights: u8,
    pub cap: CapId,
    /// Its fetch timeout.
    pub timeout: u64,
}

/// A call, as seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub interface: u16,
    pub method: u16,
    pub target: u64,
    pub input: Vec<u64>,
}

#[derive(Debug, Default)]
pub struct World {
    pub objects: Vec<Obj>,
    pub caps: Vec<Option<Cap>>,
    /// The spawner's slots.
    pub spawner: BTreeMap<u64, CapId>,
    /// CNode objects' slots.
    pub slots: BTreeMap<(ObjId, u64), CapId>,
    pub mappings: Vec<Mapping>,
    pub calls: Vec<Seen>,
    /// The call, by index, to fail with the word given.
    pub fail_at: Option<(usize, u16)>,
    /// The next call of an interface's method to fail, with the word
    /// given: once.
    pub fail_call: Option<(u16, u16, u16)>,
    /// The untyped capabilities `job/owns` says are the job's, for a job
    /// with no [`JobModel`].
    pub owned: BTreeSet<u64>,
    /// The jobs the model keeps, by object.
    pub jobs: BTreeMap<ObjId, JobModel>,
    /// Each thread's hardware breakpoint and watchpoint slots (K70).
    pub debug_counts: (u8, u8),
    /// The spawner's address space's object.
    pub own_space: ObjId,
    /// Objects the setup made, which are never destroyed.
    pub fixed: usize,
    /// Whether the model tracks which pages of anonymous memory objects
    /// are resident, as the kernel's buffer check needs (kvm's
    /// `buffer::check`): off by default. When on, `make_memory`'s pages
    /// start untouched ([`World::lazy`]); a window onto an untouched page
    /// reads [`POISON`], and a page becomes resident when a write through
    /// a window changes it; `thread/set_ipc_buffer` refuses an untouched
    /// page with [`NOT_RESIDENT`]. Untouched octets of a touched page come
    /// back as 0, so a write of [`POISON`] itself reads back 0.
    pub residency: bool,
    /// The untouched pages, by object and page, while [`World::residency`]
    /// is on.
    pub lazy: BTreeSet<(ObjId, u64)>,
    /// The pages, by object and page, that a window in the spawner's space
    /// was ever writable for.
    pub writable: BTreeSet<(ObjId, u64)>,
    /// Those of them that a write through a window changed. With
    /// [`World::residency`] on, a write of zeros to an untouched page
    /// counts too.
    pub dirty: BTreeSet<(ObjId, u64)>,
    /// Whether the spawner's space has the root server's shape
    /// ([`World::root_server`]): a root CNode of radix 7 behind a 50-bit
    /// guard, its slots `Loc::Spawner(r)` by root slot, which every
    /// address reaches through [`World::walk`]. Off, `Loc::Spawner(a)` is
    /// the slot at depth-64 address `a` of a one-level root.
    pub two_level: bool,
}

/// The root CNode's object, the first the model makes.
const ROOT_OBJ: ObjId = 0;

/// The low `n` bits.
const fn mask(n: u64) -> u64 {
    if n >= 64 { u64::MAX } else { (1 << n) - 1 }
}

/// The root server's bridge: root slot 34, a copy of the root CNode with
/// no guard ("What the root server receives").
pub const BRIDGE: u64 = 34;

/// Root slot `r` through the bridge: the depth-64 address that names it.
pub const fn bridged(r: u64) -> u64 {
    (BRIDGE << 7) | r
}

/// The spawner's root CNode's address, and its address space's.
pub const ROOT: u64 = 1;
pub const SPACE: u64 = 2;

impl World {
    /// A world with the spawner's root CNode and address space.
    pub fn new() -> World {
        let mut w = World {
            debug_counts: (6, 4),
            ..World::default()
        };
        let root = w.object(Obj::CNode { radix: 8 });
        w.cap_at(Loc::Spawner(ROOT), root, kind::CNODE, 0, None);
        if let Some(Some(c)) = w.caps.last_mut() {
            c.guard = 56;
        }
        let space = w.object(Obj::AddressSpace);
        w.cap_at(Loc::Spawner(SPACE), space, kind::ADDRESS_SPACE, R | W, None);
        w.own_space = space;
        w
    }

    /// A world in the root server's shape: root slot 1 the root CNode,
    /// radix 7 behind a 50-bit guard; root slot 34 the bridge, the same
    /// CNode with no guard; root slot 3 the address space. Fixed objects
    /// go in root slots, by number ([`World::fixed`]), and calls name them
    /// by address, [`bridged`] or `r << 7`.
    pub fn root_server() -> World {
        let mut w = World {
            two_level: true,
            debug_counts: (6, 4),
            ..World::default()
        };
        let root = w.object(Obj::CNode { radix: 7 });
        assert_eq!(root, ROOT_OBJ);
        let c = w.cap_at(Loc::Spawner(1), root, kind::CNODE, 0, None);
        if let Some(Some(c)) = w.caps.get_mut(c) {
            c.guard = 50;
        }
        w.cap_at(Loc::Spawner(BRIDGE), root, kind::CNODE, 0, None);
        let space = w.object(Obj::AddressSpace);
        w.cap_at(Loc::Spawner(3), space, kind::ADDRESS_SPACE, R | W, None);
        w.own_space = space;
        w
    }

    /// The slot `index` names at `depth` bits from the CNode capability
    /// `c`, as `kcap::lookup` resolves it: each CNode takes its guard,
    /// which must be zero, then its radix; a CNode operation's slot lies
    /// at exactly `depth` bits, and an invocation stops at the first
    /// capability that isn't a CNode. Any other ending is a lookup error.
    pub fn walk(&self, c: &Cap, index: u64, depth: u64, invoke: bool) -> Result<Loc, u16> {
        if c.kind != kind::CNODE {
            return Err(WRONG_KIND);
        }
        if depth > 64 {
            return Err(INVALID_ARGUMENT);
        }
        let (mut obj, mut guard, mut bits) = (c.obj, u64::from(c.guard), depth);
        loop {
            let Obj::CNode { radix } = self.objects[obj] else {
                return Err(WRONG_KIND);
            };
            let radix = u64::from(radix);
            if guard + radix > bits {
                return Err(INVALID_CAPABILITY);
            }
            let shift = |n: u64| index.checked_shr(n as u32).unwrap_or(0);
            if shift(bits - guard) & mask(guard) != 0 {
                return Err(INVALID_CAPABILITY);
            }
            bits -= guard + radix;
            let slot = shift(bits) & mask(radix);
            let loc = if obj == ROOT_OBJ {
                Loc::Spawner(slot)
            } else {
                Loc::Child(obj, slot)
            };
            if bits == 0 {
                return Ok(loc);
            }
            match self.at_loc(loc).and_then(|id| self.cap(id)) {
                Some(n) if n.kind == kind::CNODE => {
                    obj = n.obj;
                    guard = u64::from(n.guard);
                }
                Some(_) if invoke => return Ok(loc),
                _ => return Err(INVALID_CAPABILITY),
            }
        }
    }

    /// The slot a depth-64 address names from the spawner's root, for an
    /// invocation or as a destination.
    fn resolve(&self, a: u64, invoke: bool) -> Result<Loc, u16> {
        if !self.two_level {
            return Ok(Loc::Spawner(a));
        }
        let root = self
            .at_loc(Loc::Spawner(1))
            .and_then(|id| self.cap(id))
            .ok_or(INVALID_CAPABILITY)?;
        self.walk(root, a, 64, invoke)
    }

    pub fn object(&mut self, o: Obj) -> ObjId {
        self.objects.push(o);
        self.objects.len() - 1
    }

    /// Puts a new capability at `loc`.
    pub fn cap_at(
        &mut self,
        loc: Loc,
        obj: ObjId,
        kind: u16,
        rights: u8,
        parent: Option<CapId>,
    ) -> CapId {
        self.caps.push(Some(Cap {
            obj,
            kind,
            rights,
            badge: 0,
            guard: 0,
            watermark: 0,
            parent,
            loc,
        }));
        let id = self.caps.len() - 1;
        self.place(loc, id);
        id
    }

    fn place(&mut self, loc: Loc, id: CapId) {
        match loc {
            Loc::Spawner(a) => {
                self.spawner.insert(a, id);
            }
            Loc::Child(o, s) => {
                self.slots.insert((o, s), id);
            }
            Loc::Mapping | Loc::Binding(_) => {}
        }
    }

    /// Makes a fixed object with a capability in spawner slot `at`.
    pub fn fixed(&mut self, at: u64, o: Obj, kind: u16, rights: u8) -> ObjId {
        let id = self.object(o);
        self.cap_at(Loc::Spawner(at), id, kind, rights, None);
        id
    }

    /// Puts a badge on the endpoint capability in spawner slot `at`.
    pub fn badge(&mut self, at: u64, badge: u64) {
        let id = self.at_loc(Loc::Spawner(at)).expect("a capability");
        self.caps[id].as_mut().expect("live").badge = badge;
    }

    /// Marks every object made so far as the setup's.
    pub fn seal(&mut self) {
        self.fixed = self.objects.len();
    }

    pub fn cap(&self, id: CapId) -> Option<&Cap> {
        self.caps.get(id).and_then(Option::as_ref)
    }

    /// The capability an invocation of address `a` reaches.
    pub fn at(&self, a: u64) -> Option<&Cap> {
        self.at_id(a).and_then(|id| self.cap(id))
    }

    pub fn at_id(&self, a: u64) -> Option<CapId> {
        self.resolve(a, true).ok().and_then(|l| self.at_loc(l))
    }

    /// The capability in slot `s` of CNode object `o`.
    pub fn child(&self, o: ObjId, s: u64) -> Option<&Cap> {
        self.slots.get(&(o, s)).and_then(|&id| self.cap(id))
    }

    /// Whether `id` descends from `ancestor`.
    pub fn descends(&self, mut id: CapId, ancestor: CapId) -> bool {
        while let Some(p) = self.cap(id).and_then(|c| c.parent) {
            if p == ancestor {
                return true;
            }
            id = p;
        }
        false
    }

    /// Whether any capability's parent is `id`.
    pub fn has_children(&self, id: CapId) -> bool {
        self.caps.iter().flatten().any(|c| c.parent == Some(id))
    }

    /// The live capabilities.
    pub fn live(&self) -> impl Iterator<Item = (CapId, &Cap)> {
        self.caps
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.as_ref().map(|c| (i, c)))
    }

    /// Removes a capability; its children move to its parent.
    pub fn delete_cap(&mut self, id: CapId) {
        let Some(c) = self.caps.get_mut(id).and_then(Option::take) else {
            return;
        };
        match c.loc {
            Loc::Spawner(a) => {
                self.spawner.remove(&a);
            }
            Loc::Child(o, s) => {
                self.slots.remove(&(o, s));
            }
            Loc::Mapping => self.mappings.retain(|m| m.cap != id),
            Loc::Binding(_) => {}
        }
        for other in self.caps.iter_mut().flatten() {
            if other.parent == Some(id) {
                other.parent = c.parent;
            }
        }
        self.collect();
    }

    /// Removes every descendant of `id`.
    pub fn revoke_cap(&mut self, id: CapId) {
        loop {
            let next = self.live().map(|(i, _)| i).find(|&i| self.descends(i, id));
            match next {
                Some(i) => self.delete_cap(i),
                None => break,
            }
        }
    }

    /// Destroys each object with no capability left, and what it holds.
    fn collect(&mut self) {
        loop {
            let referenced: BTreeSet<ObjId> = self.live().map(|(_, c)| c.obj).collect();
            let dead = (self.fixed..self.objects.len())
                .find(|&o| !matches!(self.objects[o], Obj::Destroyed) && !referenced.contains(&o));
            let Some(o) = dead else { break };
            let was = std::mem::replace(&mut self.objects[o], Obj::Destroyed);
            // What it held goes with it.
            let held: Vec<CapId> = self
                .live()
                .filter(|(_, c)| match c.loc {
                    Loc::Child(n, _) => n == o,
                    Loc::Binding(t) => t == o,
                    _ => false,
                })
                .map(|(i, _)| i)
                .collect();
            let maps: Vec<CapId> = if matches!(was, Obj::AddressSpace) {
                self.mappings
                    .iter()
                    .filter(|m| m.space == o)
                    .map(|m| m.cap)
                    .collect()
            } else {
                Vec::new()
            };
            for c in held.into_iter().chain(maps) {
                self.delete_cap(c);
            }
        }
    }

    /// The live objects the setup didn't make.
    pub fn made(&self) -> Vec<(ObjId, &Obj)> {
        (self.fixed..self.objects.len())
            .filter(|&o| !matches!(self.objects[o], Obj::Destroyed))
            .map(|o| (o, &self.objects[o]))
            .collect()
    }

    /// The memory object's octets, its live windows' copies first written
    /// back.
    pub fn data(&mut self, o: ObjId) -> Vec<u8> {
        self.sync();
        match &self.objects[o] {
            Obj::Memory { data, .. } => data.clone(),
            other => panic!("not memory: {other:?}"),
        }
    }

    /// Copies every window in the spawner's space back into its object.
    pub fn sync(&mut self) {
        let own: Vec<Mapping> = self
            .mappings
            .iter()
            .filter(|m| m.space == self.own_space)
            .cloned()
            .collect();
        for m in own {
            self.window_back(&m);
        }
    }

    fn window_in(&mut self, m: &Mapping) {
        let Obj::Memory { data, .. } = &self.objects[m.object] else {
            return;
        };
        let from = (m.offset * 4096) as usize;
        let n = (m.pages * 4096) as usize;
        // SAFETY: the spawner's window areas are host memory the test
        // owns, valid for writes over every mapping the engine makes in
        // them (the tests' `Config`), and nothing else uses them during
        // the call.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data[from..from + n].as_ptr(),
                std::ptr::with_exposed_provenance_mut::<u8>(m.address as usize),
                n,
            )
        };
        // An untouched page reads POISON, so a write shows (`residency`).
        for p in 0..m.pages {
            if self.lazy.contains(&(m.object, m.offset + p)) {
                let at = m.address + p * 4096;
                // SAFETY: as above: a page of the mapping's host memory.
                unsafe {
                    std::ptr::write_bytes(
                        std::ptr::with_exposed_provenance_mut::<u8>(at as usize),
                        POISON,
                        4096,
                    )
                };
            }
        }
    }

    fn window_back(&mut self, m: &Mapping) {
        for p in 0..m.pages {
            let page = m.offset + p;
            let at = (m.address + p * 4096) as usize;
            // SAFETY: as for `window_in`, for reads.
            let host = unsafe {
                std::slice::from_raw_parts(std::ptr::with_exposed_provenance::<u8>(at), 4096)
            };
            let untouched = self.lazy.contains(&(m.object, page));
            if untouched && host.iter().all(|&b| b == POISON) {
                continue;
            }
            self.lazy.remove(&(m.object, page));
            let Obj::Memory { data, .. } = &mut self.objects[m.object] else {
                return;
            };
            let from = (page * 4096) as usize;
            if untouched || data[from..from + 4096] != *host {
                self.dirty.insert((m.object, page));
            }
            for (d, &h) in data[from..from + 4096].iter_mut().zip(host) {
                *d = if untouched && h == POISON { 0 } else { h };
            }
        }
    }

    /// The mappings in space object `s`, sorted by address.
    pub fn maps_in(&self, s: ObjId) -> Vec<Mapping> {
        let mut v: Vec<Mapping> = self
            .mappings
            .iter()
            .filter(|m| m.space == s)
            .cloned()
            .collect();
        v.sort_by_key(|m| m.address);
        v
    }

    /// Resolves a CNode invocation's slot: the CNode capability at
    /// `target` and an index of `depth` bits.
    fn slot_of(&self, target: u64, index: u64, depth: u64) -> Result<Loc, u16> {
        let c = self.at(target).ok_or(INVALID_CAPABILITY)?;
        if c.kind != kind::CNODE {
            return Err(WRONG_KIND);
        }
        if self.two_level {
            return self.walk(c, index, depth, false);
        }
        let Obj::CNode { radix } = self.objects[c.obj] else {
            return Err(WRONG_KIND);
        };
        if depth != u64::from(c.guard) + u64::from(radix) || index >> radix != 0 {
            return Err(INVALID_ARGUMENT);
        }
        if target == ROOT {
            Ok(Loc::Spawner(index))
        } else {
            Ok(Loc::Child(c.obj, index))
        }
    }

    /// The live capability in slot `l`.
    pub fn at_loc(&self, l: Loc) -> Option<CapId> {
        match l {
            Loc::Spawner(a) => self
                .spawner
                .get(&a)
                .copied()
                .filter(|&i| self.cap(i).is_some()),
            Loc::Child(o, s) => self
                .slots
                .get(&(o, s))
                .copied()
                .filter(|&i| self.cap(i).is_some()),
            _ => None,
        }
    }

    /// An untyped piece's next `count` objects of `2^bits` octets.
    fn carve(&mut self, ut: CapId, bits: u8, count: u64) -> Result<(), u16> {
        let reset = !self.has_children(ut);
        let o = self.cap(ut).ok_or(INVALID_CAPABILITY)?.obj;
        let Obj::Untyped { bits: size } = self.objects[o] else {
            return Err(WRONG_KIND);
        };
        let cap = self
            .caps
            .get_mut(ut)
            .and_then(Option::as_mut)
            .ok_or(INVALID_CAPABILITY)?;
        if reset {
            cap.watermark = 0;
        }
        if bits > size {
            // kmem's `TooBig`, which the kernel reports as no memory, as
            // it does `NoRoom` (kernel `vm::syscall::retype_status`).
            return Err(NO_MEMORY);
        }
        let one = 1u64 << bits;
        let start = cap.watermark.next_multiple_of(one);
        let end = start + count * one;
        if end > 1u64 << size {
            return Err(NO_MEMORY);
        }
        cap.watermark = end;
        Ok(())
    }

    fn empty(&self, l: Loc) -> Result<(), u16> {
        if self.at_loc(l).is_some() {
            Err(BUSY)
        } else {
            Ok(())
        }
    }

    /// A target capability of `kind`, with `rights`.
    fn target(&self, a: u64, k: u16, rights: u8) -> Result<(CapId, ObjId), u16> {
        let id = self.at_id(a).ok_or(INVALID_CAPABILITY)?;
        let c = self.cap(id).ok_or(INVALID_CAPABILITY)?;
        if c.kind != k {
            return Err(WRONG_KIND);
        }
        if c.rights & rights != rights {
            return Err(MISSING_RIGHT);
        }
        Ok((id, c.obj))
    }

    fn thread_mut(&mut self, o: ObjId) -> &mut ThreadState {
        match &mut self.objects[o] {
            Obj::Thread(t) => t,
            other => panic!("not a thread: {other:?}"),
        }
    }

    /// Answers one call: the return word.
    fn answer(&mut self, c: &mut Call<'_>) -> u64 {
        let index = self.calls.len();
        self.calls.push(Seen {
            interface: c.interface,
            method: c.method,
            target: c.target,
            input: c.input.to_vec(),
        });
        if let Some((n, code)) = self.fail_at
            && n == index
        {
            return Word::own(code).word();
        }
        if let Some((i, m, code)) = self.fail_call
            && (i, m) == (c.interface, c.method)
        {
            self.fail_call = None;
            return Word::own(code).word();
        }
        match self.dispatch(c) {
            Ok(()) => 0,
            Err(code) => Word::own(code).word(),
        }
    }

    fn dispatch(&mut self, c: &mut Call<'_>) -> Result<(), u16> {
        let i = c.input;
        let w = |k: usize| i.get(k).copied().unwrap_or(0);
        match (c.interface, c.method) {
            (untyped_v1::INTERFACE, untyped_v1::retype::INDEX) => {
                let (ut, _) = self.target(c.target, kind::UNTYPED, 0)?;
                let (ty, size, root, node_index, node_depth, offset, count) =
                    (w(0) as u16, w(1) as u8, w(2), w(3), w(4) as u8, w(5), w(6));
                let (bits, obj): (u8, fn(u8) -> Obj) = match ty {
                    kind::UNTYPED => (size, |b| Obj::Untyped { bits: b }),
                    kind::CNODE => (size + 5, |b| Obj::CNode { radix: b - 5 }),
                    kind::ADDRESS_SPACE => (13, |_| Obj::AddressSpace),
                    kind::THREAD => (11, |_| Obj::Thread(ThreadState::default())),
                    kind::SCHED_CONTEXT => (size, |_| Obj::SchedContext { configured: None }),
                    kind::EVENTCOUNT => (6, |_| Obj::Eventcount { count: 0 }),
                    _ => return Err(INVALID_ARGUMENT),
                };
                let node = if self.two_level {
                    // The root names a CNode; the node is it, at depth 0,
                    // or the CNode its slot `node_index` holds at exactly
                    // `node_depth` bits; the slots must be inside it.
                    let r = self.at(root).cloned().ok_or(INVALID_CAPABILITY)?;
                    let o = if node_depth == 0 {
                        if r.kind != kind::CNODE {
                            return Err(WRONG_KIND);
                        }
                        r.obj
                    } else {
                        let l = self.walk(&r, node_index, u64::from(node_depth), false)?;
                        let n = self
                            .at_loc(l)
                            .and_then(|id| self.cap(id))
                            .ok_or(INVALID_CAPABILITY)?;
                        if n.kind != kind::CNODE {
                            return Err(WRONG_KIND);
                        }
                        n.obj
                    };
                    let Obj::CNode { radix } = self.objects[o] else {
                        return Err(WRONG_KIND);
                    };
                    if offset + count > 1 << radix {
                        return Err(INVALID_ARGUMENT);
                    }
                    (o != ROOT_OBJ).then_some(o)
                } else if root != ROOT {
                    return Err(INVALID_CAPABILITY);
                } else if node_depth == 0 {
                    None
                } else {
                    let n = self.at(node_index).ok_or(INVALID_CAPABILITY)?;
                    if n.kind != kind::CNODE || node_depth != 64 {
                        return Err(INVALID_ARGUMENT);
                    }
                    Some(n.obj)
                };
                let loc = |k: u64| match node {
                    None => Loc::Spawner(offset + k),
                    Some(o) => Loc::Child(o, offset + k),
                };
                for k in 0..count {
                    self.empty(loc(k))?;
                }
                self.carve(ut, bits, count)?;
                let rights = match ty {
                    kind::THREAD | kind::EVENTCOUNT | kind::ADDRESS_SPACE => ALL,
                    _ => 0,
                };
                let job = self.job_of_untyped(ut);
                for k in 0..count {
                    let mut made = obj(bits);
                    if let (Obj::Thread(t), Some(j)) = (&mut made, job) {
                        let m = self.jobs.entry(j).or_default();
                        m.next_join += 1;
                        t.job = Some(j);
                        t.join = m.next_join;
                    }
                    let o = self.object(made);
                    self.cap_at(loc(k), o, ty, rights, Some(ut));
                }
                Ok(())
            }
            (untyped_v1::INTERFACE, untyped_v1::make_memory::INDEX) => {
                let (ut, _) = self.target(c.target, kind::UNTYPED, 0)?;
                let (pages, dest) = (w(0), w(1));
                let dest = self.resolve(dest, false)?;
                self.empty(dest)?;
                self.carve(ut, 9, 1)?;
                let o = self.object(Obj::Memory {
                    pages,
                    flags: 1,
                    data: vec![0; (pages * 4096) as usize],
                });
                if self.residency {
                    self.lazy.extend((0..pages).map(|p| (o, p)));
                }
                self.cap_at(dest, o, kind::MEMORY, R | W, Some(ut));
                Ok(())
            }
            (memory_v1::INTERFACE, memory_v1::info::INDEX) => {
                let (_, o) = self.target(c.target, kind::MEMORY, 0)?;
                let Obj::Memory { pages, flags, .. } = &self.objects[o] else {
                    return Err(WRONG_KIND);
                };
                c.output[0] = *pages;
                c.output[1] = *flags;
                Ok(())
            }
            (memory_v1::INTERFACE, memory_v1::clone::INDEX) => {
                let (_, src) = self.target(c.target, kind::MEMORY, R)?;
                let (ut, _) = self.target(w(0), kind::UNTYPED, 0)?;
                let (offset, pages, dest) = (w(1), w(2), w(3));
                let Obj::Memory { pages: n, data, .. } = &self.objects[src] else {
                    return Err(WRONG_KIND);
                };
                if offset + pages > *n || pages == 0 {
                    return Err(INVALID_ARGUMENT);
                }
                let copy =
                    data[(offset * 4096) as usize..((offset + pages) * 4096) as usize].to_vec();
                let dest = self.resolve(dest, false)?;
                self.empty(dest)?;
                self.carve(ut, 9, 1)?;
                let o = self.object(Obj::Memory {
                    pages,
                    flags: 1 | 1 << 12,
                    data: copy,
                });
                self.cap_at(dest, o, kind::MEMORY, R | W, Some(ut));
                Ok(())
            }
            (memory_v1::INTERFACE, memory_v1::map::INDEX) => {
                let (cap, o) = self.target(c.target, kind::MEMORY, R)?;
                let (sp, address, offset, pages, rights) = (w(0), w(1), w(2), w(3), w(4) as u8);
                if rights & W != 0 && self.cap(cap).is_some_and(|c| c.rights & W == 0) {
                    return Err(MISSING_RIGHT);
                }
                let (_, space) = self.target(sp, kind::ADDRESS_SPACE, W)?;
                let Obj::Memory { pages: n, .. } = &self.objects[o] else {
                    return Err(WRONG_KIND);
                };
                if pages == 0 || offset + pages > *n || address % 4096 != 0 {
                    return Err(INVALID_ARGUMENT);
                }
                let end = address + pages * 4096;
                if self.mappings.iter().any(|m| {
                    m.space == space && m.address < end && address < m.address + m.pages * 4096
                }) {
                    return Err(BUSY);
                }
                let copy = self.cap_at(Loc::Mapping, o, kind::MEMORY, R, Some(cap));
                let m = Mapping {
                    space,
                    address,
                    object: o,
                    offset,
                    pages,
                    rights,
                    cap: copy,
                    timeout: w(5),
                };
                if space == self.own_space {
                    self.window_in(&m);
                    if rights & W != 0 {
                        self.writable
                            .extend((offset..offset + pages).map(|p| (o, p)));
                    }
                }
                self.mappings.push(m);
                Ok(())
            }
            (address_space_v1::INTERFACE, address_space_v1::unmap::INDEX) => {
                let (_, space) = self.target(c.target, kind::ADDRESS_SPACE, W)?;
                let (address, pages) = (w(0), w(1));
                let found: Vec<Mapping> = self
                    .mappings
                    .iter()
                    .filter(|m| m.space == space && m.address == address && m.pages == pages)
                    .cloned()
                    .collect();
                if found.is_empty() {
                    return Err(INVALID_ARGUMENT);
                }
                for m in found {
                    if space == self.own_space {
                        self.window_back(&m);
                    }
                    self.delete_cap(m.cap);
                }
                Ok(())
            }
            (cnode_v1::INTERFACE, m)
                if m == cnode_v1::revoke::INDEX || m == cnode_v1::delete::INDEX =>
            {
                let l = self.slot_of(c.target, w(0), w(1))?;
                let Some(id) = self.at_loc(l) else {
                    return Ok(());
                };
                if m == cnode_v1::revoke::INDEX {
                    self.revoke_cap(id);
                } else {
                    self.delete_cap(id);
                }
                Ok(())
            }
            (cnode_v1::INTERFACE, m)
                if m == cnode_v1::copy::INDEX || m == cnode_v1::mint::INDEX =>
            {
                let to = self.slot_of(c.target, w(0), w(1))?;
                let from = self.slot_of(w(2), w(3), w(4))?;
                let mask = w(5) as u8;
                if mask & !ALL != 0 {
                    return Err(INVALID_ARGUMENT);
                }
                self.empty(to)?;
                let src = self.at_loc(from).ok_or(INVALID_CAPABILITY)?;
                let mut cap = self.cap(src).cloned().ok_or(INVALID_CAPABILITY)?;
                cap.rights &= mask;
                cap.parent = Some(src);
                cap.loc = to;
                if m == cnode_v1::mint::INDEX {
                    match cap.kind {
                        kind::CNODE => cap.guard = (w(6) & 63) as u8,
                        kind::ENDPOINT => {
                            if cap.badge != 0 {
                                return Err(INVALID_ARGUMENT);
                            }
                            cap.badge = w(6);
                        }
                        _ => {}
                    }
                }
                if cap.kind == kind::UNTYPED
                    && let Obj::Untyped { bits } = self.objects[cap.obj]
                    && let Some(Some(source)) = self.caps.get_mut(src)
                {
                    // seL4's setUntypedCapAsFull: the source capability,
                    // not the copy (kcap's insert_derived).
                    source.watermark = 1 << bits;
                }
                self.caps.push(Some(cap));
                let id = self.caps.len() - 1;
                self.place(to, id);
                Ok(())
            }
            (thread_v1::INTERFACE, m) => self.thread_call(c, m),
            (sched_control_v1::INTERFACE, sched_control_v1::configure::INDEX) => {
                self.target(c.target, kind::SCHED_CONTROL, 0)?;
                let (_, sc) = self.target(w(0), kind::SCHED_CONTEXT, 0)?;
                if w(5) != 0 || w(1) == 0 || w(1) > w(2) {
                    return Err(INVALID_ARGUMENT);
                }
                self.objects[sc] = Obj::SchedContext {
                    configured: Some((w(1), w(2))),
                };
                Ok(())
            }
            (job_v1::INTERFACE, job_v1::owns::INDEX) => {
                let (_, j) = self.target(c.target, kind::JOB, R)?;
                self.target(w(0), kind::UNTYPED, 0)?;
                let owns = if self.jobs.contains_key(&j) {
                    self.jobs
                        .iter()
                        .any(|(&k, m)| m.memory.contains(&w(0)) && self.within(k, j))
                } else {
                    self.owned.contains(&w(0))
                };
                c.output[0] = u64::from(owns);
                Ok(())
            }
            (job_v1::INTERFACE, m) => self.job_call(c, m),
            (address_space_v1::INTERFACE, address_space_v1::list::INDEX) => {
                let (_, space) = self.target(c.target, kind::ADDRESS_SPACE, R)?;
                assert_eq!(w(1), 0, "the model yields no mapping's object");
                let listed: Vec<Mapping> = self
                    .maps_in(space)
                    .into_iter()
                    .filter(|m| m.address >= w(0))
                    .collect();
                let n = listed.len().min(19);
                let page = Page::current().expect("a buffer");
                for (i, m) in listed.iter().take(n).enumerate() {
                    let Obj::Memory { flags, .. } = &self.objects[m.object] else {
                        return Err(WRONG_KIND);
                    };
                    let mut f = u64::from(m.rights) | (flags & 3) << 4;
                    if flags & IMMUTABLE != 0 {
                        f |= IMMUTABLE;
                    }
                    let words = [m.address, m.pages, m.offset, f, m.timeout, 0];
                    for (k, v) in words.iter().enumerate() {
                        page.write(BUFFER_WORDS + (6 * i + k) * 8, &v.to_le_bytes());
                    }
                }
                c.output[0] = n as u64;
                c.output[1] = listed.get(n).map_or(0, |m| m.address);
                c.output[2] = 0;
                Ok(())
            }
            (eventcount_v1::INTERFACE, eventcount_v1::advance::INDEX) => {
                let (_, o) = self.target(c.target, kind::EVENTCOUNT, W)?;
                let Obj::Eventcount { count } = &mut self.objects[o] else {
                    return Err(WRONG_KIND);
                };
                *count += 1;
                c.output[0] = *count;
                Ok(())
            }
            other => panic!("the model has no call {other:?}"),
        }
    }

    /// Whether job `k` is job `j` or one of its descendants.
    fn within(&self, mut k: ObjId, j: ObjId) -> bool {
        loop {
            if k == j {
                return true;
            }
            match self.jobs.get(&k).and_then(|m| m.parent) {
                Some(p) => k = p,
                None => return false,
            }
        }
    }

    /// The job of the untyped capability `ut`: the first of it and its
    /// ancestors whose spawner slot is a job's own memory.
    fn job_of_untyped(&self, mut ut: CapId) -> Option<ObjId> {
        loop {
            let c = self.cap(ut)?;
            if let Loc::Spawner(a) = c.loc
                && let Some((&j, _)) = self.jobs.iter().find(|(_, m)| m.memory.contains(&a))
            {
                return Some(j);
            }
            ut = c.parent?;
        }
    }

    /// The live threads of job `j`, by join number.
    fn threads_of(&self, j: ObjId) -> Vec<(u64, ObjId)> {
        let mut v: Vec<(u64, ObjId)> = (0..self.objects.len())
            .filter_map(|o| match &self.objects[o] {
                Obj::Thread(t) if t.job == Some(j) => Some((t.join, o)),
                _ => None,
            })
            .collect();
        v.sort();
        v
    }

    /// A job's listings, stop and resume (`aspis.kernel.job`), with an
    /// empty path only.
    fn job_call(&mut self, c: &mut Call<'_>, m: u16) -> Result<(), u16> {
        let i = c.input;
        let w = |k: usize| i.get(k).copied().unwrap_or(0);
        let page = || Page::current().expect("a buffer");
        let empty_path = |page: Page| {
            let mut count = [0u8; 8];
            page.read(BUFFER_WORDS, &mut count);
            assert_eq!(
                u64::from_le_bytes(count),
                0,
                "the model lists along no path"
            );
        };
        match m {
            job_v1::list_threads::INDEX => {
                let (cap, j) = self.target(c.target, kind::JOB, R)?;
                let (cursor, threads, spaces) = (w(0), w(1), w(2));
                let yields = threads != 0 || spaces != 0;
                if yields && self.cap(cap).is_some_and(|c| c.rights & W == 0) {
                    return Err(MISSING_RIGHT);
                }
                empty_path(page());
                let stopped = self.jobs.get(&j).is_some_and(|m| m.stopped);
                let listed: Vec<(u64, ObjId)> = self
                    .threads_of(j)
                    .into_iter()
                    .filter(|&(join, _)| join >= cursor)
                    .collect();
                let n = listed.len().min(16);
                let mut yielded = 0;
                for (k, &(join, o)) in listed.iter().take(n).enumerate() {
                    let Obj::Thread(t) = self.objects[o].clone() else {
                        unreachable!()
                    };
                    let state = u64::from(stopped)
                        | u64::from(t.suspended || !t.resumed) << 1
                        | u64::from(t.space.is_some()) << 2;
                    for (x, v) in [join, state].into_iter().enumerate() {
                        page().write(BUFFER_WORDS + (2 * k + x) * 8, &v.to_le_bytes());
                    }
                    if threads != 0 {
                        let dest = self.resolve(threads + k as u64, false)?;
                        if self.at_loc(dest).is_some() {
                            yielded = yielded.max(u64::from(BUSY));
                        } else {
                            // A sibling before the anchor, the thread's
                            // first capability: its parent's child.
                            let anchor = self
                                .live()
                                .find(|(_, c)| c.obj == o && !matches!(c.loc, Loc::Binding(_)))
                                .map(|(id, c)| (id, c.parent));
                            let parent = anchor.and_then(|(_, p)| p);
                            self.cap_at(dest, o, kind::THREAD, ALL, parent);
                        }
                    }
                    if spaces != 0
                        && let Some(sp) = t.space
                        && let Some(b) = self.cap(sp).cloned()
                    {
                        let dest = self.resolve(spaces + k as u64, false)?;
                        if self.at_loc(dest).is_some() {
                            yielded = yielded.max(u64::from(BUSY));
                        } else {
                            self.cap_at(dest, b.obj, kind::ADDRESS_SPACE, b.rights, Some(sp));
                        }
                    }
                }
                c.output[0] = n as u64;
                c.output[1] = listed.get(n).map_or(0, |&(join, _)| join);
                c.output[2] = yielded;
                Ok(())
            }
            job_v1::list_children::INDEX => {
                let (_, j) = self.target(c.target, kind::JOB, R)?;
                assert_eq!(w(1), 0, "the model yields no child");
                empty_path(page());
                let children = self
                    .jobs
                    .get(&j)
                    .map(|m| m.children.clone())
                    .unwrap_or_default();
                let listed: Vec<u64> = children.into_iter().filter(|&c| c >= w(0)).collect();
                let n = listed.len().min(8);
                for (k, join) in listed.iter().take(n).enumerate() {
                    page().write(BUFFER_WORDS + 7 * k * 8, &join.to_le_bytes());
                }
                c.output[0] = n as u64;
                c.output[1] = listed.get(n).copied().unwrap_or(0);
                Ok(())
            }
            job_v1::stop::INDEX | job_v1::resume::INDEX => {
                let (_, j) = self.target(c.target, kind::JOB, W)?;
                let m_ = self.jobs.entry(j).or_default();
                if m == job_v1::stop::INDEX {
                    if m_.holds_caller {
                        return Err(CONTAINS_CALLER);
                    }
                    m_.stopped = true;
                } else {
                    m_.stopped = false;
                }
                Ok(())
            }
            other => panic!("the model has no job call {other}"),
        }
    }

    fn thread_call(&mut self, c: &mut Call<'_>, m: u16) -> Result<(), u16> {
        let i = c.input;
        let w = |k: usize| i.get(k).copied().unwrap_or(0);
        let need = if m == thread_v1::read_state::INDEX {
            R
        } else {
            W
        };
        let (_, t) = self.target(c.target, kind::THREAD, need)?;
        let binding = |s: &mut World, a: u64, k: u16, r: u8| -> Result<CapId, u16> {
            let (src, o) = s.target(a, k, r)?;
            let mut cap = s.cap(src).cloned().ok_or(INVALID_CAPABILITY)?;
            cap.parent = Some(src);
            cap.loc = Loc::Binding(t);
            s.caps.push(Some(cap));
            let _ = o;
            Ok(s.caps.len() - 1)
        };
        match m {
            thread_v1::set_mcp::INDEX | thread_v1::set_priority::INDEX => {
                let (_, a) = self.target(w(0), kind::THREAD, 0)?;
                let limit = match &self.objects[a] {
                    Obj::Thread(s) => s.mcp,
                    _ => return Err(WRONG_KIND),
                };
                let v = w(1) as u8;
                if v > limit {
                    return Err(INVALID_ARGUMENT);
                }
                let s = self.thread_mut(t);
                if m == thread_v1::set_mcp::INDEX {
                    s.mcp = v;
                } else {
                    s.priority = v;
                }
                Ok(())
            }
            thread_v1::configure_space::INDEX => {
                // Both operands are checked before either binding is
                // made, as the kernel's `configure_space_with` does.
                self.target(w(0), kind::CNODE, 0)?;
                self.target(w(1), kind::ADDRESS_SPACE, 0)?;
                let cn = binding(self, w(0), kind::CNODE, 0)?;
                let sp = binding(self, w(1), kind::ADDRESS_SPACE, 0)?;
                let s = self.thread_mut(t);
                s.cnode = Some(cn);
                s.space = Some(sp);
                Ok(())
            }
            thread_v1::set_ipc_buffer::INDEX => {
                let (_, o) = self.target(w(0), kind::MEMORY, W)?;
                let space = self.thread_mut(t).space.ok_or(INVALID_ARGUMENT)?;
                let space = self.cap(space).ok_or(INVALID_ARGUMENT)?.obj;
                let a = w(1);
                let Some(page) = self
                    .mappings
                    .iter()
                    .find(|m| {
                        m.space == space && m.object == o && m.address == a && m.rights & W != 0
                    })
                    .map(|m| m.offset)
                else {
                    return Err(INVALID_ARGUMENT);
                };
                // The kernel refuses a page never touched (kvm's
                // `buffer::check`): the windows' writes so far decide.
                if self.residency {
                    self.sync();
                    if self.lazy.contains(&(o, page)) {
                        return Err(NOT_RESIDENT);
                    }
                }
                self.thread_mut(t).ipc = Some((o, a));
                Ok(())
            }
            thread_v1::set_endpoint::INDEX => {
                // The endpoint's rights are checked before the binding is
                // made, as the kernel's `set_endpoint_with` does; none
                // unsets it.
                let ep = if w(1) == 0 {
                    None
                } else {
                    self.target(w(1), kind::ENDPOINT, W | G)?;
                    Some(binding(self, w(1), kind::ENDPOINT, W)?)
                };
                let s = self.thread_mut(t);
                let old = match w(0) {
                    0 => std::mem::replace(&mut s.fault, ep),
                    1 => {
                        // The model queues no timeout fault.
                        let old = std::mem::replace(&mut s.timeout, ep);
                        if let Some(old) = old {
                            self.delete_cap(old);
                        }
                        return Ok(());
                    }
                    _ => return Err(INVALID_ARGUMENT),
                };
                // K50: a fault queued on the old endpoint is withdrawn,
                // and the thread suspended.
                if s.fault_out == 1 {
                    s.fault_out = 0;
                    s.withdrawn = true;
                    s.suspended = true;
                }
                if let Some(old) = old {
                    self.delete_cap(old);
                }
                Ok(())
            }
            thread_v1::read_state::INDEX => {
                let stopped = |s: &World, j: Option<ObjId>| {
                    j.and_then(|j| s.jobs.get(&j)).is_some_and(|m| m.stopped)
                };
                let s = self.thread_mut(t).clone();
                c.output[0] = u64::from(s.suspended || !s.resumed);
                c.output[1] = u64::from(stopped(self, s.job));
                c.output[2] = 0;
                c.output[3] = 0;
                c.output[4] = u64::from(s.fault_out);
                c.output[5] = u64::from(s.stepping != 0);
                Ok(())
            }
            thread_v1::cancel::INDEX => {
                let s = self.thread_mut(t);
                if s.fault_out == 2 {
                    s.fault_out = 0;
                    s.canceled = true;
                }
                Ok(())
            }
            thread_v1::unset_breakpoint::INDEX => {
                let (bp, wp) = self.debug_counts;
                let (k, n) = (w(0), w(1) as usize);
                let s = self.thread_mut(t);
                match k {
                    1 if n < usize::from(bp) => s.breakpoints[n] = None,
                    2 if n < usize::from(wp) => s.watchpoints[n] = None,
                    _ => return Err(INVALID_ARGUMENT),
                }
                Ok(())
            }
            thread_v1::configure_single_stepping::INDEX => {
                self.thread_mut(t).stepping = w(0);
                Ok(())
            }
            thread_v1::bind_context::INDEX => {
                let (_, sc) = self.target(w(0), kind::SCHED_CONTEXT, 0)?;
                self.thread_mut(t).sc = Some(sc);
                Ok(())
            }
            thread_v1::write_registers::INDEX => {
                let page = Page::current().expect("a buffer");
                let mut area = [0u8; ROOM];
                page.read(BUFFER_WORDS, &mut area);
                let r =
                    thread::buffer::decode_read_registers(&area).map_err(|_| INVALID_ARGUMENT)?;
                self.thread_mut(t).registers = Some(r);
                Ok(())
            }
            thread_v1::resume::INDEX => {
                let s = self.thread_mut(t);
                s.resumed = true;
                s.suspended = false;
                Ok(())
            }
            thread_v1::suspend::INDEX => {
                let s = self.thread_mut(t);
                s.suspended = true;
                Ok(())
            }
            other => panic!("the model has no thread call {other}"),
        }
    }
}

/// The world, shared by the test and the backend.
pub type Shared = Rc<RefCell<World>>;

/// Installs `w` as the thread's kernel.
pub fn install(w: &Shared) {
    let w = w.clone();
    set_backend(move |c: &mut Call<'_>| w.borrow_mut().answer(c));
}

/// One page, page-aligned.
#[repr(C, align(4096))]
pub struct PageMem(pub [u8; 4096]);

/// A page installed as the calling thread's IPC buffer until dropped.
pub struct TestPage(*mut PageMem);

impl TestPage {
    pub fn install() -> TestPage {
        let p = Box::into_raw(Box::new(PageMem([0; 4096])));
        // SAFETY: a page-aligned page, valid until `drop` frees it after
        // uninstalling it; only this thread's calls use it.
        unsafe { install_buffer(p.cast()) };
        TestPage(p)
    }
}

impl Drop for TestPage {
    fn drop(&mut self) {
        // SAFETY: none: uninstalls.
        unsafe { install_buffer(std::ptr::null_mut()) };
        // SAFETY: made by `Box::into_raw` in `install`, no longer
        // installed.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// Page-aligned host memory, for the spawner's window areas.
pub struct Pages(Vec<PageMem>);

impl Pages {
    pub fn new(n: usize) -> Pages {
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(PageMem([0; 4096]));
        }
        Pages(v)
    }

    pub fn base(&mut self) -> u64 {
        self.0.as_mut_ptr() as u64
    }

    pub fn len(&self) -> u64 {
        self.0.len() as u64
    }
}
