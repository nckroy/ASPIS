// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's capability slots.
//!
//! The root CNode is small and most of it is the kernel's, so everything
//! goes into [`NODES`] CNodes of 128 slots that B makes at its start, in the
//! root's first free slots:
//!
//! | CNodes | Hold |
//! |---|---|
//! | 4 | **the rows**: 16 fixed slots for each entry ([`Rows`]) |
//! | 1 | **the grants** and the duplicates of offered sessions |
//! | 4 | **the spawns**, one for each 8 entries ([`Slots::spawns`]) |
//! | 1 | B's other slots |
//! | 1 | S's |
//! | 1 | split between the threads that need few: K 16, the monitor 16, the device manager's 48, the power's 48 |
//! | 2 | the halves of the boot's device memory ([`crate::devices`]) |
//!
//! With the root itself they are 15 of the 16 CNodes that the runtime can
//! keep a record of.
//!
//! **Each slot has one owner.** An allocator is given to one thread. A row
//! has no allocator, since B, S and K share it, and each uses its own places
//! of it alone ([`Place`]).

use aspis_boot::ENTRIES;
use aspis_boot::check::MAX_OFFERS;
use aspis_boot::devices::MAX_HALVES;
use aspis_boot::manifest::consts::MAX_SERVES;
use aspis_rt::interfaces::cnode::v1::{self as cnode, plain::SlotName, types::Rights};
use aspis_rt::kernel::CNode;
use aspis_rt::slots::{CSlot, Slots as Free};
use aspis_rt::untyped::{Object, Pool};
use aspis_session::Space;
use aspis_startup_block::SelfRecord;
use idl_rt::kernel::Slot;

use crate::grants::Held;

/// The CNodes B makes.
pub const NODES: u64 = 14;
/// Each one's slots, as a power of two: the most that the root leaves
/// address bits for.
const RADIX: u8 = 7;

/// One row's slots, and the rows of one CNode.
const ROW: usize = 16;
const ROWS_IN_NODE: usize = (1 << RADIX) / ROW;
const ROW_NODES: usize = ENTRIES / ROWS_IN_NODE;
const _: () = assert!(ROW_NODES * ROWS_IN_NODE == ENTRIES);

/// The entries whose spawns share a CNode. A spawn holds at most 49 slots
/// while it runs, and a process keeps 7: 49 + 8 × 7 = 105 of 128.
pub const SPAWNS_IN_NODE: usize = 8;
const SPAWN_NODES: usize = ENTRIES / SPAWNS_IN_NODE;

const _: () = assert!(ROW_NODES + 1 + SPAWN_NODES + 3 + 2 == NODES as usize);
const _: () = assert!(2 << RADIX == MAX_HALVES);

/// What the split CNode gives each thread (the crate's docs name them).
pub const KERNEL_SLOTS: u64 = 16;
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub const MONITOR_SLOTS: u64 = 16;
pub const DEVICES_SLOTS: u64 = 48;
/// P's and W's ([`crate::shutdown`]).
pub const SHUTDOWN_SLOTS: u64 = 48;
const _: () = assert!(KERNEL_SLOTS + MONITOR_SLOTS + DEVICES_SLOTS + SHUTDOWN_SLOTS == 1 << RADIX);

/// A place in an entry's row. The comment says whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Place {
    /// B: the untyped memory that the service job's piece was made from.
    ServiceGiver = 0,
    /// B: the service job's piece, untyped memory of that job.
    ServicePiece = 1,
    /// B: the service job.
    ServiceJob = 2,
    /// B: untyped memory of the service job, for the record of each
    /// instance job.
    InstanceRecord = 3,
    /// B: as the first three, of the instance job.
    InstanceGiver = 4,
    InstancePiece = 5,
    InstanceJob = 6,
    /// B: the endpoints the entry serves on: this one and the next.
    Endpoints = 7,
    /// B: the keep node, and the keep memory object.
    KeepNode = 9,
    KeepObject = 10,
    /// S: the grant minter the entry announced. B calls on it here.
    Minter = 11,
    /// S: the sessions it offered: this one and the next two. B calls on
    /// them here.
    Offers = 12,
    /// K: its copy of the instance job.
    JobCopy = 15,
}

const _: () = assert!(Place::Endpoints as usize + MAX_SERVES as usize == Place::KeepNode as usize);
const _: () = assert!(Place::Offers as usize + MAX_OFFERS == Place::JobCopy as usize);
const _: () = assert!(Place::JobCopy as usize + 1 == ROW);

/// The entries' rows. Every thread may hold a clone: nothing is ever
/// allocated from the CNodes.
#[derive(Clone)]
pub struct Rows([Free; ROW_NODES]);

impl Rows {
    /// The slot of the endpoint at place `n` of those that the entry serves
    /// on.
    pub fn endpoint(&self, entry: usize, n: usize) -> CSlot {
        debug_assert!(n < MAX_SERVES as usize);
        self.at(entry, Place::Endpoints as usize + n)
    }

    /// The slot of the session at place `n` of those that the entry offers.
    pub fn offer(&self, entry: usize, n: usize) -> CSlot {
        debug_assert!(n < MAX_OFFERS);
        self.at(entry, Place::Offers as usize + n)
    }

    /// The slot at a place of the row of the entry at `entry`.
    pub fn slot(&self, entry: usize, place: Place) -> CSlot {
        self.at(entry, place as usize)
    }

    fn at(&self, entry: usize, place: usize) -> CSlot {
        let node = self.0.get(entry / ROWS_IN_NODE);
        let at = (entry % ROWS_IN_NODE) * ROW + place;
        match node.and_then(|n| n.slot(at as u64)) {
            Some(s) => s,
            // The manifest's type allows no more entries than there are
            // rows.
            None => panic!("the entry {entry} has no row"),
        }
    }
}

/// Every right. A copy has those of them that its source has.
pub const ALL: Rights =
    Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0 | Rights::GRANT_REPLY.0);

/// Copies the capability at `from`, an address at depth 64, into the empty
/// slot `to`, with those of `rights` that it has, and with `badge` unless
/// that is 0. The error's number if the kernel refuses.
pub fn copy(from: u64, to: &CSlot, rights: Rights, badge: u64) -> Result<(), u32> {
    let node = CNode::from(Slot(to.root));
    let from = SlotName {
        cnode: to.root,
        index: from,
        depth: 64,
    };
    match badge {
        0 => cnode::Calls::copy(&node, to.index, to.depth, from, rights),
        b => cnode::Calls::mint(&node, to.index, to.depth, from, rights, b),
    }
    .map_err(|e| e.app().map_or(0, |a| a.code().into()))
}

/// Moves the capability at `from`, an address at depth 64, into the empty
/// slot `index` of the CNode at `node`, of 2^`radix` slots and no guard. An
/// untyped original stays one: only a copy is a child. The error's number if
/// the kernel refuses.
#[cfg(aspis_test_build)]
pub fn move_into(from: u64, node: &CSlot, index: u64, radix: u8) -> Result<(), u32> {
    let source = SlotName {
        cnode: node.root,
        index: from,
        depth: 64,
    };
    let node = CNode::from(Slot(node.address));
    cnode::Calls::r#move(&node, index, radix, source)
        .map_err(|e| e.app().map_or(0, |a| a.code().into()))
}

/// Empties a slot, which may be empty already. The kernel can't refuse to
/// delete from a slot of the root server's own, so a failure is only logged.
pub fn delete(slot: &CSlot) {
    let node = CNode::from(Slot(slot.root));
    if let Err(e) = cnode::Calls::delete(&node, slot.index, slot.depth) {
        log!(ERROR, "a slot can't be emptied: {e:?}");
    }
}

/// Deletes everything that was made from what is in the slot, which may be
/// nothing: untyped memory is whole again then.
pub fn revoke(slot: &CSlot) {
    let node = CNode::from(Slot(slot.root));
    if let Err(e) = cnode::Calls::revoke(&node, slot.index, slot.depth) {
        log!(ERROR, "a slot can't be revoked: {e:?}");
    }
}

/// Every slot, for B to share out.
pub struct Slots {
    pub rows: Rows,
    /// B: one for each grant and offered session of the manifest.
    pub grants: Held,
    /// The spawn engine's, by an entry's place over 8. B swaps the right one
    /// in before each start and each teardown.
    pub spawns: [Free; SPAWN_NODES],
    /// B's other slots, and those of its calls to servers.
    pub own: Space,
    pub serve: Option<Free>,
    pub kernel: Option<Free>,
    #[cfg_attr(not(aspis_test_build), allow(dead_code))]
    pub monitor: Option<Free>,
    pub devices: Option<Free>,
    pub shutdown: Option<Free>,
    /// B: for the halves of the boot's device memory.
    pub halves: Option<[Free; 2]>,
}

impl Slots {
    /// Makes the CNodes from `memory`, in the [`NODES`] root slots from
    /// `first`.
    pub fn make<const N: usize>(
        self_: &SelfRecord,
        root: &mut Free,
        memory: &mut Pool<N>,
    ) -> Slots {
        let mut node = || {
            let Some(at) = root.alloc() else {
                panic!("the root CNode is full");
            };
            if let Err(e) = memory.retype(Object::CNode(RADIX), 1, &at) {
                panic!("can't make a CNode: {e:?}");
            }
            match Free::over(self_, at.address, RADIX) {
                Ok(s) => s,
                Err(e) => panic!("a CNode's slots don't fit: {e:?}"),
            }
        };
        let rows = Rows(core::array::from_fn(|_| node()));
        let grants = Held::over(node());
        let spawns = core::array::from_fn(|_| node());
        let mut own = node();
        let serve = node();
        // The split takes from the end, so K keeps the first.
        let mut kernel = node();
        let shutdown = kernel.split_off(SHUTDOWN_SLOTS);
        let devices = kernel.split_off(DEVICES_SLOTS);
        let monitor = kernel.split_off(MONITOR_SLOTS);
        debug_assert_eq!(kernel.remaining(), KERNEL_SLOTS);
        let halves = Some([node(), node()]);
        Slots {
            rows,
            grants,
            spawns,
            own: Space::new(&mut own),
            serve: Some(serve),
            kernel: Some(kernel),
            monitor,
            devices,
            shutdown,
            halves,
        }
    }
}
