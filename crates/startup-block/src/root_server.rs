// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root server's shape (kernel specification, "What the root server
//! receives"): its SELF record, where UNTYPED's pieces start, and the CAPS
//! record's names, the root slots they name and the bridge they are named
//! through. The names are C17b's placeholders, which C19 fixes. The
//! kernel's root build checks its SELF, UNTYPED and CAPS against these at
//! compile time, and the golden block `root-server` is written from them,
//! so neither drifts from the other.
//!
//! The root server's root CNode has radix [`RADIX`] behind a 50-bit guard,
//! so a root slot's own address, `r << 7`, resolves after 57 bits. Root
//! slot [`BRIDGE`] holds a copy of the root CNode with no guard, so
//! [`bridged`]`(r)`, `(34 << 7) | r`, resolves all 64 bits at root slot `r`:
//! it invokes what the slot holds, a CNode included, and names the slot
//! for a CNode operation at depth 64. So `sched_control` names the
//! scheduling-control CNode in root slot 4, not a control: core `n`'s
//! control is its slot `n`, `(4 << 7) | n`, which resolves the root's 57
//! bits and that CNode's 7.

use crate::SelfRecord;

/// The root CNode's radix.
pub const RADIX: u8 = 7;

/// The root CNode capability's guard size: a guard of zeros, so that two
/// levels of radix [`RADIX`] use up a 64-bit address.
pub const GUARD_SIZE: u8 = 64 - 2 * RADIX;

/// The root slot of the root CNode's own capability, SELF's root CNode.
pub const ROOT_CNODE: u64 = 1;
/// The root slot of the main thread, the boot's first thread.
pub const MAIN_THREAD: u64 = 2;
/// The root slot of the address space.
pub const ADDRESS_SPACE: u64 = 3;
/// The root slot of the main thread's scheduling context.
pub const MAIN_SC: u64 = 5;
/// The root slot of the page with the genesis slot's key, for the key service.
/// **[`CAPS`] doesn't name it,** since its block has no room for another name:
/// whoever wants it knows this constant. The slot is empty when the boot stub
/// made no such page, so ask what is in it (`aspis_rt`'s `Start::object_at`).
pub const SLOT_KEY: u64 = 39;
/// The first free root slot.
pub const FIRST_FREE: u64 = 40;
/// The root slot of the first untyped CNode: UNTYPED's piece `k` is at
/// `(FIRST_UNTYPED << 7) + k`.
pub const FIRST_UNTYPED: u64 = 16;

/// The root slot that holds the bridge.
pub const BRIDGE: u64 = 34;

/// Root slot `r`'s address through the bridge (module docs).
pub const fn bridged(r: u64) -> u64 {
    (BRIDGE << RADIX) | r
}

/// The root server's SELF: its root CNode through the bridge, behind the
/// guard; the main thread, address space, scheduling context and first
/// free slot by root slot, `r << 7`; no fault endpoint and no manager
/// session.
pub const fn self_record() -> SelfRecord {
    SelfRecord {
        root_cnode: bridged(ROOT_CNODE),
        radix: RADIX,
        guard_size: GUARD_SIZE,
        guard: 0,
        address_space: ADDRESS_SPACE << RADIX,
        main_thread: MAIN_THREAD << RADIX,
        main_sc: MAIN_SC << RADIX,
        fault_endpoint: 0,
        manager_session: 0,
        first_free: FIRST_FREE << RADIX,
    }
}

/// CAPS's names and the root slots they name, in CAPS's order. The kernel
/// leaves out a name whose slot the boot left empty. With these the largest
/// block has 4,080 octets of a page's 4,096, so no more names fit
/// (`tests/golden.rs`). An object that comes later has a root slot that is a
/// constant here, as [`SLOT_KEY`] is.
pub const CAPS: [(&str, u64); 18] = [
    ("sched_control", 4),
    ("irq_control", 6),
    ("root_job", 7),
    ("initial_image", 8),
    ("device_tree", 9),
    ("boot_info", 10),
    ("framebuffer", 11),
    ("seed", 12),
    ("library", 13),
    ("log_ring", 14),
    ("boot_framebuffer", 15),
    ("root_image", 32),
    ("root_start", 33),
    ("root_cnode_bridge", BRIDGE),
    ("device_control", 35),
    ("power", 36),
    ("panic_region", 37),
    ("disk_key", 38),
];
