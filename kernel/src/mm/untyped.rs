// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot untyped pieces: the RAM the boot allocator never handed out, and
//! the device untyped memory, as naturally aligned power-of-two pieces
//! (ADR 0048, rule 1; kernel specification, "Boot memory" and "Untyped
//! memory and kernel records"). A RAM piece is at most 64 MiB (C19a; ADR
//! 0074, rule 1), so the root server can divide the node's RAM between the
//! store and untyped memory in steps of that; [`kmem::untyped::split`] is
//! the one function that divides boot memory.
//!
//! Every piece but one goes to the root server, in the root job, as an
//! untyped capability in the boot capability space ([`crate::cap::boot`]),
//! which
//! carries the piece's watermark as seL4's does. From then on a piece is
//! named only by its capability: retype and reset go through
//! `kcap::ops::retype`, which checks through the derivation tree that
//! nothing made from a piece is still in use before it resets the piece.
//! C16: every boot piece is the root job's.
//!
//! **The store's boot piece** (C17b; ADR 0048, rule 1). When the boot
//! has a root server, one RAM piece, the smallest of at least 2^23 octets
//! ([`kmem::untyped::store_piece`]), goes to the root job's store instead,
//! as JOB_GIVE_ROOT would give it, so the root server's first page tables
//! and mapping records have pages to come from. It is handled before the
//! capacity check, so the store always gets it, and it takes no slot of the
//! untyped CNodes, so they have no gap.
//!
//! Free untyped memory is always zero, so the kernel zeroes every RAM piece
//! once, here. Device pieces are MMIO, and are never written.

use super::arch;
use core::sync::atomic::{AtomicBool, Ordering};
use kmem::layout::direct_va;
use kmem::memmap::ClassSet;
use kmem::untyped::{BootPlacer, Placement, Untyped, split};

/// The most pieces the boot capability space holds, RAM and device together
/// (kernel specification, "Boot memory"): 16 untyped CNodes of 128 slots.
/// QEMU's maps need fewer than 150: 48 to 90 RAM pieces and 36 to 41 device
/// pieces on `a72-v2` and `max-v3`, with 1 or 3 GiB. A fragmented map on
/// real hardware needs more, and so does more RAM, 16 pieces a GiB (C19a):
/// 2048 hold 128 GiB, less what the device pieces take. Past it the RAM of
/// the highest addresses goes unused, never device memory
/// ([`BootPlacer`]); a test build panics if it is ever reached.
pub const MAX_PIECES: usize = 2048;

/// What [`build`] made of boot memory.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    /// RAM pieces, then device pieces, in address order within each.
    pub ram: usize,
    pub device: usize,
    /// Pieces beyond [`MAX_PIECES`], which go unused, and their bytes.
    pub dropped: usize,
    pub dropped_bytes: u64,
    /// Bytes of RAM untyped memory, the store's piece included.
    pub ram_bytes: u64,
    /// Where the RAM that went unused starts ([`BootPlacer::ram_end`]).
    pub ram_end: u64,
    /// RAM pieces given to the root job's store, 0 or 1; `ram` counts them
    /// too.
    pub store: usize,
}

/// Set once [`build`] has run.
static BUILT: AtomicBool = AtomicBool::new(false);

/// Divides boot memory into pieces, once the boot allocator is sealed:
/// `ram` is the RAM it never handed out, `device` the device untyped
/// memory. Zeroes every RAM piece. Gives the piece `store`, if any, to
/// `to_store`, whatever its place in the order (module docs); then each
/// other piece to `place`, RAM pieces first, then device pieces, in address
/// order within each, at most [`MAX_PIECES`] of them, with room kept for
/// every device piece.
///
/// It runs once: a second build would give the same memory out twice
/// (ADR 0048, rule 1), so it panics instead.
pub fn build(
    ram: &ClassSet,
    device: &ClassSet,
    store: Option<(u64, u8)>,
    mut to_store: impl FnMut(Untyped),
    mut place: impl FnMut(Untyped),
) -> Counts {
    assert!(
        !BUILT.swap(true, Ordering::Relaxed),
        "the boot untyped pieces are built twice"
    );
    let mut counts = Counts::default();
    let devices = device.iter().map(|(s, e)| split(s, e, true).count()).sum();
    let mut placer = BootPlacer::new(store, MAX_PIECES, devices);
    let mut push = |base: u64, bits: u8, device: bool| {
        let Some(piece) = Untyped::new(base, bits, device) else {
            // `split` yields only aligned pieces of allowed sizes.
            panic!("bad untyped piece {base:#x}, 2^{bits}");
        };
        let at = placer.place(base, bits, device);
        if at == Placement::Dropped {
            // A test build fails, so the cap is raised before a real map
            // needs it. In production the piece goes unused, and the boot
            // log says so.
            #[cfg(aspis_test_build)]
            panic!("the boot capability space is full at {MAX_PIECES} untyped pieces");
            #[cfg(not(aspis_test_build))]
            {
                counts.dropped += 1;
                counts.dropped_bytes += piece.size();
                return;
            }
        }
        if !device {
            // `classify` leaves RAM beyond the direct map out of usable
            // memory, so this is a kernel bug, not a range to skip.
            let Some(va) = direct_va(base) else {
                panic!("untyped piece {base:#x} is beyond the direct map");
            };
            // SAFETY: a piece of usable RAM that the boot allocator never
            // handed out, mapped read-write in the direct map, which
            // nothing uses.
            unsafe { arch::zero(va, piece.size()) };
            counts.ram_bytes += piece.size();
            counts.ram += 1;
        } else {
            counts.device += 1;
        }
        if at == Placement::Store {
            counts.store += 1;
            // The zeroes reach every table walker before the store hands
            // a page of it out as a translation table.
            arch::dsb_ishst();
            to_store(piece);
        } else {
            place(piece);
        }
    };
    for (s, e) in ram.iter() {
        for (base, bits) in split(s, e, false) {
            push(base, bits, false);
        }
    }
    for (s, e) in device.iter() {
        for (base, bits) in split(s, e, true) {
            push(base, bits, true);
        }
    }
    // The zeroes reach every table walker before any piece is retyped into
    // a translation table.
    arch::dsb_ishst();
    counts.ram_end = placer.ram_end();
    counts
}
