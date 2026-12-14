// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! SELF's slot arithmetic (K65; the plan's section 3.4) for both shapes,
//! and the default start layout.

mod common;

use aspis_startup_block::layout::{self, StartArea, tp_pages};
use common::{child_self, root_self};

#[test]
fn the_root_servers_shape() {
    // Radix 7, guard size 50: a root slot's address leaves 7 bits for the
    // CNode it holds.
    let s = root_self();
    assert_eq!(s.level(), 57);
    assert_eq!(s.stride(), 1 << 7);
    assert_eq!(s.slots(), 128);
    assert_eq!(s.address(35), Some(35 << 7));
    assert_eq!(s.index(35 << 7), Some(35));
    assert_eq!(s.index((35 << 7) | 5), Some(35), "deeper bits are ignored");
    assert!(s.is_slot(35 << 7));
    assert!(!s.is_slot((35 << 7) | 5));
    assert_eq!(s.last_slot(), Some(127 << 7));
    assert_eq!(s.address(128), None);
    // An address whose guard bits aren't 0 resolves through no slot.
    assert_eq!(s.index(1 << 20), None);
    // The bridge: root slot 34, then slot 1 of the root through it.
    assert_eq!(s.index(s.root_cnode), Some(34));
    // UNTYPED's piece k at (16 << 7) + k lies in untyped CNode 16 + k / 128.
    for k in [0u64, 127, 128, 2047] {
        assert_eq!(s.index((16 << 7) + k), Some(16 + k / 128));
    }
}

#[test]
fn a_childs_shape() {
    // Radix 8, guard size 56: one level of 64 bits, so slot s is address
    // s.
    let s = child_self();
    assert_eq!(s.level(), 64);
    assert_eq!(s.stride(), 1);
    assert_eq!(s.slots(), 256);
    assert_eq!(s.address(128), Some(128));
    assert_eq!(s.index(128), Some(128));
    assert!(s.is_slot(128));
    assert_eq!(s.last_slot(), Some(255));
    assert_eq!(s.index(256), None, "past the last slot, the guard fails");
}

#[test]
fn a_guard_that_isnt_zero() {
    let mut s = child_self();
    s.radix = 4;
    s.guard_size = 4;
    s.guard = 0xa;
    // Slot 3 is 0xa3 in the top 8 bits.
    assert_eq!(s.address(3), Some(0xa3 << 56));
    assert_eq!(s.index(0xa3 << 56), Some(3));
    assert_eq!(s.index(0xb3 << 56), None);
    assert_eq!(s.stride(), 1 << 56);
    assert_eq!(s.last_slot(), Some(0xaf << 56));
}

#[test]
fn the_start_area() {
    let a = StartArea::new(1, layout::DEFAULT_STACK).unwrap();
    assert_eq!(a.block, layout::START_TOP - 0x2000);
    assert_eq!(a.ipc_buffer, layout::START_TOP - 0x4000);
    assert_eq!(a.tp_base, layout::START_TOP - 0x6000);
    // A guard page between the stack and the thread-pointer area.
    assert_eq!(a.stack_top(), a.tp_base - 0x1000);
    assert_eq!(a.stack_size, 256 << 10);
    assert_eq!(a.low(), a.stack_base - (64 << 10));
    let big = StartArea::new(3, layout::MAX_STACK).unwrap();
    assert_eq!(big.tp_base, layout::TP_END - 3 * 4096);
    assert!(StartArea::new(0, 4096).is_none());
    assert!(StartArea::new(1, 0).is_none());
    assert!(StartArea::new(1, 100).is_none());
    assert!(StartArea::new(1, layout::MAX_STACK + 4096).is_none());

    assert_eq!(tp_pages(0), Some(1));
    assert_eq!(tp_pages(16), Some(1));
    assert_eq!(tp_pages(4096), Some(1));
    assert_eq!(tp_pages(4097), Some(2));
    assert_eq!(tp_pages(u64::MAX), None);
}
