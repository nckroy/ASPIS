// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The match of functions to roles and entries.

use aspis_devices::roles::*;
use aspis_devices::{Ask, Resources};

fn entries(f: &Functions, first: bool) -> Vec<&'static str> {
    f.scanned(first)
        .map(|a: Ask| {
            assert_eq!(a.resources, Resources::NONE);
            assert_eq!(a.again, first);
            a.entry
        })
        .collect()
}

#[test]
fn the_table_names_each_role_and_entry_once() {
    for (i, a) in RULES.iter().enumerate() {
        assert!(a.entry.len() <= 32 && a.role != 0);
        for b in &RULES[..i] {
            assert!(a.role != b.role && a.entry != b.entry);
            assert_ne!((a.vendor, a.device, a.nth), (b.vendor, b.device, b.nth));
        }
    }
}

#[test]
fn qemus_functions() {
    let mut f = Functions::new();
    f.bridge();
    // The bridge's own function, the disk, the random device and the
    // network device, as `cargo xtask` orders them.
    assert_eq!(f.function(0x00, 0x1b36, 0x0008), Ok(None));
    assert_eq!(f.function(0x08, VIRTIO, VIRTIO_BLK), Ok(Some(role::BLK)));
    assert_eq!(f.function(0x10, VIRTIO, VIRTIO_RNG), Ok(Some(role::RNG)));
    assert_eq!(f.function(0x18, VIRTIO, VIRTIO_NET), Ok(Some(role::NET)));
    assert_eq!(
        entries(&f, true),
        ["virtio-rng", "virtio-blk", "virtio-net"]
    );
    // The tests' second disk and random device, and a third.
    assert_eq!(f.function(0x20, VIRTIO, VIRTIO_BLK), Ok(Some(role::BLK_1)));
    assert_eq!(f.function(0x28, VIRTIO, VIRTIO_RNG), Ok(Some(role::RNG_1)));
    assert_eq!(f.function(0x30, VIRTIO, VIRTIO_RNG), Ok(None));
    // A second network device has no rule, and another vendor's disk none.
    assert_eq!(f.function(0x38, VIRTIO, VIRTIO_NET), Ok(None));
    assert_eq!(f.function(0x40, 0x1b36, VIRTIO_BLK), Ok(None));
    assert_eq!(entries(&f, false).len(), 5);
}

#[test]
fn a_function_keeps_its_role() {
    let mut f = Functions::new();
    let disks = [(0x08, role::BLK), (0x10, role::BLK_1)];
    for _ in 0..2 {
        f.bridge();
        // The bridge forgets, so nothing is asked for until it is reported.
        assert_eq!(entries(&f, true), [""; 0]);
        for _ in 0..2 {
            for (at, role) in disks {
                assert_eq!(f.function(at, VIRTIO, VIRTIO_BLK), Ok(Some(role)));
            }
        }
        // Another device in a place that is taken gets nothing.
        assert_eq!(f.function(0x08, VIRTIO, VIRTIO_RNG), Ok(None));
        assert_eq!(entries(&f, true), ["virtio-blk", "virtio-blk-1"]);
    }
}

#[test]
fn two_functions_never_share_a_role() {
    let mut f = Functions::new();
    assert_eq!(f.function(0x10, VIRTIO, VIRTIO_RNG), Ok(Some(role::RNG)));
    // Out of order: by its place it is the first, but that role is out.
    assert_eq!(f.function(0x08, VIRTIO, VIRTIO_RNG), Ok(None));
}

#[test]
fn a_report_has_a_bound() {
    let mut f = Functions::new();
    for i in 0..FUNCTIONS as u32 {
        assert_eq!(f.function(i, 1, 1), Ok(None));
    }
    assert_eq!(f.function(64, 1, 1), Err(TooMany));
    // One that it has is no new one.
    assert_eq!(f.function(63, 1, 1), Ok(None));
    f.bridge();
    assert_eq!(f.function(64, 1, 1), Ok(None));
}
