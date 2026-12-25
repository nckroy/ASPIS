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

/// The keyboard and the tablet of a window, whose kind the device manager
/// can't tell. A third one gets nothing.
#[test]
fn input_devices() {
    let mut f = Functions::new();
    let roles = [Some(role::INPUT), Some(role::INPUT_1), None];
    for (at, role) in (0x28..).step_by(8).zip(roles) {
        assert_eq!(f.function(at, VIRTIO, VIRTIO_INPUT), Ok(role));
    }
    assert_eq!(entries(&f, true), ["virtio-input-0", "virtio-input-1"]);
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

/// A disk that a later report lacks keeps its role, and the next disk stays
/// what it was.
#[test]
fn a_role_never_moves() {
    let mut f = Functions::new();
    let disk = |f: &mut Functions, at| f.function(at, VIRTIO, VIRTIO_BLK);
    assert_eq!(disk(&mut f, 0x08), Ok(Some(role::BLK)));
    assert_eq!(disk(&mut f, 0x10), Ok(Some(role::BLK_1)));
    f.bridge();
    assert_eq!(disk(&mut f, 0x10), Ok(Some(role::BLK_1)));
    assert_eq!(entries(&f, true), ["virtio-blk-1"]);
    // A third disk gets neither role, nor does another one in front.
    assert_eq!(disk(&mut f, 0x18), Ok(None));
    f.bridge();
    assert_eq!(disk(&mut f, 0x04), Ok(None));
    // The first is back.
    assert_eq!(disk(&mut f, 0x08), Ok(Some(role::BLK)));
    assert_eq!(entries(&f, true), ["virtio-blk"]);
    // Another device in its place isn't it, and takes nothing from it.
    f.bridge();
    assert_eq!(f.function(0x08, VIRTIO, VIRTIO_NET), Ok(Some(role::NET)));
    assert_eq!(disk(&mut f, 0x10), Ok(Some(role::BLK_1)));
    assert_eq!(entries(&f, true), ["virtio-blk-1", "virtio-net"]);
}

#[test]
fn two_functions_never_share_a_role() {
    let mut f = Functions::new();
    for _ in 0..2 {
        assert_eq!(f.function(0x10, VIRTIO, VIRTIO_RNG), Ok(Some(role::RNG)));
        // Out of order: by its place it is the first, but that role is out.
        assert_eq!(f.function(0x08, VIRTIO, VIRTIO_RNG), Ok(None));
        f.bridge();
    }
    // In order, each is still what it was.
    assert_eq!(f.function(0x08, VIRTIO, VIRTIO_RNG), Ok(None));
    assert_eq!(f.function(0x10, VIRTIO, VIRTIO_RNG), Ok(Some(role::RNG)));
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
