// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The places of BARs, each held to the kernel's own untyped memory
//! (`common::Bus::make_objects`).

mod common;

use std::collections::BTreeSet;

use aspis_pci::node::{self, Kept, RADIX, SLOTS, slot};
use aspis_pci::place::next;
use aspis_pci::unit::NoUnit;
use aspis_pci::{Fault, Step, UNITS, Units, Window, scan};
use common::{Bus, Model, WINDOW_BUS};

/// Scans, gives every endpoint a role from 1 on, places, and makes the
/// objects.
fn placed(mut bus: Bus, size: u64) -> (Bus, Units, Vec<Step>) {
    let s = scan(&mut bus, false);
    let mut units = Units::new();
    for (i, f) in s.functions().filter(|f| f.is_endpoint()).enumerate() {
        units.add(i as u32 + 1, *f).unwrap();
    }
    let plan = units.place(Window::new(WINDOW_BUS.into(), size).unwrap());
    bus.make_objects(&units, &plan, size);
    (bus, units, plan.steps().to_vec())
}

#[test]
fn qemus_bars() {
    let (_, units, steps) = placed(Bus::qemu(), 16 << 20);
    // Unit 0 is the host bridge's own function, without BARs.
    let step = |unit, bar, bits, offset| Step {
        unit,
        bar,
        bits,
        offset,
    };
    let want = [
        step(1, 4, 14, 0),
        step(2, 4, 14, 0x4000),
        step(3, 4, 14, 0x8000),
        step(1, 1, 12, 0xc000),
        step(2, 1, 12, 0xd000),
        step(3, 1, 12, 0xe000),
    ];
    assert_eq!(steps, want);
    let addresses: Vec<_> = units
        .iter()
        .filter_map(|u| u.function().bar(4)?.address)
        .collect();
    assert_eq!(
        addresses,
        [WINDOW_BUS, WINDOW_BUS + 0x4000, WINDOW_BUS + 0x8000]
    );
}

/// Eight functions with six BARs of 32 bits each: the most that the driver
/// ever keeps. Each capability has a slot of its own in the CNode, at each
/// `open` the same.
#[test]
fn the_most_there_can_be() {
    let functions = (0..UNITS as u8).map(|n| {
        let mut m = Model::with_msix(n % 6, 64);
        for i in 0..6 {
            m.bar(i, 4096 << ((n as usize + i) % 5), 0);
        }
        (n << 3, m)
    });
    let (mut bus, mut units, steps) = placed(Bus::new(functions), 16 << 20);
    assert_eq!(steps.len(), 48);
    let mut most = 0;
    let mut last = BTreeSet::new();
    for owner in [1, 2] {
        for role in 1..=8 {
            units.by_role(role).unwrap().open(&mut bus, owner).unwrap();
            let kept = bus.kept();
            let taken: BTreeSet<_> = kept.iter().map(|&(u, k)| slot(u, k).unwrap()).collect();
            assert_eq!(taken.len(), kept.len(), "two have one slot");
            assert!(taken.iter().all(|&s| s < 1 << RADIX));
            most = most.max(taken.len());
            last = taken;
        }
    }
    assert_eq!((most, last.len()), (SLOTS, SLOTS));
}

#[test]
fn slots_have_bounds() {
    assert_eq!(slot(UNITS - 1, Kept::Bar(5)), Some(SLOTS as u64 - 1));
    assert_eq!(slot(1, Kept::Device), Some(node::UNIT_SLOTS as u64));
    for (unit, what) in [
        (UNITS, Kept::Device),
        (0, Kept::Handler(3)),
        (0, Kept::Bar(6)),
        (usize::MAX, Kept::Translation),
    ] {
        assert_eq!(slot(unit, what), None);
    }
}

#[test]
fn a_window_too_small() {
    let faults = |size| -> Vec<Option<Fault>> {
        let (_, units, _) = placed(Bus::qemu(), size);
        units.iter().map(|u| u.function().fault()).collect()
    };
    let no = Some(Fault::NoRoom);
    // Each device needs 20 KiB, so the last ones are left out.
    assert_eq!(faults(16 << 10), [None, no, no, no]);
    assert_eq!(faults(32 << 10), [None, None, no, no]);
    assert_eq!(faults(64 << 10), [None, None, None, None]);
    assert_eq!(faults(4 << 10), [None, no, no, no]);

    // Eight functions that ask for 6 MiB each: two fit in 16.
    let greedy = (0..UNITS as u8).map(|n| {
        let mut m = Model::plain(0x1234_1af4);
        for i in 0..6 {
            m.bar(i, 1 << 20, 0);
        }
        (n << 3, m)
    });
    let (mut bus, mut units, steps) = placed(Bus::new(greedy), 16 << 20);
    assert_eq!(steps.len(), 12);
    let fit = |u: &&aspis_pci::Unit| u.function().fault().is_none();
    assert_eq!(units.iter().filter(fit).count(), 2);
    // One that doesn't fit never opens, and its registers are never on.
    let mut opened = 0;
    for role in 1..=8 {
        let u = units.by_role(role).unwrap();
        opened += usize::from(u.open(&mut bus, 1).is_ok());
    }
    assert_eq!(opened, 2);
    assert_eq!(bus.functions.values().filter(|m| m.on()).count(), 2);
}

/// A card whose functions ask for 16 MiB between them doesn't cost QEMU's
/// disk its 20 KiB, wherever it sits on the bus.
#[test]
fn a_greedy_card_pushes_no_one_out() {
    let greedy = |id, bars| {
        let mut m = Model::plain(id);
        m.set(0x0c, 1 << 23);
        for i in 0..bars {
            m.bar(i, 1 << 20, 0);
        }
        m
    };
    for (disk, card) in [(8, 16), (16, 8)] {
        let functions = [
            (disk, Model::qemu(1)),
            (card, greedy(0x1044_1af4, 6)),
            (card + 1, greedy(0x1044_1af4, 6)),
            (card + 2, greedy(0x1041_1af4, 4)),
        ];
        let (mut bus, mut units, _) = placed(Bus::new(functions), 16 << 20);
        let left: Vec<u8> = (units.iter())
            .filter(|u| u.function().fault().is_some())
            .map(|u| u.function().place().number())
            .collect();
        // The last of the two that ask for 6 MiB.
        assert_eq!(left, [card + 1]);
        for role in 1..=4 {
            let u = units.by_role(role).unwrap();
            let fits = u.function().fault().is_none();
            assert_eq!(u.open(&mut bus, 1).is_ok(), fits);
        }
    }
}

#[test]
fn windows() {
    let ok = |bus, size| Window::new(bus, size).is_some();
    assert!(ok(0x1000_0000, 16 << 20));
    assert!(ok(0xff00_0000, 16 << 20));
    assert!(ok(0x1000, 4096));
    // At 0; past 4 GiB; no power of two; under a page; not on a multiple of
    // the largest BAR, or of itself.
    assert!(!ok(0, 16 << 20));
    assert!(!ok(0xff10_0000, 16 << 20));
    assert!(!ok(1 << 32, 4096));
    assert!(!ok(u64::MAX - 0xfff, 4096));
    assert!(!ok(0x1000_0000, 3 << 20));
    assert!(!ok(0x1000_0000, 0));
    assert!(!ok(0x1000_0000, 2048));
    assert!(!ok(0x1008_0000, 16 << 20));
    assert!(!ok(0x1000, 8192));
    assert!(ok(0x1010_0000, 16 << 20));
}

#[test]
fn units_have_a_bound() {
    let mut bus = Bus::qemu();
    let s = scan(&mut bus, false);
    let f = *s.functions().next().unwrap();
    let mut units = Units::new();
    units.add(7, f).unwrap();
    assert_eq!(units.add(7, f), Err(NoUnit));
    for role in 0..7 {
        units.add(role, f).unwrap();
    }
    assert_eq!(units.add(8, f), Err(NoUnit));
    assert!(units.by_role(8).is_none());
}

#[test]
fn the_rule_has_no_overflow() {
    assert_eq!(next(1, 12), Some((4096, 8192)));
    assert_eq!(next(0, 63), Some((0, 1 << 63)));
    assert_eq!(next(1 << 63, 63), None);
    assert_eq!(next(u64::MAX, 12), None);
    assert_eq!(next(0, 64), None);
}
