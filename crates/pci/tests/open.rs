// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a function goes from one driver to the next, and the driver's end.
//! The model panics at a step out of order; these tests look at the order
//! as a whole, and at functions that fail.

mod common;

use aspis_pci::config::{command, register};
use aspis_pci::unit::{Failure, NotOpen, OpenError, Refused};
use aspis_pci::{Units, Window, scan};
use common::{Bus, DATA, DOORBELL, Model, WINDOW_BUS};

/// Scans, gives each endpoint a role from 1 on, and places. What happened
/// until then is forgotten.
fn set_up(mut bus: Bus) -> (Bus, Units) {
    let s = scan(&mut bus, false);
    let mut units = Units::new();
    for (i, f) in s.functions().enumerate() {
        units.add(i as u32 + 1, *f).unwrap();
    }
    let plan = units.place(Window::new(WINDOW_BUS.into(), 16 << 20).unwrap());
    bus.make_objects(&units, &plan, 16 << 20);
    bus.happened();
    (bus, units)
}

/// QEMU's disk alone.
fn disk() -> (Bus, Units) {
    set_up(Bus::new([(8, Model::qemu(1))]))
}

/// A disk that offers a function-level reset, and needs `looks` of them.
fn disk_with_reset(looks: u32) -> (Bus, Units) {
    set_up(Bus::new([(8, Model::qemu(1).with_reset(looks))]))
}

fn failed(why: Failure) -> OpenError<&'static str> {
    OpenError::Failed(why)
}

#[test]
fn the_order_of_an_open() {
    let (mut bus, mut units) = disk();
    let u = units.by_role(1).unwrap();
    let device = u.open(&mut bus, 1).unwrap();
    assert_eq!((device.doorbell, device.data), (DOORBELL, DATA));
    let first = [
        // Bus mastering off, then MSI-X off.
        "1: 0x04 = 0x400",
        "1: 0x98 = 0x40000000",
        "revoke 0",
        "end 0",
        "1: 0x04 = 0x400",
        // The expansion ROM off, and the BARs: the table's, then the
        // registers' two halves.
        "1: 0x30 = 0x0",
        "1: 0x14 = 0x80004000",
        "1: 0x20 = 0x80000000",
        "1: 0x24 = 0x0",
        "make 0 with 2",
        // The BARs answer, and then MSI-X goes on.
        "1: 0x04 = 0x402",
        "1: 0x98 = 0x80000000",
    ];
    assert_eq!(bus.happened(), first);
    // The table: its two entries, on.
    let table: Vec<u32> = (0..8).map(|i| bus.tables[&(0, 4 * i)]).collect();
    let address = DOORBELL as u32;
    assert_eq!(table, [address, 0, DATA, 0, address, 0, DATA + 1, 0]);

    // The driver gets its registers and turns bus mastering on.
    bus.copies[0] = true;
    assert_eq!(u.bus_master(&mut bus, 1, true), Ok(()));
    assert_eq!(bus.happened(), ["1: 0x04 = 0x406"]);

    // The next one takes the function over: the BARs answer until its
    // registers are revoked.
    u.open(&mut bus, 2).unwrap();
    let mut second = first.map(String::from);
    second[0] = "1: 0x04 = 0x402".into();
    assert_eq!(bus.happened(), second);
}

#[test]
fn the_latest_open_wins() {
    let (mut bus, mut units) = disk();
    let u = units.by_role(1).unwrap();
    assert_eq!(u.bar(1, 4), Err(Refused::NotOpen));
    assert_eq!(u.bus_master(&mut bus, 1, true), Err(NotOpen));
    assert!(!bus.functions[&8].on());
    for owner in 1..5 {
        u.open(&mut bus, owner).unwrap();
        for other in (0..5).filter(|&o| o != owner) {
            assert_eq!(u.check(other), Err(NotOpen));
            assert_eq!(u.bar(other, 4), Err(Refused::NotOpen));
            assert_eq!(u.vector(other, 0), Err(Refused::NotOpen));
            assert_eq!(u.bus_master(&mut bus, other, true), Err(NotOpen));
        }
        assert_eq!(bus.unit(0).get(register::COMMAND) & command::MASTER, 0);
        assert_eq!(u.bar(owner, 4).unwrap().size, 16384);
        // The table's BAR, a half of one, and none.
        for i in [0, 1, 5, 6] {
            assert_eq!(u.bar(owner, i), Err(Refused::None));
        }
        assert_eq!((u.vector(owner, 0), u.vector(owner, 1)), (Ok(()), Ok(())));
        assert_eq!(u.vector(owner, 2), Err(Refused::None));
        u.bus_master(&mut bus, owner, true).unwrap();
        assert_ne!(bus.unit(0).get(register::COMMAND) & command::MASTER, 0);
        u.bus_master(&mut bus, owner, false).unwrap();
        // Off, and the registers still answer.
        assert_eq!(bus.unit(0).get(register::COMMAND) & 7, command::MEMORY);
        u.bus_master(&mut bus, owner, true).unwrap();
    }
}

#[test]
fn a_function_with_a_reset() {
    let (mut bus, mut units) = disk_with_reset(3);
    let u = units.by_role(1).unwrap();
    u.open(&mut bus, 1).unwrap();
    let log = bus.happened();
    let at = |what: &str| log.iter().position(|w| w == what).unwrap();
    // After its device ended, before its BARs are written. The low bits of
    // the device control stay as they were.
    assert!(at("end 0") < at("1: 0xb8 = 0xa810"));
    assert_eq!(log[at("1: 0xb8 = 0xa810") + 1], "sleep 100");
    assert!(at("sleep 10") < at("1: 0x14 = 0x80004000"));
    assert_eq!(bus.slept, 100 + 3 * 10);
    // The reset cleared the command, so INTx is turned off once more.
    let off = log.iter().filter(|w| *w == "1: 0x04 = 0x400").count();
    assert_eq!(off, 3);
}

#[test]
fn a_function_that_never_comes_back() {
    let (mut bus, mut units) = disk_with_reset(1_000);
    let u = units.by_role(1).unwrap();
    assert_eq!(u.open(&mut bus, 1), Err(failed(Failure::Reset)));
    // 100 ms, and then a second.
    assert_eq!(bus.slept, 1_100);
    assert_eq!(u.check(1), Err(NotOpen));
    assert_eq!(bus.devices, [None]);
    assert!(!bus.log.iter().any(|w| w.starts_with("make")));
    // Another function in its place isn't used.
    let (mut bus, mut units) = disk_with_reset(1);
    bus.functions.get_mut(&8).unwrap().becomes(0x1044_1af4);
    let u = units.by_role(1).unwrap();
    assert_eq!(u.open(&mut bus, 1), Err(failed(Failure::Reset)));
}

/// Each way to fail leaves the function off and nothing behind, and the
/// next `open` tries again.
#[test]
fn a_failed_open_leaves_nothing() {
    type Break = fn(&mut Bus);
    let ways: [(Failure, Break, Break); 7] = [
        (Failure::Device, |b| b.no_device = 1, |_| {}),
        (
            Failure::Bars,
            |b| {
                let m = b.functions.get_mut(&8).unwrap();
                (m.registers[5], m.writable[5]) = (0, 0);
            },
            |b| b.functions.get_mut(&8).unwrap().writable[5] = !0xfff,
        ),
        (
            // The upper half of the registers' BAR.
            Failure::Bars,
            |b| {
                let m = b.functions.get_mut(&8).unwrap();
                (m.registers[9], m.writable[9]) = (1, 0);
            },
            |b| b.functions.get_mut(&8).unwrap().writable[9] = !0,
        ),
        (
            // An expansion ROM that stays on.
            Failure::Bars,
            |b| {
                let m = b.functions.get_mut(&8).unwrap();
                (m.registers[12], m.writable[12]) = (WINDOW_BUS | 1, 0);
            },
            |b| b.functions.get_mut(&8).unwrap().writable[12] = !0,
        ),
        (
            Failure::Decoding,
            |b| {
                let m = b.functions.get_mut(&8).unwrap();
                (m.registers[1], m.writable[1]) = (0x0010_0400, 0x505);
            },
            |b| b.functions.get_mut(&8).unwrap().writable[1] = 0x507,
        ),
        (
            Failure::Table,
            |b| b.table_lies = true,
            |b| b.table_lies = false,
        ),
        (
            // MSI-X doesn't turn on.
            Failure::Table,
            |b| {
                let m = b.functions.get_mut(&8).unwrap();
                m.registers[0x98 / 4] &= !(3 << 30);
                m.writable[0x98 / 4] = 0;
            },
            |b| b.functions.get_mut(&8).unwrap().writable[0x98 / 4] = 3 << 30,
        ),
    ];
    for (why, breaks, mends) in ways {
        let (mut bus, mut units) = disk();
        let u = units.by_role(1).unwrap();
        // One driver has it, and the next one's open fails.
        u.open(&mut bus, 1).unwrap();
        u.bus_master(&mut bus, 1, true).unwrap();
        breaks(&mut bus);
        assert_eq!(u.open(&mut bus, 2), Err(failed(why)));
        assert_eq!((u.check(1), u.check(2)), (Err(NotOpen), Err(NotOpen)));
        assert_eq!(bus.devices, [None], "{why:?}");
        assert!(bus.everything_is_off(), "{why:?}");
        mends(&mut bus);
        assert!(u.open(&mut bus, 3).is_ok(), "{why:?}");
    }
}

/// A ROM that the firmware left on, at the window's start, where another
/// function's registers go, and one that its reset turns on. The model
/// panics where a ROM answers with the BARs.
#[test]
fn no_rom_answers() {
    let mut disk = Model::qemu(1).with_reset(1);
    disk.set(register::ROM, WINDOW_BUS | 1);
    let (mut bus, mut units) = set_up(Bus::new([(8, disk.settle()), (16, Model::qemu(2))]));
    assert_eq!(bus.functions[&8].get(register::ROM), 0);
    for role in [2, 1, 1] {
        units.by_role(role).unwrap().open(&mut bus, 1).unwrap();
    }
    for m in bus.functions.values() {
        assert_eq!(m.get(register::ROM), 0);
        assert_ne!(m.get(register::COMMAND) & command::MEMORY, 0);
    }
}

#[test]
fn an_unusable_function_is_never_touched() {
    let mut bad = Model::qemu(1);
    bad.set(0x98, 0x0001_9811);
    let (mut bus, mut units) = set_up(Bus::new([(8, bad)]));
    let u = units.by_role(1).unwrap();
    assert_eq!(u.open(&mut bus, 1), Err(failed(Failure::Unusable)));
    assert_eq!(units.stop(&mut bus), 0);
    assert_eq!(bus.happened(), [""; 0]);
}

/// Every entry of the table but the driver's own is masked, also of the
/// largest one.
#[test]
fn a_table_of_2048_entries() {
    let mut m = Model::with_msix(0, 2048);
    m.bar(0, 65536, 0);
    m.set(0x44, 0x4000);
    m.set(0x48, 0);
    let (mut bus, mut units) = set_up(Bus::new([(0, m.settle())]));
    let u = units.by_role(1).unwrap();
    u.open(&mut bus, 1).unwrap();
    assert_eq!(u.vector(1, 2), Ok(()));
    assert_eq!(u.vector(1, 3), Err(Refused::None));
    for i in 0..2048 {
        let control = bus.tables[&(0, 0x4000 + 16 * i + 12)];
        assert_eq!(control, u32::from(i >= 3), "entry {i}");
    }
    assert_eq!(bus.tables.len(), 3 * 4 + 2045);
}

/// A function without MSI-X has a device and no interrupts.
#[test]
fn no_interrupts() {
    let mut m = Model::plain(0x1234_1af4);
    m.bar(0, 4096, 0);
    let (mut bus, mut units) = set_up(Bus::new([(0, m.settle())]));
    let u = units.by_role(1).unwrap();
    u.open(&mut bus, 1).unwrap();
    assert_eq!(bus.devices, [Some(0)]);
    assert_eq!(u.vector(1, 0), Err(Refused::None));
    assert_eq!(u.bar(1, 0).unwrap().size, 4096);
}

#[test]
fn an_orderly_stop() {
    // QEMU's three devices, of which two were opened, and one offers a
    // reset.
    let mut bus = Bus::qemu();
    let net = bus.functions.remove(&24).unwrap().with_reset(2);
    bus.functions.insert(24, net);
    let (mut bus, mut units) = set_up(bus);
    for role in [2, 4] {
        let u = units.by_role(role).unwrap();
        u.open(&mut bus, 1).unwrap();
        u.bus_master(&mut bus, 1, true).unwrap();
        bus.copies[u.index()] = true;
    }
    bus.happened();
    let slept = bus.slept;
    assert_eq!(units.stop(&mut bus), 0);
    let log = bus.happened();
    let all = |what: &str| -> Vec<usize> {
        let hits = log.iter().enumerate().filter(|(_, w)| w.contains(what));
        hits.map(|(i, _)| i).collect()
    };
    // Every device is quiet before the first registers go, which are those of
    // the two that a driver has. The model holds each function's own order.
    let revokes = all("revoke");
    assert_eq!(revokes.len(), 2);
    let quiet = all("0x98 = ").into_iter().max().unwrap();
    assert!(quiet < revokes[0]);
    assert_eq!(bus.copies, [false; 4]);
    // No reset, and no wait: a shutdown has no second for each function.
    assert_eq!((all("0xb8 = "), bus.slept), (vec![], slept));
    assert!(bus.everything_is_off());
    // Nothing goes on again.
    for role in 1..=4 {
        let u = units.by_role(role).unwrap();
        assert_eq!(u.check(1), Err(NotOpen));
        assert_eq!(u.bus_master(&mut bus, 1, true), Err(NotOpen));
        assert_eq!(u.open(&mut bus, 1), Err(failed(Failure::Stopped)));
        assert_eq!(u.check(1), Err(NotOpen));
    }
    assert!(bus.everything_is_off());
    // A second one looks again, and takes nothing.
    bus.happened();
    assert_eq!(units.stop(&mut bus), 0);
    assert!(!bus.happened().iter().any(|w| w.starts_with("revoke")));
    assert!(bus.everything_is_off());
}

/// A function that keeps one of the bits that a stop clears is counted, and so
/// is one that isn't there any more. The others are off all the same.
#[test]
fn a_stop_counts_what_stays_on() {
    type Break = fn(&mut Model);
    let ways: [(&str, Break); 4] = [
        ("bus mastering", |m| m.writable[1] &= !command::MASTER),
        ("memory decoding", |m| m.writable[1] &= !command::MEMORY),
        ("MSI-X", |m| m.writable[0x98 / 4] &= !(1 << 31)),
        ("gone", |m| *m = m.clone().away(1_000, u32::MAX)),
    ];
    for (what, breaks) in ways {
        let (mut bus, mut units) = set_up(Bus::qemu());
        for role in 2..=4 {
            let u = units.by_role(role).unwrap();
            u.open(&mut bus, 1).unwrap();
            u.bus_master(&mut bus, 1, true).unwrap();
        }
        breaks(bus.functions.get_mut(&16).unwrap());
        bus.stays_on = Some(2);
        assert_eq!(units.stop(&mut bus), 1, "{what}");
        assert_eq!(units.stop(&mut bus), 1, "{what}, again");
        for place in [0, 8, 24] {
            let m = &bus.functions[&place];
            assert!(!m.on() && m.get(0x98) >> 31 == 0, "{what}: {place}");
        }
    }
}

/// An error that ends the driver leaves no device on.
#[test]
fn a_fatal_error() {
    let (mut bus, mut units) = set_up(Bus::qemu());
    for role in 2..=4 {
        let u = units.by_role(role).unwrap();
        u.open(&mut bus, 1).unwrap();
        u.bus_master(&mut bus, 1, true).unwrap();
    }
    bus.no_revoke = Some(1);
    let u = units.by_role(2).unwrap();
    assert_eq!(u.open(&mut bus, 2), Err(OpenError::Fatal("no revoke")));
    assert_eq!((u.check(1), u.check(2)), (Err(NotOpen), Err(NotOpen)));
    // The stop counts that function, whose registers still answer, and does
    // everything for the others.
    assert_eq!(units.stop(&mut bus), 1);
    for (n, m) in &bus.functions {
        let on = if *n == 8 { command::MEMORY } else { 0 };
        assert_eq!(m.get(register::COMMAND) & 7, on, "{n}");
        assert_eq!(m.get(0x98) >> 31, 0, "{n}");
    }
}
