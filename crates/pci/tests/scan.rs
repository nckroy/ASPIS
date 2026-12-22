// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The scan: QEMU's functions, and functions that make no sense.

mod common;

use aspis_pci::config::{read_config, register};
use aspis_pci::fuzz::QEMU;
use aspis_pci::scan::{LOOK_MS, LOOKS, MAX_ACCESSES, MAX_FUNCTIONS};
use aspis_pci::{Bar, Fault, Function, Ids, Memory, Place, scan};
use common::{Bus, Model};

fn memory(size: u64, wide: bool) -> Bar {
    Bar::Memory(Memory {
        size,
        wide,
        address: None,
    })
}

/// The scan of a bus with one function, which must end up off.
fn one(m: Model) -> Function {
    let mut bus = Bus::new([(0, m)]);
    let s = scan(&mut bus, false);
    assert!(!bus.functions[&0].on());
    assert!(bus.accesses <= MAX_ACCESSES);
    assert_eq!(s.functions().count(), 1);
    *s.functions().next().unwrap()
}

fn fault(m: Model) -> Option<Fault> {
    one(m).fault()
}

#[test]
fn qemus_functions() {
    let mut bus = Bus::qemu();
    // The firmware left them on, with addresses of its own.
    for m in bus.functions.values_mut() {
        m.registers[1] |= 0x7;
        m.registers[5] |= 0x1000_0000 & m.writable[5];
        m.registers[0x98 / 4] |= 0x8000_0000 & m.writable[0x98 / 4];
    }
    let before = bus.functions.clone();
    let s = scan(&mut bus, false);
    assert_eq!(s.dropped(), 0);
    let found: Vec<Function> = s.functions().copied().collect();
    assert_eq!(found.len(), 4);
    for (device, (f, registers)) in (0..).zip(found.iter().zip(QEMU)) {
        let (id, class) = (registers[0], registers[2]);
        assert_eq!(f.place(), Place::new(device, 0).unwrap());
        let ids = Ids {
            vendor: id as u16,
            device: (id >> 16) as u16,
            subsystem_vendor: 0x1af4,
            subsystem: 0x1100,
            class: class >> 8,
            revision: class as u8,
        };
        assert_eq!(f.ids(), ids);
        assert_eq!(
            (f.fault(), f.is_endpoint(), f.resets()),
            (None, true, false)
        );
        let m = &bus.functions[&(device << 3)];
        // Off, INTx as well, and the BARs hold what they held.
        assert_eq!(m.get(register::COMMAND) & 0x507, 0x400);
        assert_eq!(m.registers[4..10], before[&(device << 3)].registers[4..10]);
        if device == 0 {
            assert_eq!(f.bars(), &[Bar::Absent; 6]);
            assert_eq!((f.msix(), f.vectors()), (None, 0));
            assert!(!f.has_registers());
            continue;
        }
        let mut bars = [Bar::Absent; 6];
        bars[1] = memory(4096, false);
        bars[4] = memory(16384, true);
        bars[5] = Bar::High;
        assert_eq!(f.bars(), &bars);
        assert_eq!(m.get(0x98) >> 31, 0, "MSI-X is on");
        let x = f.msix().unwrap();
        assert_eq!(
            (x.capability, x.entries),
            (0x98, if device == 3 { 4 } else { 2 })
        );
        assert_eq!((x.table, x.pending), ((1, 0), (1, 0x800)));
        assert_eq!(f.vectors(), if device == 3 { 3 } else { 2 });
        // The table's BAR stays here, and the registers' goes out.
        assert_eq!(f.bar(1), None);
        assert_eq!(f.bar(4).map(|m| m.size), Some(16384));
        assert!([0, 2, 3, 5, 6, 255].iter().all(|&i| f.bar(i).is_none()));
        assert!(f.has_registers());
    }
}

/// Every function is off before the first BAR is touched, and each register
/// is read once, but for what a BAR's sizing reads.
#[test]
fn off_first_and_read_once() {
    let mut bus = Bus::qemu();
    scan(&mut bus, false);
    let log = bus.happened();
    let sizing = |w: &String| (4..10).any(|i| w.contains(&format!(": {:#04x} = ", 4 * i)));
    let first = log.iter().position(sizing).unwrap();
    let off = |w: &&String| w.contains(": 0x04 = 0x400");
    assert_eq!(log[..first].iter().filter(off).count(), 4);
    assert!(!log[first..].iter().any(|w| !sizing(w)));
    for m in bus.functions.values() {
        for (i, &n) in m.reads.iter().enumerate() {
            let most = if (4..10).contains(&i) { 2 } else { 1 };
            assert!(n >= 1 && n <= most, "register {i} was read {n} times");
        }
    }
}

/// Functions 1 to 7 are turned off whatever function 0 says: here an earlier
/// run left function 1 on, with bus mastering and MSI-X.
#[test]
fn functions_are_off_whatever_function_0_says() {
    let left_on = || {
        let mut m = Model::qemu(1);
        m.registers[1] |= 0x7;
        m.registers[0x98 / 4] |= 0x8000_0000;
        m.registers[0x30 / 4] = 0x8000_0001;
        m
    };
    // Function 0 is absent; is still in its reset; or says that there is no
    // other.
    let zeros = [
        (None, 0),
        (Some(Model::qemu(1).away(u32::MAX, u32::MAX)), 0),
        (Some(Model::qemu(1)), 1),
    ];
    for (zero, kept) in zeros {
        let there = zero.map(|m| (8, m));
        let mut bus = Bus::new(there.into_iter().chain([(9, left_on()), (15, left_on())]));
        let s = scan(&mut bus, false);
        for at in [9, 15] {
            let m = &bus.functions[&at];
            assert!(!m.on() && m.get(0x98) >> 31 == 0 && m.get(0x30) == 0);
        }
        // Neither is used.
        assert_eq!(s.dropped(), 2);
        assert_eq!(s.functions().count(), kept);
        assert!(s.functions().all(|f| f.place().number() == 8));
    }
}

/// A function that is still in the reset in which an earlier run ended.
#[test]
fn a_function_that_is_coming_back() {
    let run = |looks, id, again| {
        let mut disk = Model::qemu(1).away(looks, id);
        disk.registers[1] |= 7;
        let functions = [(0, Model::qemu(0)), (8, disk), (16, Model::qemu(2))];
        let mut bus = Bus::new(functions);
        let s = scan(&mut bus, again);
        assert!(bus.accesses <= MAX_ACCESSES);
        let found: Vec<u8> = s.functions().map(|f| f.place().number()).collect();
        assert_eq!(found.contains(&8), !bus.functions[&8].on());
        (found, bus.slept)
    };
    let all = LOOK_MS * LOOKS as u64;
    assert_eq!(all, 1_100);
    let most = LOOKS as u32;
    // One that says so is waited for in every scan, and in its place.
    assert_eq!(run(1, 1, false), (vec![0, 8, 16], LOOK_MS));
    assert_eq!(run(most, 1, false), (vec![0, 8, 16], all));
    assert_eq!(run(most + 1, 1, false), (vec![0, 16], all));
    // One that doesn't answer at all, only after an earlier run. That scan
    // waits for the empty places too.
    assert_eq!(run(1, u32::MAX, false), (vec![0, 16], 0));
    assert_eq!(run(1, u32::MAX, true), (vec![0, 8, 16], all));
    assert_eq!(run(most, u32::MAX, true), (vec![0, 8, 16], all));
    assert_eq!(run(most + 1, u32::MAX, true), (vec![0, 16], all));
    assert_eq!(run(0, 0, false), (vec![0, 8, 16], 0));
}

/// What a function says at a second look changes nothing.
#[test]
fn a_function_that_changes_its_mind() {
    let honest = one(Model::qemu(1));
    let mut m = Model::qemu(1);
    // All but the command, which is written, and the BARs, which are.
    let read = |r: &u16| *r != register::COMMAND && !(0x10..0x28).contains(r);
    for r in (0..256).step_by(4).filter(read) {
        m.later.push((r, 0x5555_5555));
    }
    assert_eq!(one(m), honest);
}

#[test]
fn which_functions_are_there() {
    let plain = || Model::plain(0x1234_1af4);
    let many = || {
        let mut m = plain();
        m.set(register::HEADER, 1 << 23);
        m
    };
    let places = |functions: Vec<(u8, Model)>| -> Vec<u8> {
        let mut bus = Bus::new(functions);
        let s = scan(&mut bus, false);
        s.functions().map(|f| f.place().number()).collect()
    };
    // More functions only where function 0 says so, also with gaps, and none
    // without a function 0.
    assert_eq!(places(vec![(0, plain()), (1, plain())]), [0]);
    let gaps = vec![(8, many()), (10, plain()), (15, many())];
    assert_eq!(places(gaps), [8, 10, 15]);
    assert_eq!(places(vec![(17, plain()), (248, plain())]), [248]);
    assert_eq!(places(vec![]), []);
    // One whose vendor reads as 1 is still coming back.
    assert_eq!(places(vec![(0, Model::plain(1))]), []);

    // A bus full of functions, the longest scan there is.
    let mut full = Model::qemu(1);
    full.registers[3] |= 1 << 23;
    full.registers[1] |= 7;
    let mut bus = Bus::new((0..=255).map(|n| (n, full.clone())));
    let s = scan(&mut bus, false);
    assert_eq!(s.functions().count(), MAX_FUNCTIONS);
    assert_eq!(s.dropped(), 256 - MAX_FUNCTIONS);
    assert!(!bus.functions.values().any(Model::on));
    assert!(bus.accesses <= MAX_ACCESSES, "{}", bus.accesses);
}

#[test]
fn a_bridge_is_turned_off_and_left() {
    let mut m = Model::qemu(1);
    m.set(register::HEADER, 0x01_0000);
    m.registers[1] |= 7;
    m.registers[0x98 / 4] |= 1 << 31;
    // Its expansion ROM's address is at another place than an endpoint's.
    (m.registers[0x38 / 4], m.writable[0x38 / 4]) = (0x8000_0001, !0);
    let mut bus = Bus::new([(0, m)]);
    let s = scan(&mut bus, false);
    let f = s.functions().next().unwrap();
    assert_eq!(f.fault(), Some(Fault::Header(1)));
    assert!(!f.is_endpoint());
    let m = &bus.functions[&0];
    assert!(!m.on() && m.get(0x98) >> 31 == 0 && m.get(0x38) == 0);
    // Its registers 0x10 to 0x27 aren't all BARs, so none is touched.
    assert!(!bus.log.iter().any(|w| w.contains("0xffffffff")));
}

/// A function with these capabilities: a register and what it holds.
fn list(start: u32, items: &[(u16, u32)]) -> Model {
    let mut m = Model::plain(0x1234_1af4);
    m.set(register::COMMAND, 0x0010_0000);
    m.set(register::CAPABILITIES, start);
    for &(r, v) in items {
        m.set(r, v);
    }
    m
}

#[test]
fn capability_lists() {
    // The longest list there is: every place, each once.
    let longest: Vec<(u16, u32)> = (0x40..0x100)
        .step_by(4)
        .map(|r| (r, 9 | ((u32::from(r) + 4) & 0xff) << 8))
        .collect();
    assert_eq!(fault(list(0x40, &longest)), None);
    // Loops: at itself, and back from the end.
    let looped = Some(Fault::CapabilityLoop);
    assert_eq!(fault(list(0x40, &[(0x40, 0x4009)])), looped);
    let mut round = longest.clone();
    round.last_mut().unwrap().1 = 9 | 0x44 << 8;
    assert_eq!(fault(list(0x40, &round)), looped);
    // Into the header.
    let place = Some(Fault::CapabilityPlace);
    assert_eq!(fault(list(0x3c, &[])), place);
    assert_eq!(fault(list(0x40, &[(0x40, 0x0409)])), place);
    // The low bits of a pointer count for nothing.
    assert_eq!(fault(list(0x43, &[(0x40, 0x5309), (0x50, 9)])), None);
    // Without the status bit there is no list.
    let mut m = list(0x40, &[(0x40, 0x4009)]);
    m.set(register::COMMAND, 0);
    assert_eq!(fault(m), None);
    // Two of a kind that matters, or one that runs past the end.
    let twice = Some(Fault::CapabilityTwice);
    assert_eq!(fault(list(0x40, &[(0x40, 0x5011), (0x50, 0x11)])), twice);
    assert_eq!(fault(list(0x40, &[(0x40, 0x5010), (0x50, 0x10)])), twice);
    assert_eq!(fault(list(0xf8, &[(0xf8, 0x11)])), place);
    assert_eq!(fault(list(0xf8, &[(0xf8, 0x10)])), place);
    assert_eq!(fault(list(0xf4, &[(0xf4, 0x10)])), None);
}

/// MSI and MSI-X go off also in a list that then breaks.
#[test]
fn interrupts_go_off_whatever_the_list_does() {
    let mut m = list(0x40, &[(0x40, 0x8000_5011), (0x50, 0x0081_4005)]);
    m.writable[0x40 / 4] = 0xc000_0000;
    m.writable[0x50 / 4] = 0x0001_0000;
    let mut bus = Bus::new([(0, m)]);
    let s = scan(&mut bus, false);
    let f = s.functions().next().unwrap();
    assert_eq!(f.fault(), Some(Fault::CapabilityLoop));
    assert_eq!((f.msix(), f.resets()), (None, false));
    assert_eq!(bus.functions[&0].get(0x40) >> 31, 0);
    assert_eq!(bus.functions[&0].get(0x50) & 1 << 16, 0);
}

#[test]
fn a_reset_is_offered_or_not() {
    let with = |capabilities| {
        let mut m = list(0x40, &[(0x40, 0x10)]);
        m.set(0x44, capabilities);
        one(m).resets()
    };
    assert!(with(1 << 28));
    assert!(!with(!(1 << 28)));
}

/// A function with one BAR.
fn with_bar(index: usize, size: u64, kind: u32) -> Model {
    let mut m = Model::plain(0x1234_1af4);
    m.bar(index, size, kind);
    m
}

#[test]
fn bar_sizes() {
    for (size, bits) in [(16, 12), (4096, 12), (8192, 13), (1 << 20, 20)] {
        let f = one(with_bar(0, size, 0));
        assert_eq!(f.bars()[0], memory(size, false));
        assert_eq!(f.bar(0).unwrap().bits(), bits);
    }
    assert_eq!(
        one(with_bar(3, 4096, 0xc)).bars()[3..5],
        [memory(4096, true), Bar::High]
    );
    let size = |i| Some(Fault::BarSize(i));
    // Over 1 MiB, up to the largest there are.
    assert_eq!(fault(with_bar(2, 2 << 20, 0)), size(2));
    assert_eq!(fault(with_bar(2, 1 << 31, 0)), size(2));
    assert_eq!(fault(with_bar(2, 1 << 40, 4)), size(2));
    // No bit of the upper half stays: 2^64 octets, less a page.
    let mut m = with_bar(0, 4096, 4);
    m.writable[5] = 0;
    assert_eq!(fault(m), size(0));
    // A hole in the bits that stay.
    let mut m = with_bar(0, 4096, 0);
    m.writable[4] &= !(1 << 20);
    assert_eq!(fault(m), size(0));
}

#[test]
fn bar_kinds() {
    // I/O: it stays, and gets no size.
    let mut m = with_bar(1, 4096, 0);
    m.registers[4] = 1;
    m.writable[4] = 0xffff_ffe0;
    let f = one(m);
    assert_eq!(f.bars()[..2], [Bar::Io, memory(4096, false)]);
    assert_eq!(f.bar(0), None);
    // The kinds that aren't.
    assert_eq!(fault(with_bar(0, 4096, 2)), Some(Fault::BarType(0)));
    assert_eq!(fault(with_bar(5, 4096, 6)), Some(Fault::BarType(5)));
    // One that says another kind once ones were written to it.
    let mut m = with_bar(3, 4096, 0);
    m.writable[7] |= 4;
    assert_eq!(fault(m), Some(Fault::BarType(3)));
    // 64 bits in the last place, and in the one before it.
    let mut m = Model::plain(0x1234_1af4);
    m.registers[9] = 4;
    m.writable[9] = !0xfff;
    assert_eq!(fault(m), Some(Fault::BarLast));
    assert_eq!(fault(with_bar(4, 4096, 4)), None);
}

#[test]
fn msix_places() {
    let place = Some(Fault::MsixPlace);
    // The table and its pending bits in a BAR of `size`, with the table at
    // `table` and the bits at `pending`, each with its BAR's number.
    let with = |entries: u32, size: u64, table: u32, pending: u32| {
        let mut m = Model::with_msix(0, entries);
        m.bar(0, size, 0);
        m.set(0x44, table);
        m.set(0x48, pending);
        fault(m)
    };
    assert_eq!(with(3, 4096, 0, 0x800), None);
    // Each up to its BAR's very end, and 8 octets past it.
    assert_eq!(with(3, 4096, 4096 - 48, 0), None);
    assert_eq!(with(3, 4096, 4096 - 40, 0), place);
    assert_eq!(with(3, 4096, 0, 4096 - 8), None);
    assert_eq!(with(65, 4096, 0, 4096 - 16), None);
    assert_eq!(with(65, 4096, 0, 4096 - 8), place);
    assert_eq!(with(2048, 32768, 0, 0), None);
    assert_eq!(with(2048, 16384, 0, 0), place);
    assert_eq!(with(1, 4096, 0xffff_fff8, 0), place);
    // In a BAR that is absent, or that can't be.
    for bar in [1, 6, 7] {
        assert_eq!(with(1, 4096, bar, 0), place);
        assert_eq!(with(1, 4096, 0, bar), place);
    }
    // In I/O space, and in the upper half of a BAR.
    let mut m = Model::with_msix(1, 1);
    m.registers[5] = 1;
    assert_eq!(fault(m), place);
    let mut m = Model::with_msix(1, 1);
    m.bar(0, 4096, 4);
    assert_eq!(fault(m), place);
}

#[test]
fn what_is_withheld() {
    // The table in one BAR, and its bits in another: neither goes out.
    let mut m = Model::with_msix(0, 1);
    m.set(0x48, 2);
    for i in 0..3 {
        m.bar(i, 4096, 0);
    }
    let f = one(m);
    assert_eq!((f.bar(0), f.bar(2)), (None, None));
    assert!(f.bar(1).is_some() && f.has_registers());
    // The table and the registers in one: its driver has no registers.
    let mut m = Model::with_msix(0, 1);
    m.bar(0, 16384, 0);
    let f = one(m);
    assert_eq!(f.fault(), None);
    assert!(!f.has_registers());
}

#[test]
fn reads_of_configuration_space() {
    let mut bus = Bus::qemu();
    let at = Place::new(1, 0).unwrap();
    let mut read = |offset, size| read_config(&mut bus, at, offset, size);
    assert_eq!(read(0, 4), Some(0x1042_1af4));
    assert_eq!(read(2, 2), Some(0x1042));
    assert_eq!((read(0, 1), read(3, 1)), (Some(0xf4), Some(0x10)));
    assert_eq!(read(4092, 4), Some(0));
    for (offset, size) in [
        (1, 2),
        (2, 4),
        (0, 0),
        (0, 3),
        (0, 8),
        (4096, 1),
        (0xffff, 1),
    ] {
        assert_eq!(read(offset, size), None, "{size} at {offset}");
    }
}
