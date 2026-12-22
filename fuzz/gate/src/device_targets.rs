// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device drivers' targets (C20b; ADR 0068, rules 1, 4 and 5; ADR 0075,
//! rule 5; docs/design/call-language.md, "Trust-boundary parsers").
//!
//! - **`pci-config`** runs [`aspis_pci::fuzz::run`]: the PCIe driver's scan
//!   of a hostile bus, the places of its BARs, and its `open` and stop on
//!   each function, with every rule of theirs as an assertion. That
//!   function's own text describes the input and the properties. There is no
//!   grammar: the format is the hardware's.

use aspis_pci::{
    BARS, Fault, fuzz,
    fuzz::{
        CHANGES, FIXED, FUNCTIONS, NO_BAR, NO_DEVICE, NO_MEMORY, QEMU, QEMU_BARS, TABLES_LIE,
        write_function,
    },
    unit::Failure,
};

/// The longest input that is read in full.
pub const PCI_INPUT: usize = FIXED + 8 * CHANGES;

kinds! {
    /// The kinds `pci-config` reaches: a function that can be used, each
    /// [`Fault`], an `open` that went well, and each [`Failure`] of one.
    pub const PCI_KINDS = ["empty", "usable", "opened"];
    fn fault_kind(f: Fault) {
        Fault::Header(_) => "header",
        Fault::CapabilityLoop => "capability-loop",
        Fault::CapabilityPlace => "capability-place",
        Fault::CapabilityTwice => "capability-twice",
        Fault::BarType(_) => "bar-type",
        Fault::BarSize(_) => "bar-size",
        Fault::BarLast => "bar-last",
        Fault::MsixPlace => "msix-place",
        // The placing's, which a run reports as an `open` that found the
        // function unusable.
        Fault::NoRoom => "no-room",
    }
    fn failure_kind(f: Failure) {
        Failure::Unusable => "open-unusable",
        Failure::Reset => "open-reset",
        Failure::Bars => "open-bars",
        Failure::Device => "open-device",
        Failure::Decoding => "open-decoding",
        Failure::Table => "open-table",
    }
}

/// The `pci-config` target's entry.
pub fn pci_config(data: &[u8]) {
    fuzz::run(data);
}

/// The kinds an input reaches.
pub fn pci_config_kinds(data: &[u8]) -> Vec<&'static str> {
    let out = fuzz::run(data);
    let faults = &out.faults[..out.found];
    let mut kinds: Vec<_> = faults
        .iter()
        .map(|f| f.map_or("usable", fault_kind))
        .collect();
    if out.found == 0 {
        kinds.push("empty");
    }
    kinds.extend(out.opens.iter().flatten().map(|r| match r {
        Ok(()) => "opened",
        Err(e) => failure_kind(*e),
    }));
    if out.unplaced > 0 {
        kinds.push(fault_kind(Fault::NoRoom));
    }
    kinds
}

/// An input with these functions, from device 0, function 0 on. The window
/// is of 16 MiB, and nothing goes wrong.
fn bus(functions: &[([u32; 64], [u8; BARS])]) -> Vec<u8> {
    let mut input = vec![0xff; FIXED];
    input[FIXED - 3..].copy_from_slice(&[12, 0, 0]);
    assert!(functions.len() <= FUNCTIONS);
    for (n, (registers, bars)) in functions.iter().enumerate() {
        let mut registers = *registers;
        // Device 0 has eight functions, so that all of them are found.
        registers[3] |= 1 << 23;
        write_function(&mut input, n, &registers, *bars);
    }
    input
}

/// QEMU's disk, with some registers changed, in the first place.
fn disk(changes: &[(usize, u32)], bars: [u8; BARS]) -> Vec<u8> {
    let mut registers = QEMU[1];
    for &(register, value) in changes {
        registers[register / 4] = value;
    }
    bus(&[(registers, bars)])
}

/// More accesses than the scan of a bus with one function makes, and fewer
/// than its first `open` has made once the BARs are written: the middle of
/// 109 to 129, which all do.
const AFTER_THE_SCAN: u8 = 119;

/// Changes to a disk that give it a function-level reset, at the head of
/// its capability list.
const RESET: [(usize, u32); 3] = [(0x34, 0xb0), (0xb0, 0x9810), (0xb4, 1 << 28)];

/// The generated seeds: QEMU's bus, a full one, and one for each way a
/// function goes wrong.
pub fn pci_config_seeds() -> Vec<(String, Vec<u8>)> {
    const Q: [u8; BARS] = QEMU_BARS;
    let absent = [NO_BAR; BARS];
    let qemu = || bus(&[(QEMU[0], absent), (QEMU[1], Q), (QEMU[2], Q), (QEMU[3], Q)]);
    let one = |at: usize, value: u32| disk(&[(at, value)], Q);
    let with = |mut input: Vec<u8>, at: usize, octet: u8| {
        input[at] = octet;
        input
    };
    let bars = |at: usize, octet: u8| {
        let mut b = Q;
        b[at] = octet;
        disk(&[], b)
    };
    let every_bar = {
        // Eight functions of six BARs, whose first holds the table.
        let mut f = QEMU[1];
        f[4..10].fill(0);
        (f[0x9c / 4], f[0xa0 / 4]) = (0, 0x800);
        bus(&vec![(f, [12, 13, 14, 15, 16, 20]); 8])
    };
    // The command, the BARs, the ID and the capability list change under
    // way, every few accesses.
    let mut changing = qemu();
    for i in 0..CHANGES {
        let register = [0x00, 0x04, 0x10, 0x20, 0x34, 0x98][i % 6] / 4;
        let value = 0x9800_0098u32.rotate_left(i as u32);
        changing.extend([7, (i % 4) as u8, register, 0]);
        changing.extend(value.to_le_bytes());
    }
    let mut seeds = vec![
        ("empty", Vec::new()),
        ("qemu", qemu()),
        ("every-bar", every_bar),
        ("changing", changing),
        ("bridge", one(0x0c, 0x01_0000)),
        ("capability-loop", one(0x40, 0x9809)),
        ("capability-in-the-header", one(0x40, 0x0409)),
        ("msix-twice", one(0x40, 0x11)),
        ("msix-past-the-end", disk(&[(0x34, 0xf8), (0xf8, 0x11)], Q)),
        ("bar-of-type-1", one(0x14, 2)),
        ("bar-of-io", one(0x14, 1)),
        ("bar-too-large", bars(4, 21)),
        ("bar-with-a-hole", bars(1, 12 | 0x20)),
        ("bar-all-ones", bars(1, 0x80)),
        ("last-bar-of-64-bits", disk(&[(0x20, 0), (0x24, 4)], Q)),
        ("msix-table-past-its-bar", one(0x98, 0x07ff_8411)),
        ("msix-table-in-no-bar", one(0x9c, 6)),
        ("no-room", with(qemu(), FIXED - 3, 2)),
        ("reset", disk(&RESET, Q)),
        ("reset-slow", with(disk(&RESET, Q), FIXED - 2, 50)),
        ("reset-never", with(disk(&RESET, Q), FIXED - 2, 255)),
        ("tables-lie", with(qemu(), FIXED - 1, TABLES_LIE)),
        ("no-device", with(qemu(), FIXED - 1, NO_DEVICE)),
        ("no-memory", with(qemu(), FIXED - 1, NO_MEMORY)),
    ];
    // Once the scan is over, the table's BAR goes back to 0 after every
    // access, so it doesn't hold the address that an `open` gives it.
    let mut lost = disk(&[], Q);
    for i in 0..CHANGES {
        let wait = if i == 0 { AFTER_THE_SCAN } else { 0 };
        lost.extend([wait, 0, 0x14 / 4, 0, 0, 0, 0, 0]);
    }
    seeds.push(("bar-lost", lost));
    seeds
        .into_iter()
        .map(|(name, octets)| (name.to_string(), octets))
        .collect()
}
