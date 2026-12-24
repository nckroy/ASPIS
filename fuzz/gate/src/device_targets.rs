// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device drivers' targets (C20b; ADR 0068, rules 1, 4 and 5; ADR 0075,
//! rules 5, 6 and 8; docs/design/call-language.md, "Trust-boundary parsers").
//!
//! - **`pci-config`** runs [`aspis_pci::fuzz::run`]: the PCIe driver's scan
//!   of a hostile bus, the places of its BARs, and its `open` and stop on
//!   each function, with every rule of theirs as an assertion. That
//!   function's own text describes the input and the properties. There is no
//!   grammar: the format is the hardware's.
//! - **`virtio-device`** runs [`aspis_virtio::fuzz::run`]: a driver of a
//!   virtio device, by a script, while the device writes what it likes to its
//!   registers and to the memory that they share. The same holds for its
//!   text, its assertions and its missing grammar.

use aspis_virtio::{
    Broken, Fault as VirtioFault, Refused,
    fuzz::{Event, INPUT, flags, op},
};

use aspis_pci::{
    BARS, Fault, fuzz,
    fuzz::{
        CHANGES, FIXED, FUNCTIONS, LATE, NO_BAR, NO_DEVICE, NO_MEMORY, QEMU, QEMU_BARS, ROM_STAYS,
        TABLES_LIE, write_function,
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
        // An `open` after the stop, of a function that can be used.
        Failure::Stopped => "open-stopped",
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
    if out.refused {
        kinds.push(failure_kind(Failure::Stopped));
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
/// 327 to 349, which all do.
const AFTER_THE_SCAN: usize = 338;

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
        ("rom-stays", with(qemu(), FIXED - 1, ROM_STAYS)),
        ("late", with(with(qemu(), FIXED - 1, LATE), FIXED - 2, 5)),
        (
            "too-late",
            with(with(qemu(), FIXED - 1, LATE), FIXED - 2, 50),
        ),
    ];
    // Once the scan is over, the table's BAR goes back to 0 after every
    // access, so it doesn't hold the address that an `open` gives it.
    let mut lost = disk(&[], Q);
    for i in 0..CHANGES {
        // A change waits for 255 accesses at most, and comes with the next.
        let wait = AFTER_THE_SCAN.saturating_sub(256 * i).min(255);
        lost.extend([wait as u8, 0, 0x14 / 4, 0, 0, 0, 0, 0]);
    }
    seeds.push(("bar-lost", lost));
    seeds
        .into_iter()
        .map(|(name, octets)| (name.to_string(), octets))
        .collect()
}

kinds! {
    /// The kinds `virtio-device` reaches: what a script met before its
    /// honest end.
    pub const VIRTIO_KINDS = [];
    fn event_kind(e: Event) {
        Event::Started => "started",
        Event::Completed => "completed",
        Event::Short => "short",
        Event::Quiet => "quiet",
        Event::Configured => "configured",
        Event::Fault(VirtioFault::Space) => "space",
        Event::Fault(VirtioFault::List) => "list",
        Event::Fault(VirtioFault::Missing(_)) => "missing",
        Event::Fault(VirtioFault::Region(_)) => "region",
        Event::Fault(VirtioFault::Reset) => "reset",
        Event::Fault(VirtioFault::Master) => "master",
        Event::Fault(VirtioFault::Features(_)) => "features",
        Event::Fault(VirtioFault::FeaturesRefused) => "features-refused",
        Event::Fault(VirtioFault::NeedsReset) => "needs-reset",
        Event::Fault(VirtioFault::Queue(_)) => "queue",
        Event::Fault(VirtioFault::Notify(_)) => "notify",
        Event::Fault(VirtioFault::Vector(_)) => "vector",
        Event::Fault(VirtioFault::Configuration) => "configuration",
        Event::Fault(VirtioFault::Generation) => "generation",
        Event::Fault(VirtioFault::Memory) => "memory",
        Event::Fault(VirtioFault::Stage) => "stage",
        Event::Refused(Refused::Detached) => "refused-detached",
        Event::Refused(Refused::Broken) => "refused-broken",
        Event::Refused(Refused::Full) => "refused-full",
        Event::Refused(Refused::Segments) => "refused-segments",
        Event::Refused(Refused::Order) => "refused-order",
        Event::Refused(Refused::Length) => "refused-length",
        Event::Refused(Refused::Place) => "refused-place",
        Event::Broken(Broken::Index) => "broken-index",
        Event::Broken(Broken::Id) => "broken-id",
        Event::Broken(Broken::Length) => "broken-length",
    }
}

/// The longest input that `virtio-device` reads in full.
pub const VIRTIO_INPUT: usize = INPUT;

/// The `virtio-device` target's entry.
pub fn virtio_device(data: &[u8]) {
    aspis_virtio::fuzz::run(data);
}

/// The kinds an input reaches.
pub fn virtio_device_kinds(data: &[u8]) -> Vec<&'static str> {
    let out = aspis_virtio::fuzz::run(data);
    out.events().map(event_kind).collect()
}

/// The octets of an input before its steps, for a device with these
/// [`flags`] and an honest one's rest.
fn device(flags: u8) -> Vec<u8> {
    let mut head = vec![0; aspis_virtio::fuzz::HEAD];
    head[0] = flags;
    head
}

/// A device of which one word of the configuration space differs.
fn space(word: usize, by: u32) -> Vec<u8> {
    let mut head = device(0);
    head[16] = 1;
    head.push((word / 4) as u8);
    head.extend(by.to_le_bytes());
    head
}

/// A change: what, after how many accesses, a place and a value.
type Change = (u8, u8, u16, u32);

/// A step: what, with which arguments, and the changes that come with it.
fn act(what: u8, a: u8, b: u8, changes: &[Change]) -> Vec<u8> {
    let mut step = vec![what, a, b, changes.len() as u8];
    assert!(changes.len() < 16);
    for &(what, wait, place, value) in changes {
        step.extend([what, wait]);
        step.extend(place.to_le_bytes());
        step.extend(value.to_le_bytes());
    }
    step
}

/// The generated seeds: an honest device's life, and one for each way that
/// one goes wrong.
pub fn virtio_device_seeds() -> Vec<(String, Vec<u8>)> {
    // Three segments, the first of them readable.
    const THREE: u8 = 0x12;
    let submit = |second: u8| act(op::SUBMIT | second, THREE, 40, &[]);
    let serve = |second: u8| act(op::SERVE | second, 0, 255, &[]);
    let poll = |second: u8| act(op::POLL | second, 0, 0, &[]);
    let notify = act(op::NOTIFY, 0, 0, &[]);
    let start = |errs: u8, changes: &[Change]| act(op::START, errs, 0, changes);
    let read = |at: u8, width: u8| act(op::CONFIGURATION, at, width, &[]);
    let join = |head: Vec<u8>, steps: &[Vec<u8>]| [head, steps.concat()].concat();
    let honest = |steps: &[Vec<u8>]| join(device(0), steps);
    // One request is out, and the device does this before the next poll.
    let tricks = |changes: &[Change]| {
        let trick = act(op::NOTHING, 0, 0, changes);
        honest(&[
            submit(0),
            trick,
            poll(0),
            submit(0),
            poll(0),
            notify.clone(),
        ])
    };
    let with = |at: usize, octets: &[u8]| {
        let mut head = device(0);
        head[at..at + octets.len()].copy_from_slice(octets);
        join(head, &[submit(0), notify.clone(), poll(0)])
    };
    let life = [submit(0), notify.clone(), serve(0), poll(0)].concat();
    let second = [submit(op::SECOND), serve(op::SECOND), poll(op::SECOND)].concat();
    let wrong: Vec<_> = (0..8).map(|how| act(op::WRONG, how, 0, &[])).collect();
    // Something is written after every access of a start, a request and a
    // poll: ones to the memory, and a 1 to one register after the other.
    let mut changing = device(0);
    for i in 0..24u16 {
        let register = [0x14, 0x15, 0x18, 0x1a, 0x1c, 0x1e][usize::from(i % 6)];
        let changes = [
            (2, 1, 0x800 + 4 * i, 0xffff_ffff),
            (5 | 1 << 3, 2, register, 1),
        ];
        changing.extend(act(
            [op::SUBMIT, op::POLL, op::START][usize::from(i % 3)],
            THREE & 0x10,
            9,
            &changes,
        ));
    }
    // The whole queue is out, and comes back out of order.
    let mut full = vec![act(op::SUBMIT, 4, 63, &[]); 13];
    full.extend((0..13).map(|i| act(op::SERVE, 5 * i, 255, &[])));
    full.push(poll(0));

    let seeds = vec![
        ("empty", Vec::new()),
        (
            "honest",
            honest(&[life.clone(), second.clone(), read(8, 3)]),
        ),
        (
            "serves-when-told",
            join(device(flags::SERVES), std::slice::from_ref(&life)),
        ),
        ("the-indexes-pass-the-size", honest(&vec![life.clone(); 70])),
        ("full", honest(&full)),
        (
            "short",
            honest(&[submit(0), act(op::SERVE, 0, 7, &[]), poll(0)]),
        ),
        (
            "no-notify",
            join(device(flags::NO_NOTIFY), &vec![life.clone(); 3]),
        ),
        ("wrong-requests", honest(&wrong)),
        ("changing", changing),
        (
            "starts-again",
            honest(&[submit(0), start(0, &[]), life.clone()]),
        ),
        ("no-space", device(flags::NO_SPACE)),
        ("capability-loop", space(0x40, 0x1000)),
        ("no-common-structure", space(0x40, 1 << 24)),
        ("structure-past-its-bar", space(0x48, 0xffff_f000)),
        ("never-leaves-reset", with(1, &[255])),
        ("slow-reset", with(1, &[200])),
        ("clock-stands", {
            let mut head = device(flags::CLOCK_STANDS);
            head[1] = 255;
            head
        }),
        ("no-bus-mastering", honest(&[start(op::NO_MASTER, &[])])),
        ("not-version-1", with(4, &(1u64 << 32).to_le_bytes())),
        ("needs-more", honest(&[start(op::NEEDS_MORE, &[])])),
        ("drops-features-ok", device(flags::DROPS_FEATURES_OK)),
        ("needs-reset", honest(&[start(0, &[(5, 2, 0x14, 0x4f)])])),
        ("queue-of-2", with(2, &(256u16 ^ 2).to_le_bytes())),
        ("queue-of-4", with(2, &(256u16 ^ 4).to_le_bytes())),
        ("notification-past-its-structure", with(12, &[0xff, 0xff])),
        ("no-vectors", device(flags::NO_VECTORS)),
        (
            "configuration-past-its-end",
            honest(&[read(60, 0), read(57, 2)]),
        ),
        (
            "generation-moves",
            join(device(flags::GENERATION_MOVES), &[read(0, 2)]),
        ),
        ("rings-out-of-place", honest(&[start(op::WRONG_PAGE, &[])])),
        // One request is out, so an index of 1 is the most.
        ("index-too-far", tricks(&[(3, 0, 0, 2)])),
        ("index-back", tricks(&[(3, 0, 0, 0xffff)])),
        ("id-not-out", tricks(&[(4, 0, 0, 1)])),
        ("id-too-large", tricks(&[(4, 0, 0, 99)])),
        // More than the 33 and 57 octets that it may write.
        ("length-too-large", tricks(&[(4, 0, 0, 0xffff << 8)])),
        (
            "id-twice",
            honest(&[
                submit(0),
                submit(0),
                act(op::POLL, 0, 0, &[(4, 0, 0, 0), (4, 0, 0, 0)]),
            ]),
        ),
    ];
    seeds
        .into_iter()
        .map(|(name, octets)| (name.to_string(), octets))
        .collect()
}
