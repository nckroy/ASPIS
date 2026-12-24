// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz target `pci-config` wraps [`run`] in libFuzzer inside `fuzz/`,
//! its own workspace; nothing here depends on a fuzz crate. The function is
//! plain and public, so this crate's tests run it too.
//!
//! **The input** is a bus, and what it does while it is read. What the input
//! lacks at its end reads as 0xff in the first part, and as 0 after it.
//!
//! | Octets | What |
//! |---|---|
//! | 4,096 | [`FUNCTIONS`] functions of 256 octets: devices 0 and 1, with 8 each |
//! | 96 | For each BAR of each function, what a write to it leaves ([`stays`]) |
//! | 1 | The window: 2^(12 + n mod 13) octets |
//! | 1 | How many looks a function takes to come back from a reset |
//! | 1 | What else goes wrong: [`TABLES_LIE`], [`NO_DEVICE`], [`NO_MEMORY`], [`ROM_STAYS`], [`LATE`] |
//! | 8 each | Changes: after how many accesses, the function, the register, an octet unused, and the register's new value |
//!
//! [`run`] scans the bus, gives the first [`UNITS`] endpoints a role, places
//! their BARs, opens each one twice, and stops twice. It checks with `assert!`, so
//! a broken property is a panic:
//!
//! - the scan makes at most [`MAX_ACCESSES`] accesses and waits for at most
//!   1.1 seconds, and leaves every function off that answered, whatever
//!   function 0 of its device says;
//! - no function's memory decoding goes on before its expansion ROM was
//!   turned off;
//! - the BARs that are placed lie in the window, one after the other, each
//!   on a multiple of its size;
//! - a BAR with an MSI-X table or pending bits is never given out;
//! - registers are revoked and a device ends only with bus mastering and
//!   MSI-X off, and a device is made only once the last one ended;
//! - the MSI-X table is touched only while the BARs answer, and only inside
//!   the table;
//! - after an `open` only its own session has the function, and after a stop
//!   everything is off, nobody has a function, and no `open` gets one. A stop
//!   waits for nothing.
//!
//! It allocates nothing.

// A broken property is a panic, which the fuzz target reports.
#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::panic)]

use crate::{
    BARS, Bar, Config, Fault, Machine, Place, Sleep, UNITS, Units, Window,
    config::{absent, command, register},
    msix::ENABLE,
    place::next,
    scan,
    scan::{LOOK_MS, LOOKS, MAX_ACCESSES},
    unit::{Device, Failure, OpenError},
};

/// How many functions the bus has.
pub const FUNCTIONS: usize = 16;
/// The octets of the functions' spaces.
pub const SPACE: usize = FUNCTIONS * 256;
/// The octets before the changes.
pub const FIXED: usize = SPACE + FUNCTIONS * BARS + 3;
/// Most changes.
pub const CHANGES: usize = 128;

/// Bits of the octet before the changes: the MSI-X tables don't hold what is
/// written to them; no device can be made; no function turns its memory
/// decoding on; every expansion ROM reads as on; and an earlier run ended while
/// it reset every function, so that each takes its looks from the scan's
/// start on.
pub const TABLES_LIE: u8 = 1;
pub const NO_DEVICE: u8 = 2;
pub const NO_MEMORY: u8 = 4;
pub const ROM_STAYS: u8 = 8;
pub const LATE: u8 = 16;

/// An octet of a BAR that isn't there ([`stays`]).
pub const NO_BAR: u8 = 0x40;

/// The registers of QEMU 11.1.3's functions, for seeds and tests, as
/// `-accel qtest` read them on `cargo xtask`'s command line with
/// `disable-legacy=on,iommu_platform=on`: the host bridge's own function,
/// the disk, the random device and the network device.
pub const QEMU: [[u32; 64]; 4] = [
    {
        let mut f = [0; 64];
        f[0] = 0x0008_1b36;
        f[2] = 0x0600_0000;
        f[11] = 0x1100_1af4;
        f
    },
    virtio(0x1042_1af4, 0x0100_0001, 2),
    virtio(0x1044_1af4, 0x00ff_0001, 2),
    virtio(0x1041_1af4, 0x0200_0001, 4),
];

/// What a write leaves in the BARs of QEMU's virtio functions: 4 KiB in BAR
/// 1, for the MSI-X table, and 16 KiB in BARs 4 and 5.
pub const QEMU_BARS: [u8; BARS] = [NO_BAR, 12, NO_BAR, NO_BAR, 14, 0];

const fn virtio(id: u32, class: u32, vectors: u32) -> [u32; 64] {
    let mut f = [0; 64];
    f[0] = id;
    f[1] = 0x0010_0000;
    f[2] = class;
    f[8] = 0xc;
    f[11] = 0x1100_1af4;
    f[13] = 0x98;
    f[15] = 0x100;
    // From 0x40 on: virtio's five capabilities, then MSI-X at 0x98.
    let list = [
        0x0110_0009,
        4,
        0,
        0x1000,
        0x0310_4009,
        4,
        0x1000,
        0x1000,
        0x0410_5009,
        4,
        0x2000,
        0x1000,
        0x0214_6009,
        4,
        0x3000,
        0x1000,
        4,
        0x0514_7009,
        0,
        0,
        0,
        0,
        0x8411 | (vectors - 1) << 16,
        1,
        0x801,
    ];
    let mut i = 0;
    while i < list.len() {
        f[16 + i] = list[i];
        i += 1;
    }
    f
}

/// Writes function `n` of an input, whose length is at least [`FIXED`].
pub fn write_function(input: &mut [u8], n: usize, registers: &[u32; 64], bars: [u8; BARS]) {
    let words = input[256 * n..].as_chunks_mut::<4>().0;
    for (word, r) in words.iter_mut().zip(registers) {
        *word = r.to_le_bytes();
    }
    input[SPACE + BARS * n..][..BARS].copy_from_slice(&bars);
}

/// Where the window lies on the bus, and what a device is given.
const WINDOW_BUS: u32 = 0x1000_0000;
const DOORBELL: u64 = 0xf_e040;
const DATA: u32 = 0x2000;

/// What one run reached, for the gate's kinds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// How many functions were found.
    pub found: usize,
    /// Why functions can't be used, by their place in the scan.
    pub faults: [Option<Fault>; FUNCTIONS],
    /// How many units the window had no room for.
    pub unplaced: usize,
    /// How each unit's first `open` ended: `None` where it went well.
    pub opens: [Option<Result<(), Failure>>; UNITS],
    /// Whether a function that can be used was refused after the stop.
    pub refused: bool,
}

/// What a BAR holds after `value` was written to it, by its octet of the
/// input: the low five bits are how many low bits stay as they are; bit 5
/// has bit 30 stuck at 0, which makes a size that is no power of two; bit 6
/// has the whole register stuck at 0, as where there is no BAR
/// ([`NO_BAR`]); and bit 7 has it stuck at ones.
pub fn stays(octet: u8, old: u32, value: u32) -> u32 {
    if octet & 0x80 != 0 {
        return u32::MAX;
    }
    if octet & NO_BAR != 0 {
        return 0;
    }
    let mut writable = u32::MAX << (octet & 0x1f);
    if octet & 0x20 != 0 {
        writable &= !(1 << 30);
    }
    (value & writable) | (old & !writable & 0xf)
}

/// The bus, and the rest of the machine.
struct Bus<'a> {
    space: [[u32; 64]; FUNCTIONS],
    bars: [[u8; BARS]; FUNCTIONS],
    changes: &'a [u8],
    /// Accesses until the next change.
    wait: u8,
    accesses: usize,
    /// The looks a reset takes, and those left for each function.
    reset_looks: u8,
    gone: [u8; FUNCTIONS],
    wrong: u8,
    /// What was last written to each function's command and MSI-X control.
    command: [u32; FUNCTIONS],
    msix: [u32; FUNCTIONS],
    /// Whether each function was seen by a read of its ID, and whether its
    /// ROM was turned off since its last reset.
    seen: [bool; FUNCTIONS],
    rom_off: [bool; FUNCTIONS],
    /// Where the scan found each function's MSI-X control and device
    /// control.
    controls: [(Option<u16>, Option<u16>); FUNCTIONS],
    /// Each unit's function, its MSI-X table's place in its BAR, its table's
    /// first entries, and whether its device exists.
    units: [Option<(usize, u32, u32)>; UNITS],
    table: [[u32; 12]; UNITS],
    device: [bool; UNITS],
    slept: u64,
}

impl<'a> Bus<'a> {
    fn new(data: &'a [u8]) -> Bus<'a> {
        let octet = |i: usize| data.get(i).copied();
        let word = |i: usize| {
            u32::from_le_bytes(core::array::from_fn(|n| octet(4 * i + n).unwrap_or(0xff)))
        };
        let bars = |f: usize, b: usize| octet(SPACE + BARS * f + b).unwrap_or(12);
        let changes = data.get(FIXED..).unwrap_or_default();
        let reset_looks = octet(FIXED - 2).unwrap_or(0);
        let wrong = octet(FIXED - 1).unwrap_or(0);
        let late = if wrong & LATE != 0 { reset_looks } else { 0 };
        Bus {
            space: core::array::from_fn(|f| core::array::from_fn(|i| word(64 * f + i))),
            bars: core::array::from_fn(|f| core::array::from_fn(|b| bars(f, b))),
            changes,
            wait: changes.first().copied().unwrap_or(0),
            accesses: 0,
            reset_looks,
            gone: [late; FUNCTIONS],
            wrong,
            command: [0; FUNCTIONS],
            msix: [0; FUNCTIONS],
            seen: [false; FUNCTIONS],
            rom_off: [false; FUNCTIONS],
            controls: [(None, None); FUNCTIONS],
            units: [None; UNITS],
            table: [[0; 12]; UNITS],
            device: [false; UNITS],
            slept: 0,
        }
    }

    /// Counts an access, and makes the change that is due.
    fn step(&mut self) {
        self.accesses += 1;
        assert!(self.accesses <= 1_000_000, "the driver never ends");
        if let [_, function, register, _, a, b, c, d, rest @ ..] = self.changes {
            if self.wait > 0 {
                self.wait -= 1;
                return;
            }
            let value = u32::from_le_bytes([*a, *b, *c, *d]);
            self.space[usize::from(*function) % FUNCTIONS][usize::from(*register) % 64] = value;
            self.changes = rest;
            self.wait = rest.first().copied().unwrap_or(0);
        }
    }

    fn off(&self, function: usize) -> bool {
        self.command[function] & command::MASTER == 0 && self.msix[function] & ENABLE == 0
    }
}

impl Config for Bus<'_> {
    fn read(&mut self, at: Place, r: u16) -> u32 {
        self.step();
        assert!(r.is_multiple_of(4) && r < 256, "a read at {r:#x}");
        let f = usize::from(at.number());
        if f >= FUNCTIONS {
            return u32::MAX;
        }
        if r == register::ID && self.gone[f] > 0 {
            self.gone[f] -= 1;
            return u32::MAX;
        }
        let value = self.space[f][usize::from(r / 4)];
        self.seen[f] |= r == register::ID && !absent(value);
        value
    }

    fn write(&mut self, at: Place, r: u16, value: u32) {
        self.step();
        assert!(r.is_multiple_of(4) && r < 256, "a write at {r:#x}");
        let f = usize::from(at.number());
        assert!(f < FUNCTIONS, "a write to a function that isn't there");
        let i = usize::from(r / 4);
        let old = self.space[f][i];
        self.space[f][i] = match r {
            register::COMMAND => {
                self.command[f] = value;
                assert!(
                    value & command::MEMORY == 0 || self.rom_off[f],
                    "its ROM may answer with its BARs"
                );
                let stuck = match self.wrong & NO_MEMORY {
                    0 => 0,
                    _ => command::MEMORY,
                };
                (old & 0xffff_0000) | (value & 0xffff & !stuck)
            }
            // A BAR.
            0x10..=0x27 => stays(self.bars[f][i - 4], old, value),
            register::ROM => {
                assert_eq!(value, 0, "a ROM gets an address");
                self.rom_off[f] = true;
                u32::from(self.wrong & ROM_STAYS != 0)
            }
            // MSI-X: the control's top two bits.
            _ if self.controls[f].0 == Some(r) => {
                self.msix[f] = value;
                (old & 0x3fff_ffff) | (value & 0xc000_0000)
            }
            // The PCI Express device control.
            _ if self.controls[f].1 == Some(r) => {
                assert!(self.off(f), "a reset of a function that is on");
                assert_ne!(value & 1 << 15, 0, "another write there");
                self.gone[f] = self.reset_looks;
                self.command[f] = 0;
                self.rom_off[f] = false;
                self.space[f][1] &= 0xffff_0000;
                for b in 0..BARS {
                    self.space[f][4 + b] = stays(self.bars[f][b], self.space[f][4 + b], 0);
                }
                old
            }
            // The scan turns MSI and MSI-X off, before it is known here
            // where they are.
            _ => {
                assert_eq!(value, 0, "a write at {r:#x}");
                old & 0x3fff_ffff
            }
        };
    }
}

impl Machine for Bus<'_> {
    type Fatal = core::convert::Infallible;

    fn revoke_registers(&mut self, unit: usize) -> Result<(), Self::Fatal> {
        let (f, ..) = self.units[unit].expect("the unit's function");
        assert!(
            self.off(f),
            "registers are revoked from a device that is on"
        );
        // A driver that still runs must not meet a BAR that is off.
        assert!(!self.device[unit] || self.command[f] & command::MEMORY != 0);
        Ok(())
    }

    fn end_device(&mut self, unit: usize) -> Result<(), Self::Fatal> {
        let (f, ..) = self.units[unit].expect("the unit's function");
        assert!(self.off(f), "a device ends that is on");
        self.device[unit] = false;
        Ok(())
    }

    fn make_device(&mut self, unit: usize, vectors: u8) -> Result<Option<Device>, Self::Fatal> {
        let (f, ..) = self.units[unit].expect("the unit's function");
        assert!(vectors <= 3 && !self.device[unit], "a device made twice");
        assert_eq!(self.command[f], command::OFF, "a device made too early");
        if self.wrong & NO_DEVICE != 0 {
            return Ok(None);
        }
        self.device[unit] = true;
        Ok(Some(Device {
            doorbell: DOORBELL,
            data: DATA,
            translated: true,
        }))
    }

    fn read_table(&mut self, unit: usize, offset: u32) -> u32 {
        self.step();
        let word = self.table_word(unit, offset);
        let lie = u32::from(self.wrong & TABLES_LIE != 0);
        self.table[unit].get(word).map_or(0, |v| v ^ lie)
    }

    fn write_table(&mut self, unit: usize, offset: u32, value: u32) {
        self.step();
        let word = self.table_word(unit, offset);
        if let Some(v) = self.table[unit].get_mut(word) {
            *v = value;
        }
    }
}

impl Sleep for Bus<'_> {
    fn sleep_ms(&mut self, ms: u64) {
        self.slept += ms;
    }
}

impl Bus<'_> {
    /// The word of a unit's table at `offset` in its BAR.
    fn table_word(&self, unit: usize, offset: u32) -> usize {
        let (f, start, entries) = self.units[unit].expect("the unit's function");
        assert_eq!(
            self.command[f],
            command::OFF | command::MEMORY,
            "the table is touched while its BAR is off, or its device on"
        );
        assert!(self.device[unit] && offset.is_multiple_of(4));
        let word = offset.checked_sub(start).expect("before the table") / 4;
        assert!(word < 4 * entries, "past the table");
        word as usize
    }
}

/// Runs the driver's logic over the bus that `data` describes (module docs).
pub fn run(data: &[u8]) -> Outcome {
    let data = &data[..data.len().min(FIXED + 8 * CHANGES)];
    let mut out = Outcome::default();
    let mut bus = Bus::new(data);

    let again = bus.wrong & LATE != 0;
    let scan = scan(&mut bus, again);
    assert!(bus.accesses <= MAX_ACCESSES, "a scan without a bound");
    assert!(
        bus.slept <= LOOK_MS * LOOKS as u64,
        "a wait without a bound"
    );
    let seen = (0..FUNCTIONS).filter(|&f| bus.seen[f]);
    assert_eq!(scan.functions().count() + scan.dropped(), seen.count());
    for f in (0..FUNCTIONS).filter(|&f| bus.seen[f]) {
        assert_eq!(bus.command[f], command::OFF, "a function left on");
    }
    let mut units = Units::new();
    for f in scan.functions() {
        let at = usize::from(f.place().number());
        bus.controls[at] = (f.msix().map(|x| x.capability), f.reset);
        out.faults[out.found] = f.fault();
        out.found += 1;
        if let (None, Some(x)) = (f.fault(), f.msix()) {
            assert!(f.bar(x.table.0).is_none() && f.bar(x.pending.0).is_none());
            assert!((1..=3).contains(&f.vectors()));
        }
        // The first eight get a role.
        let unit = units.iter().count();
        if f.is_endpoint() && units.add(unit as u32 + 1, *f).is_ok() {
            let table = f.msix().map_or((0, 0), |x| (x.table.1, x.entries));
            bus.units[unit] = Some((at, table.0, table.1));
        }
    }

    // The places.
    let size = data.get(FIXED - 3).map_or(24, |o| 12 + o % 13);
    let window = Window::new(u64::from(WINDOW_BUS), 1 << size).expect("a window");
    let plan = units.place(window);
    let mut end = 0;
    for step in plan.steps() {
        let (start, after) = next(end, step.bits).expect("an address");
        assert_eq!((step.offset, start), (end, end), "a gap, or an overlap");
        assert!(after <= window.size(), "past the window");
        end = after;
    }
    let mut placed = 0;
    for u in units.iter() {
        for (i, bar) in u.function().bars().iter().enumerate() {
            let Bar::Memory(m) = bar else { continue };
            let mut steps = plan.steps().iter();
            let step = steps.find(|s| (s.unit as usize, s.bar as usize) == (u.index(), i));
            assert_eq!(step.is_some(), u.function().fault().is_none());
            let at = step.map(|s| WINDOW_BUS + s.offset as u32);
            assert_eq!(m.address, at, "another address than the plan's");
            placed += usize::from(step.is_some());
        }
    }
    assert_eq!(placed, plan.steps().len());
    let no_room = |u: &&crate::Unit| u.function().fault() == Some(Fault::NoRoom);
    out.unplaced = units.iter().filter(no_room).count();

    // Two drivers, one after the other.
    let before = bus.accesses;
    let roles = units.iter().count();
    for n in 0..roles {
        let u = units.by_role(n as u32 + 1).expect("the unit");
        for owner in [1, 2] {
            let r = u.open(&mut bus, owner);
            assert!(u.check(3 - owner).is_err(), "two have one function");
            assert_eq!(u.check(owner).is_ok(), r.is_ok());
            assert_eq!(bus.device[n], r.is_ok(), "a device without a driver");
            if owner == 1 {
                out.opens[n] = Some(match r {
                    Ok(_) => Ok(()),
                    Err(OpenError::Failed(e)) => Err(e),
                    Err(OpenError::Fatal(e)) => match e {},
                });
            }
            let (at, ..) = bus.units[n].expect("the unit's function");
            if r.is_ok() {
                assert_eq!(bus.command[at], command::OFF | command::MEMORY);
                assert_eq!(u.bus_master(&mut bus, owner, true), Ok(()));
                assert_ne!(bus.command[at] & command::MASTER, 0);
                let withheld = |i| u.function().msix().is_some_and(|x| x.withholds(i));
                for i in (0..=BARS as u8).filter(|&i| withheld(i)) {
                    assert!(u.bar(owner, i).is_err(), "the table's BAR was given");
                }
            } else {
                assert_eq!(bus.command[at], command::OFF, "a failed one left on");
                assert!(u.bus_master(&mut bus, owner, true).is_err());
            }
        }
    }
    // One access more or less may change what a function says, so the count
    // of those that don't confirm it isn't held to anything but its bound.
    let slept = bus.slept;
    for _ in 0..2 {
        assert!(units.stop(&mut bus) as usize <= roles);
        for n in 0..roles {
            let u = units.by_role(n as u32 + 1).expect("the unit");
            let why = match u.function().fault() {
                Some(_) => Failure::Unusable,
                None => Failure::Stopped,
            };
            out.refused |= why == Failure::Stopped;
            assert_eq!(u.open(&mut bus, 3), Err(OpenError::Failed(why)));
        }
    }
    assert_eq!(bus.slept, slept, "a stop waits");
    // Each open and each stop has a bound: 2,048 entries of the table, 100
    // looks after a reset, and a few registers.
    let each = 2048 + 2 * 100 + 200;
    assert!(bus.accesses - before <= 3 * UNITS * each, "no bound");
    for u in units.iter() {
        let (at, ..) = bus.units[u.index()].expect("the unit's function");
        // One that didn't come back from its reset has every bit at 0.
        let on = bus.command[at] & !command::NO_INTX;
        assert_eq!(on, 0, "left on by a stop");
        assert!(bus.off(at));
        assert!((1..=3).all(|owner| u.check(owner).is_err()));
    }
    out
}
