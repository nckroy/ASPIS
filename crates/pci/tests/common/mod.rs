// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of a bus and of the PCIe driver's machine.
//!
//! The model's functions begin as QEMU 11.1.3's own
//! (`aspis_pci::fuzz::QEMU`), with the bits of them that a write changes
//! there.
//!
//! The machine keeps the rules of the hardware and of ADR 0075, and panics
//! when the driver breaks one. It counts every step, and gives up after
//! 1,000,000.
#![allow(dead_code)]

use std::collections::BTreeMap;

use aspis_pci::config::{command, register};
use aspis_pci::fuzz::QEMU;
use aspis_pci::node::Kept;
use aspis_pci::unit::Device;
use aspis_pci::{Bar, Config, Machine, Place, Plan, Sleep, Units};
use kmem::untyped::{ObjectType, Untyped};

pub const DOORBELL: u64 = 0xf_e040;
pub const DATA: u32 = 0x40;
/// The window that the tests use, for the processor. The bus's is another.
pub const WINDOW_CPU: u64 = 0x1000_0000;
pub const WINDOW_BUS: u32 = 0x8000_0000;

/// xorshift64*.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }
}

/// `n` runs per change, times `KSCHED_RUNS_SCALE` if it is set, as the
/// nightly workflow sets it for every seeded test.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    n.saturating_mul(scale)
}

/// One function.
#[derive(Clone, Debug)]
pub struct Model {
    pub registers: [u32; 64],
    /// The bits that a write changes.
    pub writable: [u32; 64],
    /// The device control of a function that can be reset, and how many
    /// looks it takes to come back.
    pub reset: Option<(u16, u32)>,
    gone: u32,
    /// What its ID reads as while it comes back.
    returning: u32,
    /// What its registers are after a reset.
    fresh: [u32; 64],
    /// Reads of each register.
    pub reads: [u32; 64],
    /// Registers whose value changes to this after their first read.
    pub later: Vec<(u16, u32)>,
}

impl Model {
    /// A function with no BARs and no capabilities.
    pub fn plain(id: u32) -> Model {
        let mut m = Model {
            registers: [0; 64],
            writable: [0; 64],
            reset: None,
            gone: 0,
            returning: u32::MAX,
            fresh: [0; 64],
            reads: [0; 64],
            later: Vec::new(),
        };
        m.set(register::ID, id);
        m.set(register::SUBSYSTEM, 0x1100_1af4);
        // The status half's bits are cleared by ones, which nothing here
        // writes.
        m.writable[1] = 0x507;
        // An expansion ROM of 64 KiB.
        m.writable[0x30 / 4] = 0xffff_0001;
        m
    }

    /// QEMU's function of device `n`.
    pub fn qemu(n: usize) -> Model {
        let mut m = Model::plain(0);
        m.registers = QEMU[n];
        if n > 0 {
            m.writable[0x98 / 4] = 0xc000_0000;
            m.bar(1, 4096, 0);
            m.bar(4, 16384, 0xc);
        }
        m.settle()
    }

    /// A function with an MSI-X table of `entries` in BAR `table`.
    pub fn with_msix(table: u8, entries: u32) -> Model {
        let mut m = Model::plain(0x1234_1af4);
        m.set(register::COMMAND, 0x0010_0000);
        m.set(register::CAPABILITIES, 0x40);
        m.set(0x40, 0x11 | (entries - 1) << 16);
        m.writable[0x40 / 4] = 0xc000_0000;
        m.set(0x44, u32::from(table));
        m.set(0x48, u32::from(table) | (entries * 16));
        m
    }

    /// Adds a PCI Express capability that offers a reset, at 0xb0.
    pub fn with_reset(mut self, looks: u32) -> Model {
        self.set(0xb0, 0x10 | u32::from(self.registers[13] as u8) << 8);
        self.set(register::CAPABILITIES, 0xb0);
        self.set(0xb4, 1 << 28);
        self.set(0xb8, 0x0000_2810);
        self.reset = Some((0xb8, looks));
        self.settle()
    }

    pub fn set(&mut self, r: u16, v: u32) {
        self.registers[usize::from(r / 4)] = v;
    }

    /// Gives it a memory BAR of `size` octets, whose low bits are `kind`.
    pub fn bar(&mut self, index: usize, size: u64, kind: u32) {
        let mask = size.wrapping_neg();
        self.registers[4 + index] = kind;
        self.writable[4 + index] = mask as u32 & !0xf;
        if kind & 4 != 0 {
            self.writable[5 + index] = (mask >> 32) as u32;
        }
    }

    /// It is in a reset, and comes back after `looks` of them. Until then
    /// its ID reads as `id`.
    pub fn away(mut self, looks: u32, id: u32) -> Model {
        (self.gone, self.returning) = (looks, id);
        self
    }

    /// After its next reset it is another function.
    pub fn becomes(&mut self, id: u32) {
        self.fresh[0] = id;
    }

    /// What it is now is what a reset makes of it.
    pub fn settle(mut self) -> Model {
        self.fresh = self.registers;
        self
    }

    pub fn get(&self, r: u16) -> u32 {
        self.registers[usize::from(r / 4)]
    }

    fn header(&self) -> u32 {
        self.get(register::HEADER) >> 16 & 0x7f
    }

    pub fn on(&self) -> bool {
        self.get(register::COMMAND) & 0x7 != 0
    }
}

/// The bus and the machine.
#[derive(Default)]
pub struct Bus {
    pub functions: BTreeMap<u8, Model>,
    /// Each unit's place, and its MSI-X capability and its table's BAR.
    pub units: Vec<(Place, Option<(u16, u8)>)>,
    /// Where each device memory object lies, by unit and BAR.
    pub objects: BTreeMap<(u8, u8), u64>,
    /// The units whose drivers have copies of registers.
    pub copies: Vec<bool>,
    pub devices: Vec<Option<u8>>,
    pub tables: BTreeMap<(usize, u32), u32>,
    /// What happened, in words.
    pub log: Vec<String>,
    pub accesses: usize,
    pub slept: u64,
    /// The next devices that can't be made.
    pub no_device: u32,
    /// The unit whose registers can't be revoked.
    pub no_revoke: Option<usize>,
    /// The unit whose device doesn't turn off, whatever the driver writes.
    pub stays_on: Option<usize>,
    /// A table that doesn't hold what is written.
    pub table_lies: bool,
    /// Whether interrupts go through a translation object of their own.
    pub its: bool,
}

impl Bus {
    pub fn new(functions: impl IntoIterator<Item = (u8, Model)>) -> Bus {
        Bus {
            functions: functions.into_iter().collect(),
            its: true,
            ..Bus::default()
        }
    }

    /// The bus of `cargo xtask`'s machine.
    pub fn qemu() -> Bus {
        Bus::new((0..4).map(|n| ((n as u8) << 3, Model::qemu(n))))
    }

    /// Makes the objects of a plan as the kernel does, in its order, from an
    /// untyped piece of `size` octets.
    pub fn make_objects(&mut self, units: &Units, plan: &Plan, size: u64) {
        let bits = size.trailing_zeros() as u8;
        let mut window = Untyped::new(WINDOW_CPU, bits, true).unwrap();
        for s in plan.steps() {
            let at = window.retype(ObjectType::DeviceMemory(s.bits), 1).unwrap();
            assert_eq!(at, WINDOW_CPU + s.offset, "the kernel puts it elsewhere");
            assert!(self.objects.insert((s.unit, s.bar), at).is_none());
        }
        for u in units.iter() {
            let f = u.function();
            assert_eq!(u.index(), self.units.len());
            self.units
                .push((f.place(), f.msix().map(|x| (x.capability, x.table.0))));
            self.copies.push(false);
            self.devices.push(None);
            if f.fault().is_some() {
                continue;
            }
            for (i, bar) in f.bars().iter().enumerate() {
                let Bar::Memory(m) = bar else { continue };
                // The object of each BAR lies where the BAR is to point.
                let object = self.objects[&(u.index() as u8, i as u8)];
                let address = u64::from(m.address.unwrap() - WINDOW_BUS);
                assert_eq!(object - WINDOW_CPU, address);
                assert_eq!(address % m.size, 0);
            }
        }
    }

    /// What the driver keeps for its units, each with its unit.
    pub fn kept(&self) -> Vec<(usize, Kept)> {
        let bars = self.objects.keys();
        let mut all: Vec<_> = bars.map(|&(u, b)| (u.into(), Kept::Bar(b))).collect();
        for (unit, vectors) in self.devices.iter().enumerate() {
            let Some(vectors) = *vectors else { continue };
            all.push((unit, Kept::Device));
            if self.its {
                all.push((unit, Kept::Translation));
            }
            all.extend((0..vectors).map(|v| (unit, Kept::Handler(v))));
        }
        all
    }

    fn step(&mut self) {
        self.accesses += 1;
        assert!(self.accesses <= 1_000_000, "the driver never ends");
    }

    pub fn unit(&self, unit: usize) -> &Model {
        &self.functions[&self.units[unit].0.number()]
    }

    /// Whether the device of a unit may be sending anything.
    fn quiet(&self, unit: usize) -> bool {
        let m = self.unit(unit);
        let msix = self.units[unit].1.map_or(0, |(at, _)| m.get(at));
        m.get(register::COMMAND) & command::MASTER == 0 && msix >> 31 == 0
    }

    pub fn everything_is_off(&self) -> bool {
        (0..self.units.len()).all(|u| self.quiet(u)) && !self.functions.values().any(Model::on)
    }

    /// What happened since the last call.
    pub fn happened(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}

impl Config for Bus {
    fn read(&mut self, at: Place, r: u16) -> u32 {
        self.step();
        assert!(r.is_multiple_of(4) && r < 4096);
        let Some(m) = self.functions.get_mut(&at.number()) else {
            return u32::MAX;
        };
        if m.gone > 0 {
            m.gone -= 1;
            return if r == register::ID {
                m.returning
            } else {
                u32::MAX
            };
        }
        let i = usize::from(r / 4);
        let Some(&v) = m.registers.get(i) else {
            return 0;
        };
        m.reads[i] += 1;
        if let Some(n) = m.later.iter().position(|l| l.0 == r) {
            m.registers[i] = m.later.remove(n).1;
        }
        v
    }

    fn write(&mut self, at: Place, r: u16, value: u32) {
        self.step();
        assert!(r.is_multiple_of(4) && r < 256);
        self.log
            .push(format!("{}: {r:#04x} = {value:#x}", at.device()));
        let m = self.functions.get_mut(&at.number()).unwrap();
        let i = usize::from(r / 4);
        if let Some((control, looks)) = m.reset
            && control == r
            && value & 1 << 15 != 0
        {
            m.registers = m.fresh;
            m.gone = looks;
            return;
        }
        let writable = m.writable[i];
        let decoded = m.get(register::COMMAND) & command::MEMORY != 0;
        m.registers[i] = m.registers[i] & !writable | value & writable;
        // Whatever answers with the BARs must be where the plan put it.
        let rom = m.header() == 0 && m.get(register::ROM) & 1 != 0;
        let decodes = m.get(register::COMMAND) & command::MEMORY != 0;
        assert!(decoded || !decodes || !rom, "its ROM answers");
    }
}

impl Machine for Bus {
    type Fatal = &'static str;

    fn revoke_registers(&mut self, unit: usize) -> Result<(), Self::Fatal> {
        self.log.push(format!("revoke {unit}"));
        let stays = self.stays_on == Some(unit);
        assert!(stays || self.quiet(unit), "its registers go while it is on");
        // A load of the old driver's must not meet a BAR that is off.
        if self.copies[unit] {
            assert_ne!(self.unit(unit).get(register::COMMAND) & command::MEMORY, 0);
        }
        if self.no_revoke == Some(unit) {
            return Err("no revoke");
        }
        self.copies[unit] = false;
        Ok(())
    }

    fn end_device(&mut self, unit: usize) -> Result<(), Self::Fatal> {
        self.log.push(format!("end {unit}"));
        assert!(self.quiet(unit), "its device ends while it is on");
        assert!(!self.copies[unit], "its device ends before its registers");
        self.devices[unit] = None;
        Ok(())
    }

    fn make_device(&mut self, unit: usize, vectors: u8) -> Result<Option<Device>, Self::Fatal> {
        self.log.push(format!("make {unit} with {vectors}"));
        assert!(self.devices[unit].is_none() && !self.unit(unit).on());
        if self.no_device > 0 {
            self.no_device -= 1;
            return Ok(None);
        }
        self.devices[unit] = Some(vectors);
        Ok(Some(Device {
            doorbell: DOORBELL,
            data: DATA,
            translated: self.its,
        }))
    }

    fn read_table(&mut self, unit: usize, offset: u32) -> u32 {
        self.step();
        self.reach(unit, offset);
        let v = self.tables.get(&(unit, offset)).copied().unwrap_or(0);
        v ^ u32::from(self.table_lies)
    }

    fn write_table(&mut self, unit: usize, offset: u32, value: u32) {
        self.step();
        self.reach(unit, offset);
        self.tables.insert((unit, offset), value);
    }
}

impl Sleep for Bus {
    fn sleep_ms(&mut self, ms: u64) {
        self.log.push(format!("sleep {ms}"));
        self.slept += ms;
    }
}

impl Bus {
    /// An access through the object of the table's BAR gets there only when
    /// the BAR answers, at that object.
    fn reach(&self, unit: usize, offset: u32) {
        let (_, bar) = self.units[unit].1.expect("it has a table");
        let object = self.objects[&(unit as u8, bar)];
        let m = self.unit(unit);
        assert_ne!(m.get(register::COMMAND) & command::MEMORY, 0, "it is off");
        let address = m.registers[4 + usize::from(bar)] & !0xf;
        assert_eq!(u64::from(address - WINDOW_BUS), object - WINDOW_CPU);
        assert!(offset.is_multiple_of(4) && offset < 1 << 20);
    }
}
