// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The scan of one bus.
//!
//! [`scan`] first goes over every function of the bus and turns it off: no
//! memory decoding, no I/O decoding, no bus mastering, no INTx, no MSI and
//! no MSI-X. So nothing that the firmware or an earlier run left goes on.
//! Each function's header and capabilities are read once on that way, into
//! private memory. Only then, with every function off, are BARs sized.

use crate::{
    BARS, Bar, Config, Fault, Memory, Msix, Place, bars,
    config::{absent, command, register},
};

/// Most functions that are kept. Any more are turned off and counted.
pub const MAX_FUNCTIONS: usize = 32;

/// Most accesses that a scan makes: for each of 256 functions, its ID, its
/// command, the rest of its header and capabilities, and one write for each
/// capability; and for each one kept, three for each BAR.
pub const MAX_ACCESSES: usize = 256 * (2 + REGISTERS - 1 + CAPABILITIES) + MAX_FUNCTIONS * BARS * 3;

/// The registers of a header and its capabilities: 256 octets.
const REGISTERS: usize = 64;
/// Most capabilities: they start at 0x40, on a multiple of 4.
const CAPABILITIES: usize = 48;
const FIRST_CAPABILITY: u16 = 0x40;

/// The capabilities that matter here.
const MSI: u8 = 0x05;
const PCI_EXPRESS: u8 = 0x10;
const MSIX: u8 = 0x11;

/// A function's first 256 octets, read once.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Snapshot([u32; REGISTERS]);

impl Snapshot {
    fn read<C: Config>(c: &mut C, at: Place, id: u32) -> Snapshot {
        let mut out = [0; REGISTERS];
        for (i, word) in out.iter_mut().enumerate() {
            *word = match i {
                0 => id,
                _ => c.read(at, 4 * i as u16),
            };
        }
        Snapshot(out)
    }

    /// A register of it. Those past it read as all ones, as absent ones do.
    pub(crate) fn get(&self, register: u16) -> u32 {
        let i = usize::from(register / 4);
        self.0.get(i).copied().unwrap_or(u32::MAX)
    }

    /// Whether `octets` octets from `register` lie in it.
    fn holds(register: u16, octets: u16) -> bool {
        usize::from(register) + usize::from(octets) <= 4 * REGISTERS
    }

    fn header(&self) -> u8 {
        (self.get(register::HEADER) >> 16) as u8 & 0x7f
    }

    fn more_functions(&self) -> bool {
        self.get(register::HEADER) & 1 << 23 != 0
    }

    /// Calls `f` with each capability's ID and register, until the list
    /// ends or breaks. Each place is visited once at most, so the walk has
    /// [`CAPABILITIES`] steps at most.
    fn capabilities(&self, mut f: impl FnMut(u8, u16)) -> Result<(), Fault> {
        // Whether there is a list, in the status.
        if self.get(register::COMMAND) & 1 << 20 == 0 {
            return Ok(());
        }
        let mut seen = 0u64;
        // The low two bits of each pointer are reserved.
        let mut at = self.get(register::CAPABILITIES) as u16 & 0xfc;
        while at != 0 {
            if at < FIRST_CAPABILITY {
                return Err(Fault::CapabilityPlace);
            }
            let bit = 1 << (at / 4);
            if seen & bit != 0 {
                return Err(Fault::CapabilityLoop);
            }
            seen |= bit;
            let head = self.get(at);
            f(head as u8, at);
            at = (head >> 8) as u16 & 0xfc;
        }
        Ok(())
    }
}

/// What a function says it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ids {
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem: u16,
    /// Base class, subclass and programming interface, in bits 16 to 23, 8
    /// to 15 and 0 to 7.
    pub class: u32,
    pub revision: u8,
}

/// A function, as the scan found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub(crate) place: Place,
    pub(crate) id: u32,
    pub(crate) ids: Ids,
    pub(crate) bars: [Bar; BARS],
    pub(crate) msix: Option<Msix>,
    /// The PCI Express capability's device control, where it offers a
    /// function-level reset.
    pub(crate) reset: Option<u16>,
    pub(crate) fault: Option<Fault>,
}

impl Function {
    pub fn place(&self) -> Place {
        self.place
    }

    pub fn ids(&self) -> Ids {
        self.ids
    }

    /// Whether it is an endpoint, which the device manager is told of, and
    /// no bridge.
    pub fn is_endpoint(&self) -> bool {
        !matches!(self.fault, Some(Fault::Header(_)))
    }

    /// Why it can't be used, if it can't.
    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    /// Its BARs, also those that its driver never gets.
    pub fn bars(&self) -> &[Bar; BARS] {
        &self.bars
    }

    pub fn msix(&self) -> Option<Msix> {
        self.msix
    }

    /// Whether it offers a function-level reset.
    pub fn resets(&self) -> bool {
        self.reset.is_some()
    }

    /// How many interrupts its driver gets.
    pub fn vectors(&self) -> u8 {
        self.msix.map_or(0, |m| m.vectors())
    }

    /// The BAR of that number, if its driver may have it: a memory BAR that
    /// holds neither the MSI-X table nor its pending bits.
    pub fn bar(&self, index: u8) -> Option<Memory> {
        match self.bars.get(usize::from(index)) {
            Some(Bar::Memory(m)) if !self.withheld(index) => Some(*m),
            _ => None,
        }
    }

    fn withheld(&self, index: u8) -> bool {
        self.msix.is_some_and(|m| m.withholds(index))
    }

    /// Whether its driver has any registers at all. One that keeps them all
    /// in the BAR of its MSI-X table has none, which the log should say.
    pub fn has_registers(&self) -> bool {
        (0..BARS as u8).any(|i| self.bar(i).is_some())
    }
}

/// What a scan found.
#[derive(Clone, Debug)]
pub struct Scan {
    functions: [Option<Function>; MAX_FUNCTIONS],
    found: usize,
}

impl Scan {
    /// The functions kept, in the order of their places, which is the order
    /// of their requester IDs.
    pub fn functions(&self) -> impl Iterator<Item = &Function> {
        self.functions.iter().flatten()
    }

    /// How many functions the bus has beyond those that were kept. They are
    /// off.
    pub fn dropped(&self) -> usize {
        self.found.saturating_sub(MAX_FUNCTIONS)
    }
}

/// Turns every function of the bus off, and reads what each is (this
/// module's own text).
pub fn scan<C: Config>(c: &mut C) -> Scan {
    let mut out = Scan {
        functions: [None; MAX_FUNCTIONS],
        found: 0,
    };
    let mut snapshots = [Snapshot([0; REGISTERS]); MAX_FUNCTIONS];
    for device in 0..32 {
        for function in 0..8 {
            let Some(at) = Place::new(device, function) else {
                break;
            };
            let Some((found, snapshot)) = turn_off(c, at) else {
                // A device has a function 0, or it isn't there.
                if function == 0 {
                    break;
                }
                continue;
            };
            let places = (out.functions.get_mut(out.found)).zip(snapshots.get_mut(out.found));
            if let Some((f, s)) = places {
                *f = Some(found);
                *s = snapshot;
            }
            out.found += 1;
            if function == 0 && !snapshot.more_functions() {
                break;
            }
        }
    }
    for (function, snapshot) in out.functions.iter_mut().flatten().zip(&snapshots) {
        if function.fault.is_none() {
            function.fault = measure(c, function, snapshot).err();
        }
    }
    out
}

/// Turns a function off, if it is there, and reads it.
fn turn_off<C: Config>(c: &mut C, at: Place) -> Option<(Function, Snapshot)> {
    let id = c.read(at, register::ID);
    if absent(id) {
        return None;
    }
    // The next read shows that it got there.
    c.write(at, register::COMMAND, command::OFF);
    let s = Snapshot::read(c, at, id);
    let header = s.header();
    let class = s.get(register::CLASS);
    let subsystem = s.get(register::SUBSYSTEM);
    let mut f = Function {
        place: at,
        id,
        ids: Ids {
            vendor: id as u16,
            device: (id >> 16) as u16,
            subsystem_vendor: subsystem as u16,
            subsystem: (subsystem >> 16) as u16,
            class: class >> 8,
            revision: class as u8,
        },
        bars: [Bar::Absent; BARS],
        msix: None,
        reset: None,
        fault: (header != 0).then_some(Fault::Header(header)),
    };
    // Headers of the types that exist but 0 and 1 keep their list
    // elsewhere.
    if header > 1 {
        return Some((f, s));
    }
    let mut msix = None;
    let mut express = None;
    let mut wrong = None;
    let walk = s.capabilities(|id, at_register| {
        let (seen, octets) = match id {
            MSI => {
                c.write(at, at_register, 0);
                return;
            }
            // MSI-X goes off also where the rest of it makes no sense.
            MSIX => {
                c.write(at, at_register, 0);
                (&mut msix, 12)
            }
            PCI_EXPRESS => (&mut express, 12),
            _ => return,
        };
        if seen.replace(at_register).is_some() {
            wrong.get_or_insert(Fault::CapabilityTwice);
        } else if !Snapshot::holds(at_register, octets) {
            wrong.get_or_insert(Fault::CapabilityPlace);
        }
    });
    f.fault = f.fault.or(walk.err()).or(wrong);
    if f.fault.is_none() {
        f.msix = msix.map(|m| Msix::read(&s, m));
        // Bit 28 of the device capabilities offers the reset, and the device
        // control after them starts one.
        f.reset = express
            .filter(|&e| s.get(e + 4) & 1 << 28 != 0)
            .map(|e| e + 8);
    }
    Some((f, s))
}

/// Sizes a function's BARs, once every function is off, and checks where its
/// MSI-X table lies.
fn measure<C: Config>(c: &mut C, f: &mut Function, s: &Snapshot) -> Result<(), Fault> {
    f.bars = bars::size(c, f.place, s)?;
    f.msix.map_or(Ok(()), |m| m.check(&f.bars))
}
