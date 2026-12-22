// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The scan of one bus.
//!
//! [`scan`] first goes over all 256 places of the bus and turns off each
//! function that answers: no memory decoding, no I/O decoding, no bus
//! mastering and no INTx. So nothing that the firmware or an earlier run
//! left goes on. Whether a device has more functions than one is its own
//! word, so that decides only which functions are kept, never which are
//! turned off.
//!
//! A function that is coming back from a reset is looked at again, for as
//! long as a reset may take ([`scan`]'s own text).
//!
//! Then each function's header and capabilities are read once, into private
//! memory, and its MSI, its MSI-X and its expansion ROM go off as well. Only
//! then, with every function off, are BARs sized.

use crate::{
    BARS, Bar, Config, Fault, Memory, Msix, Place, Sleep, bars,
    config::{absent, command, register, returning},
    unit::{RESET_MS, RESET_POLL_MS, RESET_POLLS},
};

/// Most functions that are kept. Any more are turned off and counted.
pub const MAX_FUNCTIONS: usize = 32;

/// The places of a bus.
const PLACES: usize = 256;

/// Between two looks at the functions that are coming back from a reset, in
/// milliseconds, and how many looks there are: together as long as an
/// `open` waits for one function.
pub const LOOK_MS: u64 = 100;
pub const LOOKS: usize = 11;
const _: () = assert!(LOOK_MS * LOOKS as u64 == RESET_MS + RESET_POLL_MS * RESET_POLLS as u64);

/// Most accesses that a scan makes: for each place, its ID at each look, its
/// command, the rest of its header and capabilities, its ROM, and one write
/// for each capability; and for each function kept, three for each BAR.
pub const MAX_ACCESSES: usize =
    PLACES * (1 + LOOKS + 1 + REGISTERS - 1 + 1 + CAPABILITIES) + MAX_FUNCTIONS * BARS * 3;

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

    /// How much of the window its BARs take, in octets.
    pub(crate) fn octets(&self) -> u64 {
        let size = |bar: &Bar| match bar {
            Bar::Memory(m) => 1 << m.bits(),
            _ => 0,
        };
        self.bars.iter().map(size).sum()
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
    dropped: usize,
}

impl Scan {
    /// The functions kept, in the order of their places, which is the order
    /// of their requester IDs.
    pub fn functions(&self) -> impl Iterator<Item = &Function> {
        self.functions.iter().flatten()
    }

    /// How many functions answered and weren't kept: those past
    /// [`MAX_FUNCTIONS`], and those of a device whose function 0 isn't there
    /// or says that it is the only one. They are off.
    pub fn dropped(&self) -> usize {
        self.dropped
    }
}

/// Turns every function of the bus off, and reads what each is (this
/// module's own text).
///
/// `again` says that an earlier run of the driver may have ended while it
/// reset a function, which then answers as if it weren't there. Such a scan
/// looks at every empty place again, and so takes [`LOOKS`] times
/// [`LOOK_MS`], 1.1 seconds, on every bus with an empty place. Without it,
/// only a function that says that it is coming back is looked at again.
pub fn scan<C: Config + Sleep>(c: &mut C, again: bool) -> Scan {
    let ids = turn_off(c, again);
    let mut out = Scan {
        functions: [None; MAX_FUNCTIONS],
        dropped: 0,
    };
    let mut snapshots = [Snapshot([0; REGISTERS]); MAX_FUNCTIONS];
    let mut kept = 0;
    // Whether the device's function 0 says that there are more.
    let mut more = false;
    for (at, &id) in places().zip(&ids) {
        if at.function() == 0 {
            more = false;
        }
        if absent(id) {
            continue;
        }
        let (found, snapshot) = read(c, at, id);
        let keep = at.function() == 0 || more;
        if at.function() == 0 {
            more = snapshot.more_functions();
        }
        let free = (out.functions.get_mut(kept)).zip(snapshots.get_mut(kept));
        match free.filter(|_| keep) {
            Some((f, s)) => {
                *f = Some(found);
                *s = snapshot;
                kept += 1;
            }
            None => out.dropped += 1,
        }
    }
    for (function, snapshot) in out.functions.iter_mut().flatten().zip(&snapshots) {
        if function.fault.is_none() {
            function.fault = measure(c, function, snapshot).err();
        }
    }
    out
}

/// Every place of the bus, in order.
fn places() -> impl Iterator<Item = Place> {
    (0..=u8::MAX).map(Place::from_number)
}

/// Turns off every function that answers, and returns the ID of each place.
/// A device of one function may answer at all eight of its places. Then it
/// is turned off eight times, which does no harm.
fn turn_off<C: Config + Sleep>(c: &mut C, again: bool) -> [u32; PLACES] {
    let mut ids = [u32::MAX; PLACES];
    let look = |c: &mut C, at, id: &mut u32| {
        *id = c.read(at, register::ID);
        if !absent(*id) {
            // The next read shows that it got there.
            c.write(at, register::COMMAND, command::OFF);
        }
    };
    for (at, id) in places().zip(&mut ids) {
        look(c, at, id);
    }
    // One wait for the whole bus, so that no device can make it longer.
    let mut waits = [false; PLACES];
    for (wait, &id) in waits.iter_mut().zip(&ids) {
        *wait = returning(id) || (again && absent(id));
    }
    for _ in 0..LOOKS {
        if !waits.contains(&true) {
            break;
        }
        c.sleep_ms(LOOK_MS);
        for ((at, id), wait) in places().zip(&mut ids).zip(&mut waits) {
            if *wait {
                look(c, at, id);
                *wait = absent(*id);
            }
        }
    }
    ids
}

/// Reads a function whose command is off, and turns the rest of it off.
fn read<C: Config>(c: &mut C, at: Place, id: u32) -> (Function, Snapshot) {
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
    match header {
        0 => c.write(at, register::ROM, 0),
        1 => c.write(at, register::BRIDGE_ROM, 0),
        // The other types that exist have no ROM, and keep their list
        // elsewhere.
        _ => return (f, s),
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
    (f, s)
}

/// Sizes a function's BARs, once every function is off, and checks where its
/// MSI-X table lies.
fn measure<C: Config>(c: &mut C, f: &mut Function, s: &Snapshot) -> Result<(), Fault> {
    f.bars = bars::size(c, f.place, s)?;
    f.msix.map_or(Ok(()), |m| m.check(&f.bars))
}
