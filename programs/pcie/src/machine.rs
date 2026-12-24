// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The machine, as `aspis-pci` asks for it: configuration space, the
//! capabilities that the driver keeps for each function, and the memory of
//! the MSI-X tables.
//!
//! **What is kept where.** Every object is made in a slot of the process's
//! root CNode, used there, and then moved into a CNode of the driver's own
//! (`aspis_pci::node` says why). Its descendants, the copies that drivers
//! got and the mappings, stay its descendants. The two pieces of untyped
//! memory of each unit stay in the root: at each `open` the unit's device is
//! made anew from them, and revoking them ends all of it.

use core::cell::Cell;
use core::fmt;

use aspis_driver::{Process, say, sleep_ms};
use aspis_pci::node::{Kept, RADIX, slot};
use aspis_pci::unit::Device as Made;
use aspis_pci::{BARS, Bar, Config, Machine, Msix, Place, Plan, Sleep, UNITS, Units, VECTORS};
use aspis_rt::interfaces::cnode::v1 as cnode;
use aspis_rt::interfaces::device::v1 as device;
use aspis_rt::interfaces::untyped::v1 as untyped;
use aspis_rt::kernel::{CNode, Device, DeviceMemory, Untyped};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Mmio;
use idl_rt::kernel::Slot;

/// Each unit's memory for its device: the kernel keeps the device's record
/// and the tables of its mappings there.
const DEVICE_BITS: u8 = 16;
/// Each unit's memory for its table of interrupts, where they go through the
/// ITS (Interrupt Translation Service).
const TABLE_BITS: u8 = 12;
/// The slots that a device is made in: its own, its interrupt translation
/// object's, and its handlers'. They follow each other.
const BENCH: usize = 2 + VECTORS;
/// The core that the interrupts go to, as `msi_alloc` takes a set of cores.
/// The drivers' threads run on it.
const CORE_0: u64 = 1 << 32;

/// Every right that a copy of a capability can have. The interface's stub
/// takes away those that a method doesn't give.
const ALL: cnode::types::Rights = cnode::types::Rights(
    cnode::types::Rights::READ.0
        | cnode::types::Rights::WRITE.0
        | cnode::types::Rights::GRANT.0
        | cnode::types::Rights::GRANT_REPLY.0,
);

/// What the driver can't go on after.
#[derive(Clone, Copy, Debug)]
pub enum Fatal {
    /// A capability couldn't be taken back.
    TakeBack(usize, Kept),
    /// The memory of this unit couldn't be taken back.
    Memory(usize),
    /// A new object couldn't be moved to its place.
    Move(usize, Kept),
}

impl fmt::Display for Fatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fatal::TakeBack(unit, what) => write!(f, "unit {unit}'s {what:?} can't be taken back"),
            Fatal::Memory(unit) => write!(f, "unit {unit}'s memory can't be taken back"),
            Fatal::Move(unit, what) => write!(f, "unit {unit}'s {what:?} has no place"),
        }
    }
}

/// The driver's own CNode.
#[derive(Clone, Copy, Debug)]
struct Node {
    /// Its capability's address, in the root.
    address: u64,
    node: CNode,
    root: CNode,
}

impl Node {
    fn new(p: &mut Process<'_, '_>) -> Node {
        let at = p.make(Object::CNode(RADIX));
        Node {
            address: at.address,
            node: CNode::from(Slot(at.address)),
            root: CNode::from(Slot(at.root)),
        }
    }

    /// Moves the capability at `from`, in the root, to its place.
    fn put(&self, unit: usize, what: Kept, from: &CSlot) -> Option<()> {
        let to = slot(unit, what)?;
        cnode::Calls::r#move(&self.node, to, RADIX, from.name()).ok()
    }

    /// Copies one that is kept into the empty root slot `to`.
    fn copy(&self, unit: usize, what: Kept, to: &CSlot) -> Option<()> {
        let from = cnode::plain::SlotName {
            cnode: self.address,
            index: slot(unit, what)?,
            depth: RADIX,
        };
        cnode::Calls::copy(&self.root, to.index, to.depth, from, ALL).ok()
    }

    /// Deletes every descendant of one that is kept.
    fn revoke(&self, unit: usize, what: Kept) -> Option<()> {
        let at = slot(unit, what)?;
        cnode::Calls::revoke(&self.node, at, RADIX).ok().map(drop)
    }

    fn delete(&self, unit: usize, what: Kept) -> Option<()> {
        let at = slot(unit, what)?;
        cnode::Calls::delete(&self.node, at, RADIX).ok()
    }
}

/// How the machine's MSIs go. The driver learns it at the first `open` of a
/// function that has interrupts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Controller {
    Its,
    V2m,
}

pub struct Pcie<'c, 'p, 's> {
    /// For the log.
    pub p: &'c Process<'p, 's>,
    /// The bus's configuration space: 4 KiB for each function.
    space: Mmio,
    node: Node,
    /// Device control over the bus's requesters, and the first of them.
    control: Device,
    first_requester: u32,
    /// Each unit's two pieces.
    pieces: [Option<(CSlot, CSlot)>; UNITS],
    /// Each unit's function, for its log and its interrupts.
    places: [Place; UNITS],
    /// The BARs of each unit that its driver was given, a bit each.
    given: [u8; UNITS],
    /// The BAR with each unit's MSI-X table.
    tables: [Option<Mmio>; UNITS],
    bench: [CSlot; BENCH],
    controller: Option<Controller>,
    /// How many more lines the drivers' calls may cost.
    lines: Cell<u32>,
}

/// Most lines that a run logs because of calls: a driver can make as many
/// calls as it likes.
const LINES: u32 = 64;

/// Configuration space alone, for the scan, which comes before the device
/// manager has said anything.
pub struct Space(pub Mmio);

fn at(place: Place, register: u16) -> u64 {
    place.offset() as u64 + u64::from(register)
}

impl Config for Space {
    fn read(&mut self, place: Place, register: u16) -> u32 {
        self.0.read32(at(place, register))
    }
    fn write(&mut self, place: Place, register: u16, value: u32) {
        self.0.write32(at(place, register), value);
    }
}

impl Sleep for Space {
    fn sleep_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

/// What a machine is made of, before the process is only read from.
pub struct Parts {
    node: Node,
    control: Device,
    pieces: [Option<(CSlot, CSlot)>; UNITS],
    places: [Place; UNITS],
    tables: [Option<Mmio>; UNITS],
    bench: [CSlot; BENCH],
}

impl Parts {
    /// Makes the memory objects of the plan, in its order, and each unit's
    /// two pieces.
    ///
    /// **One failure ends the driver.** The objects lie where the plan puts
    /// their BARs only as long as each of them is made, one after the other,
    /// and nothing else is made from the window.
    pub fn make(p: &mut Process<'_, '_>, units: &Units, plan: &Plan) -> Parts {
        let node = Node::new(p);
        let window = Untyped::from(Slot(p.named("mmio1").address));
        let mut parts = Parts {
            node,
            control: Device::from(Slot(p.named("device_control").address)),
            pieces: [None; UNITS],
            places: [Place::default(); UNITS],
            tables: [const { None }; UNITS],
            bench: core::array::from_fn(|_| p.slot()),
        };
        let [first, ..] = parts.bench;
        for (n, s) in (0..).zip(&parts.bench) {
            assert_eq!(s.address, first.address + n, "the bench has a gap");
        }
        for s in plan.steps() {
            let (unit, bits) = (usize::from(s.unit), s.bits);
            if let Err(e) = untyped::Calls::make_device_memory(&window, bits, first.address) {
                panic!("no memory for BAR {} of unit {unit}: {e:?}", s.bar);
            }
            // The table is the driver's alone, and mapped for good.
            let mut all = units.iter();
            let msix = all
                .find(|u| u.index() == unit)
                .and_then(|u| u.function().msix());
            if msix.is_some_and(|x| x.table.0 == s.bar)
                && let Some(to) = parts.tables.get_mut(unit)
            {
                let memory = DeviceMemory::from(Slot(first.address));
                match Mmio::map_in(p.addresses(1 << (bits - 12)), memory, 0) {
                    Ok(m) => *to = Some(m),
                    Err((_, e)) => panic!("can't map the table of unit {unit}: {e:?}"),
                }
            }
            if node.put(unit, Kept::Bar(s.bar), &first).is_none() {
                panic!("no place for BAR {} of unit {unit}", s.bar);
            }
        }
        for u in units.iter() {
            let (Some(pieces), Some(place)) = (
                parts.pieces.get_mut(u.index()),
                parts.places.get_mut(u.index()),
            ) else {
                panic!("a unit past the last");
            };
            *pieces = Some((
                p.make(Object::Untyped(DEVICE_BITS)),
                p.make(Object::Untyped(TABLE_BITS)),
            ));
            *place = u.function().place();
        }
        parts
    }

    /// The machine. From here on nothing more is made from the process's
    /// memory.
    pub fn machine<'c, 'p, 's>(
        self,
        p: &'c Process<'p, 's>,
        space: Space,
        first_requester: u32,
    ) -> Pcie<'c, 'p, 's> {
        Pcie {
            p,
            space: space.0,
            node: self.node,
            control: self.control,
            first_requester,
            pieces: self.pieces,
            places: self.places,
            given: [0; UNITS],
            tables: self.tables,
            bench: self.bench,
            controller: None,
            lines: Cell::new(LINES),
        }
    }
}

impl Pcie<'_, '_, '_> {
    /// Logs a line about a call, unless calls had [`LINES`] of them.
    pub fn note(&self, what: fmt::Arguments<'_>) {
        if let Some(left) = self.lines.get().checked_sub(1) {
            self.lines.set(left);
            self.p.say(what);
            if left == 0 {
                say!(self.p, "logs no more calls");
            }
        }
    }

    /// A copy of a capability that is kept, in a slot of its own in the
    /// root, for an answer. `None` when no slot is free.
    pub fn copy(&mut self, unit: usize, what: Kept) -> Option<CSlot> {
        // Noted first: what isn't known to be given isn't revoked.
        if let (Kept::Bar(i), Some(given)) = (what, self.given.get_mut(unit)) {
            *given |= 1 << i;
        }
        let space = self.p.caller.space;
        let to = space.alloc()?;
        if self.node.copy(unit, what, &to).is_none() {
            space.free(to);
            return None;
        }
        Some(to)
    }

    fn requester(&self, unit: usize) -> Option<u32> {
        let place = self.places.get(unit)?;
        Some(self.first_requester | u32::from(place.number()))
    }

    /// Makes the unit's device, in the bench's first slot. Whether an IOMMU
    /// translates for it.
    fn device(&self, unit: usize) -> Result<bool, &'static str> {
        let (Some(requester), Some(&Some((memory, _)))) =
            (self.requester(unit), self.pieces.get(unit))
        else {
            return Err("there is no such unit");
        };
        let [to, ..] = &self.bench;
        let memory = Slot(memory.address);
        let made =
            device::Calls::make_device(&self.control, requester, memory, DEVICE_BITS, to.address);
        if let Err(e) = made {
            self.note(format_args!("no device for {requester:#06x}: {e:?}"));
            return Err("its device can't be made");
        }
        match device::Calls::info(&Device::from(Slot(to.address))) {
            Ok(i) => Ok(i.translated),
            Err(_) => Err("its device can't be asked"),
        }
    }

    /// Gives the device in the bench `vectors` interrupts, whose handlers go
    /// to the bench's last slots. The address and the value that it writes.
    fn interrupts(&mut self, unit: usize, vectors: u8) -> Result<(u64, u32), &'static str> {
        let Some(&Some((_, memory))) = self.pieces.get(unit) else {
            return Err("there is no such unit");
        };
        let [at, translation, handlers, ..] = &self.bench;
        let device = Device::from(Slot(at.address));
        let count = u64::from(vectors) | CORE_0;
        let table = Slot(memory.address);
        let its = || device::Calls::msi_alloc(&device, count, Some(table), translation.address);
        let v2m = || device::Calls::msi_alloc(&device, count, None, handlers.address);
        // GICv2m has no use for memory, and refuses it.
        let refused = |e: &idl_rt::error::CallError<'_, device::errors::Error<'_>>| {
            matches!(e.app(), Some(device::errors::Error::InvalidArgument(_)))
        };
        let (made, through) = match self.controller {
            Some(Controller::V2m) => (v2m(), Controller::V2m),
            known => match its() {
                Err(e) if known.is_none() && refused(&e) => (v2m(), Controller::V2m),
                made => (made, Controller::Its),
            },
        };
        match made {
            Ok(m) if m.handlers == u64::from(vectors) => {
                self.controller = Some(through);
                Ok((m.doorbell, m.data as u32))
            }
            Ok(_) => Err("it got another number of interrupts"),
            Err(e) => {
                self.note(format_args!("no interrupts for unit {unit}: {e:?}"));
                Err("its interrupts can't be made")
            }
        }
    }

    /// Moves what is in the bench to its places.
    fn keep(&self, unit: usize, vectors: u8) -> Result<(), Fatal> {
        let [device, translation, handlers @ ..] = &self.bench;
        let put = |what, from| {
            let put = self.node.put(unit, what, from);
            put.ok_or(Fatal::Move(unit, what))
        };
        put(Kept::Device, device)?;
        if vectors > 0 && self.controller == Some(Controller::Its) {
            put(Kept::Translation, translation)?;
        }
        for (n, from) in (0..vectors).zip(handlers) {
            put(Kept::Handler(n), from)?;
        }
        Ok(())
    }

    /// Empties the bench after a failure.
    fn clear_bench(&self, unit: usize) -> Result<(), Fatal> {
        // The handlers go before what they come through.
        for s in self.bench.iter().rev() {
            let root = CNode::from(Slot(s.root));
            if cnode::Calls::delete(&root, s.index, s.depth).is_err() {
                return Err(Fatal::Memory(unit));
            }
        }
        Ok(())
    }
}

impl Config for Pcie<'_, '_, '_> {
    fn read(&mut self, place: Place, register: u16) -> u32 {
        self.space.read32(at(place, register))
    }
    fn write(&mut self, place: Place, register: u16, value: u32) {
        self.space.write32(at(place, register), value);
    }
}

impl Sleep for Pcie<'_, '_, '_> {
    fn sleep_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

impl Machine for Pcie<'_, '_, '_> {
    type Fatal = Fatal;

    fn revoke_registers(&mut self, unit: usize) -> Result<(), Fatal> {
        let Some(given) = self.given.get_mut(unit) else {
            return Ok(());
        };
        // Only those that were given: a revoke of the table's would end the
        // driver's own mapping of it.
        for bar in (0..BARS as u8).filter(|i| *given & 1 << i != 0) {
            let what = Kept::Bar(bar);
            let revoked = self.node.revoke(unit, what);
            revoked.ok_or(Fatal::TakeBack(unit, what))?;
        }
        *given = 0;
        Ok(())
    }

    fn end_device(&mut self, unit: usize) -> Result<(), Fatal> {
        // A handler isn't the device's child, nor the memory's.
        for what in (0..VECTORS as u8).map(Kept::Handler) {
            let gone = self.node.revoke(unit, what);
            gone.and_then(|()| self.node.delete(unit, what))
                .ok_or(Fatal::TakeBack(unit, what))?;
        }
        // The interrupt translation object is made of one piece, and the
        // device of the other.
        let Some(&Some((memory, table))) = self.pieces.get(unit) else {
            return Ok(());
        };
        for piece in [table, memory] {
            let root = CNode::from(Slot(piece.root));
            if cnode::Calls::revoke(&root, piece.index, piece.depth).is_err() {
                return Err(Fatal::Memory(unit));
            }
        }
        Ok(())
    }

    fn make_device(&mut self, unit: usize, vectors: u8) -> Result<Option<Made>, Fatal> {
        let made = self.device(unit).and_then(|translated| {
            let (doorbell, data) = match vectors {
                0 => (0, 0),
                n => self.interrupts(unit, n)?,
            };
            Ok(Made {
                doorbell,
                data,
                translated,
            })
        });
        match made {
            Ok(m) => {
                self.keep(unit, vectors)?;
                Ok(Some(m))
            }
            Err(why) => {
                self.note(format_args!("unit {unit} can't be set up: {why}"));
                self.clear_bench(unit)?;
                Ok(None)
            }
        }
    }

    fn read_table(&mut self, unit: usize, offset: u32) -> u32 {
        match self.tables.get(unit) {
            Some(Some(t)) => t.read32(offset.into()),
            // Not what was written, whatever that was: `open` fails.
            _ => !0,
        }
    }

    fn write_table(&mut self, unit: usize, offset: u32, value: u32) {
        if let Some(Some(t)) = self.tables.get(unit) {
            t.write32(offset.into(), value);
        }
    }
}

/// What a line of the log says of a function's BARs and interrupts.
pub fn describe(bars: &[Bar; BARS], msix: Option<Msix>) -> impl fmt::Display {
    fmt::from_fn(move |f| {
        for (i, bar) in bars.iter().enumerate() {
            if let Bar::Memory(m) = bar
                && let Some(at) = m.address
            {
                write!(f, ", BAR {i} of {:#x} at {at:#x}", m.size)?;
            }
        }
        match msix {
            Some(x) => write!(f, ", {} vectors", x.entries),
            None => Ok(()),
        }
    })
}
