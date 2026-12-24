// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A function that has a role, and how it goes from one driver to the next
//! (ADR 0075, rule 5).
//!
//! **The latest `open` wins.** [`Unit::open`] takes the function from
//! whoever had it, whether that driver still runs or not, in this order:
//!
//! 1. bus mastering off, then MSI-X off. The device reaches no memory from
//!    here, with an IOMMU (input/output memory management unit) or without;
//! 2. the copies of its registers' memory are revoked, while the BARs still
//!    answer: a load from a BAR that doesn't can end in an abort. Then its
//!    interrupts and its device capability end, and with them its mappings.
//!    Then memory decoding goes off;
//! 3. a function-level reset, where the function offers one;
//! 4. its BARs are written and read back, and its expansion ROM is off; its
//!    device and interrupts are made, memory decoding goes on, the MSI-X
//!    table is written and read back, and MSI-X goes on. The table reading
//!    back shows that its BAR is where the plan put it.
//!
//! Bus mastering stays off until the driver asks for it, once it has reset
//! its device ([`Unit::bus_master`]).
//!
//! A function that fails in between is turned off again, and what was made
//! for it is taken back. The next `open` tries again.
//!
//! [`Units::stop`] is the PCIe driver's part in a shutdown (ADR 0081, rule
//! 4.7): step 1 for all, then the registers' copies are revoked and memory
//! decoding goes off, and what each function says of itself is read back. It
//! resets nothing and waits for nothing, since a function's reset may take a
//! second. The devices and their interrupts end with the driver's job. What a
//! stop, or an end without one, leaves to do is the next run's scan's.

use crate::{
    Bar, Config, Function, Memory, Msix, Sleep,
    config::{command, register},
    msix::{ENABLE, ENTRY, MASK_ALL, MASKED},
};

/// Most functions that have a role.
pub const UNITS: usize = 8;

/// After it starts a function-level reset, the driver leaves the function
/// alone for this long, in milliseconds (PCI Express Base Specification 6.0,
/// section 6.6.2).
pub const RESET_MS: u64 = 100;
/// Then it looks this often whether the function is back, for a second.
pub const RESET_POLL_MS: u64 = 10;
pub const RESET_POLLS: u32 = 100;
/// The bit of the PCI Express device control that starts the reset.
const START_RESET: u32 = 1 << 15;

/// What a device was given to send its interrupts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// The address that the device writes, a multiple of 4.
    pub doorbell: u64,
    /// What it writes there for its first vector. Each next one's is one
    /// more.
    pub data: u32,
    /// Whether an IOMMU stands between the device and memory.
    pub translated: bool,
}

/// The rest of what the PCIe driver does to a unit, by the unit's index. An
/// error of type `Fatal` ends the driver.
pub trait Machine: Config + Sleep {
    type Fatal;

    /// Revokes every copy of the memory of the unit's BARs that a driver was
    /// given. The PCIe driver's own mappings stay.
    fn revoke_registers(&mut self, unit: usize) -> Result<(), Self::Fatal>;

    /// Ends the unit's interrupts with every copy of their handlers, its
    /// interrupt translation object, and its device with every mapping,
    /// whichever of them there are, also after a `make_device` that got only
    /// part of the way.
    fn end_device(&mut self, unit: usize) -> Result<(), Self::Fatal>;

    /// Makes the unit's device with `vectors` interrupts, none if that is 0.
    /// `None`: it couldn't be made.
    fn make_device(&mut self, unit: usize, vectors: u8) -> Result<Option<Device>, Self::Fatal>;

    /// One access of 32 bits to the memory of the BAR that holds the unit's
    /// MSI-X table, at `offset` in the BAR.
    fn read_table(&mut self, unit: usize, offset: u32) -> u32;
    fn write_table(&mut self, unit: usize, offset: u32, value: u32);
}

/// Why an `open` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError<F> {
    /// The function can't be used, didn't come back from its reset, or
    /// couldn't be set up. It is off: `aspis.pci`'s `function_failed`.
    Failed(Failure),
    /// The PCIe driver must end.
    Fatal(F),
}

impl<F> From<F> for OpenError<F> {
    fn from(e: F) -> Self {
        OpenError::Fatal(e)
    }
}

/// Where a set-up failed, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The scan or the placing found it unusable.
    Unusable,
    /// It didn't come back from its reset.
    Reset,
    /// A BAR doesn't hold the address written to it, or the expansion ROM
    /// doesn't turn off.
    Bars,
    /// Its device or its interrupts couldn't be made.
    Device,
    /// The driver was stopped ([`Units::stop`]).
    Stopped,
    /// It doesn't turn memory decoding on.
    Decoding,
    /// The MSI-X table doesn't hold what was written to it, or MSI-X doesn't
    /// turn on.
    Table,
}

/// This session hasn't opened the function, or a later `open` took it over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotOpen;

/// Why a session doesn't get what it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotOpen,
    /// There is no such BAR or vector, or the BAR is withheld.
    None,
}

impl From<NotOpen> for Refused {
    fn from(_: NotOpen) -> Refused {
        Refused::NotOpen
    }
}

/// A function that has a role.
#[derive(Clone, Copy, Debug)]
pub struct Unit {
    index: usize,
    role: u32,
    pub(crate) function: Function,
    /// The session that has it.
    owner: Option<u64>,
    /// Whether its memory BARs answer.
    decoding: bool,
    /// Whether it is off for good ([`Units::stop`]).
    stopped: bool,
}

impl Unit {
    /// Its place in the tables of the driver.
    pub fn index(&self) -> usize {
        self.index
    }

    pub fn role(&self) -> u32 {
        self.role
    }

    pub fn function(&self) -> &Function {
        &self.function
    }

    /// Whether the session `owner` has it.
    pub fn check(&self, owner: u64) -> Result<(), NotOpen> {
        if self.owner == Some(owner) {
            Ok(())
        } else {
            Err(NotOpen)
        }
    }

    /// The registers that session `owner` may have, by their BAR's number.
    pub fn bar(&self, owner: u64, index: u8) -> Result<Memory, Refused> {
        self.check(owner)?;
        self.function.bar(index).ok_or(Refused::None)
    }

    /// Whether session `owner` may have the interrupt `index`.
    pub fn vector(&self, owner: u64, index: u8) -> Result<(), Refused> {
        self.check(owner)?;
        if index < self.function.vectors() {
            Ok(())
        } else {
            Err(Refused::None)
        }
    }

    /// Gives the function to the session `owner` (this module's own text).
    /// Whatever comes of it, no session that had the function has it any
    /// more.
    pub fn open<M: Machine>(
        &mut self,
        m: &mut M,
        owner: u64,
    ) -> Result<Device, OpenError<M::Fatal>> {
        self.owner = None;
        if self.function.fault.is_some() {
            return Err(OpenError::Failed(Failure::Unusable));
        }
        if self.stopped {
            return Err(OpenError::Failed(Failure::Stopped));
        }
        self.quiet(m);
        self.take_back(m)?;
        match self.set_up(m) {
            Ok(device) => {
                self.owner = Some(owner);
                Ok(device)
            }
            Err(e) => {
                self.quiet(m);
                self.take_back(m)?;
                Err(e)
            }
        }
    }

    /// Lets the device reach memory by itself, or stops it.
    pub fn bus_master<M: Machine>(
        &mut self,
        m: &mut M,
        owner: u64,
        on: bool,
    ) -> Result<(), NotOpen> {
        self.check(owner)?;
        self.command(m, if on { command::MASTER } else { 0 });
        Ok(())
    }

    /// Writes the command register: INTx off, memory decoding as it stands,
    /// and `more`. Reads it back, so that the write has got there.
    fn command<M: Machine>(&self, m: &mut M, more: u32) -> u32 {
        let memory = if self.decoding { command::MEMORY } else { 0 };
        let at = self.function.place;
        m.write(at, register::COMMAND, command::OFF | memory | more);
        m.read(at, register::COMMAND)
    }

    /// Step 1.
    fn quiet<M: Machine>(&self, m: &mut M) {
        self.command(m, 0);
        if let Some(x) = self.function.msix {
            m.write(self.function.place, x.capability, MASK_ALL);
            m.read(self.function.place, x.capability);
        }
    }

    /// Step 2.
    fn take_back<M: Machine>(&mut self, m: &mut M) -> Result<(), M::Fatal> {
        m.revoke_registers(self.index)?;
        m.end_device(self.index)?;
        self.decoding = false;
        self.command(m, 0);
        Ok(())
    }

    /// The second half of a stop: no driver has the registers any more, and
    /// then the BARs stop answering. Where the registers can't be revoked, the
    /// BARs go on answering.
    fn end_decoding<M: Machine>(&mut self, m: &mut M) {
        if self.decoding && m.revoke_registers(self.index).is_ok() {
            self.decoding = false;
            self.command(m, 0);
        }
    }

    /// Whether the function says that it reaches no memory, sends no message
    /// and answers at no BAR. One that isn't there any more says nothing.
    fn is_off<M: Machine>(&self, m: &mut M) -> bool {
        let at = self.function.place;
        let command = m.read(at, register::COMMAND);
        let msix = match self.function.msix {
            Some(x) => m.read(at, x.capability),
            None => 0,
        };
        command & (command::MEMORY | command::MASTER) == 0 && msix & ENABLE == 0
    }

    /// Step 3's first half. Whether the function has a reset.
    fn start_reset<M: Machine>(&self, m: &mut M) -> bool {
        let Some(control) = self.function.reset else {
            return false;
        };
        let at = self.function.place;
        let old = m.read(at, control) & 0xffff;
        m.write(at, control, old | START_RESET);
        true
    }

    /// Its second half, once [`RESET_MS`] have passed: whether the function
    /// is back. A reset leaves every register as it was at power-on, so the
    /// command is written again.
    fn finish_reset<M: Machine>(&self, m: &mut M) -> bool {
        for _ in 0..RESET_POLLS {
            if m.read(self.function.place, register::ID) == self.function.id {
                self.command(m, 0);
                return true;
            }
            m.sleep_ms(RESET_POLL_MS);
        }
        false
    }

    /// Steps 3 and 4. The function is off, and nothing of it is left.
    fn set_up<M: Machine>(&mut self, m: &mut M) -> Result<Device, OpenError<M::Fatal>> {
        let failed = |why| Err(OpenError::Failed(why));
        if self.start_reset(m) {
            m.sleep_ms(RESET_MS);
            if !self.finish_reset(m) {
                return failed(Failure::Reset);
            }
        }
        if !self.write_bars(m) {
            return failed(Failure::Bars);
        }
        let vectors = self.function.vectors();
        let Some(device) = m.make_device(self.index, vectors)? else {
            return failed(Failure::Device);
        };
        self.decoding = true;
        let on = self.command(m, 0);
        if on & (command::MEMORY | command::MASTER) != command::MEMORY {
            return failed(Failure::Decoding);
        }
        match self.function.msix {
            Some(x) if !self.write_table(m, &x, device) => failed(Failure::Table),
            _ => Ok(device),
        }
    }

    /// Turns the expansion ROM off, writes each BAR's address, and reads all
    /// of it back. A ROM that is on would answer with the BARs, at an address
    /// that the plan may have given to another function.
    fn write_bars<M: Machine>(&self, m: &mut M) -> bool {
        let at = self.function.place;
        m.write(at, register::ROM, 0);
        if m.read(at, register::ROM) & 1 != 0 {
            return false;
        }
        let mut holds = |register, value, bits| {
            m.write(at, register, value);
            m.read(at, register) & bits == value
        };
        self.function.bars.iter().enumerate().all(|(i, bar)| {
            let Bar::Memory(b) = bar else { return true };
            // The low four bits are the BAR's kind.
            b.address
                .is_some_and(|a| holds(crate::bars::at(i), a, !0xf))
                && (!b.wide || holds(crate::bars::at(i + 1), 0, u32::MAX))
        })
    }

    /// Writes the table's entries, with every other one masked, reads them
    /// back, and turns MSI-X on.
    fn write_table<M: Machine>(&self, m: &mut M, x: &Msix, device: Device) -> bool {
        // `check` held the whole table to its BAR, of 1 MiB at most.
        let at = |entry: u32, word: u32| x.table.1 + entry * ENTRY + 4 * word;
        for entry in 0..x.entries {
            m.write_table(self.index, at(entry, 3), MASKED);
        }
        for i in 0..u32::from(x.vectors()) {
            let words = [
                device.doorbell as u32,
                (device.doorbell >> 32) as u32,
                device.data.wrapping_add(i),
                0,
            ];
            for (word, value) in (0..).zip(words) {
                m.write_table(self.index, at(i, word), value);
            }
            for (word, value) in (0..).zip(words) {
                if m.read_table(self.index, at(i, word)) != value {
                    return false;
                }
            }
        }
        let place = self.function.place;
        m.write(place, x.capability, ENABLE);
        m.read(place, x.capability) & (ENABLE | MASK_ALL) == ENABLE
    }
}

/// The functions that have a role, at most [`UNITS`].
#[derive(Clone, Debug, Default)]
pub struct Units([Option<Unit>; UNITS]);

/// There are [`UNITS`] already, or the role is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoUnit;

impl Units {
    pub const fn new() -> Units {
        Units([None; UNITS])
    }

    /// Adds a function with its role.
    pub fn add(&mut self, role: u32, function: Function) -> Result<(), NoUnit> {
        if self.iter().any(|u| u.role == role) {
            return Err(NoUnit);
        }
        let free = self.0.iter_mut().enumerate().find(|(_, u)| u.is_none());
        let (index, unit) = free.ok_or(NoUnit)?;
        *unit = Some(Unit {
            index,
            role,
            function,
            owner: None,
            decoding: false,
            stopped: false,
        });
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Unit> {
        self.0.iter().flatten()
    }

    pub fn by_role(&mut self, role: u32) -> Option<&mut Unit> {
        self.0.iter_mut().flatten().find(|u| u.role == role)
    }

    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut Unit> {
        self.0.get_mut(index)?.as_mut()
    }

    /// The units without a fault, with their indices.
    pub(crate) fn usable(&self) -> impl Iterator<Item = (usize, &Unit)> {
        self.iter()
            .filter(|u| u.function.fault.is_none())
            .map(|u| (u.index, u))
    }

    /// The driver's part in a shutdown (this module's own text): turns every
    /// usable function off for good, and says how many don't confirm it. No
    /// session has a function after it, and every later `open` is refused. A
    /// second one looks again.
    pub fn stop<M: Machine>(&mut self, m: &mut M) -> u32 {
        for u in self.usable_mut() {
            (u.owner, u.stopped) = (None, true);
            u.quiet(m);
        }
        for u in self.usable_mut() {
            u.end_decoding(m);
        }
        self.usable().map(|(_, u)| u32::from(!u.is_off(m))).sum()
    }

    fn usable_mut(&mut self) -> impl Iterator<Item = &mut Unit> {
        let units = self.0.iter_mut().flatten();
        units.filter(|u| u.function.fault.is_none())
    }
}
