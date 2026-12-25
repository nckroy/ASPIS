// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A device's reset, features, queues and configuration (VIRTIO 1.4,
//! sections 3.1, 4.1.4 and 4.1.5).

use crate::{Fault, Queue, Region, Regions, Registers, Shared, Time, queue::MIN_SIZE};

/// How long a device may take to come out of its reset.
pub const RESET_MS: u64 = 1_000;
/// How many looks that wait has at most, whatever the clock says.
pub const RESET_LOOKS: u32 = 1_000;
/// How often a configuration that changes is read.
pub const TRIES: usize = 8;

/// `VIRTIO_F_VERSION_1`: the device isn't a legacy one. Always needed.
pub const VERSION_1: u64 = 1 << 32;
/// `VIRTIO_F_ACCESS_PLATFORM`: the device's addresses go through the IOMMU
/// (input/output memory management unit), where there is one. Always taken
/// (ADR 0075, rule 8).
pub const ACCESS_PLATFORM: u64 = 1 << 33;
/// `VIRTIO_F_ORDER_PLATFORM`: the device needs a hardware device's barriers,
/// which [`Shared`]'s are.
pub const ORDER_PLATFORM: u64 = 1 << 36;
/// The features that a driver may name: those of its device's kind, and
/// `ORDER_PLATFORM`. The rest change the queue or the transport in ways that
/// this library doesn't know.
pub const NAMEABLE: u64 = 0xff_ffff | u64::MAX << 50 | ORDER_PLATFORM;

/// No vector: no interrupt is sent.
const NO_VECTOR: u16 = 0xffff;

/// The common configuration's fields.
mod field {
    pub const DEVICE_FEATURE_SELECT: u64 = 0x00;
    pub const DEVICE_FEATURE: u64 = 0x04;
    pub const DRIVER_FEATURE_SELECT: u64 = 0x08;
    pub const DRIVER_FEATURE: u64 = 0x0c;
    pub const CONFIG_VECTOR: u64 = 0x10;
    pub const STATUS: u64 = 0x14;
    pub const GENERATION: u64 = 0x15;
    pub const QUEUE_SELECT: u64 = 0x16;
    pub const QUEUE_SIZE: u64 = 0x18;
    pub const QUEUE_VECTOR: u64 = 0x1a;
    pub const QUEUE_ENABLE: u64 = 0x1c;
    pub const QUEUE_NOTIFY_OFF: u64 = 0x1e;
    pub const QUEUE_DESCRIPTORS: u64 = 0x20;
    pub const QUEUE_DRIVER: u64 = 0x28;
    pub const QUEUE_DEVICE: u64 = 0x30;
}

/// The status register's bits.
pub mod status {
    pub const ACKNOWLEDGE: u8 = 1;
    pub const DRIVER: u8 = 2;
    pub const DRIVER_OK: u8 = 4;
    pub const FEATURES_OK: u8 = 8;
    pub const NEEDS_RESET: u8 = 0x40;
    pub const FAILED: u8 = 0x80;
}

/// The features that a driver names. The library adds [`VERSION_1`] to those
/// needed and [`ACCESS_PLATFORM`] to those wanted.
///
/// **A driver whose device is translated needs [`ACCESS_PLATFORM`]**: a
/// device that doesn't offer it goes past the IOMMU, and would take the
/// driver's I/O addresses for addresses of memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// Without one of these the device isn't used.
    pub needed: u64,
    /// These are taken if they are offered.
    pub wanted: u64,
}

/// How far a device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Nobody knows: it wasn't reset, or something failed since.
    Unknown,
    /// Reset, and nothing more.
    Reset,
    /// Its features are settled, so its queues can be set up.
    Settled,
    /// It runs.
    Running,
}

/// A device's registers, and how far it is.
///
/// Whatever fails between its reset and [`run`](Transport::run) leaves it at
/// the start: only [`reset`](Transport::reset) goes on from there.
#[derive(Debug)]
pub struct Transport<R> {
    registers: R,
    regions: Regions,
    stage: Stage,
    /// The status that the driver wrote last.
    status: u8,
    features: u64,
}

impl<R: Registers> Transport<R> {
    pub const fn new(registers: R, regions: Regions) -> Transport<R> {
        Transport {
            registers,
            regions,
            stage: Stage::Unknown,
            status: 0,
            features: 0,
        }
    }

    pub fn regions(&self) -> &Regions {
        &self.regions
    }

    /// The features in force, from [`negotiate`](Transport::negotiate) on.
    pub fn features(&self) -> u64 {
        self.features
    }

    /// Where a field of the common configuration is. [`Regions::find`]
    /// checked that all of them are inside.
    fn common(&self, field: u64) -> (u8, u64) {
        let c = &self.regions.common;
        (c.bar, u64::from(c.offset) + field)
    }

    fn read8(&mut self, field: u64) -> u8 {
        let (bar, at) = self.common(field);
        self.registers.read8(bar, at)
    }

    fn read16(&mut self, field: u64) -> u16 {
        let (bar, at) = self.common(field);
        self.registers.read16(bar, at)
    }

    fn write16(&mut self, field: u64, value: u16) {
        let (bar, at) = self.common(field);
        self.registers.write16(bar, at, value);
    }

    fn write32(&mut self, field: u64, value: u32) {
        let (bar, at) = self.common(field);
        self.registers.write32(bar, at, value);
    }

    fn write64(&mut self, field: u64, value: u64) {
        self.write32(field, value as u32);
        self.write32(field + 4, (value >> 32) as u32);
    }

    fn add_status(&mut self, bits: u8) {
        self.status |= bits;
        let (bar, at) = self.common(field::STATUS);
        self.registers.write8(bar, at, self.status);
    }

    /// Resets the device, and waits until it says that it is done. After
    /// that it touches no memory until its queues are on again, and holds
    /// none of what an earlier run gave it.
    ///
    /// A look comes before each look at the clock, so an answer that is
    /// there counts, however late the look was.
    pub fn reset(&mut self, time: &mut impl Time) -> Result<(), Fault> {
        (self.stage, self.status, self.features) = (Stage::Unknown, 0, 0);
        self.add_status(0);
        let start = time.now_ms();
        for _ in 0..RESET_LOOKS {
            if self.read8(field::STATUS) == 0 {
                self.stage = Stage::Reset;
                return Ok(());
            }
            if time.now_ms().saturating_sub(start) >= RESET_MS {
                break;
            }
            time.pause();
        }
        Err(Fault::Reset)
    }

    /// Settles the features, and gives those in force.
    ///
    /// First of all it turns bus mastering on, through `master`, which says
    /// whether that went well: never before the reset, and with the driver's
    /// memory mapped by now.
    pub fn negotiate(
        &mut self,
        features: Features,
        master: impl FnOnce() -> bool,
    ) -> Result<u64, Fault> {
        if self.stage != Stage::Reset {
            return Err(Fault::Stage);
        }
        self.stage = Stage::Unknown;
        if !master() {
            return Err(Fault::Master);
        }
        self.add_status(status::ACKNOWLEDGE);
        self.add_status(status::DRIVER);
        match self.settle(features) {
            Ok(()) => {
                self.stage = Stage::Settled;
                Ok(self.features)
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    fn settle(&mut self, features: Features) -> Result<(), Fault> {
        let mut offered = 0;
        for half in 0..2 {
            self.write32(field::DEVICE_FEATURE_SELECT, half);
            let (bar, at) = self.common(field::DEVICE_FEATURE);
            offered |= u64::from(self.registers.read32(bar, at)) << (32 * half);
        }
        let needed = features.needed | VERSION_1;
        let known = NAMEABLE | VERSION_1 | ACCESS_PLATFORM;
        let taken = offered & known & (needed | features.wanted | ACCESS_PLATFORM);
        if needed & !taken != 0 {
            return Err(Fault::Features(needed & !taken));
        }
        for half in 0..2 {
            self.write32(field::DRIVER_FEATURE_SELECT, half);
            self.write32(field::DRIVER_FEATURE, (taken >> (32 * half)) as u32);
        }
        self.add_status(status::FEATURES_OK);
        let now = self.read8(field::STATUS);
        if now & status::NEEDS_RESET != 0 {
            return Err(Fault::NeedsReset);
        }
        if now & status::FEATURES_OK == 0 {
            return Err(Fault::FeaturesRefused);
        }
        self.features = taken;
        Ok(())
    }

    /// Tells the device that the driver gave up on it.
    fn fail(&mut self, e: Fault) -> Fault {
        self.stage = Stage::Unknown;
        self.add_status(status::FAILED);
        e
    }

    /// Sets the vector of the interrupt for a changed configuration.
    pub fn configuration_vector(&mut self, vector: u16) -> Result<(), Fault> {
        if self.stage != Stage::Settled {
            return Err(Fault::Stage);
        }
        self.vector(field::CONFIG_VECTOR, vector)
            .map_err(|e| self.fail(e))
    }

    /// Writes a vector. A device that has none for it reads back as
    /// [`NO_VECTOR`].
    fn vector(&mut self, field: u64, vector: u16) -> Result<(), Fault> {
        self.write16(field, vector);
        if vector == NO_VECTOR || self.read16(field) != vector {
            return Err(Fault::Vector(vector));
        }
        Ok(())
    }

    /// Sets up the device's queue `index` with the rings of `queue`, empty,
    /// and gives its size. `vector` is its interrupt's, or `None` for a queue
    /// that is only polled.
    ///
    /// This is the one place where a queue starts anew, and it needs a
    /// device that was reset. So what an earlier run left out, or broke, is
    /// gone on both sides. If it fails, the queue takes nothing.
    pub fn attach<M: Shared>(
        &mut self,
        memory: &mut M,
        queue: &mut Queue,
        index: u16,
        vector: Option<u16>,
    ) -> Result<u16, Fault> {
        if self.stage != Stage::Settled {
            return Err(Fault::Stage);
        }
        queue.detach();
        let set_up = self.set_up(memory, queue, index, vector);
        set_up.map_err(|e| {
            queue.detach();
            self.fail(e)
        })
    }

    fn set_up<M: Shared>(
        &mut self,
        memory: &mut M,
        queue: &mut Queue,
        index: u16,
        vector: Option<u16>,
    ) -> Result<u16, Fault> {
        self.write16(field::QUEUE_SELECT, index);
        let most = self.read16(field::QUEUE_SIZE);
        // After the reset it is off. One that is on belongs to another ring.
        let on = self.read16(field::QUEUE_ENABLE);
        if most < MIN_SIZE || on != 0 {
            return Err(Fault::Queue(index));
        }
        let steps = u64::from(self.read16(field::QUEUE_NOTIFY_OFF));
        let notify = &self.regions.notify;
        let place = notify
            .place(steps * u64::from(self.regions.multiplier), 2)
            .ok_or(Fault::Notify(index))?;
        let notify = (notify.bar, place, index);

        let (size, [descriptors, driver, device]) =
            queue.start(memory, most, notify).ok_or(Fault::Memory)?;
        self.write16(field::QUEUE_SIZE, size);
        if let Some(v) = vector {
            self.vector(field::QUEUE_VECTOR, v)?;
        }
        self.write64(field::QUEUE_DESCRIPTORS, descriptors);
        self.write64(field::QUEUE_DRIVER, driver);
        self.write64(field::QUEUE_DEVICE, device);
        self.write16(field::QUEUE_ENABLE, 1);
        Ok(size)
    }

    /// Lets the device work.
    pub fn run(&mut self) -> Result<(), Fault> {
        if self.stage != Stage::Settled {
            return Err(Fault::Stage);
        }
        self.add_status(status::DRIVER_OK);
        if self.needs_reset() {
            return Err(self.fail(Fault::NeedsReset));
        }
        self.stage = Stage::Running;
        Ok(())
    }

    /// Tells the device about new requests, unless it hints that it looks
    /// anyway. Gives whether it was told.
    ///
    /// The hint only spares the write. A driver waits for its answer as long
    /// as ever.
    pub fn notify<M: Shared>(&mut self, memory: &mut M, queue: &Queue) -> Result<bool, Fault> {
        if self.stage != Stage::Running {
            return Err(Fault::Stage);
        }
        let Some((bar, at, index)) = queue.wants_notify(memory) else {
            return Ok(false);
        };
        self.registers.write16(bar, at, index);
        Ok(true)
    }

    /// Whether the device says that it can't go on without a reset. All
    /// ones, as from a device that is gone, count as that too.
    pub fn needs_reset(&mut self) -> bool {
        self.read8(field::STATUS) & status::NEEDS_RESET != 0
    }

    /// Reads the device's configuration, with one generation from start to
    /// end. `read` is called again when that changed, [`TRIES`] times at
    /// most, and gives `None` where a field isn't there.
    pub fn configuration<T>(
        &mut self,
        read: impl FnMut(&mut Configuration<'_, R>) -> Option<T>,
    ) -> Result<T, Fault> {
        self.configuration_of(read).map(|(_, value)| value)
    }

    /// The same, with the generation that it was read in: a number that goes
    /// on, and wraps, with each change. So it tells of a change that is
    /// undone by the time of the next look.
    pub fn configuration_of<T>(
        &mut self,
        mut read: impl FnMut(&mut Configuration<'_, R>) -> Option<T>,
    ) -> Result<(u8, T), Fault> {
        if !matches!(self.stage, Stage::Settled | Stage::Running) {
            return Err(Fault::Stage);
        }
        let region = self.regions.device.ok_or(Fault::Configuration)?;
        for _ in 0..TRIES {
            let before = self.read8(field::GENERATION);
            let value = read(&mut Configuration {
                registers: &mut self.registers,
                region,
            });
            if self.read8(field::GENERATION) == before {
                return Ok((before, value.ok_or(Fault::Configuration)?));
            }
        }
        Err(Fault::Generation)
    }
}

/// The configuration of a device's own kind, while it is read. `at` is a
/// field's offset in it. A field outside it, or out of alignment, is `None`.
///
/// An input device's has fields that the driver writes, to say what it asks
/// for. Some devices take each such write for a change once they run, with a
/// new generation. So a driver asks between the setup of its queues and
/// [`run`](Transport::run).
#[derive(Debug)]
pub struct Configuration<'a, R> {
    registers: &'a mut R,
    region: Region,
}

impl<R: Registers> Configuration<'_, R> {
    pub fn read8(&mut self, at: u32) -> Option<u8> {
        let place = self.region.place(at.into(), 1)?;
        Some(self.registers.read8(self.region.bar, place))
    }

    /// Writes a field, or nothing at all where it is `None`.
    pub fn write8(&mut self, at: u32, value: u8) -> Option<()> {
        let place = self.region.place(at.into(), 1)?;
        self.registers.write8(self.region.bar, place, value);
        Some(())
    }

    pub fn read16(&mut self, at: u32) -> Option<u16> {
        let place = self.region.place(at.into(), 2)?;
        Some(self.registers.read16(self.region.bar, place))
    }

    pub fn read32(&mut self, at: u32) -> Option<u32> {
        let place = self.region.place(at.into(), 4)?;
        Some(self.registers.read32(self.region.bar, place))
    }

    /// Two reads of 32 bits, the low half first, as the specification asks
    /// for. The generation shows whether they belong together.
    pub fn read64(&mut self, at: u32) -> Option<u64> {
        let low = self.read32(at)?;
        let high = self.read32(at.checked_add(4)?)?;
        Some(u64::from(high) << 32 | u64::from(low))
    }
}
