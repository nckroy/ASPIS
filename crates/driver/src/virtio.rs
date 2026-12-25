// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio device of a PCIe function, as its driver has it: what
//! `aspis-virtio` asks of a program, and the order of a start (ADR 0075,
//! rules 6 and 8).
//!
//! **All memory that the device reaches is the entry's keep memory.** The
//! kernel can't end a request that an emulated device has in flight, and
//! that memory never becomes anybody else's. [`Virtio::settle`] resets the
//! device before it touches the memory, so nothing of an earlier run is
//! still being written.
//!
//! **The device gets the addresses that the kernel returns,** for each page
//! its own, and never the I/O address that the driver chose. Without an
//! IOMMU (input/output memory management unit) they are the memory's own.

use core::cell::RefCell;

use aspis_boot::check::KEEP_MEMORY;
use aspis_rt::interfaces::device::v1 as device;
use aspis_rt::kernel::{self, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Dma, Mmio, Rw};
use aspis_virtio::transport::ACCESS_PLATFORM;
use aspis_virtio::{Fault, Features, Queue, Regions, Registers, Shared, Time, Transport};
use idl_rt::kernel::Slot;

use crate::irq::Irq;
use crate::pci::Function;
use crate::{Device, Held, Log, Process, now_ms, say, sleep_ms};

const PAGE: usize = aspis_virtio::memory::PAGE;
/// How many BARs a function has.
const BARS: usize = 6;
/// Most pages that a device reaches.
pub const MAX_PAGES: usize = 72;
/// Where the driver has its memory in the device's address space: any
/// address from 2^20 on would do. One over 4 GiB shows an address that lost
/// its upper half.
pub const IO_BASE: u64 = 1 << 32;

/// The registers in a function's BARs (base address registers).
#[derive(Debug, Default)]
pub struct Bars([Option<Mmio>; BARS]);

impl Bars {
    /// The library names no BAR but those that it was told the size of.
    fn bar(&self, bar: u8) -> &Mmio {
        match self.0.get(usize::from(bar)) {
            Some(Some(m)) => m,
            _ => panic!("BAR {bar} isn't mapped"),
        }
    }
}

impl Registers for Bars {
    fn read8(&mut self, bar: u8, at: u64) -> u8 {
        self.bar(bar).read8(at)
    }
    fn read16(&mut self, bar: u8, at: u64) -> u16 {
        self.bar(bar).read16(at)
    }
    fn read32(&mut self, bar: u8, at: u64) -> u32 {
        self.bar(bar).read32(at)
    }
    fn write8(&mut self, bar: u8, at: u64, value: u8) {
        self.bar(bar).write8(at, value);
    }
    fn write16(&mut self, bar: u8, at: u64, value: u16) {
        self.bar(bar).write16(at, value);
    }
    fn write32(&mut self, bar: u8, at: u64, value: u32) {
        self.bar(bar).write32(at, value);
    }
}

/// The machine's clock.
#[derive(Clone, Copy, Debug)]
pub struct Clock;

impl Time for Clock {
    fn now_ms(&mut self) -> u64 {
        now_ms()
    }
    fn pause(&mut self) {
        sleep_ms(1);
    }
}

/// The memory that the driver and the device share.
#[derive(Debug)]
pub struct Keep {
    window: Dma,
    /// Where the device sees each page: 0 while it doesn't.
    pages: [u64; MAX_PAGES],
}

impl Shared for Keep {
    fn size(&self) -> usize {
        self.window.len() as usize
    }
    fn address(&self, at: usize) -> u64 {
        match self.pages.get(at / PAGE) {
            Some(&page) => page + (at % PAGE) as u64,
            None => panic!("{at:#x} is outside the shared memory"),
        }
    }
    fn load8(&mut self, at: usize) -> u8 {
        self.window.read8(at)
    }
    fn load16(&mut self, at: usize) -> u16 {
        self.window.read16(at)
    }
    fn load32(&mut self, at: usize) -> u32 {
        self.window.read32(at)
    }
    fn load64(&mut self, at: usize) -> u64 {
        self.window.read64(at)
    }
    fn store8(&mut self, at: usize, value: u8) {
        self.window.write8(at, value);
    }
    fn store16(&mut self, at: usize, value: u16) {
        self.window.write16(at, value);
    }
    fn store32(&mut self, at: usize, value: u32) {
        self.window.write32(at, value);
    }
    fn store64(&mut self, at: usize, value: u64) {
        self.window.write64(at, value);
    }
    fn copy_in(&mut self, at: usize, from: &[u8]) {
        self.window.copy_in(at, from);
    }
    fn copy_out(&mut self, at: usize, to: &mut [u8]) {
        self.window.copy_out(at, to);
    }
    fn acquire(&mut self) {
        self.window.acquire();
    }
    fn publish(&mut self) {
        self.window.publish();
    }
    fn full(&mut self) {
        self.window.full();
    }
}

/// What a driver wants of its device.
#[derive(Clone, Copy, Debug)]
pub struct Shape<const N: usize> {
    /// How many pages each part of the shared memory has. Each part is a
    /// mapping of its own, so it can be ended alone. Together they are the
    /// entry's keep memory.
    pub parts: &'static [u64],
    /// Where each queue has its page of rings.
    pub rings: [usize; N],
    /// The queues whose device may count what it reads
    /// ([`Queue::counting_reads`]).
    pub counts_reads: [bool; N],
    /// The features of the device's own kind.
    pub features: Features,
    /// Whether the device interrupts for a changed configuration. That has
    /// the vector after the queues'.
    pub configuration: bool,
}

impl<const N: usize> Shape<N> {
    /// Its queues, as they are before the device has them.
    pub fn queues(&self) -> [Queue; N] {
        let Shape {
            rings,
            counts_reads,
            ..
        } = self;
        let mut counts = counts_reads.iter();
        rings.map(|at| match counts.next() {
            Some(true) => Queue::new(at).counting_reads(),
            _ => Queue::new(at),
        })
    }
}

/// A virtio device with `N` queues. Queue `n` has the function's vector `n`.
pub struct Virtio<'c, const N: usize> {
    pub transport: Transport<Bars>,
    pub memory: Keep,
    pub queues: [Queue; N],
    pub irqs: [Irq; N],
    /// The interrupt for a changed configuration, where [`Shape`] asks for
    /// one.
    pub configuration: Option<Irq>,
    /// The session with the PCIe driver.
    pub function: Function<'c>,
    /// The slot of the device capability, and of the memory's.
    device: CSlot,
    object: CSlot,
    translated: bool,
    shape: Shape<N>,
    log: Log,
}

/// The faults of a device's accesses since the last look.
#[derive(Clone, Copy, Debug)]
pub struct Faults {
    pub count: u64,
    /// The last one's I/O address, reason and direction.
    pub address: u64,
    pub reason: device::types::FaultReason,
    pub write: bool,
}

impl<'c, const N: usize> Virtio<'c, N> {
    /// Opens the function and finds its registers and interrupts. The device
    /// and its memory are left alone until [`Device::settle`].
    ///
    /// Each interrupt has an eventcount of its own, or they all share the one
    /// in the slot `count`, which a thread can then be bound to.
    pub fn open(
        p: &mut Process<'_, '_>,
        mut function: Function<'c>,
        shape: Shape<N>,
        count: Option<CSlot>,
    ) -> Virtio<'c, N> {
        let opened = function.open();
        let mut bars = Bars::default();
        let regions = {
            let function = RefCell::new(&mut function);
            Regions::find(
                |at| function.borrow_mut().configuration(at),
                |bar| {
                    let to = bars.0.get_mut(usize::from(bar))?;
                    *to = function.borrow_mut().registers(p, bar);
                    to.as_ref().map(Mmio::len)
                },
            )
        };
        let regions = match regions {
            Ok(r) => r,
            Err(e) => panic!("no virtio device: {e}"),
        };
        let mut irq = |n: usize| {
            let handler = function.vector(n as u8);
            match count {
                Some(count) => Irq::on(handler, count),
                None => Irq::of(p, handler),
            }
        };
        let irqs = core::array::from_fn(&mut irq);
        let configuration = shape.configuration.then(|| irq(N));

        let pages = shape.parts.iter().sum::<u64>();
        assert!(pages <= MAX_PAGES as u64, "{pages} pages for a device");
        let object = p.named(KEEP_MEMORY);
        let memory = Memory::from(Slot(object.address));
        let window = match Rw::map_in(p.addresses(pages), memory, 0) {
            Ok(w) => Dma::from(w),
            Err((_, e)) => panic!("can't map {pages} pages of keep memory: {e:?}"),
        };
        Virtio {
            transport: Transport::new(bars, regions),
            memory: Keep {
                window,
                pages: [0; MAX_PAGES],
            },
            queues: shape.queues(),
            irqs,
            configuration,
            function,
            device: opened.device,
            object,
            translated: opened.translated,
            shape,
            log: p.log(),
        }
    }

    /// The device capability.
    pub fn device(&self) -> kernel::Device {
        kernel::Device::from(Slot(self.device.address))
    }

    /// A part's first page in the memory, and how many it has.
    fn part(&self, part: usize) -> (u64, u64) {
        let Some((&pages, before)) = self.shape.parts.get(..=part).and_then(<[u64]>::split_last)
        else {
            panic!("no part {part} of the shared memory");
        };
        (before.iter().sum(), pages)
    }

    /// Where the device sees a part's first page, or 0.
    fn address_of(&self, part: usize) -> u64 {
        let (first, _) = self.part(part);
        self.memory.pages.get(first as usize).copied().unwrap_or(0)
    }

    /// The I/O address that the driver chose for a part.
    pub fn io_address(&self, part: usize) -> u64 {
        IO_BASE + self.part(part).0 * PAGE as u64
    }

    /// Maps a part for the device, and notes where the device sees each of
    /// its pages.
    pub fn map(&mut self, part: usize) {
        let (first, pages) = self.part(part);
        let (device, io) = (self.device(), self.io_address(part));
        let memory = Slot(self.object.address);
        let access =
            device::types::Access(device::types::Access::READ.0 | device::types::Access::WRITE.0);
        let (mut address, mut left) =
            match device::Calls::map(&device, memory, io, first, pages, access) {
                Ok(r) => (r.device_address, r.contiguous),
                Err(e) => panic!("can't map {pages} pages for the device: {e:?}"),
            };
        for n in 0..pages {
            if left < PAGE as u64 {
                (address, left) = match device::Calls::resolve(&device, io + n * PAGE as u64) {
                    Ok(r) => (r.device_address, r.contiguous),
                    Err(e) => panic!("no address for page {n}: {e:?}"),
                };
                assert!(left >= PAGE as u64, "a page in pieces");
            }
            if let Some(page) = self.memory.pages.get_mut((first + n) as usize) {
                *page = address;
            }
            address += PAGE as u64;
            left -= PAGE as u64;
        }
    }

    /// Ends a part's mapping. Behind an IOMMU the device can't reach it from
    /// then on, and the driver still can. The device is still given the old
    /// addresses, until [`Virtio::map`] finds new ones.
    pub fn unmap(&mut self, part: usize) {
        if let Err(e) = device::Calls::unmap(&self.device(), self.io_address(part)) {
            panic!("can't end a mapping: {e:?}");
        }
    }

    /// The device's faults since the last look.
    pub fn faults(&self) -> Faults {
        match device::Calls::faults(&self.device()) {
            Ok(f) => Faults {
                count: f.count,
                address: f.address,
                reason: f.reason,
                write: f.write,
            },
            Err(e) => panic!("can't read the device's faults: {e:?}"),
        }
    }
}

impl<const N: usize> Device<N> for Virtio<'_, N> {
    type Registers = Bars;
    type Memory = Keep;

    fn held(&mut self) -> Held<'_, Bars, Keep, N> {
        Held {
            transport: &mut self.transport,
            memory: &mut self.memory,
            queues: &mut self.queues,
        }
    }

    /// Whether an IOMMU stands between the device and memory.
    fn translated(&self) -> bool {
        self.translated
    }

    /// It serves for the first start and for each one after a fault: parts
    /// that are mapped already stay so.
    fn settle(&mut self) -> Result<(), Fault> {
        self.transport.reset(&mut Clock)?;
        self.memory.window.zero();
        for part in 0..self.shape.parts.len() {
            if self.address_of(part) == 0 {
                self.map(part);
            }
        }
        let mut features = self.shape.features;
        // Without this feature a device goes past the IOMMU, and takes I/O
        // addresses for the memory's own.
        if self.translated {
            features.needed |= ACCESS_PLATFORM;
        }
        let function = &mut self.function;
        self.transport
            .negotiate(features, || function.bus_master(true))?;
        if self.shape.configuration {
            self.transport.configuration_vector(N as u16)?;
        }
        for (n, queue) in (0..).zip(&mut self.queues) {
            self.transport.attach(&mut self.memory, queue, n, Some(n))?;
        }
        Ok(())
    }

    fn wait(&mut self, ms: u64) {
        if let Some(irq) = self.irqs.first_mut() {
            irq.wait_for(ms);
        }
        self.acknowledge();
    }

    fn pause(&mut self) {
        sleep_ms(1);
    }

    fn acknowledge(&mut self) {
        for irq in self.irqs.iter().chain(&self.configuration) {
            irq.done();
        }
    }

    fn now_ms(&mut self) -> u64 {
        now_ms()
    }

    fn failed(&mut self, why: &dyn core::fmt::Display) {
        let (p, f) = (self.log, self.faults());
        if f.count == 0 {
            say!(p, "the device failed: {why}");
        } else {
            let how = if f.write { "write" } else { "read" };
            let (count, at, reason) = (f.count, f.address, f.reason);
            say!(
                p,
                "the device failed: {why}; {count} faults, the last a {how} at {at:#x}: {reason:?}"
            );
        }
    }

    fn say(&mut self, what: core::fmt::Arguments<'_>) {
        self.log.say(what);
    }
}
