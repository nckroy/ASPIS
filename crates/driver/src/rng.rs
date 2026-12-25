// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio random number generator (VIRTIO 1.4, section 5.4): one queue,
//! and one request at a time, which the device fills with random octets.

use aspis_virtio::queue::RINGS;
use aspis_virtio::{Broken, Fault, Features, Refused, Segment, Shared};
use zeroize::Zeroize;

use crate::device::watch;
use crate::pci::Function;
use crate::virtio::{Shape, Virtio};
use crate::{Device, Process};

/// How many octets one request asks for.
pub const OCTETS: usize = 512;
/// The part of the shared memory with the data, and where it starts. The
/// rings have the page before it.
pub const DATA_PART: usize = 1;
const DATA: usize = RINGS;
/// What the driver wants of its device.
pub const SHAPE: Shape<1> = Shape {
    parts: &[1, 1],
    rings: [0],
    counts_reads: [false],
    // The device has no features of its own.
    features: Features {
        needed: 0,
        wanted: 0,
    },
    configuration: false,
};

/// How long the device has for an answer, in milliseconds.
pub const ANSWER_MS: u64 = 10_000;

/// Why the device gave nothing. Only a reset helps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    Fault(Fault),
    Broken(Broken),
    Refused(Refused),
    /// It answered with no octets.
    Empty,
    /// It says that it wrote this many octets, and they are all zero, as the
    /// driver left them. That is also what a device says whose writes the
    /// IOMMU refused: QEMU's does.
    Unwritten(usize),
    /// It didn't answer in [`ANSWER_MS`].
    Late,
}

impl core::fmt::Display for Failed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Failed::Fault(e) => e.fmt(f),
            Failed::Broken(e) => e.fmt(f),
            Failed::Refused(e) => e.fmt(f),
            Failed::Empty => f.write_str("it answered with no octets"),
            Failed::Unwritten(n) => write!(f, "it says it wrote {n} octets, and none came"),
            Failed::Late => f.write_str("it didn't answer in time"),
        }
    }
}

impl From<Fault> for Failed {
    fn from(e: Fault) -> Failed {
        Failed::Fault(e)
    }
}

/// The device.
pub struct Rng<D> {
    pub device: D,
    /// Each request's number, so that an answer is held to its request.
    number: u32,
}

impl<'c> Rng<Virtio<'c, 1>> {
    /// Opens the function. [`Rng::start`] makes the device ready.
    pub fn open(p: &mut Process<'_, '_>, function: Function<'c>) -> Self {
        Rng::of(Virtio::open(p, function, SHAPE, None))
    }

    /// How many interrupts the device sent.
    pub fn interrupts(&self) -> u64 {
        let [irq] = &self.device.irqs;
        irq.seen()
    }
}

impl<D: Device<1>> Rng<D> {
    /// The same for a device that is open.
    pub fn of(device: D) -> Self {
        Rng { device, number: 0 }
    }

    /// Resets the device and lets it work.
    pub fn start(&mut self) -> Result<(), Fault> {
        self.device.settle()?;
        self.device.run()
    }

    /// Starts it, or starts it again after a failure. A device that can't be
    /// reset ends the driver.
    pub fn start_or_end(&mut self) {
        if let Err(e) = self.start() {
            self.device.failed(&e);
            panic!("the device doesn't start: {e}");
        }
    }

    /// Has the device fill the start of `out`, and gives how many octets
    /// came: one at least. The shared copy is cleared.
    pub fn read(&mut self, out: &mut [u8; OCTETS]) -> Result<usize, Failed> {
        let n = self.request()?;
        let to = out.get_mut(..n).unwrap_or_default();
        let memory = self.device.held().memory;
        memory.copy_out(DATA, to);
        memory.copy_in(DATA, &[0; OCTETS]);
        // Random octets are all zero once in 2^64 answers of this length.
        if n >= 8 && to.iter().all(|&o| o == 0) {
            return Err(Failed::Unwritten(n));
        }
        Ok(n)
    }

    /// The same, with one more try after a reset. A second failure ends the
    /// driver.
    pub fn read_or_end(&mut self, out: &mut [u8; OCTETS]) -> usize {
        let why = match self.read(out) {
            Ok(n) => return n,
            Err(e) => e,
        };
        self.device.failed(&why);
        self.start_or_end();
        self.device.say(format_args!("the device was reset"));
        match self.read(out) {
            Ok(n) => n,
            Err(e) => {
                out.zeroize();
                self.device.failed(&e);
                panic!("the device failed again after its reset: {e}");
            }
        }
    }

    /// One request. How many octets the device wrote.
    fn request(&mut self) -> Result<usize, Failed> {
        self.number = self.number.wrapping_add(1);
        let number = self.number;
        let start = self.device.now_ms();
        let held = self.device.held();
        let ([queue], memory) = (held.queues, held.memory);
        let data = [Segment::writable(DATA, OCTETS as u32)];
        let submitted = queue.submit(memory, &data, number);
        submitted.map_err(Failed::Refused)?;
        held.transport.notify(memory, queue)?;
        let done = watch(&mut self.device, start, ANSWER_MS, |device| {
            let held = device.held();
            let [queue] = held.queues;
            let done = queue.poll(held.memory).map_err(Failed::Broken)?;
            if let Some(c) = done.as_slice().first() {
                // One request is out, and the queue holds a completion to
                // it, so the number says nothing new.
                debug_assert_eq!(c.tag, number);
                return match c.octets as usize {
                    0 => Err(Failed::Empty),
                    n => Ok(Some(n)),
                };
            }
            if held.transport.needs_reset() {
                return Err(Fault::NeedsReset.into());
            }
            Ok(None)
        })?;
        done.ok_or(Failed::Late)
    }
}
