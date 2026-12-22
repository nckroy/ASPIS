// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A virtio device with `N` queues, as the logic of its requests sees it.
//! [`crate::virtio::Virtio`] is the real one, and the host's tests have a
//! model.

use core::fmt;

use aspis_virtio::{Fault, Queue, Registers, Shared, Transport};

/// The memory that a driver shares with its client: an object of the driver's run.
pub trait Buffer {
    /// Ends what the last client was given.
    fn take_back(&mut self);
    /// Clears it.
    fn clear(&mut self);
    /// Copies octets out of it, and into it. The range is inside.
    fn read(&mut self, at: usize, to: &mut [u8]);
    fn write(&mut self, at: usize, from: &[u8]);
}

/// What a request needs at once.
pub struct Held<'a, R, M, const N: usize> {
    pub transport: &'a mut Transport<R>,
    pub memory: &'a mut M,
    pub queues: &'a mut [Queue; N],
}

pub trait Device<const N: usize> {
    type Registers: Registers;
    type Memory: Shared;

    fn held(&mut self) -> Held<'_, Self::Registers, Self::Memory, N>;

    /// Whether an IOMMU (input/output memory management unit) stands between
    /// the device and memory.
    fn translated(&self) -> bool;

    /// Resets the device, clears the memory that it shares and gives it to
    /// the device, settles the features, and sets up the queues. The device
    /// then waits for [`Device::run`].
    fn settle(&mut self) -> Result<(), Fault>;

    /// Lets the device work.
    fn run(&mut self) -> Result<(), Fault> {
        self.held().transport.run()
    }

    /// Waits for the first queue's interrupt, `ms` milliseconds at most, and
    /// then does what [`Device::acknowledge`] does.
    fn wait(&mut self, ms: u64);

    /// Lets the next interrupts come. The device is looked at after it, so
    /// that nothing is missed.
    fn acknowledge(&mut self);

    /// Milliseconds since some moment. It never goes back.
    fn now_ms(&mut self) -> u64;

    /// Logs that the device failed, with the faults of its accesses. It
    /// comes before the reset.
    fn failed(&mut self, why: &dyn fmt::Display);

    /// Logs a line.
    fn say(&mut self, what: fmt::Arguments<'_>);
}
