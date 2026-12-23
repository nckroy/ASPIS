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

/// How long a driver waits at once before it asks the device whether it needs
/// a reset: that has no interrupt here.
const LOOK_MS: u64 = 500;
/// Most looks in a row at which the clock hasn't moved. One that works moves
/// in each pause: this ends the wait where it stands still.
const STILL: u32 = 1_000;

/// Has `look` look at the device until it finds something, for `limit_ms`
/// milliseconds from `start`. None: it found nothing in that time.
///
/// **The clock alone says when that is.** An interrupt may come for nothing,
/// also from another device: with some interrupt controllers a device can
/// raise any other's. Such a wake costs a look and a pause, and never any of
/// the time that the device has.
pub fn watch<const N: usize, D: Device<N>, T, E>(
    device: &mut D,
    start: u64,
    limit_ms: u64,
    mut look: impl FnMut(&mut D) -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    let (mut last, mut still, mut woken) = (start, 0, false);
    loop {
        // The device first, and the clock, read before it, second. So an
        // answer that is there counts, however late the look was.
        let now = device.now_ms();
        if let Some(found) = look(device)? {
            return Ok(Some(found));
        }
        still = if now > last { 0 } else { still + 1 };
        last = last.max(now);
        let passed = now.saturating_sub(start);
        if passed >= limit_ms || still > STILL {
            return Ok(None);
        }
        // So interrupts for nothing, however many, don't keep the core busy.
        if core::mem::take(&mut woken) {
            device.pause();
            continue;
        }
        device.wait(LOOK_MS.min(limit_ms - passed));
        woken = true;
    }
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

    /// Sleeps for a millisecond.
    fn pause(&mut self);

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
