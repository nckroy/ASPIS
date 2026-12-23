// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An interrupt of the driver's device, which advances an eventcount.

use aspis_rt::interfaces::{eventcount::v1 as eventcount, interrupt_handler::v1 as handler};
use aspis_rt::kernel::{Eventcount, InterruptHandler};
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_rt::untyped::Object;
use aspis_session::kernel::{WaitError, wait_result};
use idl_rt::kernel::Slot;

use crate::Process;

/// An interrupt that the root server gave the driver by a name.
#[derive(Debug)]
pub struct Irq {
    handler: InterruptHandler,
    count: Eventcount,
    /// How many of them the driver has seen.
    seen: u64,
}

impl Irq {
    /// The interrupt that CAPS names `name`, with an eventcount of its own.
    pub fn named(p: &mut Process<'_, '_>, name: &str) -> Irq {
        let handler = p.named(name);
        Irq::of(p, handler)
    }

    /// The interrupt of this handler, with an eventcount of its own.
    pub fn of(p: &mut Process<'_, '_>, handler: CSlot) -> Irq {
        let count = p.make(Object::Eventcount);
        Irq::on(handler, count)
    }

    /// The interrupt of this handler, with an eventcount that it may share
    /// with others.
    ///
    /// One that came before, such as the last that the driver's previous run
    /// caused, found no eventcount, so the kernel masked it until it is
    /// acknowledged. That is done here, or none would ever come. If the device
    /// still asks, it comes now.
    pub fn on(handler: CSlot, count: CSlot) -> Irq {
        let handler = InterruptHandler::from(Slot(handler.address));
        if let Err(e) = handler::Calls::set_eventcount(&handler, Slot(count.address)) {
            panic!("an interrupt takes no eventcount: {e:?}");
        }
        let irq = Irq {
            handler,
            count: Eventcount::from(Slot(count.address)),
            seen: 0,
        };
        irq.done();
        irq
    }

    /// Waits for the next interrupt, for as long as it takes. The device
    /// interrupts no more until [`Irq::done`].
    pub fn wait(&mut self) {
        match eventcount::Calls::wait(&self.count, self.seen + 1, None) {
            Ok(n) => self.seen = n,
            Err(e) => panic!("can't wait for an interrupt: {e:?}"),
        }
    }

    /// The same, for `ms` milliseconds at most. Whether one came.
    pub fn wait_for(&mut self, ms: u64) -> bool {
        let until = match Deadline::after(ms.saturating_mul(1_000_000)) {
            Ok(d) => d.counts(),
            Err(e) => panic!("no clock: {e:?}"),
        };
        let r = eventcount::Calls::wait(&self.count, self.seen + 1, Some(until));
        match wait_result(r) {
            Ok(n) => self.seen = n,
            Err(WaitError::TimedOut) => return false,
            Err(e) => panic!("can't wait for an interrupt: {e:?}"),
        }
        true
    }

    /// How many of them came, up to the last wait.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// The device was looked at, and no longer asks: the next interrupt may
    /// come.
    pub fn done(&self) {
        if let Err(e) = handler::Calls::ack(&self.handler) {
            panic!("can't acknowledge an interrupt: {e:?}");
        }
    }
}
