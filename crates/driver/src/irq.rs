// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An interrupt of the driver's device, which advances an eventcount.

use aspis_rt::interfaces::{eventcount::v1 as eventcount, interrupt_handler::v1 as handler};
use aspis_rt::kernel::{Eventcount, InterruptHandler};
use aspis_rt::untyped::Object;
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
        let handler = InterruptHandler::from(Slot(p.named(name).address));
        let count = p.make(Object::Eventcount);
        if let Err(e) = handler::Calls::set_eventcount(&handler, Slot(count.address)) {
            panic!("{name} takes no eventcount: {e:?}");
        }
        Irq {
            handler,
            count: Eventcount::from(Slot(count.address)),
            seen: 0,
        }
    }

    /// Waits for the next interrupt, for as long as it takes. The device
    /// interrupts no more until [`Irq::done`].
    pub fn wait(&mut self) {
        match eventcount::Calls::wait(&self.count, self.seen + 1, None) {
            Ok(n) => self.seen = n,
            Err(e) => panic!("can't wait for an interrupt: {e:?}"),
        }
    }

    /// The device was looked at, and no longer asks: the next interrupt may
    /// come.
    pub fn done(&self) {
        if let Err(e) = handler::Calls::ack(&self.handler) {
            panic!("can't acknowledge an interrupt: {e:?}");
        }
    }
}
