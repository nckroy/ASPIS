// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a route of the manifest gives (ADR 0073, rule 5): one place that
//! knows every resource. Each owner's file answers for its own.

use core::cell::Cell;

use aspis_boot::badge::{Run, Writer};
use aspis_boot::manifest::types::{Resource, Route};
use aspis_rt::interfaces::cnode::v1::{self as cnode, types::Rights};
use aspis_rt::kernel::CNode;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use idl_rt::kernel::Slot;

use crate::entry::Starts;
use crate::{devices, display, entropy, memory, shutdown, slots};

/// The boot's objects that a route gives as they are: each one's slot, or
/// None if this machine has none.
pub struct Boot {
    /// None too once it was given ([`entropy::given`]).
    pub seed: Cell<Option<CSlot>>,
    pub device_tree: Option<CSlot>,
    pub information: Option<CSlot>,
    pub framebuffer: Option<CSlot>,
    /// B's own ([`entropy::make_restore`]).
    pub restore: CSlot,
}

impl Boot {
    /// What the boot gave. It names every object, and leaves the slot of one
    /// that it hasn't empty.
    pub fn of(start: &Start<'_>, restore: CSlot) -> Boot {
        let root = CNode::from(Slot(start.block.self_.root_cnode));
        let there = |name| {
            let slot = start.slot(start.cap(name)?)?;
            cnode::Calls::identify(&root, slot.index, slot.depth)
                .is_ok()
                .then_some(slot)
        };
        Boot {
            seed: Cell::new(there("seed")),
            device_tree: there("device_tree"),
            information: there("boot_info"),
            framebuffer: there("framebuffer"),
            restore,
        }
    }
}

/// What there is of a resource.
#[derive(Clone, Copy, Debug)]
pub enum Answer {
    /// This capability, of which the entry gets a copy with these rights.
    Given {
        /// Its slot's address, at depth 64.
        address: u64,
        rights: Rights,
        /// The badge of the copy, or 0 for none.
        badge: u64,
    },
    /// This machine has none. The entry starts without the name, and a line
    /// says so.
    Absent,
    /// Nobody has built it yet: the entry can't start.
    NotYet,
}

impl Answer {
    /// The capability in a slot of the boot's, with these rights, if there
    /// is one.
    pub fn of(slot: Option<CSlot>, rights: Rights) -> Answer {
        match slot {
            Some(s) => Answer::Given {
                address: s.address,
                rights,
                badge: 0,
            },
            None => Answer::Absent,
        }
    }
}

/// What there is, for `run`, of the resource that `route` names.
pub fn find(on: &Starts<'_>, route: &Route<'_>, run: Run) -> Answer {
    match route.resource {
        Resource::Seed => entropy::seed(&on.boot),
        Resource::RestoreSignal => entropy::restore(&on.boot),
        Resource::DeviceTree => devices::device_tree(&on.boot),
        Resource::DeviceControl => devices::control(on, run),
        Resource::DeviceAuthority => devices::authority(),
        Resource::Framebuffer => display::framebuffer(&on.boot),
        Resource::BootFramebuffer => display::boot_framebuffer(),
        Resource::RootInterface | Resource::PowerKey => shutdown::session(run),
        Resource::Pool => memory::route(on),
        // To write, and not to read what others wrote. The badge says whose
        // the lines are.
        Resource::LogWrite => match Writer::Entry(run).badge() {
            Some(badge) => Answer::Given {
                address: on.log_ring,
                rights: Rights::WRITE,
                badge,
            },
            None => Answer::Absent,
        },
        // One core's. The number is taken modulo the cores online, as every
        // core number of the manifest is.
        Resource::SchedControl => {
            let place = usize::from(route.core.unwrap_or(0)) % on.cores.len();
            match on.cores.iter().nth(place) {
                Some((_, core)) => Answer::Given {
                    address: core.control.address(),
                    rights: slots::ALL,
                    badge: 0,
                },
                None => Answer::Absent,
            }
        }
        Resource::BootInformation => Answer::of(on.boot.information, Rights::READ),
        // Another entry's, and not the boot's: `grants` has each run's
        // duplicate.
        Resource::Offered => Answer::NotYet,
    }
}
