// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a route of the manifest gives (ADR 0073, rule 5): one place that
//! knows every resource. Each owner's file answers for its own.

use core::cell::Cell;

use aspis_boot::badge::{Run, Writer};
use aspis_boot::manifest::types::{Resource, Route};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_startup_block::root_server;

use crate::entry::Starts;
use crate::{devices, display, entropy, memory, shutdown, slots, works};

/// The boot's objects that a route gives as they are: each one's slot, or
/// None if this machine has none.
pub struct Boot {
    /// None too once it was given ([`entropy::given`]).
    pub seed: Cell<Option<CSlot>>,
    pub device_tree: Option<CSlot>,
    pub information: Option<CSlot>,
    /// Its memory, and the kernel's object that says who draws there (ADR
    /// 0042, rule 6).
    pub framebuffer: Option<CSlot>,
    pub boot_framebuffer: Option<CSlot>,
    /// The page in which the boot stub hands over the disk's key. **It is
    /// given in each run and stays here:** a restart needs it, and the
    /// shutdown clears it ([`shutdown::know`]).
    pub disk_key: Option<CSlot>,
    /// The one with the key of the genesis slot ([`slot_key`]), given and kept
    /// in the same way.
    pub slot_key: Option<CSlot>,
    /// B's own ([`entropy::make_restore`]).
    pub restore: CSlot,
    /// B's own too, if somebody gets it ([`works::make`]).
    pub works: Option<CSlot>,
}

impl Boot {
    /// What the boot gave. The kernel leaves out the name of an object that
    /// it hasn't, and a slot that is empty all the same holds none either
    /// ([`Start::object`]).
    pub fn of(start: &Start<'_>, restore: CSlot, works: Option<CSlot>) -> Boot {
        Boot {
            seed: Cell::new(start.object("seed")),
            device_tree: start.object("device_tree"),
            information: start.object("boot_info"),
            framebuffer: start.object("framebuffer"),
            boot_framebuffer: start.object("boot_framebuffer"),
            disk_key: start.object("disk_key"),
            slot_key: slot_key(start),
            restore,
            works,
        }
    }
}

/// The page in which the boot stub hands over the key of the genesis slot, if
/// it made one. The startup block has no room for its name, so the kernel and
/// the root server share the number of its root slot.
pub fn slot_key(start: &Start<'_>) -> Option<CSlot> {
    start.object_at(root_server::bridged(root_server::SLOT_KEY))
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
        Resource::NodeWorks => works::route(&on.boot),
        Resource::DeviceTree => devices::device_tree(&on.boot),
        Resource::DeviceControl => devices::control(on, run),
        Resource::DeviceAuthority => devices::authority(),
        Resource::Framebuffer => display::framebuffer(&on.boot),
        Resource::BootFramebuffer => display::boot_framebuffer(&on.boot),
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
        // To read, and to wait for more. The manifest's checks give it to
        // nobody in a production build.
        Resource::LogRead => Answer::Given {
            address: on.log_ring,
            rights: Rights::READ,
            badge: 0,
        },
        #[cfg(aspis_test_build)]
        Resource::MonitorInput => crate::monitor::typed(),
        // There is no monitor, and the checks let nobody ask.
        #[cfg(not(aspis_test_build))]
        Resource::MonitorInput => Answer::Absent,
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
        // The storage server writes the volume's witness there, and a new
        // volume's key.
        Resource::DiskKey => Answer::of(on.boot.disk_key, Rights(Rights::READ.0 | Rights::WRITE.0)),
        // The key service only reads its page: nobody but the stub writes
        // there, and the shutdown.
        Resource::SlotKey => Answer::of(on.boot.slot_key, Rights::READ),
        // Another entry's, and not the boot's: `grants` has each run's
        // duplicate.
        Resource::Offered => Answer::NotYet,
    }
}
