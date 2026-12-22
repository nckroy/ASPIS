// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a route of the manifest gives (ADR 0073, rule 5): one place that
//! knows every resource. Each owner's file answers for its own.

use aspis_boot::badge::{Run, Writer};
use aspis_boot::manifest::types::{Resource, Route};
use aspis_rt::interfaces::cnode::v1::types::Rights;

use crate::entry::Starts;
use crate::{devices, display, entropy, shutdown, slots};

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
    #[allow(dead_code)] // C21 and C24 say so first.
    Absent,
    /// Nobody has built it yet: the entry can't start.
    NotYet,
}

/// What there is, for `run`, of the resource that `route` names.
pub fn find(on: &Starts<'_>, route: &Route<'_>, run: Run) -> Answer {
    match route.resource {
        Resource::Seed => entropy::seed(),
        Resource::DeviceTree => devices::device_tree(),
        Resource::DeviceControl => devices::control(),
        Resource::DeviceAuthority => devices::authority(),
        Resource::Framebuffer => display::framebuffer(),
        Resource::BootFramebuffer => display::boot_framebuffer(),
        Resource::RootInterface => shutdown::root_interface(),
        // C83, from `Memory::take_pool`.
        Resource::Pool => Answer::NotYet,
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
        // Step 5.
        Resource::BootInformation => Answer::NotYet,
        // Another entry's, and not the boot's: `grants` has each run's
        // duplicate.
        Resource::Offered => Answer::NotYet,
    }
}
