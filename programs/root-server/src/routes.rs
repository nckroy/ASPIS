// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a route of the manifest gives (ADR 0073, rule 5): one place that
//! knows every resource. Each owner's file answers for its own.

use aspis_boot::manifest::types::{Resource, Route};
use aspis_rt::interfaces::cnode::v1::types::Rights;

use crate::{devices, display, entropy, shutdown};

/// What there is of a resource.
#[derive(Clone, Copy, Debug)]
pub enum Answer {
    /// This capability, of which the entry gets a copy with these rights.
    #[allow(dead_code)] // Steps 4 and 5 give the first ones.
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

/// What there is of the resource that `route` names.
pub fn find(route: &Route<'_>) -> Answer {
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
        // Step 4 of C19.
        Resource::LogWrite | Resource::SchedControl => Answer::NotYet,
        // Step 5.
        Resource::BootInformation | Resource::Offered => Answer::NotYet,
    }
}
