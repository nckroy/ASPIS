// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The machine's power (ADR 0081).
//!
//! **Nothing here uses the power object yet**, whose capability the kernel
//! gives the root server at boot, so nothing can turn the node off or reboot
//! it. C72 owns this file.
//!
//! **What an orderly shutdown does next** comes from
//! `aspis_boot::shutdown::Order`, which goes by the manifest: within a phase,
//! entries stop in the reverse of its order, not of the order in which they
//! started. By C72's plan, the shutdown thread first suspends the boot
//! thread, so nothing starts, restarts or tears down an entry any more. It
//! doesn't use the boot's plan (`aspis_boot::plan`).

use aspis_boot::check::SHUTDOWN_SHARE;
use aspis_rt::slots::Slots;
use aspis_rt::untyped::Pool;

use crate::routes::Answer;
use crate::threads::Maker;

/// C72: starts the thread that serves `aspis.root` with
/// [`crate::serve::run`]: on an endpoint of its own, in `slots`, with the
/// share [`SHUTDOWN_SHARE`] of the boot core and the desk
/// [`crate::cells::SHUTDOWN`]. The arguments are as
/// [`crate::devices::start_server`]'s. For now it does nothing: C72's
/// shutdown thread isn't built.
pub fn start_server(maker: &mut Maker, slots: Slots, own: &mut Slots, memory: &mut Pool<1>) {
    debug_assert_eq!(slots.remaining(), crate::slots::SHUTDOWN_SLOTS);
    let _ = (maker, slots, own, memory, SHUTDOWN_SHARE);
}

/// The route of a session of `aspis.root`.
pub fn root_interface() -> Answer {
    Answer::NotYet
}
