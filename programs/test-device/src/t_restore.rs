// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Says that the node was restored, as the platform would (ADR 0076, rule
//! 8), and ends. The script starts it.

use aspis_driver::{Process, say};
use aspis_session::Kernel;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    say!(p, "the node is restored now");
    assert!(p.caller.kernel.advance(p.named("restore")), "no restore");
    0
}
