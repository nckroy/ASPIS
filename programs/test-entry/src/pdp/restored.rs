// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Ends with the status "restored" in every run, though nothing was restored
//! since it began. The root server knows that, and gives it up as any other
//! entry that keeps ending (ADR 0082, rule 1). The boot test `pdp-restore` has
//! it beside the policy decision point, whose ends it doesn't count.

use aspis_rt::exit::RESTORED;

use crate::{Process, sleep_ms};

pub fn run(p: &Process<'_, '_>) -> u64 {
    p.ready();
    sleep_ms(200);
    RESTORED
}
