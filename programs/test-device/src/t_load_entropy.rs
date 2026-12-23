// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `t-entropy`'s server for the fault runs: it wants random octets for good,
//! and looks at each 4,096 of them.

use aspis_driver::Process;

use crate::passes::Passes;
use crate::t_entropy;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    t_entropy::serve(p, Some(Passes::default()))
}
