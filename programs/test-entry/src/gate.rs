// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes the condition that `after-gate` waits for: it reports detail 1
//! 200 ms after it is ready, and right after that that it is degraded. A
//! condition holds from the first report to the end of the run.

use aspis_interfaces::aspis::manager::v1::types::Status;

use crate::{Process, limit, sleep_ms, stay};

pub fn run(p: &Process<'_, '_>) -> ! {
    p.ready();
    sleep_ms(200);
    let mut manager = p.manager();
    for (status, detail) in [(Status::RUNNING, 1), (Status::DEGRADED, 0)] {
        if let Err(e) = manager.report(status, detail, None, limit()) {
            panic!("report {detail}: {e:?}");
        }
    }
    stay()
}
