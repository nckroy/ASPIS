// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Says in its first run that it failed, and does nothing more: the root
//! server ends the run and starts another, which is well.

use aspis_interfaces::aspis::manager::v1::types::Status;

use crate::{Process, limit, stay};

/// The detail of its report.
const WHY: u32 = 7;

pub fn run(p: &Process<'_, '_>) -> ! {
    match p.run() {
        1 => {
            if let Err(e) = p.manager().report(Status::FAILED, WHY, None, limit()) {
                panic!("report: {e:?}");
            }
        }
        n => {
            p.ready();
            say!(p, "run {n} is well");
        }
    }
    stay()
}
