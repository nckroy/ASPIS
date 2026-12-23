// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entries of the table `attack`: jobs that take what they can of the
//! memory server and of the node's memory, and honest ones beside them, each
//! of which gets its reservation and 64 pages more.

pub mod copier;
pub mod flood;
pub mod greedy;
pub mod late;
pub mod quiet;
pub mod reuse;
pub mod steady;
pub mod victim;

use aspis_interfaces::aspis::manager::v1::types::Status;

use crate::lent::{Session, by};
use crate::waits::{Waits, now_us};
use crate::{Process, limit};

/// What every job may borrow, whatever the others do.
const FLOOR: u64 = 64;

/// Makes the condition of the manifest that goes with the detail 1.
pub fn report(p: &Process<'_, '_>) {
    if let Err(e) = p.manager().report(Status::RUNNING, 1, None, limit()) {
        panic!("report: {e:?}");
    }
}

/// Takes the job's reservation and [`FLOOR`] more, by faults alone, and says
/// how long it waited for them and for a call.
fn take_the_floor(p: &mut Process<'_, '_>, session: Session) {
    let mut m = session.memory(p.caller);
    let began = now_us();
    let before = match m.info(by()) {
        Ok(i) => i,
        Err(e) => panic!("info: {e:?}"),
    };
    let call_ms = (now_us() - began) / 1_000;
    assert_eq!(before.borrowed, 0, "it borrowed before");
    let most = before.free + FLOOR;
    let there = p.pages(most);
    let waits = Waits::new();
    // A few of them are for tables and for the kernel's records.
    let mut has = before.free + FLOOR - 4;
    waits.touch(&there, 0..has);
    let after = loop {
        let is = match m.info(by()) {
            Ok(i) => i,
            Err(e) => panic!("info: {e:?}"),
        };
        if is.borrowed >= FLOOR || has == most {
            break is;
        }
        waits.touch(&there, has..has + 1);
        has += 1;
    };
    assert_eq!(after.reserved, before.reserved);
    assert!(after.borrowed >= FLOOR, "{after:?}");
    say!(
        p,
        "has its {} pages and {} more: {waits}; a call took {call_ms} ms",
        after.reserved,
        after.borrowed
    );
    waits.check();
}
