// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Is registered before `greedy` and borrows nothing until that one has all
//! there is. The memory-pressure eventcount tells it so.

use aspis_session::Kernel;
use aspis_session::kernel::WaitError;

use super::{report, take_the_floor};
use crate::lent::{Session, by};
use crate::{Process, stay};

/// The longest time between two passes of the memory server's that find too
/// little for one job, in milliseconds, with much to spare.
const OVER_MS: u64 = 3_000;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let session = Session::of(p);
    let kernel = p.caller.kernel;
    let pressure = match session.memory(p.caller).pressure(by()) {
        Ok(s) => s,
        Err(e) => panic!("no pressure eventcount: {e:?}"),
    };
    let Some(first) = kernel.count(pressure) else {
        panic!("the pressure can't be read");
    };
    p.ready();
    let mut count = match kernel.wait_count(pressure, first + 1, Some(by())) {
        Ok(n) => n,
        Err(e) => panic!("nobody was short of memory: {e:?}"),
    };
    // Each time round follows an advance, of which one job brings few.
    for _ in 0..1_000 {
        let Ok(until) = aspis_rt::time::Deadline::after(OVER_MS * 1_000_000) else {
            panic!("no clock");
        };
        match kernel.wait_count(pressure, count + 1, Some(until.counts())) {
            Ok(n) => count = n,
            Err(WaitError::TimedOut) => break,
            Err(e) => panic!("the pressure: {e:?}"),
        }
    }
    say!(p, "was told {} times that memory is short", count - first);
    take_the_floor(p, session);
    report(p);
    stay()
}
