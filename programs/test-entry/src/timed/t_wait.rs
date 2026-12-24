// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One who can't go on without a date: it waits from the start with the
//! client library, as the servers that check certificates will, and wakes
//! when somebody confirms a time.

use aspis_time::{SECOND, Time};

use super::{READ, now};
use crate::{Process, stay};

/// How long it waits at most. The entries before the confirmation take a
/// second or two on a laptop.
const WAITS: u64 = 60;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut t = Time::new(p.caller, p.named(READ));
    let from = now();
    let hz = p.caller.timing.hz;
    let first = t.now(from + 20 * hz);
    assert!(first.is_err(), "there is a time already: {first:?}");
    // Whoever confirms comes after it.
    p.ready();
    match t.wait(from + WAITS * hz) {
        Ok(n) => assert!(n.uncertainty <= 3 * SECOND, "{n:?}"),
        Err(e) => panic!("no time came: {e:?}"),
    }
    say!(p, "the time came after {} ms", (now() - from) * 1_000 / hz);
    stay()
}
