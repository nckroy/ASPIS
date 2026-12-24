// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One who asks for the date as fast as it can.

use super::{Reader, now};
use crate::{Process, stay};

/// How long it asks, in seconds. It is a time and no number of calls, so that
/// on a fast machine too it is still asking when `t-read` measures beside it:
/// one whom the flood kept out until its end would wait for longer than
/// `t-read` allows. More would only make each change's tests longer.
const LASTS: u64 = 4;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut r = Reader::new(p);
    let end = now() + LASTS * p.caller.timing.hz;
    let mut calls = 0u64;
    while now() < end {
        if let Err(s) = r.now() {
            panic!("there is no time: {s:?}");
        }
        calls += 1;
    }
    say!(p, "asked without end for {LASTS} s, {calls} times");
    p.ready();
    stay()
}
