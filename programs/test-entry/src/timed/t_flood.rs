// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One who asks for the date as fast as it can.

use super::{Reader, now};
use crate::{Process, stay};

/// The service's share is enough for some 25 calls in a second, so these take
/// 3 s on any machine that isn't slower than that: longer than `t-read`
/// measures beside them. More would only make each change's tests longer.
const CALLS: u64 = 80;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut r = Reader::new(p);
    let from = now();
    for _ in 0..CALLS {
        if let Err(s) = r.now() {
            panic!("there is no time: {s:?}");
        }
    }
    let ms = (now() - from) * 1_000 / p.caller.timing.hz;
    say!(p, "{CALLS} calls of now took {ms} ms");
    p.ready();
    stay()
}
