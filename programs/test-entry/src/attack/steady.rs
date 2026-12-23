// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Grows a little at a time while the others attack, at a low priority, and
//! never waits long for a page.

use aspis_rt::time::{Deadline, sleep_until};

use super::report;
use crate::lent::Session;
use crate::waits::Waits;
use crate::{Process, stay};

/// `TIMES`: how often it grows by `PAGES`, once in `EVERY_MS`.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (times, pages) = (p.number("TIMES"), p.number("PAGES"));
    let every = p.number("EVERY_MS") * 1_000_000;
    // The memory server knows the job from its start.
    let _ = Session::of(p);
    let there = p.pages(times * pages);
    let waits = Waits::new();
    p.ready();
    for n in 0..times {
        let next = Deadline::after(every);
        waits.touch(&there, n * pages..(n + 1) * pages);
        if let Err(e) = next.map(sleep_until) {
            panic!("no clock: {e:?}");
        }
    }
    say!(p, "grew {times} times by {pages} pages: {waits}");
    waits.check();
    report(p);
    stay()
}
