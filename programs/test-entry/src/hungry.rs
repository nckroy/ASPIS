// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Touches more pages than its job reserves, and gets them. Then it passes
//! its job's limit, and gets a memory fault, which ends it.

use crate::{PAGE, Process, sleep_ms, touch};

/// `BORROW`: the pages that it touches first, more than its reservation.
/// `OBJECT`: all of its pages, more than its limit.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (borrow, all) = (p.number("BORROW"), p.number("OBJECT"));
    let there = p.pages(all);
    touch(&there, 0..borrow);
    let last = there.read_word((borrow - 1) * PAGE);
    assert_eq!(last, Some(borrow - 1), "the last page that it borrowed");
    say!(p, "has {borrow} pages");
    p.ready();
    touch(&there, borrow..all);
    say!(p, "past its limit");
    loop {
        sleep_ms(1_000);
    }
}
