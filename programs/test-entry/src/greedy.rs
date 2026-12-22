// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Borrows until it is refused, and then gets a memory fault. It holds most
//! of what there is to borrow while `big` starts.

use crate::{Process, sleep_ms, touch};

/// `BORROW`: the pages that it holds before it says that it is ready.
/// `OBJECT`: all of its pages, more than the root server may lend.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (borrow, all) = (p.number("BORROW"), p.number("OBJECT"));
    let there = p.pages(all);
    touch(&there, 0..borrow);
    say!(p, "has {borrow} pages");
    p.ready();
    // Until `big` runs, too.
    sleep_ms(p.number("HOLD_MS"));
    touch(&there, borrow..all);
    say!(p, "was refused nothing");
    loop {
        sleep_ms(1_000);
    }
}
