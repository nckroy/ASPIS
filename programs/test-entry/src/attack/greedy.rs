// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes pages until it is refused one. That may only happen once every
//! original has gone to the store. It keeps them all until it is stopped.

use crate::waits::{GROWTH, Growth};
use crate::{Process, stay};

/// `OBJECT`: more pages than there are to borrow. `LEAST`: how many it must
/// get.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (pages, least) = (p.number("OBJECT"), p.number("LEAST"));
    let there = p.pages(pages);
    let growth = Growth::start(p, there, pages, 3, (6_500, 40_000));
    let refused = growth.refused(p);
    let (has, ms) = (refused.pages, refused.waited_ms);
    say!(
        p,
        "was refused a page after {ms} ms, with {has}; before that {GROWTH}"
    );
    assert!(has >= least, "that is under {least}");
    p.ready();
    stay()
}
