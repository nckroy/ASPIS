// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first manager. Its first run does one behavior after the other, each
//! of which closes what it opened. A later one, as after the disk's driver
//! was started again, writes and commits its first object once more. Then it
//! waits for a restart of the storage server, and finds all that it
//! committed.

use super::{Stored, basic, big, hurry, pages, revert, set, shrink};
use crate::Process;

/// `pages`: how many the largest object has.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let run = u32::from(aspis_boot::env::run(p.environment).unwrap_or(0));
    let large = p.number("pages");
    let mut s = Stored::new(p, large.max(hurry::MAPS));
    basic::write(&mut s, run);
    if run == 1 {
        basic::only_reads(p, &mut s);
        set::run(&mut s);
        say!(p, "did basic, set and many");
        shrink::run(&mut s);
        revert::run(&mut s);
        say!(p, "did shrink and revert");
        pages::run(p, &mut s);
        hurry::run(p, &mut s);
        big::write(p, &mut s, large);
    }
    set::find(&mut s);
    say!(p, "run {run} has committed all of its objects");
    p.ready();
    loop {
        s.next_run();
        basic::find(&mut s, run);
        set::find(&mut s);
        say!(p, "found its objects after the restart");
    }
}
