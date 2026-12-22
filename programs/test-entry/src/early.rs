// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Runs before the memory server does, and grows all the time. So the root
//! server lends to it at first, and the memory server from when it serves.
//! It has no session with that one, since its startup block was written
//! before.

use crate::{Process, sleep_ms, stay, touch};

/// How many pages it touches between two lines.
const LINE: u64 = 50;

/// `OBJECT`: its pages, one of which it touches every `EVERY_MS`, for longer
/// than a boot takes.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (all, every) = (p.number("OBJECT"), p.number("EVERY_MS"));
    let session = p.start.block.memory_endpoint;
    assert_eq!(session, None, "a session with a server that didn't run");
    let there = p.pages(all);
    let first = p.number("BORROW");
    touch(&there, 0..first);
    p.ready();
    for n in first..all {
        touch(&there, n..n + 1);
        if n.is_multiple_of(LINE) {
            say!(p, "goes on");
        }
        sleep_ms(every);
    }
    stay()
}
