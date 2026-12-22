// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asks for memory again and again, on another core than `crowd`, while
//! `crowd`'s threads fault. It gets all of it: the root server's messages
//! thread keeps nobody waiting.

use crate::{Process, sleep_ms, stay, touch};

/// `OBJECT`: its pages, `STEP` of which it touches every `EVERY_MS`, from
/// `AFTER_MS` on.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (all, step, every) = (p.number("OBJECT"), p.number("STEP"), p.number("EVERY_MS"));
    let there = p.pages(all);
    sleep_ms(p.number("AFTER_MS"));
    let mut at = 0;
    while at < all {
        let end = all.min(at + step);
        touch(&there, at..end);
        at = end;
        sleep_ms(every);
    }
    say!(p, "got all of its {all} pages");
    p.ready();
    stay()
}
