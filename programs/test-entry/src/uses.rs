// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Works with the memory server and the entropy service for good, beside the
//! drivers' clients: the load under which a production image's servers must
//! answer the root server in time.

use aspis_rt::time;

use crate::lent::{Session, by, insist};
use crate::randomness::Client;
use crate::{Process, sleep_ms, touch};

/// How often it says that a pass was right.
const LINE_MS: u64 = 1_000;

fn now_ms() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns / 1_000_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// `OBJECT`: how many pages it borrows, one with each pass, and none while it
/// has some left of what it was lent before. `EVERY_MS`: how long it rests
/// after one. Each pass calls the memory server, to borrow or to ask how it is.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (all, every) = (p.number("OBJECT"), p.number("EVERY_MS"));
    let there = p.pages(all);
    let session = Session::of(p);
    let mut memory = session.memory(p.caller);
    let mut entropy = Client::new(p);
    p.ready();
    let mut before = [0; 64];
    let (mut n, mut had, mut said) = (0, 0, None);
    loop {
        if n < all && n == had {
            had += u64::from(insist(&mut memory, 1));
        } else if let Err(e) = memory.info(by()) {
            panic!("info: {e:?}");
        }
        if n < all {
            touch(&there, n..n + 1);
        }
        let mut octets = [0; 64];
        entropy.until_answered(|c| c.generate(64, &mut octets));
        assert_ne!(octets, before, "the same octets twice");
        before = octets;
        n += 1;
        let now = now_ms();
        if said.is_none_or(|at| now - at >= LINE_MS) {
            said = Some(now);
            say!(p, "pass {n}: a page and 64 random octets");
        }
        sleep_ms(every);
    }
}
