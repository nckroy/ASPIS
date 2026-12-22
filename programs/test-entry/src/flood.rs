// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sends the root server what it can't use, as fast as it can, for a while:
//! a large memory object, whose last holder is then the root server, as a
//! grant minter and as an offer. Entries go on starting meanwhile.

use aspis_rt::time::Deadline;
use idl_rt::cap::CapArg;

use crate::{Process, limit, stay, touch};

/// `PAGES`: the object's size. `FOR_MS`: how long.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (pages, ms) = (p.number("PAGES"), p.number("FOR_MS"));
    let object = p.memory(pages);
    let there = p.map(object, pages);
    touch(&there, 0..pages);
    let _ = there.unmap();
    p.ready();
    let mut manager = p.manager();
    let end = match Deadline::after(ms * 1_000_000) {
        Ok(d) => d,
        Err(e) => panic!("no clock: {e:?}"),
    };
    // The first one that it takes is the entry's minter, for all the root
    // server knows. It refuses every other, and lets go of it.
    let _ = manager.announce(CapArg::Move(object), limit());
    let mut sent = 1u64;
    while end.has_passed() == Ok(false) {
        let next = p.memory(1);
        // Step 5 of C19 adds an offer in each round.
        let _ = manager.announce(CapArg::Move(next), limit());
        sent += 1;
    }
    say!(p, "sent {sent} capabilities");
    stay()
}
