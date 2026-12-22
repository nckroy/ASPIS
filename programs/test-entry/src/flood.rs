// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Sends the root server what it can't use, as fast as it can, for a while.
//! Entries go on starting meanwhile.
//!
//! - **A large memory object,** in a message that means nothing. The process
//!   deletes its own capability as soon as the message is taken, so the root
//!   server most likely has the last one, and the object's end is its work.
//! - **Grant minters and offers,** in a loop: endpoints, of which it keeps
//!   the first minter alone, and memory objects, which are neither.
//!
//! Then it exits, and the root server has every slot back.

use aspis_rt::slots::CSlot;
use aspis_rt::time::{self, Deadline};
use aspis_rt::untyped::Object;
use aspis_session::Kernel;
use idl_rt::cap::{CapArg, Rights};
use idl_rt::error::Outcome;

use crate::interfaces::org::example::counter::v1 as counter;
use crate::{Process, limit, touch};

/// The time, in microseconds.
fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns / 1_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// A copy of a capability, to give away.
fn copy(p: &Process<'_, '_>, of: CSlot) -> CSlot {
    let to = p.slot();
    let all = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::GRANT)
        .union(Rights::GRANT_REPLY);
    match p.caller.kernel.copy(of, to, all) {
        Ok(()) => to,
        Err(e) => panic!("can't copy {of:?}: {e:?}"),
    }
}

/// The count of the clock `ms` milliseconds from now.
fn after(ms: u64) -> Deadline {
    match Deadline::after(ms * 1_000_000) {
        Ok(d) => d,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// `PAGES`: the large object's size. `FOR_MS`: how long the loop goes on.
pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let (pages, ms) = (p.number("PAGES"), p.number("FOR_MS"));
    let (kernel, space) = (p.caller.kernel, p.caller.space);
    let session = p.start.manager_session();
    let Some(session) = session.and_then(|s| p.start.slot(s.address())) else {
        panic!("no manager session");
    };
    let large = p.memory(pages);
    let there = p.map(large, pages);
    touch(&there, 0..pages);
    let _ = there.unmap();
    let (endpoint, small) = (p.make(Object::Endpoint), p.memory(1));
    p.ready();

    let end = after(ms);
    let caps = [Some(large), None, None];
    let until = after(20_000).counts();
    if let Err(e) = kernel.send(session, b"flood", &caps, Some(until)) {
        panic!("the root server took no message: {e:?}");
    }
    space.discard(&kernel, large);

    let mut manager = p.manager();
    let (mut taken, mut refused) = (0u64, 0u64);
    // The first answer comes after the end of the large object.
    let (mut first, mut slowest) = (None, 0);
    while end.has_passed() == Ok(false) {
        let n = taken + refused;
        let cap = copy(p, if n % 4 < 2 { endpoint } else { small });
        let began = now();
        let r = match n % 2 {
            0 => manager.announce(CapArg::Move(cap), limit()),
            _ => manager.offer(1, &counter::META, CapArg::Move(cap), limit()),
        };
        let took = now().saturating_sub(began);
        first.get_or_insert(took);
        slowest = took.max(slowest);
        match r {
            Ok(()) => taken += 1,
            Err(e) => {
                assert_eq!(e.outcome, Outcome::Refused, "{e:?}");
                refused += 1;
                // What a refused call was to move is still here.
                space.discard(&kernel, cap);
            }
        }
    }
    let first = first.unwrap_or(0);
    say!(
        p,
        "sent {} capabilities; the answer after the large object took {first} us, and the \
         slowest one {slowest} us",
        taken + refused
    );
    // Its first minter.
    assert_eq!(taken, 1, "the capabilities taken");
    0
}
