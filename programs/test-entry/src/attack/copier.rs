// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Does what `flood` does, and copies its copies all the while. Before that
//! it opens one session after another, copies each and closes it, and never
//! calls before it may. So the memory server can't cut it off, and what it
//! leaves to be released is bounded otherwise: it may have to wait for a
//! session, and nobody else does (`late`).

use aspis_interfaces::aspis::memory::pager::v1 as pager;
use aspis_session::memory::NoMemory;
use aspis_session::{Rt, Session as Channel};

use super::flood;
use crate::Process;
use crate::lent::{Session, by};
use crate::waits::now_us;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    flood::run(p)
}

/// The copies of each session.
pub const COPIES: u64 = 64;
/// How many sessions it opens.
pub const SESSIONS: u64 = 8;

/// Opens sessions and closes them. The thread that releases them keeps up
/// with that as a rule, and otherwise the memory server says when to come
/// again.
pub fn closes(p: &Process<'_, '_>, session: &Session) {
    let mut m = session.memory(p.caller);
    let (began, mut refused) = (now_us(), 0);
    for n in 0..SESSIONS {
        let one = loop {
            match m.registration(by()) {
                Ok(s) => break s,
                Err(NoMemory::Exhausted { .. }) if refused < 100 => refused += 1,
                Err(e) => panic!("no session after {n}: {e:?}"),
            }
        };
        flood::copy_all(n * COPIES, COPIES, &one);
        // It closes its session as it goes.
        let session: Channel<'_, Rt> = Channel::new(p.caller, one, pager::MINOR);
        drop(session);
    }
    let ms = (now_us() - began) / 1_000;
    say!(
        p,
        "closed {SESSIONS} sessions with {COPIES} copies each in {ms} ms, refused {refused} times"
    );
}
