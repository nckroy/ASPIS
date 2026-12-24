// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client on a node whose date comes from time servers (C34c). It waits
//! for the first date with the client library, and logs it. `cargo xtask`
//! compares it with the servers' own time.
//!
//! It is ready at once, since the boot must end without a date. With `mode` in
//! its environment it does what [`t_servers`](super::t_servers) has for that.

use aspis_interfaces::aspis::time::v1::types::State;
use aspis_time::client::Error;
use aspis_time::{SECOND, Time};

use super::{READ, Reader, now, t_servers};
use crate::{Process, stay};

/// How long each wait is at most, in seconds.
const WAITS: u64 = 60;
/// Servers are in agreement to a second and a half. What the clocks here lose
/// over the wait comes on top.
pub const SURE: u64 = 3 * SECOND;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    match p.text("mode") {
        "" => {}
        mode => t_servers::run(p, mode),
    }
    let mut t = Time::new(p.caller, p.named(READ));
    let hz = p.caller.timing.hz;
    let from = now();
    let first = t.now(from + 20 * hz);
    assert!(first.is_err(), "there is a date already: {first:?}");
    p.ready();
    let date = loop {
        match t.wait(now() + WAITS * hz) {
            Ok(n) => break n,
            // The run has a limit of its own.
            Err(Error::NoTime(_) | Error::Slow) => say!(p, "there is no date yet"),
            Err(e) => panic!("no date came: {e:?}"),
        }
    };
    let ms = (now() - from) * 1_000 / hz;
    // Nothing corrects the clock from here on: this machine has none that is
    // trusted, and the servers are asked again only later.
    let state = Reader::new(p).status().state;
    assert_eq!(state, State::HOLDOVER);
    assert!(date.uncertainty <= SURE, "{date:?}");
    say!(p, "the date came after {ms} ms, {date:?}");
    say!(p, "it is {} now", date.time.seconds());
    stay()
}
