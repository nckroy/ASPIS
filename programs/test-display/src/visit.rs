// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that starts while another ([`crate::busy`]) presents without a
//! pause. The driver answers nothing while it copies, so each thing that is
//! asked of it waits for a copy of the whole screen: the root server's `mint`
//! for this entry, this one's bind, and its calls. None may wait too long: the
//! root server ends a driver that doesn't mint in time (`aspis_boot::plan`).
//!
//! The boot monitor then stops the other, and this one must get the output.
//! That may take [`OWED_RETRY_MS`] and more: `end_sessions` waits for a copy
//! too, and if that is longer than [`END_CALL_MS`], it is asked again then.
//!
//! [`OWED_RETRY_MS`]: aspis_boot::plan::OWED_RETRY_MS
//! [`END_CALL_MS`]: aspis_boot::plan::END_CALL_MS

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_session::Binder;

use crate::display::{Display, Why};

/// How often it asks, and for how long. The other is stopped at once when the
/// boot is complete.
const EVERY_MS: u64 = 200;
const WAIT_MS: u64 = 60_000;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    assert_eq!(display.claim(), Err(Why::AlreadyClaimed));
    say!(p, "is answered while another client presents");
    let from = now_ms();
    p.ready();
    loop {
        match display.claim() {
            Ok(None) => break,
            Err(Why::AlreadyClaimed) => {}
            other => panic!("the output of a client that was stopped: {other:?}"),
        }
        assert!(now_ms() - from < WAIT_MS, "the output is never free");
        sleep_ms(EVERY_MS);
    }
    let after = now_ms() - from;
    say!(p, "has the stopped client's output, after {after} ms");
    stay()
}
