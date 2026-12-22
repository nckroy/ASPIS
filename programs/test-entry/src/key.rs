// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Says that the power key was pressed, as the key's driver does (C72; ADR
//! 0081, rule 3): once, the same press again, and then a second time, while
//! the shutdown that the first one began still runs. Before that it asks for
//! a reboot, which it has no right to and which begins nothing. It is started
//! on request.

use aspis_interfaces::aspis::root::v1::{
    self as root, methods,
    types::{Kind, Press, Reason},
};
use aspis_rt::time;
use aspis_session::{Rt, Session};
use idl_rt::error::RpcError;
use idl_rt::view::Unknown;

use crate::{Process, opts, sleep_ms};

/// The clock's count now, at which the key is pressed.
fn now() -> u64 {
    match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

pub fn run(p: &Process<'_, '_>) -> ! {
    let channel: Session<'_, Rt> = Session::borrowed(p.caller, p.named("power"), root::MINOR);
    let mut power = root::Client { channel };
    p.ready();
    let reboot = methods::shutdown::Request {
        kind: Kind::Reset,
        reason: Reason::TEST,
        within_ms: None,
        unknown_: Unknown::default(),
    };
    match power.shutdown(&opts(), reboot) {
        Err(e) if matches!(e.rpc(), Some(RpcError::MethodNotGranted(_))) => {}
        r => panic!("a shutdown without the right to one: {r:?}"),
    }
    let mut pressed = |at| {
        let unknown_ = Unknown::default();
        match power.pressed(&opts(), methods::pressed::Request { at, unknown_ }) {
            Ok(r) => r.result,
            Err(e) => panic!("pressed: {e:?}"),
        }
    };
    let first = now();
    assert_eq!(pressed(first), Press::BEGUN, "the first press");
    sleep_ms(20);
    // Reported twice, and then a key that bounces.
    assert_eq!(pressed(first), Press::SAME, "the same press");
    assert_eq!(pressed(now()), Press::SAME, "a bounce");
    say!(p, "the same press changed nothing");
    // 1.5 s after the first, however long that took.
    sleep_ms(1_400);
    say!(p, "is pressed a second time");
    let r = pressed(now());
    panic!("the second press was answered {r:?}");
}
