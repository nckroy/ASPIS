// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asks the root server to turn the node off, twice (C72; ADR 0081, rule 3).
//! Before that it says that the power key was pressed, which it has no right
//! to and which begins nothing. The first request begins the shutdown, and the second is told of it.
//! `WITHIN_MS` is the time that the first gives, or nothing. It is started
//! on request.

use aspis_interfaces::aspis::root::v1::{self as root, errors::Error, methods, types};
use aspis_session::{Rt, Session};
use idl_rt::error::RpcError;
use idl_rt::view::Unknown;

use crate::{Process, opts, stay};

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let channel: Session<'_, Rt> = Session::borrowed(p.caller, p.named("power"), root::MINOR);
    let mut power = root::Client { channel };
    p.ready();
    let within_ms = match p.text("WITHIN_MS") {
        "" => None,
        _ => Some(p.number("WITHIN_MS") as u32),
    };
    let ask = |kind, within_ms| methods::shutdown::Request {
        kind,
        reason: types::Reason::TEST,
        within_ms,
        unknown_: Unknown::default(),
    };
    let unknown_ = Unknown::default();
    match power.pressed(&opts(), methods::pressed::Request { at: 0, unknown_ }) {
        Err(e) if matches!(e.rpc(), Some(RpcError::MethodNotGranted(_))) => {}
        r => panic!("a press without the right to say one: {r:?}"),
    }
    match power.shutdown(&opts(), ask(types::Kind::Off, within_ms)) {
        Ok(_) => {}
        Err(e) => panic!("the first request: {e:?}"),
    }
    // Another kind, which must change nothing.
    match power.shutdown(&opts(), ask(types::Kind::Reset, None)) {
        Err(e) => match e.app() {
            Some(Error::UnderWay(d)) => say!(
                p,
                "asked again, and is told: under way, {}, reason {}",
                d.kind.name(),
                d.reason.0
            ),
            _ => panic!("the second request: {e:?}"),
        },
        Ok(_) => panic!("a second shutdown"),
    }
    stay()
}
