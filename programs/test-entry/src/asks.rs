// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asks the root server to turn the node off, twice (C72; ADR 0081, rule 5).
//! The first request begins the shutdown, and the second is told of it.
//! `WITHIN_MS` is the time that the first gives, or nothing. It is started
//! on request.

use aspis_interfaces::aspis::root::v1::{self as root, errors::Error, methods, types};
use aspis_session::{Rt, Session};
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
