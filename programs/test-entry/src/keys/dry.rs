// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes what the physical sources gave, once the only one of them has
//! stopped, until the entropy service refuses more (C25). No key can then be
//! made before there is a source again.

use aspis_interfaces::aspis::entropy::v1::{self as entropy, errors::Error, methods, types::Waits};
use aspis_session::{Binder, Want};

use super::u;
use crate::{Process, limit, opts, stay};

/// What a key needs.
const BITS: u32 = 256;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut binder = Binder::new(p.caller, p.named("entropy"));
    let channel = match binder.bind(&Want::all(&entropy::META, "dry"), limit()) {
        Ok(s) => s,
        Err(e) => panic!("no session: {e:?}"),
    };
    let mut service = entropy::Client { channel };
    let mut taken = 0;
    loop {
        let req = methods::generate_pr::Request {
            length: 1,
            unknown_: u(),
        };
        match service.generate_pr(&opts(), req) {
            Ok(_) => taken += 1,
            Err(e) => match e.app() {
                Some(Error::NotYet(d)) if d.waits_for == Waits::PHYSICAL => break,
                _ => panic!("generate_pr: {e:?}"),
            },
        }
    }
    let left = match service.status(&opts(), methods::status::Request { unknown_: u() }) {
        Ok(s) => s.physical,
        Err(e) => panic!("status: {e:?}"),
    };
    assert!(left < BITS, "{left} physical bits");
    say!(p, "took {taken} seeds, and {left} physical bits are left");
    p.ready();
    stay()
}
