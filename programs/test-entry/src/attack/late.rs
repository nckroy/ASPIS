// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Starts while `copier` floods the memory server, and is ready in time. The
//! root server says how long its registration took.

use aspis_rt::exit;

use crate::Process;
use crate::lent::{Session, by};
use crate::waits::now_us;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let session = Session::of(p);
    p.ready();
    let began = now_us();
    if let Err(e) = session.memory(p.caller).info(by()) {
        panic!("info: {e:?}");
    }
    let ms = (now_us() - began) / 1_000;
    say!(p, "had an answer after {ms} ms");
    exit::exit(0)
}
