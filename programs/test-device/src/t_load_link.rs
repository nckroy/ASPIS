// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network's client of the fault runs: it asks for 10.0.2.2 by ARP for
//! good, one request after the other. When the driver's run ends it binds
//! again.
//!
//! Like the disk's clients it can be ended by a fault, when the slots that it
//! shares with the driver go while it reads one. It has nothing to remember.

use aspis_driver::{Process, say};
use aspis_session::Binder;

use crate::disk::until;
use crate::passes::Passes;
use crate::t_link::{Gone, Link};

/// Asks until the driver is gone.
fn asks(p: &mut Process<'_, '_>, l: &mut Link<'_>, passes: &mut Passes) -> Result<(), Gone> {
    l.open(p)?;
    loop {
        let (n, a) = l.ask()?;
        passes.one(p, format_args!("10.0.2.2 is at {a:02x?}, by the try {n}"));
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("link"));
    let mut passes = Passes::default();
    loop {
        let mut l = until("the driver", || Link::bind(&mut b));
        if asks(p, &mut l, &mut passes).is_err() {
            say!(p, "lost the driver");
        }
        l.close(p);
    }
}
