// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes what the physical sources gave, once the only one of them has
//! stopped, until the entropy service refuses more (C25). No key can then be
//! made before there is a source again.

use crate::randomness::{Client, No, Waits};
use crate::{Process, stay};

/// What a key needs from physical sources.
const BITS: u32 = 256;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut service = Client::new(p);
    let mut taken = 0;
    loop {
        match service.generate_pr(1, &mut [0]) {
            Ok(()) => taken += 1,
            Err(No::NotYet(Waits::PHYSICAL)) => break,
            Err(e) => panic!("generate_pr: {e:?}"),
        }
    }
    let left = service.status().physical;
    assert!(left < BITS, "{left} physical bits");
    say!(p, "took {taken} seeds, and {left} physical bits are left");
    p.ready();
    stay()
}
