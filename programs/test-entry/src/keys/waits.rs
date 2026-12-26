// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks at a key service that can't get the entropy for a key (C25): it is
//! there and answers, and it has no identity and no key, for 10 s. Then the
//! source comes back.

use aspis_interfaces::aspis::keys::manage::v1::types::{Phase, u1::WaitsFor};

use super::{Changes, Refused, Room, count, manager, signer, status, text};
use crate::{Process, sleep_ms, stay};

/// How long it looks, and how often in that time.
const LOOKS: u32 = 40;
const EVERY_MS: u64 = 250;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut room = Room::new(p, 2);
    let mut manager = manager(p, &mut room);
    let Some(changes) = Changes::of(p.caller, &mut manager) else {
        panic!("no eventcount");
    };
    // Each question must have an answer.
    let mut now = || match status(&mut manager) {
        Some(s) => s,
        None => panic!("the service doesn't answer"),
    };
    // Until it has asked for the entropy, it says something else. A slow
    // machine gets a minute for the way there.
    let asked = |s: &super::Status| s.waits_for == Some(WaitsFor::ENTROPY);
    let mut before = 0;
    while !asked(&now()) {
        before += 1;
        assert!(before < 240, "it doesn't wait for entropy: {:?}", now());
        sleep_ms(EVERY_MS);
    }
    for _ in 0..LOOKS {
        let s = now();
        assert!(asked(&s) && s.phase == Phase::RENEWING, "{s:?}");
        assert_eq!((s.node, s.boots, s.incarnation), (None, 0, 0));
        assert_eq!(signer(p, "operational").err(), Some(Refused::NoKey));
        sleep_ms(EVERY_MS);
    }
    assert_eq!(count(&mut manager), Some(0), "a key without entropy");
    say!(p, "waits for entropy, with no identity and no key for 10 s");
    p.ready();
    let node = loop {
        let seen = changes.now();
        match status(&mut manager).map(|s| s.node).zip(seen) {
            Some((Some(node), _)) => break node,
            Some((None, seen)) => changes.wait(seen, 60_000),
            None => panic!("the service doesn't answer"),
        }
    };
    say!(p, "the node has an identity: {}", text(node));
    while let Err(e) = signer(p, "operational") {
        assert_eq!(e, Refused::NoKey);
        sleep_ms(EVERY_MS);
    }
    say!(p, "and its operational key");
    stay()
}
