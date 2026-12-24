// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test `pdp-keys`: answers with a real key, and a restore in the
//! middle of a decision (ADR 0090, rule 8). The first run ends with it, and
//! the second one answers with another key, until the entropy service is gone.

use aspis_pdp::life::{Life, Restored};
use aspis_pdp::{Engine, said};
use aspis_rt::interfaces::eventcount::v1::Calls as _;
use aspis_rt::kernel::Eventcount;
use std::hash::{BuildHasher as _, RandomState};
use std::time::Duration;

use crate::entropy::{Here, RESTORED};

/// What goes through a hash map's hash. Two processes with the same key get
/// the same word of it, and two with different keys don't. Nobody can work
/// the key out from it.
const TEXT: &str = "which key is this?";

pub fn run(
    life: &mut Life<Here<'_>>,
    first: bool,
    restore: &Eventcount,
    say: &dyn Fn(&str),
) -> u64 {
    // The first map's key of all: `std` counts it up for each.
    let word = RandomState::new().hash_one(TEXT);
    say(&format!("its key makes {word:016x} of a fixed text"));
    let engine = Engine::fixed().expect("the fixed policies");
    for user in ["ada", "bob"] {
        let answer = life.answer(|| engine.decide(user, "read", "plans"));
        say(&said(user, &answer.expect("no restore came")));
    }
    if !first {
        say("another run has answered");
        // The boot test stops the entropy service now, and has a limit of its
        // own for this.
        while life
            .answer(|| engine.decide("ada", "read", "plans"))
            .is_ok()
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        say("nobody can say whether a restore came: no answer");
        return RESTORED;
    }
    // As a call with two questions, and the restore between them.
    let both = life.answer(|| {
        let ada = engine.decide("ada", "read", "plans");
        restore.advance().expect("no restore");
        (ada, engine.decide("bob", "read", "plans"))
    });
    assert_eq!(both, Err(Restored), "an answer after a restore");
    let next = life.answer(|| engine.decide("ada", "read", "plans"));
    assert_eq!(next, Err(Restored), "a later answer");
    say("a restore in the middle of a decision: no answer");
    RESTORED
}
