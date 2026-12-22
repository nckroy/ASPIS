// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bounds of a stored cost. They are only checked here: no test derives
//! at the upper ones.

mod common;

use aspis_seal::cost::{LEAST_KIB, MOST_KIB, MOST_PASSES, NEW_KIB, NEW_PASSES};
use aspis_seal::envelope::{FORMAT, METHOD_PASSPHRASE, WRAPPED_KEY_LEN};
use aspis_seal::{Error, Head, SealCost};

fn head(memory_kib: u32, passes: u32) -> Head {
    Head {
        format: FORMAT,
        method: METHOD_PASSPHRASE,
        memory_kib,
        passes,
        salt: [1; 16],
        step: [2; 16],
        key_nonce: [3; 12],
        wrapped_key: [4; WRAPPED_KEY_LEN],
    }
}

#[test]
fn each_bound_and_one_past_it() {
    assert_eq!((LEAST_KIB, MOST_KIB, MOST_PASSES), (65_536, 1_048_576, 10));
    for (memory_kib, passes, taken) in [
        (LEAST_KIB, 1, true),
        (LEAST_KIB, 10, true),
        (MOST_KIB, 1, true),
        (MOST_KIB, 10, true),
        (LEAST_KIB - 1, 1, false),
        (MOST_KIB + 1, 1, false),
        (LEAST_KIB, 0, false),
        (LEAST_KIB, 11, false),
        (0, 0, false),
        (0, 1, false),
        (u32::MAX, 1, false),
        (LEAST_KIB, u32::MAX, false),
        (u32::MAX, u32::MAX, false),
    ] {
        let cost = SealCost::check(memory_kib, passes);
        assert_eq!(cost.is_ok(), taken, "{memory_kib} KiB, {passes}");
        match cost {
            Ok(c) => assert_eq!((c.memory_kib(), c.passes()), (memory_kib, passes)),
            Err(e) => assert_eq!(e, Error::Cost),
        }
        let judged = head(memory_kib, passes).judge();
        assert_eq!(judged.map(|j| j.cost), cost);
    }
}

#[test]
fn what_a_new_passphrase_takes_is_within_the_bounds() {
    assert_eq!((NEW_KIB, NEW_PASSES), ([262_144, 131_072, 65_536], 3));
    for memory_kib in NEW_KIB {
        assert!(SealCost::check(memory_kib, NEW_PASSES).is_ok());
    }
}

/// Format, then method, then cost, then zeros: a record of a later format
/// may mean something else by every later field.
#[test]
fn a_head_is_judged_in_order() {
    let mut head = Head {
        format: 2,
        method: 0,
        memory_kib: u32::MAX,
        passes: 0,
        salt: [0; 16],
        step: [0; 16],
        key_nonce: [0; 12],
        wrapped_key: [0; WRAPPED_KEY_LEN],
    };
    assert_eq!(head.judge().err(), Some(Error::Format));
    head.format = 0;
    assert_eq!(head.judge().err(), Some(Error::Format));
    head.format = 1;
    assert_eq!(head.judge().err(), Some(Error::Method));
    head.method = 2;
    assert_eq!(head.judge().err(), Some(Error::Method));
    head.method = 1;
    assert_eq!(head.judge().err(), Some(Error::Cost));
    (head.memory_kib, head.passes) = (LEAST_KIB, 1);
    assert_eq!(head.judge().err(), Some(Error::Zero));
    head.salt[15] = 1;
    assert_eq!(head.judge().err(), Some(Error::Zero));
    head.step[0] = 1;
    assert_eq!(head.judge().err(), Some(Error::Zero));
    head.key_nonce[5] = 1;
    let judged = head.judge().unwrap();
    assert_eq!(judged.salt.as_bytes(), &head.salt);
    assert_eq!(judged.step.as_bytes(), &head.step);
}

/// The weak cost is refused by the check that a product uses.
#[test]
fn the_weak_cost_of_tests_is_out_of_bounds() {
    let weak = SealCost::weak_for_tests();
    assert_eq!((weak.memory_kib(), weak.passes()), (256, 1));
    let weak_head = head(256, 1);
    assert_eq!(weak_head.judge().err(), Some(Error::Cost));
    let judged = weak_head.judge_allowing_the_weak_cost_for_tests();
    assert_eq!(judged.unwrap().cost, weak);
    // And that one takes nothing else out of bounds.
    for (memory_kib, passes) in [(255, 1), (257, 1), (256, 2), (256, 0), (MOST_KIB + 1, 1)] {
        let judged = head(memory_kib, passes).judge_allowing_the_weak_cost_for_tests();
        assert_eq!(judged.err(), Some(Error::Cost));
    }
    let real = head(LEAST_KIB, 1);
    assert_eq!(real.judge_allowing_the_weak_cost_for_tests(), real.judge());
}
