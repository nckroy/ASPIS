// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The bounds of a stored cost. They are only checked here: no test derives
//! at the upper ones.

mod common;

use aspis_seal::cost::{LEAST_KIB, MOST_KIB, MOST_PASSES, NEW_KIB, NEW_PASSES};
use aspis_seal::lock::{LEN, Lock};
use aspis_seal::{Error, SealCost};

/// A stored lock of this cost, which nothing opens: format and method, then
/// salt, step, nonce and a wrapped key.
fn lock(memory_kib: u32, passes: u32) -> [u8; LEN] {
    let mut lock = [0; LEN];
    lock[..4].copy_from_slice(&[0, 1, 1, 0]);
    lock[4..8].copy_from_slice(&memory_kib.to_be_bytes());
    lock[8..12].copy_from_slice(&passes.to_be_bytes());
    lock[12..104].fill(7);
    lock
}

fn judged(lock: &[u8; LEN]) -> Result<SealCost, Error> {
    Lock::judge(lock).map(|(_, cost)| cost)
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
        assert_eq!(judged(&lock(memory_kib, passes)), cost);
    }
}

#[test]
fn what_a_new_passphrase_takes_is_within_the_bounds() {
    assert_eq!((NEW_KIB, NEW_PASSES), ([262_144, 131_072, 65_536], 3));
    for memory_kib in NEW_KIB {
        assert!(SealCost::check(memory_kib, NEW_PASSES).is_ok());
    }
}

/// Format, then method, then cost, then zeros: a lock of a later format may
/// mean something else by every later field.
#[test]
fn a_lock_is_judged_in_order() {
    let mut lock = lock(u32::MAX, 0);
    lock[..3].copy_from_slice(&[0, 2, 0]);
    lock[12..104].fill(0);
    assert_eq!(judged(&lock), Err(Error::Format));
    lock[1] = 0;
    assert_eq!(judged(&lock), Err(Error::Format));
    lock[1] = 1;
    assert_eq!(judged(&lock), Err(Error::Method));
    lock[2] = 2;
    assert_eq!(judged(&lock), Err(Error::Method));
    lock[2] = 1;
    assert_eq!(judged(&lock), Err(Error::Cost));
    lock[4..8].copy_from_slice(&LEAST_KIB.to_be_bytes());
    lock[11] = 1;
    // The salt, the step and the nonce.
    for at in [27, 28, 49] {
        assert_eq!(judged(&lock), Err(Error::Zero));
        lock[at] = 1;
    }
    let (read, cost) = Lock::judge(&lock).unwrap();
    assert_eq!((cost.memory_kib(), cost.passes()), (LEAST_KIB, 1));
    assert_eq!(read.salt().as_bytes()[..], lock[12..28]);
    assert_eq!(read.step().as_bytes()[..], lock[28..44]);
}

/// The weak cost is refused by the check that a product uses.
#[test]
fn the_weak_cost_of_tests_is_out_of_bounds() {
    let weak = SealCost::weak_for_tests();
    assert_eq!((weak.memory_kib(), weak.passes()), (256, 1));
    fn allowing(lock: &[u8; LEN]) -> Result<SealCost, Error> {
        Lock::judge_allowing_the_weak_cost_for_tests(lock).map(|(_, cost)| cost)
    }
    let weak_lock = lock(256, 1);
    assert_eq!(judged(&weak_lock), Err(Error::Cost));
    assert_eq!(allowing(&weak_lock), Ok(weak));
    // And that one takes nothing else out of bounds.
    for (memory_kib, passes) in [(255, 1), (257, 1), (256, 2), (256, 0), (MOST_KIB + 1, 1)] {
        let judged = allowing(&lock(memory_kib, passes));
        assert_eq!(judged, Err(Error::Cost));
    }
    let real = lock(LEAST_KIB, 1);
    assert_eq!(allowing(&real), judged(&real));
    assert!(judged(&real).is_ok());
}
