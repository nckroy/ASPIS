// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The deadline's arithmetic at its edges (ADR 0071, rule 7).

mod common;

use core::num::NonZeroU64;

use aspis_rpc::deadline::{DEFAULT, LONGEST, to_run, to_send};
use common::Rng;

fn send(left: u64, round_trip: u64) -> Option<u64> {
    to_send(left, round_trip).map(NonZeroU64::get)
}

#[test]
fn the_round_trip_is_taken_off() {
    assert_eq!(send(1_000, 0), Some(1_000));
    assert_eq!(send(1_000, 501), Some(499));
    assert_eq!(send(1_000, 999), Some(1));
    // Nothing is left, so the call isn't sent.
    assert_eq!(send(1_000, 1_000), None);
    assert_eq!(send(1_000, 1_001), None);
    // 10 ms, over a round trip of 50.
    assert_eq!(send(10_000_000, 50_000_000), None);
    assert_eq!(send(DEFAULT, 20_000_000), Some(29_980_000_000));
}

#[test]
fn the_edges() {
    for round_trip in [0, 1, u64::MAX] {
        assert_eq!(send(0, round_trip), None, "the deadline has passed");
    }
    assert_eq!(send(1, 0), Some(1));
    assert_eq!(send(1, 1), None);
    assert_eq!(send(2, 1), Some(1));
    assert_eq!(send(u64::MAX, 0), Some(u64::MAX));
    assert_eq!(send(u64::MAX, 1), Some(u64::MAX - 1));
    assert_eq!(send(u64::MAX, u64::MAX), None);

    let run = |n| to_run(NonZeroU64::new(n).unwrap());
    assert_eq!(run(1), 1);
    assert_eq!(run(LONGEST - 1), LONGEST - 1);
    assert_eq!(run(LONGEST), LONGEST);
    assert_eq!(run(LONGEST + 1), LONGEST);
    assert_eq!(run(u64::MAX), LONGEST);
    assert_eq!(LONGEST, 60_000_000_000);
    assert_eq!(DEFAULT, 30_000_000_000);
}

#[test]
fn whatever_the_numbers() {
    let mut rng = Rng(0x00C2_9DEA);
    for _ in 0..100_000 {
        // Numbers of every size.
        let left = rng.next() >> rng.below(64);
        let round_trip = rng.next() >> rng.below(64);
        match send(left, round_trip) {
            None => assert!(left <= round_trip),
            Some(n) => {
                assert_eq!(u128::from(n) + u128::from(round_trip), left.into());
            }
        }
    }
}
