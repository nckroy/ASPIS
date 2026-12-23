// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The glue's decisions, on a host. Its functions themselves are the
//! target's alone.

use aspis_rt::word::Waited;
use aspis_std_glue::{AlreadySet, HashKey, go_on, limit, set_hash_key};

#[test]
fn a_hash_key_is_set_once() {
    let key = HashKey::new();
    assert_eq!((key.half(0), key.half(1)), (None, None));
    assert_eq!(key.set([5, 6]), Ok(()));
    assert_eq!(key.set([7, 8]), Err(AlreadySet));
    assert_eq!((key.half(0), key.half(1)), (Some(5), Some(6)));
    assert_eq!(key.half(2), None);
    // The process's own, the same way.
    assert_eq!(set_hash_key([1, 2]), Ok(()));
    assert_eq!(set_hash_key([1, 2]), Err(AlreadySet));
}

#[test]
fn the_largest_limit_is_none() {
    assert_eq!(limit(0), Some(0));
    assert_eq!(limit(u64::MAX - 1), Some(u64::MAX - 1));
    assert_eq!(limit(u64::MAX), None);
}

#[test]
fn only_a_limit_that_passed_ends_a_wait_for_good() {
    assert!(!go_on(Waited::Late));
    for other in [Waited::Woken, Waited::Changed, Waited::Failed] {
        assert!(go_on(other), "{other:?}");
    }
}
