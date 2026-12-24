// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point's program (C26a). It draws the secret key of its
//! hash maps from its own generator, which the entropy service seeds
//! ([`entropy`]), asks itself the trial's three questions, and ends with
//! status 0. C32 puts the service there. Without a grant for the entropy
//! service it ends at once: it has no key, and a weak one is worse.
//!
//! With the feature `fixed-key`, which a test build alone has, it does what
//! `BEHAVIOR` in its environment says ([`fixed`]), and has a key that
//! everybody knows where it has no such grant.
//!
//! | Status | What it says |
//! |---|---|
//! | 0 | The three answers were right |
//! | 3 | No grant `entropy` |
//! | 4 | It got no key: none within 30 s, or a refusal, or no count of restores |
//! | 5 | The machine was restored or resumed since the key was drawn, or nobody could say |
//! | 101 | A panic, an abort, or no memory |

#![no_main]
#![forbid(unsafe_code)]

use aspis_rt::start::Start;

#[cfg(all(feature = "fixed-key", not(aspis_test_build)))]
compile_error!("the fixed hash key is for test builds: `cargo xtask std-programs --test-build`");

#[cfg(not(feature = "fixed-key"))]
aspis_std_glue::entry!(main, heap = HEAP);
#[cfg(feature = "fixed-key")]
aspis_std_glue::entry!(main, heap = HEAP, counted = COUNTED);

/// Octets of the heap. No policies within the limits of `aspis-policy-load`
/// need more, with one request or one load: `policy-load/tests/worst.rs`.
const HEAP: usize = 24 << 20;

/// The status of a program that has no grant for the entropy service.
#[cfg(not(feature = "fixed-key"))]
const NO_KEY: u64 = 3;

#[cfg(not(feature = "fixed-key"))]
fn main(start: &mut Start<'_>) -> u64 {
    if start.cap(entropy::GRANT).is_none() {
        return NO_KEY;
    }
    entropy::run(start, |life| match life.answer(aspis_pdp::trial) {
        Ok(Ok(_)) => 0,
        Ok(Err(why)) => panic!("the trial: {why}"),
        Err(aspis_pdp::life::Restored) => entropy::RESTORED,
    })
}

#[cfg(feature = "fixed-key")]
fn main(start: &mut Start<'_>) -> u64 {
    fixed::main(start)
}

mod entropy;

#[cfg(feature = "fixed-key")]
mod ends;
#[cfg(feature = "fixed-key")]
mod fixed;
#[cfg(feature = "fixed-key")]
mod keys;
#[cfg(feature = "fixed-key")]
mod limits;
