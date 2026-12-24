// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point's program (C26a). With the feature `fixed-key`,
//! which a test build alone has, it does what `BEHAVIOR` in its environment
//! says, or runs the trial and logs its three answers ([`fixed`]). Without
//! it, it knows no such thing and ends at once: its hash maps have no secret
//! key until the entropy service gives one.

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

/// The status of a program that has no secret key for its hash maps.
#[cfg(not(feature = "fixed-key"))]
const NO_KEY: u64 = 3;

#[cfg(not(feature = "fixed-key"))]
fn main(_: &mut Start<'_>) -> u64 {
    NO_KEY
}

#[cfg(feature = "fixed-key")]
fn main(start: &mut Start<'_>) -> u64 {
    fixed::main(start)
}

#[cfg(feature = "fixed-key")]
mod ends;
#[cfg(feature = "fixed-key")]
mod fixed;
#[cfg(feature = "fixed-key")]
mod limits;
