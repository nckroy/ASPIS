// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point's program (ADR 0092, proposed). The service is
//! the library's ([`aspis_pdp::serve`]), and this gives it a process:
//!
//! 1. [`entropy`]: it reads how often the machine was restored, and then draws
//!    the secret key of its hash maps from its own generator, which the entropy
//!    service seeds. Without a key it ends: a weak one is worse than none.
//! 2. [`server`]: it serves, and is ready **before it has a tree.** Until then
//!    it answers `tree_too_stale`.
//! 3. It keeps its copy of the tree up to date, and answers until its machine
//!    is restored.
//!
//! **ASPIS has no enterprise number yet** (ADR 0083, rule 9), and without one
//! nobody can check a realm's certificates. So a production build never has a
//! tree, and answers nothing else.
//!
//! In a test build `BEHAVIOR` in its environment can name something else that it
//! is to do ([`fixed`]), with a key that everybody knows. Without that it is the
//! service, for the realm of `programs/test-tree`.
//!
//! | Status | What it says |
//! |---|---|
//! | 0 | The server was stopped |
//! | 3 | The tree in its memory isn't what it was |
//! | 4 | It got no key: none within 30 s, or a refusal, or no count of restores |
//! | 5 | The machine was restored or resumed since the key was drawn, or nobody could say |
//! | 101 | A panic, an abort, or no memory. A process without a grant that it needs panics |

#![no_main]
#![forbid(unsafe_code)]

use aspis_rt::start::Start;

#[cfg(all(feature = "fixed-key", not(aspis_test_build)))]
compile_error!("the fixed hash key is for test builds: `cargo xtask std-programs --test-build`");
#[cfg(all(feature = "test-realm", not(aspis_test_build)))]
compile_error!("the test realm is for test builds: `cargo xtask std-programs --test-build`");

#[cfg(not(feature = "fixed-key"))]
aspis_std_glue::entry!(main, heap = HEAP);
#[cfg(feature = "fixed-key")]
aspis_std_glue::entry!(main, heap = HEAP, counted = COUNTED);

/// Octets of the heap. It has room for two trees at
/// `aspis_policy_load::tree::BOUNDS`, and for policies, schemas, caches and one
/// request at their limits: `heap` in `pdp-check`'s tests measures that.
const HEAP: usize = 48 << 20;

#[cfg(not(feature = "fixed-key"))]
fn main(start: &mut Start<'_>) -> u64 {
    entropy::run(start, server::run)
}

#[cfg(feature = "fixed-key")]
fn main(start: &mut Start<'_>) -> u64 {
    fixed::main(start)
}

mod entropy;
mod server;

#[cfg(feature = "fixed-key")]
mod ends;
#[cfg(feature = "fixed-key")]
mod fixed;
#[cfg(feature = "fixed-key")]
mod limits;
#[cfg(feature = "fixed-key")]
mod peaks;
#[cfg(feature = "test-realm")]
mod realm;
#[cfg(feature = "fixed-key")]
mod times;
