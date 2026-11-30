// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! kipc's host store, for other crates' host tests (C15): `crates/kvm`
//! runs its pager protocol over it, as kipc's tests run endpoints and
//! eventcounts. The file stays in `tests/common/store.rs`, where kipc's
//! own tests include it, so there is one copy. Only the `host` feature
//! builds it, and the kernel never enables that.

#[allow(
    dead_code,
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::needless_range_loop
)]
#[path = "../tests/common/store.rs"]
pub mod store;
