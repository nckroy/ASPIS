// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `tree-proof` target: its entry, limits and seeds are `fuzz_gate::TREE_PROOF`.

#![no_main]

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::mib(fuzz_gate::TREE_PROOF.malloc_limit_mb);

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_gate::tree_targets::proof(data));
