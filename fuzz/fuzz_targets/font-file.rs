// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `font-file` target: its entry, limits and seeds are `fuzz_gate::FONT_FILE`.

#![no_main]

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::mib(fuzz_gate::FONT_FILE.malloc_limit_mb);

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz_gate::font_target::font_file(data));
