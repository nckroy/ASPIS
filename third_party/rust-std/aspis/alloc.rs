// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `System`: the heap that the program has already.

use crate::alloc::Layout;
use crate::sys::pal::glue::{__aspis_std_alloc, __aspis_std_free};

#[inline]
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    __aspis_std_alloc(layout.size(), layout.align())
}

#[inline]
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    let block = __aspis_std_alloc(layout.size(), layout.align());
    if !block.is_null() {
        // SAFETY: a fresh block of this size.
        unsafe { block.write_bytes(0, layout.size()) };
    }
    block
}

/// Always a new block: the heap never resizes one either.
#[inline]
pub unsafe fn realloc(block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
    // SAFETY: the caller's promise, passed on.
    unsafe { super::realloc_fallback(block, layout, size) }
}

#[inline]
pub unsafe fn dealloc(block: *mut u8, layout: Layout) {
    // SAFETY: the caller's promise, which `GlobalAlloc::dealloc` asks for.
    unsafe { __aspis_std_free(block, layout.size(), layout.align()) }
}
