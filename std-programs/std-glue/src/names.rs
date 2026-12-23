// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The functions that `std` calls. `third_party/rust-std/aspis/pal.rs`
//! declares them, and says what each does.

#![expect(
    unsafe_code,
    reason = "`std` finds these by their plain names, which `#[unsafe(no_mangle)]` gives; and \
              the heap's blocks come and go as pointers"
)]

use std::alloc::{Layout, alloc, dealloc};

use aspis_rt::time::{self, Deadline};
use aspis_rt::{exit, word};

use crate::{HASH_KEY, go_on, limit};

// Each name is `std`'s alone: `__aspis_std_` begins no other symbol.

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_alloc(size: usize, align: usize) -> *mut u8 {
    match Layout::from_size_align(size, align) {
        // SAFETY: the size isn't 0. The program's allocator is `entry!`'s
        // heap, never `std`'s `System`, which would come back here.
        Ok(layout) if size != 0 => unsafe { alloc(layout) },
        _ => core::ptr::null_mut(),
    }
}

/// # Safety
///
/// `__aspis_std_alloc` gave the block out for this size and alignment, and
/// nobody uses it any more.
#[unsafe(no_mangle)]
unsafe extern "C" fn __aspis_std_free(block: *mut u8, size: usize, align: usize) {
    if let Ok(layout) = Layout::from_size_align(size, align) {
        // SAFETY: the caller's promise.
        unsafe { dealloc(block, layout) }
    }
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_wait(at: *const u32, expected: u32, nanoseconds: u64) -> bool {
    let until = limit(nanoseconds).map(|n| clock(Deadline::after(n)));
    go_on(word::wait(at, expected, until))
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_wake(at: *const u32, most: u64) -> u64 {
    word::wake(at, most)
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_now() -> u64 {
    clock(time::now().and_then(time::to_nanos))
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_sleep(nanoseconds: u64) {
    if let Err(e) = time::sleep(nanoseconds) {
        // `std` promises never to come back early.
        exit::fail(None, format_args!("std: a sleep ended early: {e:?}"))
    }
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_hash_key(half: usize) -> u64 {
    match HASH_KEY.half(half) {
        Some(key) => key,
        None => exit::fail(None, format_args!("std: a hash map before its secret key")),
    }
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_exit(status: i32) -> ! {
    exit::exit(u64::from(status.cast_unsigned()))
}

#[unsafe(no_mangle)]
extern "C" fn __aspis_std_abort() -> ! {
    // A panic has ended the process before this, with its own text.
    exit::fail(None, format_args!("std: an abort, or no memory"))
}

/// The clock's functions fail only when the kernel interface library lacks
/// them.
fn clock<T>(answer: Result<T, time::ClockError>) -> T {
    match answer {
        Ok(t) => t,
        Err(e) => exit::fail(None, format_args!("std: no clock: {e:?}")),
    }
}
