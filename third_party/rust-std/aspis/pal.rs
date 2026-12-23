// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `std` needs from ASPIS: the functions below, which the crate
//! `aspis-std-glue` defines over `aspis-rt`. A program that has this `std`
//! and not the glue doesn't link.
//!
//! The build copies this file and those beside it into a copy of Rust's
//! `library/`, in the places that `xtask/src/std_lib.rs` names.

#[path = "unsupported/common.rs"]
mod common;

pub use common::{cleanup, init, unsupported};

/// The glue's functions. Times are in nanoseconds.
pub(crate) mod glue {
    unsafe extern "C" {
        /// A block of `size` octets, not 0, at a multiple of `align`, a power
        /// of two. Null if there is none.
        pub safe fn __aspis_std_alloc(size: usize, align: usize) -> *mut u8;

        /// Takes back a block.
        ///
        /// # Safety
        ///
        /// `__aspis_std_alloc` gave it out for this size and this alignment,
        /// and nobody uses it any more.
        pub unsafe fn __aspis_std_free(block: *mut u8, size: usize, align: usize);

        /// Waits while the word holds `expected`: until a wake, or for
        /// `limit`, or for no reason. False if the limit passed. `u64::MAX`
        /// is no limit.
        pub safe fn __aspis_std_wait(word: *const u32, expected: u32, limit: u64) -> bool;

        /// Wakes at most `most` threads that wait on the word. How many it
        /// woke.
        pub safe fn __aspis_std_wake(word: *const u32, most: u64) -> u64;

        /// The time since some fixed point. It never goes back.
        pub safe fn __aspis_std_now() -> u64;

        /// Returns after `length` at the earliest.
        pub safe fn __aspis_std_sleep(length: u64);

        /// One half, 0 or 1, of the secret key of hash maps. Without one the
        /// process ends.
        pub safe fn __aspis_std_hash_key(half: usize) -> u64;

        /// Ends the process, with a status.
        pub safe fn __aspis_std_exit(status: i32) -> !;

        /// Ends the process as a panic does.
        pub safe fn __aspis_std_abort() -> !;
    }
}

/// In every program that has this `std`, and in nothing else (ADR 0090, rule
/// 3): `xtask` looks for it in each program that it builds and in each image,
/// and `tools/boot-manifest` in each program that a manifest starts.
///
/// `#[used]` alone wouldn't bring it through the linker's removal of unused
/// parts. So it is tied to the end of a panic that nothing stopped, which
/// every program with this `std` keeps, since the handler of panics leads
/// there.
static MARKER: [u8; 11] = *b"ASPIS-STD-1";

pub fn abort_internal() -> ! {
    crate::hint::black_box(&MARKER);
    glue::__aspis_std_abort()
}
