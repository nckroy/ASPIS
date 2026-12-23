// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other half of ASPIS's `std` (C26a). Rust's `std`, as
//! `third_party/rust-std` patches it, calls nine functions by plain names,
//! `__aspis_std_…`, and this crate defines them over `aspis-rt`. So no
//! program that has that `std` without this crate links.
//!
//! [`entry!`] gives such a program its entry point and its heap. The first
//! thing that its `main` does is [`set_hash_key`]: a hash map that is made
//! before ends the process, since a key that somebody can guess is worse
//! than none.
//!
//! **One thread uses the heap,** the main one ([`aspis_rt::heap`]). `std`'s
//! locks work between all threads.
//!
//! **Unsafe code.** `std` can only name these functions as symbols, so each
//! needs `#[unsafe(no_mangle)]`; and a block that it gives back comes as a
//! pointer. Everything else is `aspis-rt`'s, behind safe functions.

#![deny(unsafe_code)]

use std::sync::OnceLock;

use aspis_rt::word::Waited;

#[cfg(target_os = "none")]
mod names;

#[doc(hidden)]
pub use aspis_rt;

/// Gives a program with `std` its entry point and its heap of `heap` octets,
/// and has its panics end the process as [`aspis_rt::exit`] says.
///
/// ```ignore
/// fn main(start: &mut aspis_rt::start::Start<'_>) -> u64 { 0 }
/// aspis_std_glue::entry!(main, heap = 24 << 20);
/// ```
#[macro_export]
macro_rules! entry {
    ($main:path, heap = $heap:expr $(,)?) => {
        #[cfg(target_os = "none")]
        #[global_allocator]
        static __ASPIS_STD_HEAP: $crate::aspis_rt::heap::Heap<{ $heap }, 0> =
            $crate::aspis_rt::heap::Heap::new($crate::aspis_rt::heap::Arenas::new());

        $crate::entry!(@main $main);
    };
    ($main:path, heap = $heap:expr, counted = $name:ident $(,)?) => {
        #[cfg(target_os = "none")]
        #[global_allocator]
        static $name: $crate::CountedHeap<{ $heap }> = $crate::CountedHeap::new(
            $crate::aspis_rt::heap::Counted::new($crate::aspis_rt::heap::Arenas::new()),
        );

        $crate::entry!(@main $main);
    };
    (@main $main:path) => {
        #[cfg(target_os = "none")]
        fn __aspis_std_main(start: &mut $crate::aspis_rt::start::Start<'_>) -> u64 {
            $crate::end_on_panic();
            $main(start)
        }

        $crate::aspis_rt::entry!(__aspis_std_main, no_panic_handler);
    };
}

/// A heap that counts the most that was in use, for a test build:
/// `entry!(main, heap = 24 << 20, counted = HEAP)` names it `HEAP`.
#[cfg(target_os = "none")]
pub type CountedHeap<const N: usize> = aspis_rt::heap::Clearing<
    aspis_rt::heap::Counted<aspis_rt::heap::Arenas<aspis_rt::heap::ThreadPointer, N, 0>>,
>;

/// Takes the heap for the calling thread, the main one, and has a panic write
/// its place and its message for the manager to read, and end the process.
#[cfg(target_os = "none")]
#[doc(hidden)]
pub fn end_on_panic() {
    // The first block that a thread gets makes the heap its own.
    drop(std::hint::black_box(Box::new(0u8)));
    std::panic::set_hook(Box::new(|info| {
        let text = info.payload_as_str().unwrap_or("a panic without a text");
        aspis_rt::exit::fail(info.location(), format_args!("{text}"))
    }));
}

/// The secret key of the process's hash maps, once.
#[derive(Debug, Default)]
pub struct HashKey(OnceLock<[u64; 2]>);

/// The key was there already. Changing it would do nothing for the maps that
/// are there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlreadySet;

impl HashKey {
    pub const fn new() -> Self {
        Self(OnceLock::new())
    }

    pub fn set(&self, key: [u64; 2]) -> Result<(), AlreadySet> {
        self.0.set(key).map_err(|_| AlreadySet)
    }

    /// One half, 0 or 1. None before there is a key.
    pub fn half(&self, half: usize) -> Option<u64> {
        self.0.get()?.get(half).copied()
    }
}

static HASH_KEY: HashKey = HashKey::new();

/// Gives the process's hash maps their secret key, 128 bits from the
/// process's own generator.
pub fn set_hash_key(key: [u64; 2]) -> Result<(), AlreadySet> {
    HASH_KEY.set(key)
}

/// A limit in nanoseconds as `std` gives it: `u64::MAX` is none.
pub fn limit(nanoseconds: u64) -> Option<u64> {
    (nanoseconds != u64::MAX).then_some(nanoseconds)
}

/// What `std` is told of a wait: false only if its limit passed. For every
/// other end it looks at the word again.
pub fn go_on(waited: Waited) -> bool {
    waited != Waited::Late
}
