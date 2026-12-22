// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What one thread gives another, once.
//!
//! A new thread starts with nothing but one word in a register
//! ([`crate::thread::Builder::make_in`]). A program that forbids unsafe
//! code gives it more through a [`Handoff`] in a static: the maker puts
//! the value there before it resumes the thread, and the thread takes it
//! first thing.
//!
//! It is a place for one value, not a lock and not a queue. Neither side
//! ever waits.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

/// Nothing is there.
const EMPTY: u8 = 0;
/// A thread moves the value in or out, and alone may touch it.
const MOVING: u8 = 1;
/// A value is there.
const FULL: u8 = 2;

/// A place for one value, on its way from one thread to another (module
/// docs).
#[derive(Debug)]
pub struct Handoff<T> {
    state: AtomicU8,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: a thread touches the value only after it moved `state` to MOVING
// itself, which one thread at a time can, and lets go of it by a store with
// release ordering, which the next one's acquire ordering sees. So the value
// is never shared, only moved between threads, which `T: Send` allows.
unsafe impl<T: Send> Sync for Handoff<T> {}

impl<T> Default for Handoff<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Handoff<T> {
    /// An empty place.
    pub const fn new() -> Handoff<T> {
        Handoff {
            state: AtomicU8::new(EMPTY),
            value: UnsafeCell::new(None),
        }
    }

    /// Whether the calling thread may touch the value now, which was in the
    /// state `from`.
    fn enter(&self, from: u8) -> bool {
        self.state
            .compare_exchange(from, MOVING, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Puts `value` there. It comes back when there is one already, or when
    /// another thread is at the place just now.
    pub fn put(&self, value: T) -> Result<(), T> {
        if !self.enter(EMPTY) {
            return Err(value);
        }
        // SAFETY: `enter` gave the value to this thread alone, until the
        // store below.
        unsafe { *self.value.get() = Some(value) };
        self.state.store(FULL, Ordering::Release);
        Ok(())
    }

    /// Takes what is there. None when nothing is, or when another thread is
    /// at the place just now.
    pub fn take(&self) -> Option<T> {
        if !self.enter(FULL) {
            return None;
        }
        // SAFETY: as in `put`.
        let value = unsafe { (*self.value.get()).take() };
        self.state.store(EMPTY, Ordering::Release);
        value
    }
}
