// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The runtime's one call through a function's address, and the record of
//! the installed library (ADR 0059, rule 5; K59).
//!
//! Every generated call comes here with its method's `In` and `Out`
//! (`crate::abi`). [`call`] finds the method's function in the library's
//! entry table (`crate::library`), and calls it with AAPCS64's `extern
//! "C"` convention:
//!
//! ```text
//! fn(target: u64, req: *const In, out: *mut Out, ipc_buffer: *mut u8) -> u64
//! ```
//!
//! On a host there is no library to call: the call goes to the thread's
//! backend (`crate::host`) instead, after the same lookup when a table is
//! installed, so a host test sees the same version refusals.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::kernel::Local;

/// Calls method `method` of `interface`'s `major` on `target`, with the
/// request `i`, the results written to `o`, and the IPC buffer `buffer`:
/// the function's return word, or why no call was made.
///
/// # Safety
///
/// `I` and `O` are the method's `In` and `Out` in its interface major's ABI
/// module, and a non-null `buffer` is the calling thread's installed IPC
/// buffer.
pub(crate) unsafe fn call<I, O>(
    interface: u16,
    major: u16,
    method: u16,
    target: u64,
    i: &I,
    o: &mut O,
    buffer: *mut u8,
) -> Result<u64, Local> {
    let f = crate::library::function(interface, major, method)?;
    #[cfg(target_os = "none")]
    {
        let Some(f) = f else {
            // No library is installed: it serves nothing.
            return Err(Local::VersionUnsupported { interface });
        };
        type Function<I, O> = unsafe extern "C" fn(u64, *const I, *mut O, *mut u8) -> u64;
        // SAFETY: `f` is the address of the method's function in the
        // installed library, an offset the checked entry table gave inside
        // the library's code segment (`crate::library::install`), and the
        // function takes this method's `In` and `Out` (the caller's
        // promise).
        let f: Function<I, O> = unsafe { core::mem::transmute::<*const u8, Function<I, O>>(f) };
        // SAFETY: the function's contract (aspis_kil_format, "A
        // function"): `i` and `o` are valid and aligned for the method's
        // layouts, and `buffer` is null or the thread's IPC buffer.
        Ok(unsafe { f(target, i, o, buffer) })
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = f;
        let input = words(i);
        let output = words_mut(o);
        Ok(crate::host::dispatch(
            interface, major, method, target, input, output, buffer,
        ))
    }
}

/// An `In` as its words.
#[cfg(not(target_os = "none"))]
fn words<I>(i: &I) -> &[u64] {
    let n = core::mem::size_of::<I>() / 8;
    if n == 0 {
        return &[];
    }
    // SAFETY: an ABI module's `In` is `#[repr(C)]` with only `u64` fields
    // (`idl::rust::abi`), so it is `n` initialized, aligned words.
    unsafe { core::slice::from_raw_parts((i as *const I).cast::<u64>(), n) }
}

/// An `Out` as its words.
#[cfg(not(target_os = "none"))]
fn words_mut<O>(o: &mut O) -> &mut [u64] {
    let n = core::mem::size_of::<O>() / 8;
    if n == 0 {
        return &mut [];
    }
    // SAFETY: as for `words`; any words are a valid `Out`.
    unsafe { core::slice::from_raw_parts_mut((o as *mut O).cast::<u64>(), n) }
}

/// A value set once, then read by any thread: the installed library's
/// record. The first [`Once::set`] wins; a later one is refused.
pub(crate) struct Once<T> {
    /// 0 empty, 1 being set, 2 set.
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: the value is written once, by the thread that moved `state`
// from 0 to 1, and read only after `state` is 2, published with release
// and read with acquire; so it is shared like a `&T`.
unsafe impl<T: Sync + Send> Sync for Once<T> {}

impl<T> Once<T> {
    pub(crate) const fn new() -> Once<T> {
        Once {
            state: AtomicU8::new(0),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Sets the value, unless it was set before: then `v` comes back.
    pub(crate) fn set(&self, v: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(v);
        }
        // SAFETY: this thread moved `state` from 0 to 1, so no other
        // writes, and no reader reads before `state` is 2.
        unsafe { (*self.value.get()).write(v) };
        self.state.store(2, Ordering::Release);
        Ok(())
    }

    /// The value, once set.
    pub(crate) fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) != 2 {
            return None;
        }
        // SAFETY: `state` is 2, so the value was written, and is never
        // written again.
        Some(unsafe { (*self.value.get()).assume_init_ref() })
    }
}
