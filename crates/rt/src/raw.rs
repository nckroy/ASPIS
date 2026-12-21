// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A call by its numbers, with any words, for the kernel-call fuzzer (C71;
//! ADR 0068, rule 11).
//!
//! The generated bindings let a program say only what the interface
//! allows. The fuzzer wants to say the rest too: a number past its type, a
//! capability of the wrong kind. [`call`] takes the interface, the major,
//! the method and the seven request words as they are, and gives them to
//! the same library function the bindings would.
//!
//! The module exists in test builds (`cfg(aspis_test_build)`) and on a
//! host, where the call goes to the thread's backend ([`crate::host`]). So
//! no production program can hold it.

use crate::buffer::Page;
use crate::glue;
use crate::kernel::Local;

/// The request words a call may have: the registers x1 to x7.
pub const WORDS: usize = 7;

/// Calls method `method` of `interface`'s `major` on `target`, with the
/// request `words` and the thread's IPC buffer. The result's words go in
/// the start of `outs`. Returns the function's return word
/// (`aspis_kil_format::word`), or why no call was made.
///
/// # Safety
///
/// - `outs` has at least as many words as the method's result and its
///   errors' details, which a longer array than any method needs ensures.
/// - Whatever the kernel does on the call, with the capabilities that
///   `target`, `words` and the IPC buffer name, breaks no promise this
///   process relies on: it must not unmap or change memory the process
///   uses, or stop its threads. A caller that passes words it hasn't chosen
///   makes that true of every capability its thread can name.
pub unsafe fn call<const N: usize>(
    interface: u16,
    major: u16,
    method: u16,
    target: u64,
    words: &[u64; WORDS],
    outs: &mut [u64; N],
) -> Result<u64, Local> {
    let buffer = Page::current().map_or(core::ptr::null_mut(), Page::ptr);
    // SAFETY: a method's `In` is at most `WORDS` words in order, and its
    // `Out` at most `N`, the caller's promise: both `#[repr(C)]` structs of
    // `u64`s (`crate::abi`), so these arrays are valid for them. The buffer
    // is the thread's installed one, or null.
    unsafe { glue::call(interface, major, method, target, words, outs, buffer) }
}
