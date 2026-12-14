// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The host's stand-in for the library and the kernel (crate docs, "On a
//! host").
//!
//! A thread installs a backend with [`set_backend`]; every call the
//! thread makes then goes to it, after the library's version checks when
//! a table is installed (`crate::library::install`). The backend sees the
//! call's interface, major, method, target and request words, writes the
//! result words, and returns the return word that a library function
//! would (`aspis_kil_format::word`). It reads and writes the thread's
//! buffer through [`crate::buffer::Page`]. A thread with no backend gets
//! `aspis.rpc`'s `internal` for every call.
//!
//! Host tests and C71's tools use it. It exists only where the target has
//! an OS (`not(target_os = "none")`), and isn't a Cargo feature (ADR 0036,
//! rule 6).

use std::boxed::Box;
use std::cell::RefCell;

use aspis_kil_format::word::{Error, rpc};

/// One call, as the backend sees it.
#[derive(Debug)]
pub struct Call<'a> {
    pub interface: u16,
    pub major: u16,
    /// The method's number.
    pub method: u16,
    /// The capability address called on; 0 for a `[static]` method.
    pub target: u64,
    /// The request's words, `In` in order.
    pub input: &'a [u64],
    /// The result's words, `Out` in order, all 0 to start with.
    pub output: &'a mut [u64],
    /// The IPC buffer the call passed, or null.
    pub buffer: *mut u8,
}

type Backend = Box<dyn FnMut(&mut Call<'_>) -> u64>;

std::thread_local! {
    static BACKEND: RefCell<Option<Backend>> = const { RefCell::new(None) };
}

/// Sends the calling thread's calls to `f` from now on.
pub fn set_backend(f: impl FnMut(&mut Call<'_>) -> u64 + 'static) {
    BACKEND.with(|b| *b.borrow_mut() = Some(Box::new(f)));
}

/// Removes the calling thread's backend.
pub fn clear_backend() {
    BACKEND.with(|b| *b.borrow_mut() = None);
}

/// Makes a call through the thread's backend. The backend is taken out
/// while it runs, so it may itself make calls, which then get `internal`.
pub(crate) fn dispatch(
    interface: u16,
    major: u16,
    method: u16,
    target: u64,
    input: &[u64],
    output: &mut [u64],
    buffer: *mut u8,
) -> u64 {
    let Some(mut f) = BACKEND.with(|b| b.borrow_mut().take()) else {
        return Error::rpc(rpc::INTERNAL).word();
    };
    let w = f(&mut Call {
        interface,
        major,
        method,
        target,
        input,
        output,
        buffer,
    });
    BACKEND.with(|b| {
        let mut b = b.borrow_mut();
        if b.is_none() {
            *b = Some(f);
        }
    });
    w
}
