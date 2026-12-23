// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Waits on a word of 32 bits (`address_space/word_wait`; ADR 0053, rule
//! 6), as the locks of Rust's `std` need them (C26a; `aspis-std-glue`).
//!
//! The kernel alone reads the word, at its address, and checks that address
//! itself. So these functions are safe, whatever they are given.

use aspis_interfaces::aspis::kernel::address_space::v1 as space;
use idl_rt::error::ErrorKind;
use idl_rt::rpc::v1::errors::Error as RpcError;

use crate::kernel::AddressSpace;
use crate::time::Deadline;

/// How a wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    /// Somebody woke the thread.
    Woken,
    /// The word didn't hold the expected value.
    Changed,
    /// The deadline passed.
    Late,
    /// The kernel didn't wait: the thread was canceled, or the word can't be
    /// waited on.
    Failed,
}

/// Waits while the word at `address` holds `expected`, until a wake or
/// `until`. A wake may have been for somebody else: the caller looks at the
/// word again.
pub fn wait(address: *const u32, expected: u32, until: Option<Deadline>) -> Waited {
    let at = address.expose_provenance() as u64;
    let until = until.map(Deadline::counts);
    match <AddressSpace as space::Calls>::word_wait(at, 4, u64::from(expected), until) {
        Ok(()) => Waited::Woken,
        Err(e) => match (&e.kind, e.rpc()) {
            (_, Some(RpcError::DeadlinePassed(_))) => Waited::Late,
            (ErrorKind::App(space::errors::Error::ValueChanged(_)), _) => Waited::Changed,
            _ => Waited::Failed,
        },
    }
}

/// Wakes at most `most` threads that wait on the word at `address`, and
/// gives how many it woke.
pub fn wake(address: *const u32, most: u64) -> u64 {
    let at = address.expose_provenance() as u64;
    <AddressSpace as space::Calls>::word_wake(at, most).unwrap_or(0)
}
