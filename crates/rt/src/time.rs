// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Time: the node's virtual count, deadlines, and sleeping (ADR 0051,
//! rule 5; kernel specification K19; decisions 7 and 16).
//!
//! Every deadline the kernel takes is a value of the virtual count, and
//! the conversions to and from nanoseconds are the library's, through
//! `aspis.kernel.clock`, which runs at EL0 with no system call: "now" is
//! the virtual count read after an instruction barrier; nanoseconds round
//! up to counts and counts down to nanoseconds; sums saturate; and a
//! computed deadline is at least 1, since 0 means none. A `deadline:
//! u64?` passes None as 0 and `Some(0)` as 1 (`idl_rt::kernel::deadline`).
//!
//! **Sleeping.** The kernel has no sleep call (K19). [`sleep_until`]
//! waits on a word with a deadline (`address_space/word_wait`; ADR 0053,
//! rule 6): the thread's IPC buffer's user-data word, which the kernel and
//! the library never touch and the runtime owns, at the value it holds. A
//! timeout is the sleep's end. A wake, or the word changing, before the
//! deadline, waits again.

use aspis_interfaces::aspis::kernel::{address_space::v1 as space, clock::v1 as clock};
use idl_rt::error::CallError;
use idl_rt::kernel::buffer::USER_DATA;
use idl_rt::rpc::v1::errors::Error as RpcError;

use crate::buffer::Page;
use crate::kernel::{AddressSpace, Clock, Local, local};

/// A clock call's error. The clock's functions fail only when the library
/// lacks the interface.
pub type ClockError = CallError<'static, clock::errors::Error<'static>>;

/// The node's virtual count now.
pub fn now() -> Result<u64, ClockError> {
    <Clock as clock::Calls>::now()
}

/// The virtual count's frequency, in hertz.
pub fn frequency() -> Result<u64, ClockError> {
    <Clock as clock::Calls>::frequency()
}

/// `nanoseconds` in counts, rounded up.
pub fn to_counts(nanoseconds: u64) -> Result<u64, ClockError> {
    <Clock as clock::Calls>::to_counts(nanoseconds)
}

/// `counts` in nanoseconds, rounded down.
pub fn to_nanos(counts: u64) -> Result<u64, ClockError> {
    <Clock as clock::Calls>::to_nanos(counts)
}

/// A deadline: a value of the virtual count, never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline(u64);

impl Deadline {
    /// `nanoseconds` from now, saturating.
    pub fn after(nanoseconds: u64) -> Result<Deadline, ClockError> {
        <Clock as clock::Calls>::deadline_after(nanoseconds).map(Deadline::at)
    }

    /// The count `counts`; 0, which means none, is 1.
    pub const fn at(counts: u64) -> Deadline {
        Deadline(if counts == 0 { 1 } else { counts })
    }

    /// The count, as a `deadline: u64?` takes it.
    pub const fn counts(self) -> u64 {
        self.0
    }

    /// Whether the count has reached it.
    pub fn has_passed(self) -> Result<bool, ClockError> {
        Ok(now()? >= self.0)
    }
}

/// Why a sleep ended early.
#[derive(Clone, Debug, PartialEq)]
pub enum SleepError {
    /// The wait failed: `canceled` when the thread was canceled, or the
    /// thread has no IPC buffer (`internal`).
    Wait(CallError<'static, space::errors::Error<'static>>),
    /// Reading the clock failed.
    Clock(ClockError),
}

/// Sleeps until `deadline` (module docs). Returns at or after it, or
/// early with the reason.
pub fn sleep_until(deadline: Deadline) -> Result<(), SleepError> {
    let page = Page::current().ok_or_else(|| SleepError::Wait(local(Local::NoBuffer)))?;
    let address = page.address().wrapping_add(USER_DATA as u64);
    loop {
        let expected = page.read_word(USER_DATA);
        match <AddressSpace as space::Calls>::word_wait(
            address,
            8,
            expected,
            Some(deadline.counts()),
        ) {
            // A wake: the deadline may not have come.
            Ok(()) => {}
            Err(e) => match (&e.kind, e.rpc()) {
                (_, Some(RpcError::DeadlinePassed(_))) => return Ok(()),
                (idl_rt::error::ErrorKind::App(space::errors::Error::ValueChanged(_)), _) => {}
                _ => return Err(SleepError::Wait(e)),
            },
        }
        if deadline.has_passed().map_err(SleepError::Clock)? {
            return Ok(());
        }
    }
}

/// Sleeps for `nanoseconds`.
pub fn sleep(nanoseconds: u64) -> Result<(), SleepError> {
    sleep_until(Deadline::after(nanoseconds).map_err(SleepError::Clock)?)
}
