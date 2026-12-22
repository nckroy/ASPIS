// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client's request IDs and deadlines, and when the runtime sends a call
//! again by itself (ADR 0071, rules 1, 5 and 6; docs/design/
//! call-language.md, "Request IDs", "Deadlines in nested calls").
//!
//! Every time here is a value of the node's virtual count, and a deadline
//! of 0 is one that has passed: only the header writes "none" as 0.

use idl_rt::{
    channel::Deadline,
    error::{Disposition, ErrorKey, Outcome},
    rpc::v1 as rpc,
};

use crate::{header::RequestId, limits::Timing, protocol::ProtocolMethod};

/// Makes a process's request IDs: an 8-octet prefix that its spawner gave
/// it, then an 8-octet counter from 1. So no ID is all zero, which only the
/// kernel's requests are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdSource {
    next: u64,
}

impl Default for IdSource {
    fn default() -> Self {
        IdSource::new()
    }
}

impl IdSource {
    pub const fn new() -> IdSource {
        IdSource { next: 1 }
    }

    /// One whose counter has got this far, for tests.
    #[cfg(feature = "testing")]
    pub fn at(next: u64) -> IdSource {
        IdSource { next }
    }

    /// A new call's ID. The caller reads the prefix again for each new
    /// call, since a process that is named after it starts gets a new one;
    /// a retry keeps the ID it was first sent with.
    ///
    /// None once the counter is used up. It never wraps, since a server may
    /// still remember the first IDs.
    pub fn next(&mut self, prefix: [u8; 8]) -> Option<RequestId> {
        let after = self.next.checked_add(1)?;
        let mut id = [0; 16];
        let (p, c) = id.split_at_mut(8);
        p.copy_from_slice(&prefix);
        c.copy_from_slice(&self.next.to_be_bytes());
        self.next = after;
        Some(RequestId(id))
    }
}

/// The deadline a new call's header gets, from its options and the deadline
/// of the request that its thread is serving.
pub fn resolve(option: Deadline, served: Option<u64>) -> Option<u64> {
    match option {
        Deadline::Inherit => served,
        Deadline::At(d) => Some(served.map_or(d, |s| s.min(d))),
        Deadline::Detached(d) => d,
    }
}

/// When the time is over that the closes of one operation have, a
/// `session_close` or a `stream_close` each: always their own, and never the
/// served request's. A deadline that had passed would stop a close before it
/// is delivered, and none would let a slow server hold up a drop.
pub fn close_deadline(now: u64, t: &Timing) -> u64 {
    now.saturating_add(t.close)
}

/// The deadline of a close, the first of `closes` that share the time until
/// `by`. What it doesn't use goes to the others, so a server that never
/// answers costs each of them its share and no more. None: there is no time
/// for it, and it isn't sent.
pub fn close_share(now: u64, by: u64, closes: usize) -> Option<u64> {
    let left = by.checked_sub(now)?;
    let share = left.checked_div(closes as u64)?;
    (share > 0).then_some(now + share)
}

/// The deadline the kernel gets for a send: the header's, when it has one.
///
/// A call with none has none at the kernel either, the first time. Sent
/// again, it gets one of `kernel_window` after the ID was first sent. So the
/// kernel withdraws a resent copy that is still queued then, before the
/// server's window ends and it forgets the answer (ADR 0071, rule 5).
pub fn kernel_deadline(
    header: Option<u64>,
    first_sent: u64,
    resend: bool,
    t: &Timing,
) -> Option<u64> {
    match header {
        Some(d) => Some(d),
        None if resend => Some(first_sent.saturating_add(t.kernel_window)),
        None => None,
    }
}

/// The most times the runtime sends a call again by itself.
pub const MAX_AUTO_RETRIES: u8 = 3;

/// How the last send of an ID ended, as far as sending it again goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastSend {
    /// An error, from an envelope or made here from a kernel result.
    Error {
        outcome: Outcome,
        disposition: Disposition,
        key: ErrorKey,
        /// The envelope's, in counts.
        retry_after: Option<u64>,
    },
    /// The kernel says that the server's reply object was destroyed after
    /// delivery: the server exited, and one that restarts answers the same
    /// ID safely. An envelope that says so of another server's call is an
    /// [`LastSend::Error`].
    ServerExited,
}

/// What the runtime does after a send that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Gives the error to its caller.
    No,
    Now,
    /// Once the count reaches this.
    At(u64),
}

/// Whether the runtime sends the call again by itself, with the same ID,
/// after `sent_again` times it already did.
///
/// Only when that is sure to be safe and may help: the error says that
/// nothing ran and "retry later", or the server exited. Never after
/// `canceled`, since its caller stopped the call, nor after
/// `deadline_passed`, whose advice is "retry later" too but which no retry
/// can beat. Never for `session_dup`, which no server caches, so it could
/// mint a second badge, nor for a close, which has its own rule. And only
/// before `limit`, the kernel deadline that the resent call would get.
pub fn auto_retry(method: u16, sent_again: u8, last: &LastSend, now: u64, limit: u64) -> Retry {
    let own_rule = matches!(
        ProtocolMethod::from_number(method),
        Some(
            ProtocolMethod::SessionDup | ProtocolMethod::SessionClose | ProtocolMethod::StreamClose
        )
    );
    if own_rule || sent_again >= MAX_AUTO_RETRIES || now >= limit {
        return Retry::No;
    }
    match *last {
        LastSend::ServerExited => Retry::Now,
        LastSend::Error {
            outcome: Outcome::Refused | Outcome::Unreachable,
            disposition: Disposition::LATER,
            key,
            retry_after,
        } if !stopped(key) => match retry_after {
            None | Some(0) => Retry::Now,
            Some(wait) => match now.checked_add(wait) {
                Some(at) if at < limit => Retry::At(at),
                _ => Retry::No,
            },
        },
        LastSend::Error { .. } => Retry::No,
    }
}

/// `aspis.rpc`'s codes of the two errors that say the call was stopped.
pub const DEADLINE_PASSED: u16 = 14;
pub const CANCELED: u16 = 15;

/// Whether an error says that the call was canceled or ran out of time.
fn stopped(key: ErrorKey) -> bool {
    key.interface == rpc::ID
        && key.major == rpc::MAJOR
        && matches!(key.code, CANCELED | DEADLINE_PASSED)
}
