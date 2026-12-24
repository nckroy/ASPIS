// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Client`], one step of the test at a time.

use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Session};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, Deadline},
    error::Outcome,
    view::{Bytes, Unknown},
};

use crate::v1::{self, methods, types::Runs};

/// The longest message: a whole body and its header.
pub const BUF: usize = crate::BODY + 1_024;

/// A client of a [`Shop`](crate::Shop), which may be at another node.
#[derive(Debug)]
pub struct Client<'a, K: Kernel, const N: usize> {
    kernel: K,
    /// How many counts a call may take.
    limit: u64,
    calls: v1::Client<Session<'a, K, N>>,
}

/// How many counts each of a number of calls took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub median: u64,
    pub longest: u64,
}

/// The first call that found no place, and what the client was told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The calls before it.
    pub after: u32,
    /// How long to wait, in nanoseconds.
    pub wait: u64,
}

fn unknown_() -> Unknown<'static> {
    Unknown::default()
}

/// An octet of a long body.
fn octet(i: usize) -> u8 {
    (i.wrapping_mul(31) >> 3) as u8 ^ i as u8
}

impl<'a, K: Kernel, const N: usize> Client<'a, K, N> {
    /// Over a session, which has what long messages need if
    /// [`Client::turn`] is called. Each call may take `limit` counts.
    pub fn new(kernel: K, session: Session<'a, K, N>, limit: u64) -> Self {
        Client {
            kernel,
            limit,
            calls: v1::Client { channel: session },
        }
    }

    fn within(&self, counts: u64) -> CallOptions {
        let by = self.kernel.now().saturating_add(counts);
        CallOptions::new(Deadline::At(by))
    }

    /// Calls `peek` once for each place in `took`.
    pub fn peeks(&mut self, took: &mut [u64]) -> Times {
        for (n, took) in (0..).zip(took.iter_mut()) {
            let (from, opts) = (self.kernel.now(), self.within(self.limit));
            let unknown_ = unknown_();
            match self
                .calls
                .peek(&opts, methods::peek::Request { n, unknown_ })
            {
                Ok(r) => assert_eq!(r.n, n + 1, "the answer to another call"),
                Err(e) => panic!("peek {n}: {e:?}"),
            }
            *took = self.kernel.now().saturating_sub(from);
        }
        took.sort_unstable();
        Times {
            median: took.get(took.len() / 2).copied().unwrap_or(0),
            longest: took.last().copied().unwrap_or(0),
        }
    }

    /// Adds 1 until the server has no place left to keep an answer, each with
    /// `counts` to go. No other client may add meanwhile. The last of `most`
    /// calls must have been refused.
    pub fn adds(&mut self, counts: u64, most: u32) -> Refused {
        // The runtime would wait, and send the refused one again.
        self.calls.channel.set_auto_retries(0);
        for after in 0..most {
            let opts = self.within(counts);
            let (n, unknown_) = (1, unknown_());
            let e = match self.calls.add(&opts, methods::add::Request { n, unknown_ }) {
                Ok(r) => {
                    assert_eq!(r.total, after + 1, "one ran twice, or not at all");
                    continue;
                }
                Err(e) => e,
            };
            let name = e.rpc().and_then(|e| e.name());
            let wait = e.raw.as_ref().and_then(|r| r.retry_after);
            let (Some("overloaded"), Outcome::Refused, Some(wait)) = (name, e.outcome, wait) else {
                panic!("add {after}: {e:?}");
            };
            self.calls.channel.set_auto_retries(3);
            return Refused { after, wait };
        }
        panic!("{most} answers are kept for one client");
    }

    /// Gives a session of this node's server away, which the other one calls
    /// and closes.
    pub fn give(&mut self, session: CSlot, n: u32) {
        let opts = self.within(self.limit);
        let req = methods::give::Request {
            to: CapArg::Move(session),
            n,
            unknown_: unknown_(),
        };
        match self.calls.give(&opts, req) {
            Ok(r) => assert_eq!(r.n, n + 1, "the call back"),
            Err(e) => panic!("give: {e:?}"),
        }
    }

    /// Sends as many octets as `room` has, and has them come back turned.
    pub fn turn(&mut self, room: &mut [u8]) {
        for (i, o) in room.iter_mut().enumerate() {
            *o = octet(i);
        }
        let opts = self.within(self.limit);
        let req = methods::turn::Request {
            octets: Bytes::Borrowed(room),
            unknown_: unknown_(),
        };
        match self.calls.turn(&opts, req) {
            Ok(r) => {
                let same = r.octets.iter().zip(room.iter()).all(|(a, b)| *a == !b);
                assert!(same && r.octets.len() == room.len(), "other octets");
            }
            Err(e) => panic!("turn: {e:?}"),
        }
    }

    /// Tells the server that this was all, and how many `add`s ran.
    pub fn through(&mut self, adds: u32) {
        let opts = self.within(self.limit);
        let unknown_ = unknown_();
        let req = methods::through::Request { adds, unknown_ };
        if let Err(e) = self.calls.through(&opts, req) {
            panic!("through: {e:?}");
        }
    }

    /// How often each method has run, by the server's own count.
    pub fn seen(&mut self) -> Runs<'static> {
        let opts = self.within(self.limit);
        let unknown_ = unknown_();
        match self.calls.seen(&opts, methods::seen::Request { unknown_ }) {
            Ok(r) => Runs {
                unknown_: self::unknown_(),
                ..r.runs
            },
            Err(e) => panic!("seen: {e:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BODY, v1::consts::MAX_OCTETS};
    use idl_rt::meta::BodyMeta;

    #[test]
    fn the_longest_body_is_64_kib() {
        let turn = v1::META.methods.iter().find(|m| m.name == "turn");
        let turn = turn.expect("the method");
        let long = |b: &BodyMeta| (b.max, b.may_spill) == (BODY as u64, true);
        assert!(long(&turn.request), "{:?}", turn.request);
        assert!(turn.reply.as_ref().is_some_and(long));
        assert!(MAX_OCTETS as usize + 8 == BODY);
    }
}
