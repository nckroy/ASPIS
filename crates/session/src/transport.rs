// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Wire`], the transport under a client's channel: it makes the kernel
//! calls for `aspis_call::client::ClientChannel`, and keeps the last answer
//! with the slots its capabilities arrived in.
//!
//! **Two limits of its own.** Both only bring the kernel's deadline forward.
//! The header stays as the channel wrote it, and the channel reads what comes
//! of it as an ordinary timeout.
//!
//! - *The closes of one operation* ([`Wire::close_by`]). The channel gives
//!   each `session_close` and `stream_close` a second of its own, and one
//!   operation can make many: a badge that nobody took, those that failed to
//!   close before, then the session. The transport knows a close by its
//!   method, and holds all of them to one time. Once that has come, a close
//!   fails at once, with no kernel call.
//! - *Every other call* ([`Wire::not_after`]), for one that has no deadline
//!   of its caller's own, as a `stream_ready` has none. Closes are left out:
//!   they have the first limit, and one that never left would keep a badge
//!   open until its session ends.
//!
//! **Bodies stay in the message.** A body too long for one is refused with
//! `too_large`, and an answer whose body isn't in the message is unusable,
//! until C18 adds long messages.

use aspis_call::{
    MAX_INLINE,
    client::{Stopped, Transport},
    header::{RequestId, peek},
    limits::Timing,
    protocol::ProtocolMethod,
    spill::SpillRef,
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::{MAX_CAPS, Rights},
    error::{LocalError, Outcome, RpcError},
    kernel::Bytes,
    meta::Identity,
    rpc::v1::errors::detail,
};

use crate::{
    ids::{PROCESS, Prefix},
    kernel::{Caps, Kernel, internal, unknown},
    space::Space,
};

/// What a thread's calls are made with.
#[derive(Debug, Clone)]
pub struct Caller<'a, K> {
    pub kernel: K,
    /// The thread's slots.
    pub space: &'a Space,
    /// The process's request-ID prefix.
    pub prefix: Prefix,
    pub timing: Timing,
}

/// A channel's transport over kernel IPC.
#[derive(Debug)]
pub struct Wire<'a, K> {
    kernel: K,
    space: &'a Space,
    prefix: Prefix,
    /// The last answer's octets.
    answer: Bytes<MAX_INLINE>,
    /// Its capabilities that nobody took, by their place in its list. A reply
    /// fills the receive slots in order, since the kernel unwraps none of its
    /// capabilities.
    arrived: Caps,
    close_by: Option<u64>,
    not_after: Option<u64>,
}

impl<'a, K: Kernel> Wire<'a, K> {
    pub fn new(caller: &Caller<'a, K>) -> Self {
        Wire {
            kernel: caller.kernel.clone(),
            space: caller.space,
            prefix: caller.prefix,
            answer: Bytes::default(),
            arrived: [None; MAX_CAPS as usize],
            close_by: None,
            not_after: None,
        }
    }

    /// The count at which every close stops from now on, however many there
    /// are. None: each has its own time only.
    pub fn close_by(&mut self, count: Option<u64>) {
        self.close_by = count;
    }

    /// The count at which every call but a close stops from now on, whatever
    /// its own deadline. None: only that.
    pub fn not_after(&mut self, count: Option<u64>) {
        self.not_after = count;
    }

    /// The kernel's deadline for a message. An error when that has passed: a
    /// message with none left isn't sent.
    fn limit(&self, message: &[u8], own: Option<u64>) -> Result<Option<u64>, Stopped> {
        let method = peek(message).and_then(|p| ProtocolMethod::from_number(p.method));
        let ours = match method {
            Some(ProtocolMethod::SessionClose | ProtocolMethod::StreamClose) => self.close_by,
            _ => self.not_after,
        };
        let limit = match (own, ours) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match limit {
            Some(l) if self.kernel.now() >= l => Err(Stopped::TimedOutBefore),
            l => Ok(l),
        }
    }
}

impl<K: Kernel> Transport for Wire<'_, K> {
    type Cap = CSlot;

    fn now(&self) -> u64 {
        self.kernel.now()
    }

    fn wait_until(&mut self, count: u64) -> bool {
        self.kernel.sleep_until(count)
    }

    fn request_id(&mut self) -> Option<RequestId> {
        PROCESS.next((self.prefix)()?)
    }

    fn served_deadline(&self) -> Option<u64> {
        self.kernel.served_deadline()
    }

    fn call(
        &mut self,
        on: &CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<u8, Stopped> {
        // The channel has emptied these. Any left would be lost below.
        self.delete_received();
        self.answer = Bytes::default();
        let limit = self.limit(message, deadline)?;
        // A call made without three empty slots could lose what its answer
        // brings, after the server had forgotten the answer.
        let Some(slots) = self.space.arrivals() else {
            return Err(Stopped::Other(internal(Outcome::Refused)));
        };
        let got = self.kernel.call(*on, message, caps, &slots, limit);
        // What may be in the slots, and what the channel is told.
        let (sure, count, end) = match got {
            Ok(d) => {
                // A reply unwraps nothing, and isn't an eventcount's advance.
                let reads = !d.data.is_empty()
                    && d.unwrapped == 0
                    && !d.advance
                    && d.transferred <= MAX_CAPS;
                if reads {
                    self.answer = d.data;
                    (true, d.transferred, Ok(d.transferred))
                } else {
                    (false, 0, Ok(0))
                }
            }
            // With no answer nothing came, if the kernel says so.
            Err(Stopped::Other(e)) if e.outcome == Outcome::Indeterminate => {
                (false, 0, Err(Stopped::Other(e)))
            }
            Err(s) => (true, 0, Err(s)),
        };
        if !sure {
            for s in slots {
                self.space.discard(&self.kernel, s);
            }
        } else if count == 0 {
            self.space.unused(slots);
        } else {
            for (i, (s, to)) in (0..).zip(slots.into_iter().zip(&mut self.arrived)) {
                if i < count {
                    *to = Some(s);
                } else {
                    self.space.free(s);
                }
            }
        }
        end
    }

    fn send(
        &mut self,
        on: &CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        let limit = self.limit(message, deadline)?;
        self.kernel.send(*on, message, caps, limit)
    }

    fn send_now(&mut self, on: &CSlot, message: &[u8]) {
        self.kernel.nb_send(*on, message);
    }

    fn answer(&self) -> &[u8] {
        self.answer.as_slice()
    }

    fn map_spilled(&mut self, _: u8, _: &SpillRef) -> bool {
        false
    }

    fn spilled(&self) -> &[u8] {
        &[]
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        let slot = self.arrived.get(usize::from(index)).copied().flatten()?;
        self.kernel.identify(slot)
    }

    /// Hands over the slot that the capability arrived in, as it is.
    fn take(&mut self, index: u8) -> Option<CSlot> {
        self.arrived.get_mut(usize::from(index))?.take()
    }

    fn delete_received(&mut self) {
        for s in self.arrived.iter_mut().filter_map(Option::take) {
            self.space.discard(&self.kernel, s);
        }
    }

    /// The server checks the rights of what it gets, so a copy that lacks
    /// one because `cap` does is refused there.
    fn attenuate(&mut self, cap: &CSlot, rights: Rights) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().ok_or(internal(Outcome::Refused))?;
        match self.kernel.copy(*cap, to, rights) {
            Ok(()) => Ok(to),
            Err(e) => {
                self.space.discard(&self.kernel, to);
                Err(e)
            }
        }
    }

    fn spill(&mut self, _: &[u8]) -> Result<CSlot, LocalError> {
        Err(LocalError {
            outcome: Outcome::Refused,
            error: RpcError::TooLarge(detail::TooLarge {
                limit: MAX_INLINE as u32,
                unknown_: unknown(),
            }),
        })
    }

    fn delete(&mut self, cap: CSlot) {
        self.space.discard(&self.kernel, cap);
    }
}
