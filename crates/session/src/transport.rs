// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Wire`], the transport under a client's channel: it makes the kernel
//! calls for `aspis_call::client::ClientChannel`, and keeps the last answer
//! with the slots its capabilities arrived in.
//!
//! **It has no limits of its own.** The channel gives every message its
//! deadline, the closes theirs included, and this hands it to the kernel. The
//! one exception is a session whose one-way messages don't wait
//! ([`Session::set_at_once`](crate::Session::set_at_once)).
//!
//! **Long bodies** need a [`Long`]. A request's goes in its buffer, and a
//! retry sends the same capability to the same octets again: the buffer is
//! taken back only for the next long body. An answer's is copied out of the
//! server's memory within the time that the call had, into the program's
//! room, and only that copy is read. When it can't be copied, the answer is
//! unusable. The method has run by then, so the outcome is indeterminate.
//! Whatever came, the memory object leaves its slot at once, and the channel
//! closes the sessions that came with it.
//!
//! Without a `Long`, a body too long for a message is refused with
//! `too_large`, unsent, and a long answer is unusable. A one-way request is
//! never sent in memory: the channel refuses one that is too long.

use core::hint::black_box;

use aspis_call::{
    MAX_INLINE,
    client::{Stopped, Transport},
    header::RequestId,
    limits::Timing,
    spill::SpillRef,
};
use aspis_rt::{buffer::Page, slots::CSlot};
use idl_rt::{
    cap::{MAX_CAPS, Rights},
    error::{LocalError, Outcome},
    kernel::Bytes,
    meta::Identity,
};

use crate::{
    buffer::Buffer,
    ids::{PROCESS, Prefix},
    kernel::{AT_ONCE, Caps, Kernel, internal, too_large},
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

/// What a session's long messages need ([`Session::set_long`](
/// crate::Session::set_long)). It is one session's: an answer stays in its
/// room until the session's next call.
#[derive(Debug)]
pub struct Long<'a, K: Kernel> {
    pub copier: K::Copier,
    /// Where a long answer is copied to, so its length is that of the longest
    /// one that can be read. The interface says how long that is: the longest
    /// reply of the methods to call, and for a stream `entry_max` and 4
    /// octets, since a long entry comes alone.
    pub answer: &'a mut [u8],
    /// For long requests. With none they are refused `too_large`, unsent.
    pub out: Option<Buffer<'a, K>>,
}

/// A channel's transport over kernel IPC.
#[derive(Debug)]
pub struct Wire<'a, K: Kernel> {
    kernel: K,
    space: &'a Space,
    prefix: Prefix,
    timing: Timing,
    long: Option<Long<'a, K>>,
    /// Its one-way messages go only to a server that waits.
    at_once: bool,
    /// The last call's limit.
    limit: Option<u64>,
    /// The octets of the last answer's body in `long`'s room.
    copied: usize,
    /// The last answer's octets.
    answer: Bytes<MAX_INLINE>,
    /// Its capabilities that nobody took, by their place in its list. A reply
    /// fills the receive slots in order, since the kernel unwraps none of its
    /// capabilities.
    arrived: Caps,
}

impl<'a, K: Kernel> Wire<'a, K> {
    pub fn new(caller: &Caller<'a, K>) -> Self {
        Wire {
            kernel: caller.kernel.clone(),
            space: caller.space,
            prefix: caller.prefix,
            timing: caller.timing,
            long: None,
            at_once: false,
            limit: None,
            copied: 0,
            answer: Bytes::default(),
            arrived: [None; MAX_CAPS as usize],
        }
    }

    /// Gives it what long messages need, or none, and returns what it had.
    /// The last answer's long body is gone then.
    pub(crate) fn set_long(&mut self, long: Option<Long<'a, K>>) -> Option<Long<'a, K>> {
        self.copied = 0;
        core::mem::replace(&mut self.long, long)
    }

    pub(crate) fn set_at_once(&mut self, at_once: bool) {
        self.at_once = at_once;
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
        self.limit = deadline;
        // A call made without three empty slots could lose what its answer
        // brings, after the server had forgotten the answer.
        let Some(slots) = self.space.arrivals(&self.kernel) else {
            return Err(Stopped::Other(internal(Outcome::Refused)));
        };
        let got = self.kernel.call(*on, message, caps, &slots, deadline);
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
        let deadline = if self.at_once {
            Some(AT_ONCE)
        } else {
            deadline
        };
        self.kernel.send(*on, message, caps, deadline)
    }

    fn send_now(&mut self, on: &CSlot, message: &[u8]) {
        self.kernel.nb_send(*on, message);
    }

    fn answer(&self) -> &[u8] {
        self.answer.as_slice()
    }

    /// It has as long as the call had, or [`Timing::fetch`] when that had no
    /// limit.
    fn map_spilled(&mut self, index: u8, at: &SpillRef) -> bool {
        let k = &self.kernel;
        let fetch = self.timing.fetch(at.length);
        let until = self.limit.unwrap_or(k.now().saturating_add(fetch));
        let from = (self.arrived.get_mut(usize::from(index))).and_then(Option::take);
        let len = usize::try_from(at.length).unwrap_or(usize::MAX);
        let copied = match (&mut self.long, from) {
            (Some(l), Some(from)) => l.answer.get_mut(..len).is_some_and(|out| {
                let mut go_on = || k.now() < until;
                k.copy_out(&mut l.copier, from, at.offset, out, &mut go_on)
                    .is_ok()
            }),
            _ => false,
        };
        if let Some(c) = from {
            self.space.discard(k, c);
        }
        if copied {
            self.copied = len;
        }
        copied
    }

    fn spilled(&self) -> &[u8] {
        let room = self.long.as_ref().map(|l| &*l.answer);
        room.and_then(|r| r.get(..self.copied)).unwrap_or(&[])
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
        self.copied = 0;
        for s in self.arrived.iter_mut().filter_map(Option::take) {
            self.space.discard(&self.kernel, s);
        }
    }

    /// The thread's IPC buffer too, through which both went. No message waits
    /// in it: whatever a receive brings is copied out before it returns.
    fn clear_messages(&mut self) {
        // Every octet, whatever the length was.
        self.answer = Bytes::default();
        black_box(&mut self.answer);
        if let Some(long) = &mut self.long {
            long.answer.fill(0);
            black_box(&mut long.answer);
        }
        self.copied = 0;
        if let Some(page) = Page::current() {
            page.clear_message();
        }
    }

    /// The server checks the rights of what it gets, so a copy that lacks
    /// one because `cap` does is refused there.
    fn attenuate(&mut self, cap: &CSlot, rights: Rights) -> Result<CSlot, LocalError> {
        let k = &self.kernel;
        self.space.fill(k, |to| k.copy(*cap, to, rights))
    }

    fn spill(&mut self, body: &[u8]) -> Result<CSlot, LocalError> {
        let out = self.long.as_ref().and_then(|l| l.out.as_ref());
        out.ok_or_else(too_large)?.put(body)
    }

    fn delete(&mut self, cap: CSlot) {
        self.space.discard(&self.kernel, cap);
    }
}
