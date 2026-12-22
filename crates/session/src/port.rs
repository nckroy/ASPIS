// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`ServerPort`], the capability operations under a server's core: it makes
//! the kernel calls for `aspis_call::server::Core`, on the server's endpoint
//! and in its thread's slots.
//!
//! **Three receive slots are the server's own**, for as long as it lives. A
//! call that a method makes brings its answer's capabilities in three others,
//! so it can't touch what came with the request. The core has them emptied
//! at the end of every message. A method keeps a capability by moving it out
//! ([`Space::keep`]).
//!
//! **What the kernel can refuse, and the core isn't told.** The kernel
//! refuses no revoke and no delete of a server's own slots, so a failure is
//! a bug. A debug build stops at it, and any other loses the slot. An
//! eventcount that can't be advanced is ignored: a client's wait for one
//! always has a deadline.
//!
//! **Other servers.** A reply that shares a session of another server's
//! needs a new badge, and one that isn't sent after all, or that nobody
//! received, closes it again, unless the reply is kept for a retry.
//! Both are calls, and the server answers nobody else meanwhile. So all the
//! dups of one message share [`Timing::close`], a second, and so do all its
//! closes: the runtime waits for other servers for two seconds a message at
//! most. A dup needs that limit, since a client's request may have no
//! deadline. A badge that is made too late to be told of stays until its
//! session ends.

use core::cell::Cell;

use aspis_call::{
    MAX_INLINE,
    badge::Badge,
    client::ClientChannel,
    limits::Timing,
    port::{Port, Unread},
    spill::SpillRef,
};
use aspis_rt::{ipc::Delivered, slots::CSlot};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{CapOps, Deadline},
    error::LocalError,
    meta::Identity,
};

use crate::{
    kernel::{Kernel, too_large},
    space::{Space, Three},
    transport::{Caller, Wire},
};

/// A server's port (module docs).
#[derive(Debug)]
pub struct ServerPort<'a, K: Kernel> {
    caller: Caller<'a, K>,
    /// The endpoint it receives on, unbadged and with every right.
    endpoint: CSlot,
    /// Where a message's capabilities arrive.
    receive: Cell<Three>,
    /// How many of those the last message may have filled.
    filled: Cell<u8>,
    /// What is left of the message's time for dups, and for closes.
    dups: Cell<u64>,
    closes: Cell<u64>,
}

impl<'a, K: Kernel> ServerPort<'a, K> {
    pub(crate) fn new(caller: &Caller<'a, K>, endpoint: CSlot, receive: Three) -> Self {
        ServerPort {
            caller: caller.clone(),
            endpoint,
            receive: Cell::new(receive),
            filled: Cell::new(0),
            dups: Cell::new(caller.timing.close),
            closes: Cell::new(caller.timing.close),
        }
    }

    pub(crate) fn kernel(&self) -> &K {
        &self.caller.kernel
    }

    fn space(&self) -> &'a Space {
        self.caller.space
    }

    pub(crate) fn endpoint(&self) -> CSlot {
        self.endpoint
    }

    pub(crate) fn receive(&self) -> Three {
        self.receive.get()
    }

    /// A message came. Gives the capabilities it brought, in list order, and
    /// how many there are. One that named the server's own endpoint is a
    /// badge, and used no slot.
    pub(crate) fn begin(&self, d: &Delivered) -> ([CapIn<CSlot>; 3], usize) {
        self.dups.set(self.caller.timing.close);
        self.closes.set(self.caller.timing.close);
        let mut slots = self.receive.get().into_iter();
        let mut filled = 0;
        let caps = core::array::from_fn(|i| {
            let badge = d.badges.as_slice().get(i).copied().unwrap_or(0);
            if i >= usize::from(d.transferred) || d.unwrapped & (1 << i) != 0 {
                return CapIn::Own(badge);
            }
            filled += 1;
            // There are as many slots as places.
            slots.next().map_or(CapIn::Own(badge), CapIn::Slot)
        });
        self.filled.set(filled);
        (caps, usize::from(d.transferred).min(caps.len()))
    }

    /// Makes a call with what is left of a message's time, and takes what it
    /// took off that.
    fn within<R>(&self, left: &Cell<u64>, f: impl FnOnce(u64) -> R) -> R {
        let from = self.kernel().now();
        let r = f(left.get());
        let took = self.kernel().now().saturating_sub(from);
        left.set(left.get().saturating_sub(took));
        r
    }

    /// A channel for one call on a session of another server's, whose closes
    /// have this long. The minor matters to no method of the protocol's own.
    fn channel(&self, session: CSlot, close: u64) -> ClientChannel<Wire<'a, K>, MAX_INLINE> {
        let timing = Timing {
            close,
            ..self.caller.timing
        };
        ClientChannel::new(Wire::new(&self.caller), session, 0, timing)
    }
}

/// The receive slots go back. The core emptied them.
impl<K: Kernel> Drop for ServerPort<'_, K> {
    fn drop(&mut self) {
        for s in self.receive.get() {
            self.space().discard(self.kernel(), s);
        }
    }
}

impl<K: Kernel> Port for ServerPort<'_, K> {
    type Cap = CSlot;

    fn now(&self) -> u64 {
        self.kernel().now()
    }

    fn mint(&self, badge: Badge) -> Result<CSlot, LocalError> {
        let k = self.kernel();
        self.space()
            .fill(k, |to| k.mint(self.endpoint, to, badge.0))
    }

    /// The kernel leaves out a right that `kept` lacks. What the core copies
    /// has them all, but for a capability that a method shares, whose
    /// receiver checks it.
    fn copy(&self, kept: &CSlot, rights: Rights) -> Result<CSlot, LocalError> {
        let k = self.kernel();
        self.space().fill(k, |to| k.copy(*kept, to, rights))
    }

    fn release_badge(&self, kept: CSlot) {
        let k = self.kernel();
        // In this order, and none after one that failed: a kept copy that
        // was deleted first would leave the client's behind.
        if k.revoke(kept) && k.cancel_badged_sends(kept) {
            self.space().discard(k, kept);
        } else {
            debug_assert!(false, "the kernel didn't release the badge in {kept:?}");
        }
    }

    /// It revokes nothing: a copy that the cache keeps may derive from this
    /// one, and passes to its parent.
    fn delete(&self, cap: CSlot) {
        self.space().discard(self.kernel(), cap);
    }

    fn advance(&self, eventcount: &CSlot) {
        let _ = self.kernel().advance(*eventcount);
    }

    fn identify(&self, cap: &CSlot) -> Option<Identity<'static>> {
        self.kernel().identify(*cap)
    }

    /// Until C18 adds long messages, this and the next three refuse. A
    /// server that has a method which may need one doesn't start.
    fn fetch(&self, _: &CSlot, _: &SpillRef, _: &mut [u8], _: u64) -> Result<(), Unread> {
        Err(Unread::Ours)
    }

    fn ready(&self, _: u8) -> bool {
        false
    }

    fn lend(&self, _: u8, _: &[u8]) -> Result<CSlot, LocalError> {
        Err(too_large())
    }

    fn spill(&self, _: &[u8]) -> Result<CSlot, LocalError> {
        Err(too_large())
    }

    fn dup(&self, session: &CSlot) -> Result<CSlot, LocalError> {
        self.within(&self.dups, |left| {
            // The served request's deadline holds too, when it is earlier.
            let end = Deadline::At(self.now().saturating_add(left));
            self.channel(*session, left).dup(session, end)
        })
    }

    /// It is tried once. One that fails leaves the badge until its session
    /// ends.
    fn close(&self, session: CSlot) {
        self.within(&self.closes, |left| {
            self.channel(session, left).session_close();
        });
        self.space().discard(self.kernel(), session);
    }

    fn delete_received(&self) {
        let mut slots = self.receive.get();
        for s in slots.iter_mut().take(self.filled.take().into()) {
            if self.kernel().delete(*s) {
                continue;
            }
            debug_assert!(false, "the kernel didn't delete from {s:?}");
            // This one is lost. Another takes its place, if there is one.
            if let Some(other) = self.space().alloc() {
                *s = other;
            }
        }
        self.receive.set(slots);
    }
}
