// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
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
//! **Long bodies.** A request's is copied out of the client's memory with
//! the program's copier, and [`ServerPort::copies`] counts what came of the
//! copies. An answer's goes in one of the program's [`Buffer`]s, which the
//! core picks and lends. A copier that lost its addresses copies nothing any
//! more, and a buffer that the kernel didn't take back is never written
//! again. The core then refuses what needs one, and the server goes on.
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
//!
//! **A passive server's port calls nobody** ([`crate::server`], "A passive
//! server"). It refuses the dup before anything is sent, so the reply that
//! needed it becomes the error that a failed dup gives. With no dup there is
//! no badge to close.
//!
//! **Badges that end** are released here, or by another thread
//! ([`crate::release`]). Then a new badge is refused while too many wait: of
//! all, or of the client that asks.

use core::cell::{Cell, RefCell};

use aspis_call::{
    MAX_INLINE,
    accounts::Payer,
    badge::Badge,
    client::ClientChannel,
    limits::Timing,
    port::{Port, Unread},
    spill::SpillRef,
};
use aspis_rt::{ipc::Delivered, slots::CSlot, window::CopyError};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{CapOps, Deadline},
    error::{LocalError, Outcome},
    meta::Identity,
};

use crate::{
    buffer::Buffer,
    kernel::{Kernel, internal, overloaded, too_large},
    release::{Given, Releases, release},
    space::{Space, Three},
    transport::{Caller, Wire},
};

/// What came of the copies of long requests' bodies, since the server
/// started. Each stops at its largest number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Copies {
    /// The body was copied whole.
    pub whole: u32,
    /// Nothing of it was read.
    pub refused: u32,
    /// It failed, or its time was over, after a part had been read.
    pub cut: u32,
}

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
    /// What copies the long requests. None: the server takes none.
    copier: RefCell<Option<K::Copier>>,
    copies: Cell<Copies>,
    /// For the long answers.
    buffers: &'a [Buffer<'a, K>],
    /// It makes no call to another server.
    passive: bool,
    /// Where the badges that end go, for another thread to release.
    releases: RefCell<Option<Releases<'a>>>,
}

impl<'a, K: Kernel> ServerPort<'a, K> {
    pub(crate) fn new(
        caller: &Caller<'a, K>,
        endpoint: CSlot,
        receive: Three,
        copier: Option<K::Copier>,
        buffers: &'a [Buffer<'a, K>],
        passive: bool,
    ) -> Self {
        ServerPort {
            caller: caller.clone(),
            endpoint,
            receive: Cell::new(receive),
            filled: Cell::new(0),
            dups: Cell::new(caller.timing.close),
            closes: Cell::new(caller.timing.close),
            copier: RefCell::new(copier),
            copies: Cell::default(),
            buffers,
            passive,
            releases: RefCell::new(None),
        }
    }

    /// What came of the copies of long requests so far.
    pub fn copies(&self) -> Copies {
        self.copies.get()
    }

    /// How many badges wait for another thread to release them
    /// ([`Releases::waiting`]). None when the server releases its own.
    pub fn releases_waiting(&self) -> Option<u64> {
        self.releases.borrow().as_ref().map(Releases::waiting)
    }

    /// How many slots were lost to badges that the other thread couldn't
    /// release ([`Releases::lost`]).
    pub fn releases_lost(&self) -> u64 {
        self.releases.borrow().as_ref().map_or(0, Releases::lost)
    }

    /// The client with this account is gone, and another may have the account
    /// now ([`Releases::forget`]). The server has ended its sessions.
    pub fn forget_releases(&self, payer: Payer) {
        if let Some(r) = &*self.releases.borrow() {
            r.forget(payer);
        }
    }

    pub(crate) fn hand_releases(&self, r: Releases<'a>) {
        self.releases.replace(Some(r));
    }

    /// Gives back the slots of the badges that another thread has released.
    pub(crate) fn take_back(&self) {
        if let Some(r) = &mut *self.releases.borrow_mut() {
            r.take_back(self.space());
        }
    }

    pub(crate) fn kernel(&self) -> &K {
        &self.caller.kernel
    }

    pub(crate) fn free_slots(&self) -> u64 {
        self.space().available()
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

/// The receive slots go back. The core emptied them. The slots of the badges
/// that another thread hasn't released yet are lost.
impl<K: Kernel> Drop for ServerPort<'_, K> {
    fn drop(&mut self) {
        self.take_back();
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

    /// Refuses `overloaded` while as many badges as the ring is for wait to be
    /// released, or as many as a client may have there.
    fn mint(&self, badge: Badge, asked_by: Option<Payer>) -> Result<CSlot, LocalError> {
        self.take_back();
        if let Some(r) = &*self.releases.borrow()
            && asked_by.map_or_else(|| r.is_full(), |p| r.is_full_for(p))
        {
            return Err(overloaded());
        }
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

    fn cancel_sends(&self, kept: &CSlot) {
        // The kernel never refuses it for a kept copy, which has every right.
        let _ = self.kernel().cancel_badged_sends(*kept);
    }

    fn release_badge(&self, kept: CSlot, payer: Payer) {
        let k = self.kernel();
        self.take_back();
        let given = match &mut *self.releases.borrow_mut() {
            Some(r) => r.give(k, kept, payer),
            None => Given::Full,
        };
        match given {
            Given::Given => {}
            // Neither happens: the core releases a badge once, and the ring
            // has room for all that there are.
            Given::Twice => debug_assert!(false, "{kept:?} is released twice"),
            // As without a ring.
            Given::Full if release(k, kept) => self.space().free(kept),
            Given::Full => debug_assert!(false, "{kept:?} isn't released"),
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

    fn fetch(&self, cap: &CSlot, at: &SpillRef, out: &mut [u8], until: u64) -> Result<(), Unread> {
        let k = self.kernel();
        // Once for each piece, before it is read.
        let mut asked = 0_u32;
        let mut go_on = || {
            asked = asked.saturating_add(1);
            k.now() < until
        };
        let r = match &mut *self.copier.borrow_mut() {
            Some(c) => k.copy_out(c, *cap, at.offset, out, &mut go_on),
            None => Err(CopyError::Ours),
        };
        let mut n = self.copies.get();
        let count = match r {
            Ok(()) => &mut n.whole,
            Err(_) if asked > 1 => &mut n.cut,
            Err(_) => &mut n.refused,
        };
        *count = count.saturating_add(1);
        self.copies.set(n);
        r.map_err(|e| match e {
            CopyError::Theirs => Unread::Theirs,
            CopyError::Ours => Unread::Ours,
            CopyError::Stopped => Unread::Late,
        })
    }

    fn ready(&self, i: u8) -> bool {
        let b = self.buffers.get(usize::from(i));
        b.is_some_and(Buffer::take_back)
    }

    fn lend(&self, i: u8, body: &[u8]) -> Result<CSlot, LocalError> {
        let b = self.buffers.get(usize::from(i));
        b.ok_or_else(|| internal(Outcome::Refused))?.put(body)
    }

    /// A server that keeps long answers doesn't start
    /// ([`NotServing::KeptLong`](crate::server::NotServing::KeptLong)).
    fn spill(&self, _: &[u8]) -> Result<CSlot, LocalError> {
        Err(too_large())
    }

    fn dup(&self, session: &CSlot) -> Result<CSlot, LocalError> {
        if self.passive {
            return Err(internal(Outcome::Refused));
        }
        self.within(&self.dups, |left| {
            // The served request's deadline holds too, when it is earlier.
            let end = Deadline::At(self.now().saturating_add(left));
            self.channel(*session, left).dup(session, end)
        })
    }

    /// It is tried once. One that fails leaves the badge until its session
    /// ends.
    fn close(&self, session: CSlot) {
        if !self.passive {
            self.within(&self.closes, |left| {
                self.channel(session, left).session_close();
            });
        }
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
