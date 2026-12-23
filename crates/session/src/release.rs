// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Ring`], through which a server has another thread of its process release
//! badges.
//!
//! To release a badge, its kept copy is revoked, which deletes every copy
//! that was made from it, wherever that went. A client can make thousands,
//! and the kernel deletes them one by one on the time of whoever revokes. A
//! server that did so itself would answer nobody else meanwhile.
//!
//! **What moves to the other thread** is the revoke, the cancel of the sends
//! that are still queued under the badge, and the delete. The server's core
//! has forgotten the badge by then, so a message that still comes under it
//! is answered `session_ended`.
//!
//! **Two halves, and nobody waits.** The server has the [`Releases`]
//! ([`Server::hand_releases`](crate::Server::hand_releases)): it puts a badge
//! in and advances the helper's eventcount. The helper has the [`Releaser`].
//! The slot of a badge is the ring's from there until the helper is done with
//! it, and then the server gives it back to its own [`Space`]. So neither
//! thread touches the other's slots, and there is no lock.
//!
//! **How many wait is bounded.** A ring has more places than the server has
//! badges, by [`Releases::most`]. While that many wait, the server makes no
//! new badge, for a `session_dup`, a bind or itself, and refuses
//! `overloaded`. All the badges that it has still fit. So a client that ends
//! sessions faster than the helper can release them slows down the making of
//! new ones, and nothing else.
//!
//! **One client can't take all the places** when the server bounds them
//! ([`Bounds`]). A client that has as many badges waiting as one
//! may is refused, and no other is. And while the clients' badges have used
//! up their part of the places, the server can still make badges of its own.
//! The server says so when a client is gone for good ([`Releases::forget`]),
//! if another is to have its account at once.
//!
//! A badge that finds no place is released by the server itself, and one that
//! waits already isn't put in again. With a core over the ring neither
//! happens.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use aspis_call::accounts::Payer;
use aspis_rt::slots::CSlot;

use crate::{
    kernel::{Kernel, WaitError},
    space::Space,
};

/// A badge's kept copy, by the slot that holds it.
#[derive(Debug)]
struct Place {
    root: AtomicU64,
    address: AtomicU64,
    index: AtomicU64,
    node_index: AtomicU64,
    offset: AtomicU64,
    /// `depth`, and `node_depth` above it.
    depths: AtomicU64,
    /// The helper couldn't release it, so its slot isn't empty.
    lost: AtomicBool,
    /// Who paid for the badge: one more than its account's number, or 0 once
    /// that is forgotten. Only the server's half reads and writes it.
    payer: AtomicU32,
}

impl Place {
    const fn new() -> Place {
        Place {
            root: AtomicU64::new(0),
            address: AtomicU64::new(0),
            index: AtomicU64::new(0),
            node_index: AtomicU64::new(0),
            offset: AtomicU64::new(0),
            depths: AtomicU64::new(0),
            lost: AtomicBool::new(false),
            payer: AtomicU32::new(0),
        }
    }

    // Relaxed throughout: `given` and `done` order what is read here after
    // what was written.

    fn put(&self, s: &CSlot, payer: Payer) {
        self.payer.store(by(payer), Ordering::Relaxed);
        self.root.store(s.root, Ordering::Relaxed);
        self.address.store(s.address, Ordering::Relaxed);
        self.index.store(s.index, Ordering::Relaxed);
        self.node_index.store(s.node_index, Ordering::Relaxed);
        self.offset.store(s.offset, Ordering::Relaxed);
        let depths = u64::from(s.depth) | u64::from(s.node_depth) << 8;
        self.depths.store(depths, Ordering::Relaxed);
        self.lost.store(false, Ordering::Relaxed);
    }

    fn slot(&self) -> CSlot {
        let [depth, node_depth, ..] = self.depths.load(Ordering::Relaxed).to_le_bytes();
        CSlot {
            root: self.root.load(Ordering::Relaxed),
            address: self.address.load(Ordering::Relaxed),
            index: self.index.load(Ordering::Relaxed),
            node_index: self.node_index.load(Ordering::Relaxed),
            offset: self.offset.load(Ordering::Relaxed),
            depth,
            node_depth,
        }
    }
}

/// How a place names an account.
fn by(payer: Payer) -> u32 {
    u32::from(payer.number()) + 1
}

/// The memory of a ring of `N` places, such as a `static`. Its two halves
/// are taken once ([`Ring::split`]).
#[derive(Debug)]
pub struct Ring<const N: usize> {
    places: [Place; N],
    split: AtomicBool,
    /// How many badges were put in, and how many the helper is done with.
    given: AtomicU64,
    done: AtomicU64,
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Ring<N> {
        Ring {
            places: [const { Place::new() }; N],
            split: AtomicBool::new(false),
            given: AtomicU64::new(0),
            done: AtomicU64::new(0),
        }
    }

    /// The two halves, for two threads of one process. `wake` is an
    /// eventcount that the server's thread may advance, and the helper's may
    /// wait for: the ring's alone, or the helper wakes for nothing. None
    /// when the halves were taken before.
    pub fn split(&self, wake: CSlot) -> Option<(Releases<'_>, Releaser<'_>)> {
        if self.split.swap(true, Ordering::Relaxed) {
            return None;
        }
        let r = Releases {
            places: &self.places,
            given: &self.given,
            done: &self.done,
            put: 0,
            taken_back: 0,
            most: N as u64,
            bounds: Bounds::NONE,
            lost: 0,
            wake,
        };
        let h = Releaser {
            places: &self.places,
            given: &self.given,
            done: &self.done,
            next: 0,
            wake,
        };
        Some((r, h))
    }
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Ring::new()
    }
}

/// The place of the badge that came as number `n`.
fn place(places: &[Place], n: u64) -> Option<&Place> {
    places.get(usize::try_from(n.checked_rem(places.len() as u64)?).ok()?)
}

/// What came of a badge that a server had to put in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given {
    /// The helper releases it.
    Given,
    /// No place is free. The badge is as it was.
    Full,
    /// This slot waits already. Nothing was done.
    Twice,
}

/// What clients may have of a ring's places. A server that needs no such
/// bounds says so with [`Bounds::NONE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// A client gets no new badge while so many of its badges wait.
    pub each: u64,
    /// The last places, of [`Releases::most`], that only badges which the
    /// server makes unasked may count on. No client gets a badge while all
    /// the others are taken.
    pub own: u64,
}

impl Bounds {
    pub const NONE: Bounds = Bounds {
        each: u64::MAX,
        own: 0,
    };
}

/// The server's half of a [`Ring`].
#[derive(Debug)]
pub struct Releases<'r> {
    places: &'r [Place],
    given: &'r AtomicU64,
    done: &'r AtomicU64,
    /// `given`, which only this half changes.
    put: u64,
    /// Of how many this half has given the slots back.
    taken_back: u64,
    /// [`Releases::most`].
    most: u64,
    bounds: Bounds,
    /// [`Releases::lost`].
    lost: u64,
    wake: CSlot,
}

impl Releases<'_> {
    /// The places of the ring.
    pub fn places(&self) -> usize {
        self.places.len()
    }

    /// How many may wait before the server makes no new badge: the places
    /// that its badges leave free.
    pub fn most(&self) -> u64 {
        self.most
    }

    pub(crate) fn bound(&mut self, most: u64, bounds: Bounds) {
        (self.most, self.bounds) = (most, bounds);
    }

    /// How many badges wait for the helper, with the one that it releases
    /// now. A server that logs it learns that its helper falls behind.
    pub fn waiting(&self) -> u64 {
        self.put.saturating_sub(self.done.load(Ordering::Relaxed))
    }

    /// How many slots were lost, because the kernel refused to release their
    /// badges. It never does for a server's own slots, so a server that sees
    /// another number than 0 has a bug to log.
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// Whether no new badge may be made now ([`Releases::most`]), not even one
    /// of the server's own.
    pub fn is_full(&self) -> bool {
        self.waiting() >= self.most
    }

    /// The same of a badge that this client asks for
    /// ([`Bounds`]).
    pub fn is_full_for(&self, client: Payer) -> bool {
        let Bounds { each, own } = self.bounds;
        self.waiting() >= self.most.saturating_sub(own) || self.waiting_of(client) >= each
    }

    /// The places of the badges that wait for the helper.
    fn waits(&self) -> impl Iterator<Item = &Place> {
        let done = self.done.load(Ordering::Relaxed);
        (done..self.put).filter_map(|n| place(self.places, n))
    }

    /// How many of the badges that this account paid for wait.
    pub fn waiting_of(&self, payer: Payer) -> u64 {
        let of_it = |p: &&Place| p.payer.load(Ordering::Relaxed) == by(payer);
        self.waits().filter(of_it).count() as u64
    }

    /// The client whose account this was is gone. What still waits of its
    /// badges no longer counts against the account, which another client may
    /// have now.
    pub fn forget(&self, payer: Payer) {
        for p in self.waits() {
            if p.payer.load(Ordering::Relaxed) == by(payer) {
                p.payer.store(0, Ordering::Relaxed);
            }
        }
    }

    /// Has the helper release the badge whose kept copy is in this slot, and
    /// that `payer` paid for. The slot is the ring's then, until
    /// [`Releases::take_back`].
    pub fn give(&mut self, kernel: &impl Kernel, kept: CSlot, payer: Payer) -> Given {
        for n in self.taken_back..self.put {
            if place(self.places, n).is_some_and(|p| p.slot() == kept) {
                return Given::Twice;
            }
        }
        if self.put.saturating_sub(self.taken_back) >= self.places.len() as u64 {
            return Given::Full;
        }
        let Some(p) = place(self.places, self.put) else {
            return Given::Full;
        };
        p.put(&kept, payer);
        self.put = self.put.wrapping_add(1);
        // The helper reads the place after it has seen this.
        self.given.store(self.put, Ordering::Release);
        // Of an eventcount that can't be advanced the helper learns nothing.
        // The next badge tells it of this one too, if that works.
        let woken = kernel.advance(self.wake);
        debug_assert!(woken, "the helper's eventcount wasn't advanced");
        Given::Given
    }

    /// Gives the slots of the badges that are released back to `space`, which
    /// they came from.
    pub fn take_back(&mut self, space: &Space) {
        // What the helper wrote in a place is there once this says so.
        let done = self.done.load(Ordering::Acquire).min(self.put);
        while self.taken_back < done {
            match place(self.places, self.taken_back) {
                Some(p) if !p.lost.load(Ordering::Relaxed) => space.free(p.slot()),
                _ => self.lost += 1,
            }
            self.taken_back += 1;
        }
    }
}

/// The helper's half of a [`Ring`].
#[derive(Debug)]
pub struct Releaser<'r> {
    places: &'r [Place],
    given: &'r AtomicU64,
    done: &'r AtomicU64,
    /// The first badge that it hasn't released: `done`, which only this half
    /// changes.
    next: u64,
    wake: CSlot,
}

impl Releaser<'_> {
    /// Releases one badge. False when none waits.
    pub fn step(&mut self, kernel: &impl Kernel) -> bool {
        if self.next >= self.given.load(Ordering::Acquire) {
            return false;
        }
        if let Some(p) = place(self.places, self.next) {
            let released = release(kernel, p.slot());
            p.lost.store(!released, Ordering::Relaxed);
        }
        self.next = self.next.wrapping_add(1);
        self.done.store(self.next, Ordering::Release);
        true
    }

    /// Releases badges as they come, until a wait for the next one ends, and
    /// says how. With no deadline that is when the thread was canceled, or
    /// can't read the eventcount. The deadline also ends it while badges
    /// still wait.
    pub fn run(&mut self, kernel: &impl Kernel, deadline: Option<u64>) -> WaitError {
        loop {
            // Read first: a badge that comes after the last step advances it
            // past this.
            let Some(seen) = kernel.count(self.wake) else {
                return WaitError::Other;
            };
            while self.step(kernel) {
                if deadline.is_some_and(|d| kernel.now() >= d) {
                    return WaitError::TimedOut;
                }
            }
            let next = seen.saturating_add(1);
            if let Err(e) = kernel.wait_count(self.wake, next, deadline) {
                return e;
            }
        }
    }
}

/// Releases the badge whose kept copy is in this slot, and empties the slot.
/// False when the kernel refused, which it never does for a server's own
/// slots. The slot is lost then.
pub(crate) fn release(kernel: &impl Kernel, kept: CSlot) -> bool {
    // In this order, and none after one that failed: a kept copy that was
    // deleted first would leave the client's behind.
    kernel.revoke(kept) && kernel.cancel_badged_sends(kept) && kernel.delete(kept)
}
