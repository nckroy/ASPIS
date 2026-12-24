// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One thread's capability slots: the free ones, and the three that a
//! call's answer brings capabilities in.
//!
//! The kernel drops a capability, and tells nobody, when the receive slot it
//! would go to is full (kernel specification, "Capability transfer"). So a
//! client's call never starts without three empty slots, and the slots that
//! an answer filled stay its channel's: the next call, on whichever channel,
//! names three others. Two channels can then each hold an answer that nobody
//! has read yet.
//!
//! **A freed slot is always empty.** [`Space::discard`] deletes before it
//! frees. The kernel deletes an empty slot without complaint, so it serves
//! for a capability that a revoke took away too.
//!
//! **A session whose server didn't hear its close in time is kept here,** in
//! the slot that it had, when its handle is dropped. Otherwise the server
//! would have it until the client's process ends, and a server that is slow a
//! few times would refuse the client every new session, also once it is quick
//! again. [`Binder::bind`](crate::Binder::bind) closes those that are kept
//! when a server says that there is no room for another. A thread keeps
//! [`UNCLOSED`] at most, and gives one up when the runtime itself has no
//! other free slot.

use core::cell::{Cell, RefCell};

use aspis_rt::slots::{CSlot, Slots};
use idl_rt::{
    cap::MAX_CAPS,
    error::{LocalError, Outcome},
};

use crate::kernel::{Kernel, internal};

/// The slots a receive names.
pub type Three = [CSlot; MAX_CAPS as usize];

/// How many sessions a thread keeps whose close failed (module docs): as many
/// as a grant may have by [`Limits::DEFAULT`](aspis_call::limits::Limits).
pub const UNCLOSED: usize = 8;

/// One thread's slots. Its channels, and its server if it is one, share it
/// by reference. It isn't `Sync`: `Slots` has no lock, so another thread
/// needs slots of its own.
#[derive(Debug)]
pub struct Space {
    slots: RefCell<Slots>,
    /// Three empty slots for the next answer, if some are set aside.
    arrive: Cell<Option<Three>>,
    /// The sessions whose close failed.
    unclosed: Cell<[Option<CSlot>; UNCLOSED]>,
}

impl Space {
    /// Takes all of the allocator's free slots, such as those that
    /// `aspis_rt::start::Start` gives the main thread, and leaves it none.
    pub fn new(slots: &mut Slots) -> Space {
        Space {
            slots: RefCell::new(slots.take()),
            arrive: Cell::new(None),
            unclosed: Cell::new([None; UNCLOSED]),
        }
    }

    /// Gives the allocator back, with the slots that are free now. The slot of
    /// a session that is kept isn't.
    pub fn into_slots(self) -> Slots {
        if let Some(three) = self.arrive.take() {
            self.free_all(three);
        }
        self.slots.into_inner()
    }

    /// Lends the allocator to code that takes one, such as the spawn engine.
    /// `f` can't use the space itself meanwhile.
    pub fn with<R>(&self, f: impl FnOnce(&mut Slots) -> R) -> R {
        f(&mut self.slots.borrow_mut())
    }

    /// An empty slot. None when none is left.
    pub fn alloc(&self) -> Option<CSlot> {
        self.slots.borrow_mut().alloc()
    }

    /// Gives back a slot that is empty.
    pub fn free(&self, slot: CSlot) {
        self.slots.borrow_mut().free(&slot);
    }

    /// Deletes what is in the slot, if anything, and gives the slot back.
    ///
    /// The kernel can't refuse to delete from a slot of the caller's own, so
    /// a failure is a bug, which a debug build stops at. Otherwise the slot
    /// is lost: a free slot that isn't empty would later lose a capability
    /// that arrives in it.
    pub fn discard(&self, kernel: &impl Kernel, slot: CSlot) {
        if kernel.delete(slot) {
            self.free(slot);
        } else {
            debug_assert!(false, "the kernel didn't delete from {slot:?}");
        }
    }

    /// How many slots are free.
    pub fn available(&self) -> u64 {
        let aside = self.arrive.get().map_or(0, |three| three.len() as u64);
        self.slots.borrow().available() + aside
    }

    /// Takes an empty slot and has `f` put a capability in it. The slot goes
    /// back when that fails. With none left, `f` isn't asked.
    pub(crate) fn fill(
        &self,
        kernel: &impl Kernel,
        f: impl FnOnce(CSlot) -> Result<(), LocalError>,
    ) -> Result<CSlot, LocalError> {
        let to = self.spare(kernel).ok_or(internal(Outcome::Refused))?;
        match f(to) {
            Ok(()) => Ok(to),
            Err(e) => {
                self.discard(kernel, to);
                Err(e)
            }
        }
    }

    /// Moves a capability into a slot of its own, such as one that came with
    /// a request and that a method keeps. When this refuses, it stays where
    /// it was.
    pub fn keep(&self, kernel: &impl Kernel, from: CSlot) -> Result<CSlot, LocalError> {
        self.fill(kernel, |to| kernel.move_to(from, to))
    }

    /// Three empty slots for an answer's capabilities, or none at all.
    pub(crate) fn arrivals(&self, kernel: &impl Kernel) -> Option<Three> {
        if let Some(three) = self.arrive.take() {
            return Some(three);
        }
        let a = self.spare(kernel)?;
        let Some(b) = self.spare(kernel) else {
            self.free(a);
            return None;
        };
        let Some(c) = self.spare(kernel) else {
            self.free(b);
            self.free(a);
            return None;
        };
        Some([a, b, c])
    }

    /// Takes back three slots in which nothing arrived.
    pub(crate) fn unused(&self, three: Three) {
        if let Some(others) = self.arrive.replace(Some(three)) {
            self.free_all(others);
        }
    }

    /// An empty slot, for which a session that is kept is given up when no
    /// other is left.
    fn spare(&self, kernel: &impl Kernel) -> Option<CSlot> {
        self.alloc().or_else(|| {
            let mut all = self.unclosed.get();
            let s = all.iter_mut().find_map(Option::take)?;
            self.unclosed.set(all);
            self.discard(kernel, s);
            self.alloc()
        })
    }

    /// Keeps a session whose close failed, in its slot. False when there is
    /// nothing to keep, since the server has taken its badge back, or no room:
    /// the slot is the caller's then, as before.
    pub(crate) fn keep_unclosed(&self, kernel: &impl Kernel, session: CSlot) -> bool {
        let there = |s: &CSlot| kernel.identify(*s).is_some();
        if !there(&session) {
            return false;
        }
        let mut all = self.unclosed.get();
        for kept in &mut all {
            if let Some(gone) = kept.take_if(|s| !there(s)) {
                self.discard(kernel, gone);
            }
        }
        let free = all.iter_mut().find(|k| k.is_none());
        let kept = free.map(|k| *k = Some(session)).is_some();
        self.unclosed.set(all);
        kept
    }

    /// Takes out the sessions that are kept, each to be closed, or kept again.
    pub(crate) fn take_unclosed(&self) -> [Option<CSlot>; UNCLOSED] {
        self.unclosed.take()
    }

    /// How many sessions it keeps whose close failed.
    pub fn unclosed(&self) -> usize {
        self.unclosed.get().iter().flatten().count()
    }

    fn free_all(&self, three: Three) {
        for s in three {
            self.free(s);
        }
    }
}
