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

use core::cell::{Cell, RefCell};

use aspis_rt::slots::{CSlot, Slots};
use idl_rt::{
    cap::MAX_CAPS,
    error::{LocalError, Outcome},
};

use crate::kernel::{Kernel, internal};

/// The slots a receive names.
pub type Three = [CSlot; MAX_CAPS as usize];

/// One thread's slots. Its channels, and its server if it is one, share it
/// by reference. It isn't `Sync`: `Slots` has no lock, so another thread
/// needs slots of its own.
#[derive(Debug)]
pub struct Space {
    slots: RefCell<Slots>,
    /// Three empty slots for the next answer, if some are set aside.
    arrive: Cell<Option<Three>>,
}

impl Space {
    /// Takes all of the allocator's free slots, such as those that
    /// `aspis_rt::start::Start` gives the main thread, and leaves it none.
    pub fn new(slots: &mut Slots) -> Space {
        Space {
            slots: RefCell::new(slots.take()),
            arrive: Cell::new(None),
        }
    }

    /// Gives the allocator back, with the slots that are free now.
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
        let to = self.alloc().ok_or(internal(Outcome::Refused))?;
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
    pub(crate) fn arrivals(&self) -> Option<Three> {
        if let Some(three) = self.arrive.take() {
            return Some(three);
        }
        let a = self.alloc()?;
        let Some(b) = self.alloc() else {
            self.free(a);
            return None;
        };
        let Some(c) = self.alloc() else {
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

    fn free_all(&self, three: Three) {
        for s in three {
            self.free(s);
        }
    }
}
