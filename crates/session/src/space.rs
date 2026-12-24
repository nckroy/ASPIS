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
//! when a server says that there is no room for another: those that were bound
//! through the same grant, and only if that ends none, those of which nobody
//! knows the grant.
//!
//! A thread keeps [`UNCLOSED`] at most, and gives one up when the runtime
//! itself has no other free slot. Which one goes is fair among the grants: the
//! grant with the most loses its first. So a server that never answers a close
//! takes no other's places, and each of up to [`UNCLOSED`] grants always has
//! one. That is enough: a grant whose sessions fill its server has then at
//! least one that can still be closed.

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

/// A session whose close failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unclosed {
    pub session: CSlot,
    /// The slot of the grant that it was bound through, if a bind of the
    /// runtime's made it.
    pub grant: Option<CSlot>,
}

/// The oldest first, and the free places last.
type Kept = [Option<Unclosed>; UNCLOSED];

/// One thread's slots. Its channels, and its server if it is one, share it
/// by reference. It isn't `Sync`: `Slots` has no lock, so another thread
/// needs slots of its own.
#[derive(Debug)]
pub struct Space {
    slots: RefCell<Slots>,
    /// Three empty slots for the next answer, if some are set aside.
    arrive: Cell<Option<Three>>,
    /// The sessions whose close failed.
    unclosed: Cell<Kept>,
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
            self.give_up(kernel, None);
            self.alloc()
        })
    }

    /// Gives up the first session of the grant that has the most kept, if there
    /// is any. `more` is about to be kept too.
    fn give_up(&self, kernel: &impl Kernel, more: Option<&Unclosed>) {
        let mut all = self.unclosed.get();
        let of = |u: &Unclosed| {
            let same = all.iter().flatten().chain(more);
            same.filter(|k| k.grant == u.grant).count()
        };
        let most = all.iter().flatten().map(of).max();
        let first = all
            .iter()
            .position(|k| k.as_ref().map(of).is_some_and(|n| Some(n) == most));
        let gone = first.and_then(|i| all.get_mut(i)).and_then(Option::take);
        self.unclosed.set(packed(all.into_iter().flatten()));
        if let Some(gone) = gone {
            self.discard(kernel, gone.session);
        }
    }

    /// Keeps a session whose close failed, in its slot. False when there is
    /// nothing to keep, since the server has taken its badge back: the slot is
    /// the caller's then, as before. One that failed `again` is the next of its
    /// grant's to be given up.
    pub(crate) fn keep_unclosed(&self, kernel: &impl Kernel, u: Unclosed, again: bool) -> bool {
        let there = |u: &Unclosed| kernel.identify(u.session).is_some();
        if !there(&u) {
            return false;
        }
        let all = self.unclosed.get().into_iter().flatten();
        let gone = |u: &Unclosed| {
            let gone = !there(u);
            if gone {
                self.discard(kernel, u.session);
            }
            gone
        };
        self.unclosed.set(packed(all.filter(|u| !gone(u))));
        if self.unclosed() == UNCLOSED {
            self.give_up(kernel, Some(&u));
        }
        let all = self.unclosed.get().into_iter().flatten();
        let (first, last) = if again {
            (Some(u), None)
        } else {
            (None, Some(u))
        };
        self.unclosed
            .set(packed(first.into_iter().chain(all).chain(last)));
        true
    }

    /// Takes out the sessions that are kept and were bound through this grant,
    /// each to be closed, or kept again. None: those whose grant nobody knows,
    /// or whose grant's slot is empty by now.
    pub(crate) fn take_unclosed(&self, kernel: &impl Kernel, grant: Option<CSlot>) -> Kept {
        let of = |u: &Unclosed| u.grant.filter(|g| kernel.identify(*g).is_some()) == grant;
        let all = || self.unclosed.get().into_iter().flatten();
        let (taken, left) = (packed(all().filter(of)), packed(all().filter(|u| !of(u))));
        self.unclosed.set(left);
        taken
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

/// The first of these, with no free place among them.
fn packed(all: impl Iterator<Item = Unclosed>) -> Kept {
    let mut all = all.fuse();
    core::array::from_fn(|_| all.next())
}
