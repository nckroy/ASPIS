// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Buffer`], the sender's memory for one long body at a time (ADR 0064,
//! rule 11).
//!
//! A body that doesn't fit in a message goes in a memory object, and the
//! message carries a read-only capability to it. The object is the
//! sender's, made once and used for one body after another, so a message
//! needs no new page. A sender whose job is short of memory would otherwise
//! stop in the middle of an answer.
//!
//! **Nobody else reads the memory while it is written.** Every copy that
//! leaves is made from one capability, `shown`, and derives from it wherever
//! it goes. Revoking `shown` deletes them all, with every mapping made
//! through them ([`Buffer::take_back`]). The copy that was sent may be
//! deleted before that: what the receiver got from it stays under `shown`.
//! The sender's own window was mapped with the object's first capability,
//! not with `shown`, so it stays.
//!
//! So a receiver has one body or none, and never another's octets. Between a
//! body's end and the end of the last page that a receiver can map, there are
//! zeros.
//!
//! **The next body ends the last one, read or not.** An answer to a call
//! comes after the receiver has copied its request. Nothing comes after a
//! one-way message, and its send returns before that copy. So a body that
//! was sent one-way may be lost when the buffer is used again or dropped,
//! and the channel sends none (`aspis_call::client`).
//!
//! **A buffer that couldn't be taken back is lost.** Somebody may still read
//! it, so nothing is ever written to it again.

use core::cell::{Cell, RefCell};

use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::Rights,
    error::{LocalError, Outcome},
};

use crate::{
    kernel::{Kernel, internal, longer_than},
    space::Space,
};

/// Written over what a body no longer fills, a piece at a time.
static ZEROS: [u8; 512] = [0; 512];

/// Memory for one long body at a time (module docs).
///
/// It takes one slot of the space's, besides the one that the program holds
/// the object in. Dropping it takes back what left, clears the memory and
/// gives the slot back. The object and the window's addresses stay the
/// program's.
#[derive(Debug)]
pub struct Buffer<'a, K: Kernel> {
    kernel: K,
    space: &'a Space,
    /// The capability that every copy to send is made from, read-only.
    shown: CSlot,
    /// None while somebody else has it ([`Buffer::lend_window`]).
    window: RefCell<Option<K::Window>>,
    len: u64,
    /// How many octets from the start may be other than zero.
    used: Cell<u64>,
    /// Whether a copy left since `shown` was last revoked.
    out: Cell<bool>,
    /// Whether the kernel refused a revoke.
    lost: Cell<bool>,
}

impl<'a, K: Kernel> Buffer<'a, K> {
    /// A buffer in the memory object in `memory`, whose capability has the
    /// read right, through a window onto all of it that was mapped with that
    /// capability. Nobody else has either.
    ///
    /// It writes zeros over every page. All of them are there from then on,
    /// so no later write needs memory, and a receiver finds every page
    /// resident. A job without the memory for them faults here, before
    /// anybody is served.
    pub fn new(
        kernel: &K,
        space: &'a Space,
        memory: CSlot,
        window: K::Window,
    ) -> Result<Self, LocalError> {
        let len = kernel.window_len(&window);
        if !zero(kernel, &window, 0, len) {
            return Err(internal(Outcome::Refused));
        }
        let shown = space.fill(kernel, |to| kernel.copy(memory, to, Rights::READ))?;
        Ok(Buffer {
            kernel: kernel.clone(),
            space,
            shown,
            window: RefCell::new(Some(window)),
            len,
            used: Cell::new(0),
            out: Cell::new(false),
            lost: Cell::new(false),
        })
    }

    /// The octets of the longest body that it holds.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether it holds no body but an empty one. Never, since a window has
    /// a page at least.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Takes back every copy that left, with the mappings made through them.
    /// True when nobody else can read the memory now. Once it has returned
    /// false, it always does.
    ///
    /// It makes no call when nothing left since the last time.
    pub fn take_back(&self) -> bool {
        if self.lost.get() {
            return false;
        }
        if self.out.get() {
            if !self.kernel.revoke(self.shown) {
                self.lost.set(true);
                return false;
            }
            self.out.set(false);
        }
        true
    }

    /// Takes back the last body, writes this one from the start of the
    /// memory, and gives a read-only capability to send, in a slot of its
    /// own, which the caller deletes once it is sent.
    ///
    /// On an error, nothing more is out. A body that is too long changes
    /// nothing, and the last one stays out. So does one that comes while the
    /// window is lent.
    pub fn put(&self, body: &[u8]) -> Result<CSlot, LocalError> {
        let n = body.len() as u64;
        if n > self.len {
            return Err(longer_than(self.len));
        }
        let k = &self.kernel;
        let refused = || internal(Outcome::Refused);
        let window = self.window.borrow();
        let window = window.as_ref().ok_or_else(refused)?;
        if !self.take_back() {
            return Err(refused());
        }
        let last = self.used.get();
        self.used.set(last.max(n));
        if !k.write(window, 0, body) || !zero(k, window, n, last) {
            return Err(refused());
        }
        self.used.set(n);
        let copy = |to| k.copy(self.shown, to, Rights::READ);
        let sent = self.space.fill(k, copy)?;
        self.out.set(true);
        Ok(sent)
    }

    /// Gives the window away, so that another thread of the process can write
    /// to the memory. None if it is away already. Until it is back
    /// ([`Buffer::return_window`]) this buffer takes no body, and reads
    /// nothing.
    ///
    /// **Whoever has the last body can read what is written.** So if that must
    /// not be, [`Buffer::take_back`] comes first.
    pub fn lend_window(&self) -> Option<K::Window> {
        self.window.take()
    }

    /// Takes the window back, once its first `used` octets may be other than
    /// zero.
    pub fn return_window(&self, window: K::Window, used: u64) {
        self.used.set(self.used.get().max(used.min(self.len)));
        self.window.replace(Some(window));
    }

    /// Reads what the memory holds, from octet `offset`. False: it isn't all
    /// in there, or the window is lent.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        let window = self.window.borrow();
        window
            .as_ref()
            .is_some_and(|w| self.kernel.read(w, offset, out))
    }
}

/// Writes zeros from octet `from` up to `to`. False when they don't lie in
/// the window.
fn zero<K: Kernel>(k: &K, window: &K::Window, from: u64, to: u64) -> bool {
    let mut at = from;
    while at < to {
        let n = (to - at).min(ZEROS.len() as u64);
        let Some(piece) = ZEROS.get(..n as usize) else {
            return false;
        };
        if !k.write(window, at, piece) {
            return false;
        }
        at += n;
    }
    true
}

/// It deletes `shown` even if it couldn't revoke it: the copies that are out
/// then derive from the object's own capability, which the program has and
/// can revoke.
impl<K: Kernel> Drop for Buffer<'_, K> {
    fn drop(&mut self) {
        if self.take_back()
            && let Some(window) = self.window.get_mut()
        {
            zero(&self.kernel, window, 0, self.used.get());
        }
        self.space.discard(&self.kernel, self.shown);
    }
}
