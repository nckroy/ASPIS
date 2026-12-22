// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Session`], a client's handle on a session: the channel that generated
//! clients call through, and the badge under it.
//!
//! **Whoever owns a badge closes it, once** (docs/design/call-language.md,
//! "Sessions, badges and proxies"). A `Session` made with [`Session::new`]
//! owns its badge, and closes it when it is dropped. One made with
//! [`Session::borrowed`] doesn't: a bind grant isn't a session, and a
//! process's manager session is the process's as long as it lives.
//!
//! **Dropping one can block, and so can its next call.** A close is a call.
//! Before anything else, each operation closes the badges that the last
//! answer brought and nobody took, and tries again those that failed to
//! close. All the closes of one operation share [`Timing::close`], a second,
//! and those that find it used up aren't sent. The second try of a badge that
//! an answer brought comes in the same operation as the first, so it is one
//! of those when the server is slow. A badge whose tries all failed stays
//! until its session ends. The served request's deadline
//! doesn't end the closes, since they would then never leave; a call that
//! comes after them can find that its own has passed, and isn't sent.
//!
//! [`Timing::close`]: aspis_call::limits::Timing::close

use aspis_call::{
    MAX_INLINE,
    client::{ClientChannel, Pull, Transport},
    header::ResponseHead,
    limits::Timing,
};
use aspis_rt::slots::CSlot;
use idl_rt::{
    cap::{MAX_CAPS, Rights},
    channel::{CallOptions, CapOps, CapsOut, Channel, Deadline, Received, Sent, Unanswered},
    error::LocalError,
    meta::Identity,
    wire::{EncodeError, Writer},
};

use crate::{
    kernel::Kernel,
    space::Space,
    transport::{Caller, Wire},
};

/// How long a caller is ready to wait. It has no default, unlike
/// [`Deadline`], whose `Inherit` means "for ever" on a thread that serves
/// nothing: a caller that means that has to say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    /// Until the node's virtual count reaches this.
    At(u64),
    Never,
}

impl Until {
    /// As a call's deadline. The deadline of the request that the thread
    /// serves bounds both.
    pub fn deadline(self) -> Deadline {
        match self {
            Until::At(count) => Deadline::At(count),
            Until::Never => Deadline::Inherit,
        }
    }
}

/// The capability of a session that the handle owns, deleted with it.
#[derive(Debug)]
struct Owned<'a, K: Kernel> {
    kernel: K,
    space: &'a Space,
    cap: Option<CSlot>,
}

impl<K: Kernel> Drop for Owned<'_, K> {
    fn drop(&mut self) {
        if let Some(c) = self.cap.take() {
            self.space.discard(&self.kernel, c);
        }
    }
}

/// A client's session (module docs). `BUF` is the longest request that it
/// can make, in octets, header included.
#[derive(Debug)]
pub struct Session<'a, K: Kernel, const BUF: usize = MAX_INLINE> {
    // Fields drop in this order: the channel may still close badges of a
    // call that was refused, and then the capability goes.
    channel: ClientChannel<Wire<'a, K>, BUF>,
    owned: Owned<'a, K>,
    timing: Timing,
}

impl<'a, K: Kernel, const BUF: usize> Session<'a, K, BUF> {
    /// The session in `cap`, whose badge is the handle's from here. `minor`
    /// is the one the client speaks: the lower of the bind's and its own.
    pub fn new(caller: &Caller<'a, K>, cap: CSlot, minor: u16) -> Self {
        Session::make(caller, cap, minor, true)
    }

    /// A session whose badge and capability stay somebody else's.
    pub fn borrowed(caller: &Caller<'a, K>, cap: CSlot, minor: u16) -> Self {
        Session::make(caller, cap, minor, false)
    }

    fn make(caller: &Caller<'a, K>, cap: CSlot, minor: u16, owned: bool) -> Self {
        Session {
            channel: ClientChannel::new(Wire::new(caller), cap, minor, caller.timing),
            owned: Owned {
                kernel: caller.kernel.clone(),
                space: caller.space,
                cap: owned.then_some(cap),
            },
            timing: caller.timing,
        }
    }

    /// The session's capability, which stays the handle's: to share, with
    /// `CapArg::Share`.
    pub fn cap(&self) -> &CSlot {
        self.channel.session()
    }

    /// Gives the badge up without closing it: to move it to another process,
    /// with `CapArg::Move`, or to keep it. When the call that was to move it
    /// is refused, the badge is still the caller's.
    pub fn into_cap(mut self) -> CSlot {
        self.owned.cap = None;
        *self.channel.session()
    }

    /// The count at which every call but a close stops from now on, whatever
    /// its own deadline ([`Wire::not_after`]). Returns what it was.
    pub fn not_after(&mut self, count: Option<u64>) -> Option<u64> {
        self.channel.transport().not_after(count)
    }

    pub(crate) fn kernel(&self) -> &K {
        &self.owned.kernel
    }

    pub(crate) fn timing(&self) -> Timing {
        self.timing
    }

    /// The body of the last answer, which no answer spills until C18 adds
    /// long messages.
    pub(crate) fn last_body(&mut self) -> &[u8] {
        let octets = self.channel.transport().answer();
        octets.get(ResponseHead::OCTETS..).unwrap_or(&[])
    }

    /// Pulls a stream's next entries, at most `max_items` of them.
    pub fn stream_next(
        &mut self,
        stream: u32,
        after: u64,
        max_items: u32,
        deadline: Deadline,
    ) -> Result<Pull<'_>, LocalError> {
        self.begin();
        self.channel.stream_next(stream, after, max_items, deadline)
    }

    /// Asks for a stream's readiness eventcount, which is the caller's to
    /// delete. The served request's deadline bounds it, and
    /// [`Session::not_after`].
    pub fn stream_ready(&mut self, stream: u32) -> Result<CSlot, LocalError> {
        self.begin();
        self.channel.stream_ready(stream)
    }

    /// Ends a stream.
    pub fn stream_close(&mut self, stream: u32) {
        self.begin();
        self.channel.stream_close(stream);
    }

    /// An operation starts, and with it the time that its closes share.
    fn begin(&mut self) {
        let now = self.owned.kernel.now();
        let by = now.saturating_add(self.timing.close);
        self.channel.transport().close_by(Some(by));
    }
}

impl<K: Kernel, const BUF: usize> Drop for Session<'_, K, BUF> {
    fn drop(&mut self) {
        self.begin();
        if self.owned.cap.is_some() {
            self.channel.session_close();
        }
    }
}

impl<K: Kernel, const BUF: usize> CapOps for Session<'_, K, BUF> {
    type Cap = CSlot;

    fn dup(&mut self, cap: &CSlot, deadline: Deadline) -> Result<CSlot, LocalError> {
        self.begin();
        self.channel.dup(cap, deadline)
    }

    fn attenuate(&mut self, cap: &CSlot, rights: Rights) -> Result<CSlot, LocalError> {
        self.channel.attenuate(cap, rights)
    }

    fn close(&mut self, cap: CSlot) {
        self.begin();
        self.channel.close(cap);
    }

    fn delete(&mut self, cap: CSlot) {
        self.channel.delete(cap);
    }
}

impl<K: Kernel, const BUF: usize> Channel for Session<'_, K, BUF> {
    fn session_minor(&self) -> u16 {
        self.channel.session_minor()
    }

    fn call(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<CSlot>,
    ) -> Result<Sent, Unanswered> {
        self.begin();
        self.channel.call(method, opts, body, caps)
    }

    fn received(&self) -> Received<'_> {
        self.channel.received()
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        self.channel.identify(index)
    }

    fn take(&mut self) -> [Option<CSlot>; MAX_CAPS as usize] {
        self.channel.take()
    }

    fn send(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<CSlot>,
    ) -> Result<(), Unanswered> {
        self.begin();
        self.channel.send(method, opts, body, caps)
    }
}
